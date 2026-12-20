"""St Aurelia Hospital patient portal: a deliberately vulnerable teaching demo.

    python app.py --mode vulnerable --port 5001
    python app.py --mode secure     --port 5002
    python app.py --mode secure     --port 5003 --disable L3   # layer ablation

The server only ever listens on 127.0.0.1. Never deploy vulnerable mode
anywhere: it contains real SQL injection, command injection, XSS and IDOR.
"""
import argparse
import os
import re
import secrets
import sqlite3
import subprocess
import sys
from functools import wraps
from pathlib import Path

from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from markupsafe import Markup
from werkzeug.security import check_password_hash

import db
import otp
from layers import (ALL_LAYERS, CSP, GLOBAL_LIMIT, LOGIN_FAIL_LIMIT, SECURITY_HEADERS, Layers,
                    SecurityMonitor, csrf_token, csrf_valid, waf_check)

BASE_DIR = Path(__file__).resolve().parent
EXPORT_TOOL = BASE_DIR / "tools" / "export_labs.py"

# L3 allowlists: describe what is valid instead of guessing what is dangerous.
NAME_RE = re.compile(r"[A-Za-z][A-Za-z' \-]{0,49}")
PATIENT_REF_RE = re.compile(r"P\d{3}")
HTML_TAG_RE = re.compile(r"<\s*/?\s*[A-Za-z!]")
XSS_HINT_RE = re.compile(r"(?i)<\s*script|on\w+\s*=|javascript:")


def create_app(mode: str, port: int, disabled=()) -> Flask:
    layers = Layers(mode, disabled)
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secrets.token_hex(32),
        # Browsers share cookies between ports on 127.0.0.1, so give each server its own cookie name.
        SESSION_COOKIE_NAME=f"portal_session_{port}",
        # L1: cookie flags. HttpOnly stops JavaScript (and so XSS) from reading the
        # session cookie; SameSite=Strict stops the browser sending it cross-site.
        SESSION_COOKIE_HTTPONLY=layers.on("L1"),
        SESSION_COOKIE_SAMESITE="Strict" if layers.on("L1") else None,
    )
    cipher = db.PIICipher(db.load_key()) if layers.on("L4") else None
    db_file = db.init_db(port, hash_passwords=layers.on("L4"), cipher=cipher)
    monitor = SecurityMonitor(layers.on("L5"), BASE_DIR / "logs" / f"security_{port}.log", db.load_log_key())

    # ------------------------------------------------------------- helpers
    def get_db():
        if "db" not in g:
            g.db = db.connect(db_file)
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    def username():
        return g.user["username"] if g.get("user") else "anonymous"

    def login_required(role=None):
        def deco(view):
            @wraps(view)
            def wrapped(*args, **kwargs):
                if not g.get("user"):
                    return redirect(url_for("login"))
                if role and g.user["role"] != role:
                    abort(403, description="This page is for doctors only.")
                return view(*args, **kwargs)
            return wrapped
        return deco

    def can_access_patient(patient) -> bool:
        """L3 authorisation rule: patients see their own record, doctors their own patients."""
        if g.user["role"] == "patient":
            return patient["id"] == g.user["patient_id"]
        return patient["doctor_id"] == g.user["id"]

    def decrypt_patient(row) -> dict:
        p = dict(row)
        if cipher:
            p["medicare_no"] = cipher.decrypt(p["medicare_no"], aad=str(p["id"]))
            p["diagnosis"] = cipher.decrypt(p["diagnosis"], aad=str(p["id"]))
        return p

    @app.context_processor
    def inject():
        return {"layers": layers, "csrf_token": csrf_token if layers.on("L2") else (lambda: "")}

    # ------------------------------------------------------------- request pipeline
    @app.before_request
    def pipeline():
        uid = session.get("uid")
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone() if uid else None

        if layers.on("L1"):
            ip = request.remote_addr
            if GLOBAL_LIMIT.exceeded(ip):
                monitor.event("RATE_LIMIT", "L1", "blocked", "global request limit", username())
                abort(429)
            GLOBAL_LIMIT.hit(ip)
            waf_check(monitor, username())

        if layers.on("L2") and request.method == "POST" and not csrf_valid():
            monitor.event("CSRF_TOKEN_INVALID", "L2", "blocked", "POST without a valid token", username())
            abort(400, description="Missing or invalid CSRF token (L2).")

    @app.after_request
    def headers(resp):
        if layers.on("L1"):
            resp.headers.update(SECURITY_HEADERS)
        if layers.on("L2"):
            resp.headers["Content-Security-Policy"] = CSP
        return resp

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(429)
    def error_page(err):
        return render_template("error.html", code=err.code, message=err.description), err.code

    # ------------------------------------------------------------- auth
    @app.route("/")
    def index():
        return redirect(url_for("dashboard" if g.user else "login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            ip = request.remote_addr
            if layers.on("L1") and LOGIN_FAIL_LIMIT.exceeded(ip):
                monitor.event("BRUTE_FORCE", "L1", "blocked", "too many failed logins", request.form.get("username", ""))
                abort(429, description="Too many failed logins. Try again in a minute (L1).")
            name = request.form.get("username", "")
            pw = request.form.get("password", "")
            user = get_db().execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone()
            if user and layers.on("L4"):
                ok = check_password_hash(user["password"], pw)
            else:
                ok = bool(user) and user["password"] == pw
            if ok:
                session.clear()
                # L3: a password alone is not enough for a doctor account. Park the user
                # in a half-logged-in state until the one-time code is checked.
                if layers.on("L3") and user["totp_secret"]:
                    session["mfa_uid"] = user["id"]
                    monitor.event("MFA_CHALLENGE", "L3", "info", "password ok, one-time code required", name)
                    return redirect(url_for("mfa"))
                session["uid"] = user["id"]
                monitor.event("LOGIN_OK", "L5", "info", "", name)
                # L5 works on its own: a privileged session that never passed a second
                # factor is suspicious even if the L3 check is missing or broken.
                if layers.on("L5") and user["role"] == "doctor":
                    monitor.event("PRIVILEGED_LOGIN_WITHOUT_MFA", "L5", "detected", "doctor signed in with password only", name)
                return redirect(url_for("dashboard"))
            LOGIN_FAIL_LIMIT.hit(ip)
            monitor.event("LOGIN_FAILED", "L5", "detected", "wrong username or password", name)
            error = "Wrong username or password."
        return render_template("login.html", error=error)

    @app.route("/mfa", methods=["GET", "POST"])
    def mfa():
        """L3 second factor (TOTP, RFC 6238) for doctor accounts."""
        uid = session.get("mfa_uid")
        if not uid:
            return redirect(url_for("login"))
        user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        error = None
        if request.method == "POST":
            ip = request.remote_addr
            if layers.on("L1") and LOGIN_FAIL_LIMIT.exceeded(ip):
                monitor.event("BRUTE_FORCE", "L1", "blocked", "too many failed codes", user["username"])
                abort(429, description="Too many failed attempts. Try again in a minute (L1).")
            if otp.verify(user["totp_secret"], request.form.get("code", "")):
                session.clear()
                session["uid"] = uid
                monitor.event("LOGIN_OK", "L5", "info", "password + one-time code", user["username"])
                return redirect(url_for("dashboard"))
            LOGIN_FAIL_LIMIT.hit(ip)  # wrong codes count towards the same lockout as wrong passwords
            monitor.event("MFA_FAILED", "L3", "blocked", "wrong one-time code", user["username"])
            error = "Wrong code. Use the 6-digit code from your authenticator app."
        return render_template("mfa.html", error=error, user=user)

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/dashboard")
    @login_required()
    def dashboard():
        patients = []
        if g.user["role"] == "doctor":
            patients = get_db().execute(
                "SELECT id, ref, name, ward FROM patients WHERE doctor_id = ? ORDER BY ref",
                (g.user["id"],)).fetchall()
        return render_template("dashboard.html", patients=patients)

    # ------------------------------------------------------------- A1: SQL injection
    @app.route("/search")
    @login_required(role="doctor")
    def search():
        q = request.args.get("q", "")
        rows, error = [], None

        if layers.on("L5") and re.search(r"(?i)'|--|\bunion\b", q):
            monitor.event("SQLI_SUSPECTED", "L5", "detected", f"q={q}", username())

        if layers.on("L3"):
            if q and not NAME_RE.fullmatch(q):
                monitor.event("INVALID_INPUT", "L3", "blocked", f"search q={q}", username())
                abort(400, description="Names may contain only letters, spaces, hyphens and apostrophes (L3).")
            sql = "SELECT id, ref, name, dob, ward FROM patients WHERE doctor_id = ? AND name LIKE ?"
            params = (g.user["id"], f"%{q}%")
        else:
            # VULNERABLE: user input is pasted straight into the SQL text.
            sql = (f"SELECT id, ref, name, dob, ward FROM patients "
                   f"WHERE doctor_id = {g.user['id']} AND name LIKE '%{q}%'")
            params = ()

        conn = db.connect_search_readonly(db_file) if layers.on("L4") else db.connect(db_file)
        try:
            rows = conn.execute(sql, params).fetchall()
        except sqlite3.DatabaseError as exc:
            if layers.on("L4") and ("prohibited" in str(exc) or "not authorized" in str(exc)):
                monitor.event("DB_PRIVILEGE_DENIED", "L4", "blocked", str(exc), username())
                abort(403, description="Query denied by the least-privilege database account (L4).")
            # VULNERABLE: raw database errors help an attacker refine the injection.
            error = str(exc) if not layers.on("L3") else "Search failed."
        finally:
            conn.close()
        return render_template("search.html", q=q, rows=rows, error=error)

    # ------------------------------------------------------------- A4: IDOR + A3 display
    @app.route("/records/<int:pid>")
    @login_required()
    def record(pid):
        conn = get_db()
        row = conn.execute("SELECT * FROM patients WHERE id = ?", (pid,)).fetchone()
        if row is None:
            abort(404)

        if layers.on("L3") and not can_access_patient(row):
            monitor.event("IDOR_ATTEMPT", "L3", "blocked", f"record {pid} requested", username())
            abort(403, description="You are not allowed to view this record (L3).")

        # L5 works on its own: even if the L3 check were missing or broken, a
        # patient reading somebody else's record raises an alert.
        if layers.on("L5") and g.user["role"] == "patient" and pid != g.user["patient_id"]:
            monitor.event("IDOR_SUSPECTED", "L5", "detected", f"patient read record {pid}", username())

        patient = decrypt_patient(row)
        labs = conn.execute("SELECT * FROM lab_results WHERE patient_id = ? ORDER BY taken_on", (pid,)).fetchall()
        notes = conn.execute(
            "SELECT n.body, n.created, u.display_name FROM notes n JOIN users u ON u.id = n.author_id "
            "WHERE n.patient_id = ? ORDER BY n.id", (pid,)).fetchall()
        if not layers.on("L2"):
            # VULNERABLE: notes are marked as trusted HTML, so <script> runs in the reader's browser.
            notes = [dict(n, body=Markup(n["body"])) for n in notes]
        return render_template("record.html", p=patient, labs=labs, notes=notes)

    # ------------------------------------------------------------- A3: stored XSS (input)
    @app.route("/records/<int:pid>/notes", methods=["POST"])
    @login_required()
    def add_note(pid):
        conn = get_db()
        row = conn.execute("SELECT * FROM patients WHERE id = ?", (pid,)).fetchone()
        if row is None:
            abort(404)
        body = request.form.get("body", "").strip()

        if layers.on("L5") and XSS_HINT_RE.search(body):
            monitor.event("XSS_SUSPECTED", "L5", "detected", body, username())

        if layers.on("L3"):
            if not can_access_patient(row):
                monitor.event("IDOR_ATTEMPT", "L3", "blocked", f"note on record {pid}", username())
                abort(403)
            if not body or len(body) > 1000:
                abort(400, description="A note must be 1 to 1000 characters (L3).")
            if HTML_TAG_RE.search(body):
                monitor.event("INVALID_INPUT", "L3", "blocked", f"HTML in note: {body}", username())
                abort(400, description="Notes are plain text; HTML tags are not allowed (L3).")

        conn.execute("INSERT INTO notes (patient_id, author_id, body) VALUES (?,?,?)",
                     (pid, g.user["id"], body))
        conn.commit()
        return redirect(url_for("record", pid=pid))

    # ------------------------------------------------------------- A2: OS command injection
    @app.route("/export", methods=["GET", "POST"])
    @login_required(role="doctor")
    def export():
        output = None
        if request.method == "POST":
            ref = request.form.get("patient", "").strip()

            if layers.on("L5") and re.search(r"[;&|`$<>]", ref):
                monitor.event("CMDI_SUSPECTED", "L5", "detected", f"patient={ref}", username())

            env = {**os.environ, "PORTAL_DB": str(db_file)}
            if layers.on("L3"):
                if not PATIENT_REF_RE.fullmatch(ref):
                    monitor.event("INVALID_INPUT", "L3", "blocked", f"export patient={ref}", username())
                    abort(400, description="Patient reference must look like P001 (L3).")
                owner = get_db().execute("SELECT * FROM patients WHERE ref = ?", (ref,)).fetchone()
                if owner is None or not can_access_patient(owner):
                    monitor.event("IDOR_ATTEMPT", "L3", "blocked", f"export {ref}", username())
                    abort(403)
                # SAFE: argument list, no shell. ';' or '&' would just be part of a filename.
                proc = subprocess.run([sys.executable, str(EXPORT_TOOL), ref], shell=False,
                                      capture_output=True, text=True, timeout=10, env=env, cwd=BASE_DIR)
            else:
                # VULNERABLE: the input becomes part of a shell command line.
                cmd = f'"{sys.executable}" tools/export_labs.py {ref}'
                proc = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                                      timeout=10, env=env, cwd=BASE_DIR)
            output = (proc.stdout + proc.stderr).strip()
        return render_template("export.html", output=output)

    app.config["LAYERS"] = layers
    return app


def main():
    ap = argparse.ArgumentParser(description="Patient portal teaching demo (localhost only)")
    ap.add_argument("--mode", choices=["vulnerable", "secure"], required=True)
    ap.add_argument("--port", type=int, default=None, help="default 5001 (vulnerable) / 5002 (secure)")
    ap.add_argument("--disable", nargs="*", default=[], choices=ALL_LAYERS,
                    help="secure mode only: switch off one or more layers")
    args = ap.parse_args()
    sys.stdout.reconfigure(errors="replace")  # Windows consoles cannot print every character
    if os.name == "nt":
        os.system("")  # enable ANSI colours for the security alerts
    port = args.port or (5001 if args.mode == "vulnerable" else 5002)
    app = create_app(args.mode, port, args.disable)
    print(f"\n  {app.config['LAYERS'].label()}\n  http://127.0.0.1:{port}  (localhost only)\n", flush=True)
    # Bound to loopback on purpose, and never debug=True (the Werkzeug debugger is itself RCE).
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
