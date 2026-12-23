"""Defense-in-depth controls, grouped by layer.

L1 Perimeter     rate limiting, security headers, cookie flags, WAF-style filter
L2 Presentation  output escaping (in templates), Content-Security-Policy, CSRF tokens
L3 Application   input validation, parameterised SQL, subprocess without a shell,
                 authorisation checks, TOTP second factor for doctors (these live in
                 app.py next to each route, and otp.py)
L4 Data          least-privilege DB connection, AES-GCM field encryption, password hashing
L5 Monitoring    structured security log with an HMAC hash chain (tamper-evident),
                 console alerts, attack-campaign alert

"vulnerable" mode switches every layer off; "secure" mode switches every layer
on. `--disable L3` (etc.) turns one layer off so you can show that the others
still stop or detect the attack.
"""
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

from flask import abort, request, session

ALL_LAYERS = ("L1", "L2", "L3", "L4", "L5")


class Layers:
    def __init__(self, mode: str, disabled=()):
        enabled = set(ALL_LAYERS) if mode == "secure" else set()
        self.enabled = enabled - set(disabled)
        self.mode = mode
        self.disabled = sorted(set(disabled))

    def on(self, layer: str) -> bool:
        return layer in self.enabled

    def label(self) -> str:
        if self.mode == "vulnerable":
            return "VULNERABLE MODE: all defensive layers off"
        if self.disabled:
            return f"SECURE MODE with {', '.join(self.disabled)} disabled"
        return "SECURE MODE: layers L1-L5 on"


# --------------------------------------------------------------------------- L5
class SecurityMonitor:
    """Writes one JSON line per security event and prints it to the console.

    If one client causes 3 or more events within 60 seconds an extra
    ATTACK_CAMPAIGN alert is raised (a stand-in for paging the on-call team).

    Every line carries the MAC of the line before it ("prev") and its own
    HMAC-SHA256 ("mac"), so editing, deleting or reordering a line breaks the
    chain from that point on (see tools/verify_log.py).
    """

    GENESIS = "0" * 64

    COLORS = {"blocked": "\033[93m", "detected": "\033[96m", "alert": "\033[91m", "info": "\033[90m"}
    RESET = "\033[0m"

    def __init__(self, enabled: bool, logfile: Path, key: bytes = b""):
        self.enabled = enabled
        self.logfile = logfile
        self._key = key
        self._prev = self.GENESIS
        self._lock = threading.Lock()
        self._recent = defaultdict(deque)
        self._last_alert = {}
        logfile.parent.mkdir(exist_ok=True)
        logfile.write_text("", encoding="utf-8")  # fresh log for every run

    def event(self, event: str, layer: str, action: str, detail: str = "", user: str = "-"):
        if not self.enabled:
            return
        ip = request.remote_addr if request else "-"
        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": event,
            "layer": layer,
            "action": action,           # blocked | detected | alert | info
            "user": user,
            "ip": ip,
            "path": request.path if request else "-",
            "detail": str(detail)[:200],  # json.dumps escapes newlines (no log injection)
        }
        self._write(record)
        if action in ("blocked", "detected"):
            self._campaign_check(ip, user)

    def _write(self, record: dict):
        with self._lock:  # chain and write under one lock so lines cannot interleave
            if self._key:
                record["prev"] = self._prev
                record["mac"] = chain_mac(self._key, record)
                self._prev = record["mac"]
            line = json.dumps(record, ensure_ascii=False)
            with self.logfile.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        color = self.COLORS.get(record["action"], "")
        print(f"{color}[SECURITY][{record['layer']}][{record['action'].upper()}] "
              f"{record['event']} user={record['user']} detail={record['detail']!r}{self.RESET}",
              flush=True)

    def _campaign_check(self, ip: str, user: str):
        now = time.time()
        with self._lock:
            window = self._recent[ip]
            window.append(now)
            while window and now - window[0] > 60:
                window.popleft()
            fire = len(window) >= 3 and now - self._last_alert.get(ip, 0) > 60
            if fire:
                self._last_alert[ip] = now
        if fire:
            self._write({
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "event": "ATTACK_CAMPAIGN", "layer": "L5", "action": "alert",
                "user": user, "ip": ip, "path": request.path,
                "detail": f"{len(window)} security events from {ip} in 60s - notify security team",
            })


def chain_mac(key: bytes, record: dict) -> str:
    """HMAC-SHA256 over the record (including "prev", excluding "mac") in a canonical form."""
    body = {k: v for k, v in record.items() if k != "mac"}
    msg = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_chain(key: bytes, lines) -> tuple[bool, int, str]:
    """Check a log's hash chain. Returns (ok, number of lines checked, message)."""
    prev = SecurityMonitor.GENESIS
    n = 0
    for n, line in enumerate((l for l in lines if l.strip()), 1):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return False, n, f"line {n}: not valid JSON"
        if rec.get("prev") != prev:
            return False, n, f"line {n} ({rec.get('event')}): chain broken - a line before it was removed or reordered"
        if not hmac.compare_digest(rec.get("mac", ""), chain_mac(key, rec)):
            return False, n, f"line {n} ({rec.get('event')}): MAC mismatch - this line was edited"
        prev = rec["mac"]
    return True, n, f"{n} entries, chain intact"


# --------------------------------------------------------------------------- L1
class RateLimiter:
    """Sliding-window limiter kept in memory (enough for a single-process demo)."""

    def __init__(self, limit: int, window_s: int):
        self.limit, self.window = limit, window_s
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def _trim(self, key, now):
        q = self._hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def exceeded(self, key) -> bool:
        with self._lock:
            return len(self._trim(key, time.time())) >= self.limit

    def hit(self, key):
        with self._lock:
            now = time.time()
            self._trim(key, now).append(now)


GLOBAL_LIMIT = RateLimiter(limit=600, window_s=60)         # all requests per IP
LOGIN_FAIL_LIMIT = RateLimiter(limit=5, window_s=60)       # failed logins per IP

# A small blocklist filter, like a WAF rule set in front of the app. Blocklists
# can be bypassed, which is why L3 (allowlists + safe APIs) sits behind it.
WAF_RULES = {
    "SQLI_PATTERN": re.compile(r"(?i)('\s*(or|and)\s+['\d])|(\bunion\b[\s\S]*\bselect\b)|(--)|(/\*)"
                               r"|(;\s*(drop|delete|update|insert)\b)"),
    "SHELL_METACHAR": re.compile(r"[;&|`<>\n\r]|\$\("),
    "PATH_TRAVERSAL": re.compile(r"\.\.[/\\]"),
}
WAF_SKIP_FIELDS = {"body", "password", "csrf_token"}  # free text is handled by L2/L3


def waf_check(monitor: SecurityMonitor, user: str):
    for field, value in request.values.items():
        if field in WAF_SKIP_FIELDS:
            continue
        for rule, pattern in WAF_RULES.items():
            if pattern.search(value):
                monitor.event(rule, "L1", "blocked", f"{field}={value}", user)
                abort(403, description="Request blocked by the perimeter filter (L1).")


SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",  # health data must not sit in shared caches
}

# --------------------------------------------------------------------------- L2
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
       "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


def csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def csrf_valid() -> bool:
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    return bool(expected) and secrets.compare_digest(sent, expected)
