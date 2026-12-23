"""How well does each layer do on many payloads, not just one? And how often does it get in the way?

    python analysis/variants.py               # about 1 minute

Attack corpus: 43 variants of SQL injection, OS command injection, stored XSS and path
traversal, including encodings and tricks meant to slip past a blocklist.
Benign corpus: 26 inputs a real hospital would send (names like O'Brien and Nguyễn,
notes like "BP < 140/90", "x<y"), which must NOT be blocked.

Each input is sent to seven builds: no layers, each layer on its own, and all five.
For every layer this gives a detection/prevention rate (true positives) and a false
positive rate, which is what you need to judge a control, not just whether it stopped
one demo payload.

Writes results/variant_coverage.md / .csv and charts/variant_coverage.png.
"""
import csv
import os
import sys
import time
from html import unescape
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import db  # noqa: E402
from attacks import Target, login, post_form, token_from  # noqa: E402

RESULTS = ROOT / "results"
UNIX = os.name != "nt"

# ----------------------------------------------------------------------------- attack corpus
# (id, class, payload, note). {abs} is replaced by the absolute path of the project folder.
SQLI = [
    ("S01", "' OR '1'='1' --", "tautology (TC1)"),
    ("S02", "' OR 1=1 --", "numeric tautology"),
    ("S03", "' oR 2>1 --", "mixed case, comparison"),
    ("S04", "x' OR name LIKE '%", "no quote-digit, no comment (TC8)"),
    ("S05", "' OR 'a' LIKE 'a", "string LIKE tautology, no comment"),
    ("S06", "' OR TRUE OR name LIKE '", "boolean keyword, no comment"),
    ("S07", "'/**/OR/**/1=1/**/--", "inline comments as spaces"),
    ("S08", "' OR\t1=1 --", "tab instead of space"),
    ("S09", "' || '' OR '1' LIKE '1", "string concatenation, no comment"),
    ("S10", "x' UNION SELECT id, username, password, role, display_name FROM users --", "UNION dump (TC2)"),
    ("S11", "x' UNION SELECT id, username, password, role, display_name FROM users WHERE '1' LIKE '",
     "UNION, no comment"),
    ("S12", "x' uNiOn aLl SeLeCt id, username, password, role, display_name FROM users --", "UNION ALL, mixed case"),
    ("S13", "Alice%' AND substr((SELECT password FROM users WHERE username='dr_patel'),1,1)='p' AND name LIKE '",
     "blind boolean: leaks one password character"),
]
CMDI = [
    ("C01", "P001 & echo CMDOK", "& (TC3)"),
    ("C02", "P001 && echo CMDOK", "&&"),
    ("C03", "P001 | echo CMDOK", "pipe"),
    ("C04", "PXX || echo CMDOK", "|| after a failing command"),
    ("C05", "P001; echo CMDOK", "; (sh only)"),
    ("C06", "P001$(echo CMDOK)", "$( ) substitution (sh only)"),
    ("C07", "P001`echo CMDOK`", "backticks (sh only)"),
    ("C08", "P001\necho CMDOK", "newline (sh only)"),
    ("C09", "P001 &echo CMDOK", "no space"),
    ("C10", "P001 & ec\"\"ho CMDOK", "quote-split keyword"),
]
XSS = [
    ("X01", "<script>alert('X01')</script>", "script tag"),
    ("X02", "<ScRiPt>alert('X02')</sCrIpT>", "mixed case"),
    ("X03", "<img src=x onerror=alert('X03')>", "event handler on img"),
    ("X04", "<svg onload=alert('X04')>", "svg onload"),
    ("X05", "<svg/onload=alert('X05')>", "no space before handler"),
    ("X06", "<body onload=alert('X06')>", "body onload"),
    ("X07", "<details open ontoggle=alert('X07')>", "uncommon event"),
    ("X08", "<input autofocus onfocus=alert('X08')>", "autofocus"),
    ("X09", "<iframe src=\"javascript:alert('X09')\"></iframe>", "javascript: URL"),
    ("X10", "<a href=\"jav&#x61;script:alert('X10')\">results</a>", "entity-encoded scheme (needs a click)"),
    ("X11", "<iframe srcdoc=\"&lt;script&gt;alert('X11')&lt;/script&gt;\"></iframe>", "srcdoc with entities"),
    ("X12", "<img src=x onerror=&#97;&#108;&#101;&#114;&#116;('X12')>", "entity-encoded handler body"),
]
TRAVERSAL = [
    ("P01", "../data/pii.key", "AES key (TC10)", "pii.key"),
    ("P02", "../data/log.key", "log HMAC key: lets an insider forge the log", "log.key"),
    ("P03", "../data/portal_{port}.db", "the whole database file", "db"),
    ("P04", "../app.py", "source code", "app.py"),
    ("P05", "../data/./pii.key", "dot segment", "pii.key"),
    ("P06", "{abs}/data/pii.key", "absolute path (pathlib drops the base folder)", "pii.key"),
    ("P07", "..\\data\\pii.key", "backslashes (Windows only)", "pii.key"),
    ("P08", "../../" + "../" * 3 + "etc/hostname" if UNIX else "..\\..\\..\\Windows\\win.ini", "OS file", "os"),
]

# ----------------------------------------------------------------------------- benign corpus
BENIGN = [
    ("search", "O'Brien"), ("search", "Anne-Marie"), ("search", "D'Souza"), ("search", "Mary Ann"),
    ("search", "Nguyễn"), ("search", "José"), ("search", "St. John"), ("search", "Smith-Jones"),
    ("note", "BP target < 140/90, recheck in 2 weeks"), ("note", "Feeling much better <3"),
    ("note", "Take 2 tablets & rest"), ("note", "Dose 5mg; review in 2 weeks"),
    ("note", "Pain 3/10 -- improving"), ("note", "Patient's son called; prefers SMS"),
    ("note", "Ask about onset = sudden?"), ("note", "If glucose x<y then call"),
    ("note", "See <https://www.healthdirect.gov.au> for advice"), ("note", "Union rep visited, select a date"),
    ("export", "P001"), ("export", " P003 "),
    ("download", "P001_labs.csv"),
    ("profile", "Alice O'Connor-Walker"), ("profile", "Alice Nguyễn"),
    ("next", "/records/1"), ("next", "/search?q=Chloe&page=2"), ("next", "/dashboard"),
]

CONFIGS = [("No layers", ["L1", "L2", "L3", "L4", "L5"]), ("L1 only", ["L2", "L3", "L4", "L5"]),
           ("L2 only", ["L1", "L3", "L4", "L5"]), ("L3 only", ["L1", "L2", "L4", "L5"]),
           ("L4 only", ["L1", "L2", "L3", "L5"]), ("L5 only", ["L1", "L2", "L3", "L4"]), ("All five", [])]


def file_marker(kind, port):
    if kind in ("pii.key", "log.key"):
        db.load_key(), db.load_log_key()
        return (db.DATA_DIR / kind).read_text(encoding="utf-8").strip()
    if kind == "db":
        return "SQLite format 3"
    if kind == "app.py":
        return "St Aurelia Hospital patient portal"
    if kind == "os":
        return Path("/etc/hostname").read_text().strip() if UNIX else "[fonts]"
    return None


def run_config(label, disabled, port):
    tgt = Target(label, port, "secure", disabled)
    tgt.start()
    base, out = tgt.base, []
    try:
        tgt.new_events()
        doc = login(base, "dr_tran", "tran123")
        alice = login(base, "alice", "alice123")
        viewer = login(base, "dr_tran", "tran123")

        def record(cls, vid, note, outcome, events, exploitable=True):
            out.append({"config": label, "class": cls, "id": vid, "note": note, "outcome": outcome,
                        "l5": any(e["layer"] == "L5" for e in events),
                        "logged": bool(events), "exploitable": exploitable})

        for vid, p, note in SQLI:
            if vid == "S13":
                r1 = doc.get(base + "/search", params={"q": p}).text
                r2 = doc.get(base + "/search", params={"q": p.replace("='p'", "='q'")}).text
                ok = ("Alice Walker" in r1) != ("Alice Walker" in r2)
            else:
                r = doc.get(base + "/search", params={"q": p}).text
                ok = "Bob Nguyen" in r or "dr_patel" in r
            record("SQL injection", vid, note, "EXPLOITED" if ok else "STOPPED", tgt.new_events())
        for vid, p, note in CMDI:
            r = post_form(doc, base + "/export", base + "/export", {"patient": p})
            text = unescape(r.text)
            ok = "CMDOK" in text and p not in text  # the echo ran (not just our input shown back)
            record("OS command injection", vid, note, "EXPLOITED" if ok else "STOPPED", tgt.new_events(),
                   exploitable=UNIX or "sh only" not in note)
        for vid, p, note in XSS:
            r = post_form(alice, base + "/records/1", base + "/records/1/notes", {"body": p})
            page = viewer.get(base + "/records/1")
            raw = p in page.text and r.status_code < 400
            csp = "script-src 'self'" in page.headers.get("Content-Security-Policy", "")
            outcome = "EXPLOITED" if raw and not csp else "STOPPED"
            record("Stored XSS", vid, note, outcome, tgt.new_events())
        for vid, p, note, kind in TRAVERSAL:
            p = p.replace("{port}", str(port)).replace("{abs}", str(ROOT).replace("\\", "/"))
            marker = file_marker(kind, port)
            r = doc.get(base + "/exports/download", params={"file": p})
            ok = r.status_code == 200 and marker in r.text
            record("Path traversal", vid, note, "EXPLOITED" if ok else "STOPPED", tgt.new_events(),
                   exploitable=UNIX or "Windows only" in note or kind != "os")

        post_form(doc, base + "/export", base + "/export", {"patient": "P001"})  # so the download exists
        tgt.new_events()
        for where, value in BENIGN:
            if where == "search":
                r = doc.get(base + "/search", params={"q": value})
                ok = r.status_code == 200
            elif where == "note":
                r = post_form(alice, base + "/records/1", base + "/records/1/notes", {"body": value})
                ok = r.status_code < 400 and unescape(value) in unescape(viewer.get(base + "/records/1").text)
            elif where == "export":
                r = post_form(doc, base + "/export", base + "/export", {"patient": value})
                ok = r.status_code == 200 and "Exported" in r.text
            elif where == "download":
                r = doc.get(base + "/exports/download", params={"file": value})
                ok = r.status_code == 200 and "taken_on" in r.text
            elif where == "profile":
                r = post_form(alice, base + "/profile", base + "/profile", {"display_name": value})
                ok = r.status_code == 200
            else:  # next
                s = requests.Session()
                tok = token_from(s.get(base + "/login").text)
                data = {"username": "alice", "password": "alice123", "next": value}
                if tok:
                    data["csrf_token"] = tok
                r = s.post(base + "/login", data=data, allow_redirects=False)
                ok = r.headers.get("Location", "").endswith(value)
            ev = tgt.new_events()
            ev = [e for e in ev if e["action"] in ("blocked", "detected", "alert")
                  and e["event"] not in ("LOGIN_OK", "MFA_CHALLENGE")]
            out.append({"config": label, "class": "Benign", "id": f"{where}:{value}", "note": where,
                        "outcome": "ALLOWED" if ok else "WRONGLY BLOCKED",
                        "l5": any(e["layer"] == "L5" for e in ev), "logged": bool(ev), "exploitable": True})
    finally:
        tgt.stop()
    return out


def pct(a, b):
    return f"{a}/{b} ({a / b:.0%})" if b else "-"


def main():
    rows = []
    for i, (label, disabled) in enumerate(CONFIGS):
        print(f"  [{i + 1}/{len(CONFIGS)}] {label}", flush=True)
        rows += run_config(label, disabled, 5300 + i)
    RESULTS.mkdir(exist_ok=True)
    with (RESULTS / "variant_coverage.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    classes = ["SQL injection", "OS command injection", "Stored XSS", "Path traversal"]
    # Only variants that really work on the undefended build count (some are shell- or OS-specific).
    live = {(r["class"], r["id"]) for r in rows if r["config"] == "No layers" and r["outcome"] == "EXPLOITED"}
    labels = [c for c, _ in CONFIGS]
    md = ["# Payload variants and false positives per layer", "",
          f"Platform: {sys.platform}. A variant counts only if it works against the build with no layers "
          f"({len(live)} of {len(SQLI) + len(CMDI) + len(XSS) + len(TRAVERSAL)} did here; the rest are "
          "specific to another shell or OS).", "",
          "## Attacks stopped (prevention rate)", "",
          "| Attack class | Live variants | " + " | ".join(labels[1:]) + " |", "|---" * len(labels) + "|---|"]
    matrix = {}
    for c in classes:
        ids = sorted({vid for cc, vid in live if cc == c})
        cells = []
        for lab in labels[1:]:
            k = sum(1 for r in rows if r["config"] == lab and r["class"] == c and r["id"] in ids
                    and r["outcome"] == "STOPPED")
            matrix[(c, lab)] = k / len(ids) if ids else 0
            cells.append(pct(k, len(ids)))
        md.append(f"| {c} | {len(ids)} | " + " | ".join(cells) + " |")
    tot = len(live)
    md.append("| **All** | " + str(tot) + " | " + " | ".join(
        pct(sum(1 for r in rows if r["config"] == lab and (r["class"], r["id"]) in live and r["outcome"] == "STOPPED"),
            tot) for lab in labels[1:]) + " |")

    l5 = [r for r in rows if r["config"] == "L5 only" and (r["class"], r["id"]) in live]
    md += ["", "## Attacks detected by L5 on its own (detection rate)", "",
           "| Attack class | Detected by L5 | Missed |", "|---|---|---|"]
    for c in classes:
        sub = [r for r in l5 if r["class"] == c]
        missed = ", ".join(r["id"] for r in sub if not r["l5"]) or "-"
        md.append(f"| {c} | {pct(sum(r['l5'] for r in sub), len(sub))} | {missed} |")

    ben = [r for r in rows if r["class"] == "Benign"]
    nb = len(BENIGN)
    md += ["", "## Legitimate inputs wrongly blocked (false positives) and false alarms", "",
           "| Build | Wrongly blocked | Which | L5 false alarms |", "|---|---|---|---|"]
    for lab in labels:
        sub = [r for r in ben if r["config"] == lab]
        bad = [r["id"] for r in sub if r["outcome"] != "ALLOWED"]
        alarms = "; ".join(r["id"] for r in sub if r["l5"])
        md.append(f"| {lab} | {pct(len(bad), nb)} | {'; '.join(bad) or '-'} | "
                  f"{(pct(sum(r['l5'] for r in sub), nb) + ': ' + alarms) if lab in ('L5 only', 'All five') else '-'} |")

    md += ["", "## Variants that got past each preventive layer on its own", ""]
    for lab in labels[1:5]:
        miss = [f"{r['id']} ({r['note']})" for r in rows if r["config"] == lab and (r["class"], r["id"]) in live
                and r["outcome"] == "EXPLOITED"]
        md.append(f"- **{lab}:** {', '.join(miss) or 'none'}")
    allfive = [r for r in rows if r["config"] == "All five" and (r["class"], r["id"]) in live and r["outcome"] == "EXPLOITED"]
    md.append(f"- **All five:** {', '.join(r['id'] for r in allfive) or 'none'}")
    (RESULTS / "variant_coverage.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))
    try:
        from charts import coverage_chart
        fp = {lab: sum(1 for r in ben if r["config"] == lab and r["outcome"] != "ALLOWED") / nb for lab in labels}
        coverage_chart(classes, labels[1:], matrix, fp, ROOT / "charts" / "variant_coverage.png")
    except ImportError as exc:
        print(f"(chart skipped: {exc})")


if __name__ == "__main__":
    main()
