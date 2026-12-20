"""Check that a security log has not been edited (L5 hash chain).

    python tools/verify_log.py                       # logs/security_5002.log
    python tools/verify_log.py logs/security_5002.log
    python tools/verify_log.py --tamper-test         # copy the log, change one line, check again

Exit code 0 = chain intact, 1 = tampering found.
"""
import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import db  # noqa: E402
from layers import verify_chain  # noqa: E402


def check(path: Path) -> bool:
    ok, n, msg = verify_chain(db.load_log_key(), path.read_text(encoding="utf-8").splitlines())
    print(("OK       " if ok else "TAMPERED ") + f"{path.name}: {msg}")
    return ok


def tamper_test(path: Path) -> bool:
    """Simulate an insider hiding their tracks: rewrite the user name on one blocked event."""
    lines = path.read_text(encoding="utf-8").splitlines()
    idx = next((i for i, l in enumerate(lines) if '"action": "blocked"' in l), None)
    if idx is None:
        print("no blocked event in the log to tamper with")
        return False
    rec = json.loads(lines[idx])
    rec["user"] = "someone_else"
    lines[idx] = json.dumps(rec, ensure_ascii=False)
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / f"tampered_{path.name}"
        copy.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"edited line {idx + 1} ({rec['event']}): user -> someone_else")
        return not check(copy)  # the test passes when the edit is detected


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("log", nargs="?", default=str(ROOT / "logs" / "security_5002.log"))
    ap.add_argument("--tamper-test", action="store_true")
    args = ap.parse_args()
    path = Path(args.log)
    if not path.exists():
        raise SystemExit(f"{path} not found - start the secure server first")
    ok = check(path)
    if args.tamper_test:
        ok = tamper_test(path) and ok
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
