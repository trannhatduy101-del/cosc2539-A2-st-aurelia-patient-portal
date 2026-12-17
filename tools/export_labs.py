"""Export one patient's lab results to exports/<ref>_labs.csv.

Called by the portal's /export page. Usage: python tools/export_labs.py P001
"""
import csv
import os
import re
import sqlite3
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def main():
    if len(sys.argv) != 2:
        print("usage: export_labs.py <patient-ref>")
        return 2
    ref = sys.argv[1]
    if not re.fullmatch(r"P\d{3}", ref):
        print(f"Invalid patient reference: {ref!r}")
        return 1
    conn = sqlite3.connect(Path(os.environ["PORTAL_DB"]).resolve().as_uri() + "?mode=ro", uri=True)
    rows = conn.execute(
        "SELECT l.test, l.value, l.unit, l.taken_on FROM lab_results l "
        "JOIN patients p ON p.id = l.patient_id WHERE p.ref = ? ORDER BY l.taken_on", (ref,)).fetchall()
    conn.close()
    out_dir = BASE_DIR / "exports"
    out_dir.mkdir(exist_ok=True)
    out = out_dir / f"{ref}_labs.csv"
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["test", "value", "unit", "taken_on"])
        w.writerows(rows)
    print(f"Exported {len(rows)} lab result(s) for {ref} to exports/{out.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
