"""Repeat the baseline comparison N times on fresh servers and count identical outcomes.

    python baseline/repeat_baselines.py 10      # about 6 minutes

Each run restarts all five configurations (fresh database, fresh log) and replays every
test case. Writes baseline/repeatability.md.
"""
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from attacks import TESTS, Target, run_suite  # noqa: E402

CONFIGS = [("No defence (vulnerable)", "vulnerable", []), ("WAF only (L1)", "secure", ["L2", "L3", "L4", "L5"]),
           ("WAF + monitoring (L1+L5)", "secure", ["L2", "L3", "L4"]),
           ("Secure code only (L3)", "secure", ["L1", "L2", "L4", "L5"]), ("Full DiD (L1-L5)", "secure", [])]


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    seen = {}
    for run in range(n):
        for i, (label, mode, dis) in enumerate(CONFIGS):
            t = Target(label, 5600 + i, mode, dis)
            t.start()
            try:
                rows = run_suite(t)
            finally:
                t.stop()
            for tid, r in rows.items():
                seen.setdefault((label, tid), Counter())[r["outcome"]] += 1
        print(f"  run {run + 1}/{n} done", flush=True)
    total = sum(sum(c.values()) for c in seen.values())
    stable = sum(sum(c.values()) for c in seen.values() if len(c) == 1)
    md = [f"# Repeatability of the baseline comparison", "",
          f"{n} runs x {len(CONFIGS)} configurations x {len(TESTS)} test cases = {total} outcomes, each run on freshly "
          f"started servers with a newly seeded database.", "",
          f"Outcomes identical across all runs: {stable}/{total}."]
    unstable = [(k, c) for k, c in seen.items() if len(c) > 1]
    if unstable:
        md += ["", "Cells that changed between runs:"] + [f"- {k[0]} / {k[1]}: {dict(c)}" for k, c in unstable]
    (ROOT / "baseline" / "repeatability.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
