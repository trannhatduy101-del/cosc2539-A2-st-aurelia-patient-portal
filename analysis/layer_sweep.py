"""Run all 15 test cases against every one of the 2^5 = 32 combinations of layers.

    python analysis/layer_sweep.py            # about 3 minutes

From the 32 x 15 outcomes it works out, per test case:
  * depth:   the fewest layers you must remove before the attack works
             (1 = a single point of failure)
  * minimal stopping sets: the smallest groups of layers that stop it on their own
and, per layer, its exact Shapley value: the average number of extra attacks the
layer stops when it is added to the others, over every order of adding them.
Three versions are reported: attacks stopped, attacks stopped weighted by the STRIDE
risk of the threat, and attacks stopped-or-detected (which gives L5 its credit).

Writes results/layer_sweep.csv, results/layer_sweep.md and charts/shapley.png.
"""
import csv
import itertools
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from attacks import TESTS, Target, run_suite  # noqa: E402
from layers import ALL_LAYERS  # noqa: E402

RESULTS = ROOT / "results"
# Risk from the STRIDE table (Critical 4, High 3, Medium 2, Low 1).
RISK = {"TC1": 4, "TC2": 4, "TC3": 3, "TC4": 3, "TC5": 4, "TC6": 2, "TC7": 3, "TC8": 4, "TC9": 3,
        "TC10": 3, "TC11": 3, "TC12": 2, "TC13": 2, "TC14": 2, "TC15": 4}


def stopped(r):
    return r["outcome"] in ("BLOCKED", "NEUTRALISED")


def run_all(start_port=5200):
    data = {}
    combos = [frozenset(c) for k in range(len(ALL_LAYERS) + 1) for c in itertools.combinations(ALL_LAYERS, k)]
    for i, on in enumerate(combos):
        off = [L for L in ALL_LAYERS if L not in on]
        tgt = Target("+".join(sorted(on)) or "none", start_port + i, "secure", off)
        print(f"  [{i + 1:2}/32] layers on: {tgt.name}", flush=True)
        tgt.start()
        try:
            data[on] = run_suite(tgt)
        finally:
            tgt.stop()
    return data


def shapley(value):
    n = len(ALL_LAYERS)
    phi = {}
    for L in ALL_LAYERS:
        others = [x for x in ALL_LAYERS if x != L]
        total = 0.0
        for k in range(n):
            for S in itertools.combinations(others, k):
                S = frozenset(S)
                w = math.factorial(k) * math.factorial(n - k - 1) / math.factorial(n)
                total += w * (value(S | {L}) - value(S))
        phi[L] = total
    return phi


def load_csv():
    """Rebuild the outcomes from results/layer_sweep.csv (python analysis/layer_sweep.py --from-csv)."""
    data = {}
    with (RESULTS / "layer_sweep.csv").open(encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            on = frozenset() if r["layers_on"] == "none" else frozenset(r["layers_on"].split("+"))
            data.setdefault(on, {})[r["test"]] = {"outcome": r["outcome"], "blocked_by": r["blocked_by"].split(),
                                                  "detected_by": r["detected_by"].split()}
    return data


def main():
    data = load_csv() if "--from-csv" in sys.argv else run_all()
    RESULTS.mkdir(exist_ok=True)
    with (RESULTS / "layer_sweep.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["layers_on", "test", "outcome", "blocked_by", "detected_by"])
        for on, rows in data.items():
            for t in TESTS:
                r = rows[t["id"]]
                w.writerow(["+".join(sorted(on)) or "none", t["id"], r["outcome"],
                            " ".join(r["blocked_by"]), " ".join(r["detected_by"])])

    full = frozenset(ALL_LAYERS)
    games = {
        "Attacks stopped (of 15)": lambda S: sum(stopped(data[S][t["id"]]) for t in TESTS),
        "Risk-weighted stopped": lambda S: sum(RISK[t["id"]] * stopped(data[S][t["id"]]) for t in TESTS),
        "Stopped or detected": lambda S: sum(stopped(data[S][t["id"]]) or bool(data[S][t["id"]]["detected_by"])
                                             for t in TESTS),
    }
    phis = {g: shapley(v) for g, v in games.items()}

    md = ["# Layer sweep: all 32 combinations of L1-L5", "",
          f"Every test case was run against the portal with each of the {len(data)} possible sets of layers "
          "switched on (from none to all five).", "",
          "## Per attack: how deep is the defence?", "",
          "| Test | Attack | Depth (layers to remove before it works) | Depth before it also goes unnoticed | "
          "Minimal stopping sets | Stopped in |",
          "|---|---|---|---|---|---|"]
    depth_of = {}
    for t in TESTS:
        tid = t["id"]
        stop_sets = [S for S in data if stopped(data[S][tid])]
        minimal = [S for S in stop_sets if not any(o < S for o in stop_sets)]
        fails = [S for S in data if not stopped(data[S][tid])]
        depth = min((len(full - S) for S in fails), default=None)
        depth_of[tid] = depth
        silent = [S for S in fails if not data[S][tid]["detected_by"]]
        quiet = min((len(full - S) for S in silent), default=None)
        mins = ", ".join("{" + "+".join(sorted(S)) + "}" for S in sorted(minimal, key=lambda s: (len(s), sorted(s))))
        md.append(f"| {tid} | {t['attack']} | {depth if depth is not None else '-'}"
                  f"{' (single point of failure)' if depth == 1 else ''} | {quiet} | {mins or 'none'} | "
                  f"{len(stop_sets)}/32 |")
    spof = [t["id"] for t in TESTS if depth_of[t["id"]] == 1]
    md += ["", f"Single points of failure (depth 1): {', '.join(spof) or 'none'}.",
           "Depth 2 or more means at least two layers must fail together before the attack succeeds. "
           "The second depth counts L5: how many layers must fail before an attack succeeds AND leaves no alert.", "",
           "## Per layer: Shapley value (fair share of the protection)", "",
           "| Layer | " + " | ".join(games) + " |", "|---" * (len(games) + 1) + "|"]
    for L in ALL_LAYERS:
        md.append(f"| {L} | " + " | ".join(f"{phis[g][L]:.2f} ({phis[g][L] / max(sum(phis[g].values()), 1e-9):.0%})"
                                           for g in games) + " |")
    md.append("| Total | " + " | ".join(f"{sum(phis[g].values()):.2f}" for g in games) + " |")
    md += ["", "Shapley values add up to the value of the full design minus the value of no layers, "
               "so each cell is that layer's share of the total (in brackets).",
           "Leave-one-out (Table 7 ablation) only looks at removing one layer from the full design; the "
           "Shapley value averages over every order of adding layers, so it also credits layers that only "
           "matter once another layer has failed (for example L4 for the UNION dump)."]
    (RESULTS / "layer_sweep.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))
    try:
        from charts import shapley_chart
        shapley_chart(phis, ROOT / "charts" / "shapley.png")
    except ImportError as exc:
        print(f"(chart skipped: {exc})")


if __name__ == "__main__":
    main()
