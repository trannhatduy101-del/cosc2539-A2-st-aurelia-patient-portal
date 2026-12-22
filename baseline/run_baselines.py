import sys, time, json
sys.path.insert(0, sys.argv[1]); import attacks as A
from attacks import Target, run_suite, login, TESTS
configs = [("No defence (vulnerable)", "vulnerable", []),
           ("WAF only (L1)", "secure", ["L2","L3","L4","L5"]),
           ("WAF + monitoring (L1+L5)", "secure", ["L2","L3","L4"]),
           ("Secure code only (L3)", "secure", ["L1","L2","L4","L5"]),
           ("Full DiD (L1-L5)", "secure", [])]
out = {}
for i,(label,mode,dis) in enumerate(configs):
    t = Target(label, 5100+i, mode, dis); t.start()
    try:
        rows = run_suite(t)   # includes TC8, the WAF-bypass payload
        out[label] = {k:{"outcome":v["outcome"],"blocked_by":v["blocked_by"],"detected_by":v["detected_by"]} for k,v in rows.items()}
    finally: t.stop()
json.dump(out, open(sys.argv[2],"w"), indent=1)
for label in out:
    print(label, {k:(v["outcome"][:9], ",".join(v["blocked_by"]), ",".join(v["detected_by"])) for k,v in out[label].items()})

# Markdown table for the report (baseline/baseline_results.md)
def cell(v):
    o = v["outcome"]
    if o == "EXPLOITED":
        return "EXPLOITED" + (f" (detected {', '.join(v['detected_by'])})" if v["detected_by"] else "")
    return o + (f" {', '.join(v['blocked_by'])}" if v["blocked_by"] else "")
labels = list(out)
md = ["| Test | " + " | ".join(labels) + " |", "|---" * (len(labels) + 1) + "|"]
for t in TESTS:
    md.append(f"| {t['id']} {t['attack']} | " + " | ".join(cell(out[l][t["id"]]) for l in labels) + " |")
md.append("| **Stopped** | " + " | ".join(
    f"**{sum(v['outcome'] != 'EXPLOITED' for v in out[l].values())}/{len(TESTS)}**" for l in labels) + " |")
open(sys.argv[2].replace(".json", ".md"), "w", encoding="utf-8").write("\n".join(md) + "\n")
