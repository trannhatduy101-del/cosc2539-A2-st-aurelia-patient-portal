import sys, time, json
sys.path.insert(0, sys.argv[1]); import attacks as A
from attacks import Target, run_suite, login, TESTS
BYPASS = "x' OR name LIKE '%"   # no quote-digit, no comment: slips past the blocklist
def bypass(base):
    s = login(base, "dr_tran", "tran123")
    r = s.get(base + "/search", params={"q": BYPASS})
    assert "Search" in r.text or r.status_code != 200, "not logged in"
    return "EXPLOITED" if "Bob Nguyen" in r.text else f"BLOCKED({r.status_code})"
configs = [("No defence (vulnerable)", "vulnerable", []),
           ("WAF only (L1)", "secure", ["L2","L3","L4","L5"]),
           ("WAF + monitoring (L1+L5)", "secure", ["L2","L3","L4"]),
           ("Secure code only (L3)", "secure", ["L1","L2","L4","L5"]),
           ("Full DiD (L1-L5)", "secure", [])]
out = {}
for i,(label,mode,dis) in enumerate(configs):
    t = Target(label, 5100+i, mode, dis); t.start()
    try:
        t.new_events(); bp = bypass(t.base); ev = t.new_events()
        rows = run_suite(t)
        out[label] = {k:{"outcome":v["outcome"],"blocked_by":v["blocked_by"],"detected_by":v["detected_by"]} for k,v in rows.items()}
        out[label]["TC8"] = {"outcome":bp,"blocked_by":sorted({e["layer"] for e in ev if e["action"]=="blocked"}),
                             "detected_by":sorted({e["layer"] for e in ev if e["action"] in ("detected","alert")})}
    finally: t.stop()
json.dump(out, open(sys.argv[2],"w"), indent=1)
for label in out:
    print(label, {k:(v["outcome"][:9], ",".join(v["blocked_by"]), ",".join(v["detected_by"])) for k,v in out[label].items()})
