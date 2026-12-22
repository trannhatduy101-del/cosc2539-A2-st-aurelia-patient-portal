"""Username enumeration through response time (A10, CWE-208).

    python analysis/timing.py               # about 30 seconds

scrypt (L4) makes a wrong password for a REAL account take ~100 ms, while a
username that does not exist returns at once. So hashing, a good control for
stolen databases, opens a timing side channel. The L3 fix checks a dummy hash
for unknown usernames, so both cases cost the same.

The study is run with L1 off so the login rate limit does not stop the
measurement (with L1 on, an attacker gets only 5 tries per minute per IP, which
slows the attack down but does not close the channel).

For each build it sends N wrong-password logins for real usernames and N for fake
ones, then reports medians, the effect size (Cohen's d), a Mann-Whitney U test and
how accurately a simple attacker could tell real accounts from fake ones.

Writes results/timing_enumeration.md and charts/timing_enumeration.png.
"""
import math
import random
import re
import statistics
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from attacks import Target, token_from  # noqa: E402

N = 40
REAL = ["dr_tran", "dr_patel", "alice", "bob"]
BUILDS = [("Before: L3 off (L4 scrypt on)", ["L1", "L3"]), ("After: L3 + L4 on", ["L1"])]


def probe(base, user):
    s = requests.Session()
    tok = token_from(s.get(base + "/login").text)
    data = {"username": user, "password": "wrong-" + str(random.random())}
    if tok:
        data["csrf_token"] = tok
    t0 = time.perf_counter()
    r = s.post(base + "/login", data=data)
    ms = (time.perf_counter() - t0) * 1000
    msg = (re.search(r'class="error">([^<]*)<', r.text) or [None, ""])[1]
    return ms, msg


def mann_whitney(a, b):
    """Two-sided Mann-Whitney U with the normal approximation (ties averaged)."""
    allv = sorted([(v, 0) for v in a] + [(v, 1) for v in b])
    ranks, i = [0.0] * len(allv), 0
    while i < len(allv):
        j = i
        while j + 1 < len(allv) and allv[j + 1][0] == allv[i][0]:
            j += 1
        for k in range(i, j + 1):
            ranks[k] = (i + j) / 2 + 1
        i = j + 1
    r1 = sum(r for r, (_, g) in zip(ranks, allv) if g == 0)
    n1, n2 = len(a), len(b)
    u = r1 - n1 * (n1 + 1) / 2
    mu, sd = n1 * n2 / 2, math.sqrt(n1 * n2 * (n1 + n2 + 1) / 12)
    z = (u - mu) / sd
    p = math.erfc(abs(z) / math.sqrt(2))
    return u, z, p


def cohen_d(a, b):
    sp = math.sqrt(((len(a) - 1) * statistics.variance(a) + (len(b) - 1) * statistics.variance(b))
                   / (len(a) + len(b) - 2))
    return (statistics.mean(a) - statistics.mean(b)) / sp if sp else 0.0


def attacker_accuracy(real, fake):
    """Train a threshold on the first half of the samples, test on the second half."""
    h = len(real) // 2
    thr = (statistics.median(real[:h]) + statistics.median(fake[:h])) / 2
    hi_is_real = statistics.median(real[:h]) >= statistics.median(fake[:h])
    test = [(v, True) for v in real[h:]] + [(v, False) for v in fake[h:]]
    ok = sum(((v > thr) == hi_is_real) == is_real for v, is_real in test)
    return ok / len(test), thr


def main():
    random.seed(1)
    rows, groups = [], {}
    for i, (label, disabled) in enumerate(BUILDS):
        tgt = Target(label, 5400 + i, "secure", disabled)
        tgt.start()
        try:
            for _ in range(3):
                probe(tgt.base, "warmup")
            real, fake, msgs = [], [], set()
            for k in range(N):  # interleave so drift affects both groups alike
                ms, m = probe(tgt.base, REAL[k % len(REAL)])
                real.append(ms)
                msgs.add(("real", m))
                ms, m = probe(tgt.base, f"user{random.randint(1000, 9999)}")
                fake.append(ms)
                msgs.add(("fake", m))
        finally:
            tgt.stop()
        u, z, p = mann_whitney(real, fake)
        acc, thr = attacker_accuracy(real, fake)
        same_msg = len({m for _, m in msgs}) == 1
        rows.append((label, real, fake, cohen_d(real, fake), p, acc, same_msg))
        groups[{"B": "Before fix (L3 off)", "A": "After fix (L3 + L4)"}[label[0]]] = {"real user": real, "fake user": fake}

    md = ["# Username enumeration by response time", "",
          f"{N} wrong-password logins for real usernames and {N} for non-existent ones per build, interleaved; "
          "L1 (rate limit) off to isolate the channel.", "",
          "| Build | Median real (ms) | Median fake (ms) | Difference | Cohen's d | Mann-Whitney p | "
          "Attacker accuracy | Same error message? |",
          "|---|---|---|---|---|---|---|---|"]
    for label, real, fake, d, p, acc, same in rows:
        mr, mf = statistics.median(real), statistics.median(fake)
        md.append(f"| {label} | {mr:.1f} | {mf:.1f} | {mr - mf:+.1f} ms | {d:.2f} | {p:.2g} | {acc:.0%} | "
                  f"{'yes' if same else 'no (leaks on its own)'} |")
    md += ["", "Attacker accuracy: a threshold set on the first half of the samples, tested on the second half. "
               "50% means the attacker can do no better than a coin toss.",
           "Before the fix the hash check itself is the leak: the safer the hash (slower), the clearer the signal. "
           "This is a case where one layer (L4) creates a weakness that another layer (L3) has to close."]
    out = ROOT / "results" / "timing_enumeration.md"
    out.parent.mkdir(exist_ok=True)
    out.write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))
    try:
        from charts import timing_chart
        timing_chart(groups, ROOT / "charts" / "timing_enumeration.png")
    except ImportError as exc:
        print(f"(chart skipped: {exc})")


if __name__ == "__main__":
    main()
