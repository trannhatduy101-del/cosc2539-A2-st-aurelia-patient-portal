# Layer sweep: all 32 combinations of L1-L5

Every test case was run against the portal with each of the 32 possible sets of layers switched on (from none to all five).

## Per attack: how deep is the defence?

| Test | Attack | Depth (layers to remove before it works) | Depth before it also goes unnoticed | Minimal stopping sets | Stopped in |
|---|---|---|---|---|---|
| TC1 | A1 SQLi (tautology) | 2 | 3 | {L1}, {L3} | 24/32 |
| TC2 | A1 SQLi (UNION) | 3 | 4 | {L1}, {L3}, {L4} | 28/32 |
| TC3 | A2 OS command inj. | 2 | 3 | {L1}, {L3} | 24/32 |
| TC4 | A3 Stored XSS | 2 | 3 | {L2}, {L3} | 24/32 |
| TC5 | A4 IDOR | 1 (single point of failure) | 2 | {L3} | 16/32 |
| TC6 | Extra: CSRF | 1 (single point of failure) | 1 | {L2} | 16/32 |
| TC7 | Extra: brute force | 1 (single point of failure) | 2 | {L1} | 16/32 |
| TC8 | A1 SQLi (WAF bypass) | 1 (single point of failure) | 2 | {L3} | 16/32 |
| TC9 | Extra: stolen password | 1 (single point of failure) | 2 | {L3} | 16/32 |
| TC10 | A7 Path traversal | 2 | 3 | {L1}, {L3} | 24/32 |
| TC11 | A8 Mass assignment | 1 (single point of failure) | 2 | {L3} | 16/32 |
| TC12 | A9 Open redirect | 1 (single point of failure) | 2 | {L3} | 16/32 |
| TC13 | A10 Username enum. | 1 (single point of failure) | 2 | {L3} | 16/32 |
| TC14 | A11 Clickjacking | 2 | 2 | {L1}, {L2} | 24/32 |
| TC15 | Chain XSS>hijack>RCE | 3 | 4 | {L1}, {L2}, {L3} | 28/32 |

Single points of failure (depth 1): TC5, TC6, TC7, TC8, TC9, TC11, TC12, TC13.
Depth 2 or more means at least two layers must fail together before the attack succeeds. The second depth counts L5: how many layers must fail before an attack succeeds AND leaves no alert.

## Per layer: Shapley value (fair share of the protection)

| Layer | Attacks stopped (of 15) | Risk-weighted stopped | Stopped or detected |
|---|---|---|---|
| L1 | 3.67 (24%) | 11.67 (25%) | 2.42 (16%) |
| L2 | 2.33 (16%) | 5.83 (13%) | 2.00 (13%) |
| L3 | 8.67 (58%) | 27.17 (59%) | 4.75 (32%) |
| L4 | 0.33 (2%) | 1.33 (3%) | 0.25 (2%) |
| L5 | 0.00 (0%) | 0.00 (0%) | 5.58 (37%) |
| Total | 15.00 | 46.00 | 15.00 |

Shapley values add up to the value of the full design minus the value of no layers, so each cell is that layer's share of the total (in brackets).
Leave-one-out (Table 7 ablation) only looks at removing one layer from the full design; the Shapley value averages over every order of adding layers, so it also credits layers that only matter once another layer has failed (for example L4 for the UNION dump).
