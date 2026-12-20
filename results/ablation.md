| Test | All layers on | L1 off | L2 off | L3 off | L4 off | L5 off | L1+L3 off |
|---|---|---|---|---|---|---|---|
| TC1 A1 SQLi (tautology) | BLOCKED L1 | BLOCKED L3 | BLOCKED L1 | BLOCKED L1 | BLOCKED L1 | BLOCKED (no log) | EXPLOIT (det L5) |
| TC2 A1 SQLi (UNION) | BLOCKED L1 | BLOCKED L3 | BLOCKED L1 | BLOCKED L1 | BLOCKED L1 | BLOCKED (no log) | BLOCKED L4 |
| TC3 A2 OS command inj. | BLOCKED L1 | BLOCKED L3 | BLOCKED L1 | BLOCKED L1 | BLOCKED L1 | BLOCKED (no log) | EXPLOIT (det L5) |
| TC4 A3 Stored XSS | BLOCKED L3 | BLOCKED L3 | BLOCKED L3 | NEUTRAL L2 | BLOCKED L3 | BLOCKED (no log) | NEUTRAL L2 |
| TC5 A4 IDOR | BLOCKED L3 | BLOCKED L3 | BLOCKED L3 | EXPLOIT (det L5) | BLOCKED L3 | BLOCKED (no log) | EXPLOIT (det L5) |
| TC6 Extra: CSRF | BLOCKED L2 | BLOCKED L2 | EXPLOIT | BLOCKED L2 | BLOCKED L2 | BLOCKED (no log) | BLOCKED L2 |
| TC7 Extra: brute force | BLOCKED L1 | EXPLOIT (det L5) | BLOCKED L1 | BLOCKED L1 | BLOCKED L1 | BLOCKED (no log) | EXPLOIT (det L5) |
| TC8 A1 SQLi (WAF bypass) | BLOCKED L3 | BLOCKED L3 | BLOCKED L3 | EXPLOIT (det L5) | BLOCKED L3 | BLOCKED (no log) | EXPLOIT (det L5) |
| TC9 Extra: stolen password | BLOCKED L3 | BLOCKED L3 | BLOCKED L3 | EXPLOIT (det L5) | BLOCKED L3 | BLOCKED (no log) | EXPLOIT (det L5) |

BLOCKED Lx = stopped first by layer x; NEUTRAL = stored but rendered harmless; EXPLOIT (det L5) = attack worked but monitoring raised an alert; (no log) = blocked but L5 is off, so nothing records which layer stopped it.
TC6 with L2 off: a real browser would still refuse to send the Strict SameSite cookie cross-site (L1); this script cannot simulate a browser, so it reports the worst case.
