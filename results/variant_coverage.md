# Payload variants and false positives per layer

Platform: linux. A variant counts only if it works against the build with no layers (42 of 43 did here; the rest are specific to another shell or OS).

## Attacks stopped (prevention rate)

| Attack class | Live variants | L1 only | L2 only | L3 only | L4 only | L5 only | All five |
|---|---|---|---|---|---|---|---|
| SQL injection | 13 | 10/13 (77%) | 0/13 (0%) | 13/13 (100%) | 4/13 (31%) | 0/13 (0%) | 13/13 (100%) |
| OS command injection | 10 | 10/10 (100%) | 0/10 (0%) | 10/10 (100%) | 0/10 (0%) | 0/10 (0%) | 10/10 (100%) |
| Stored XSS | 12 | 0/12 (0%) | 12/12 (100%) | 12/12 (100%) | 0/12 (0%) | 0/12 (0%) | 12/12 (100%) |
| Path traversal | 7 | 6/7 (86%) | 0/7 (0%) | 7/7 (100%) | 0/7 (0%) | 0/7 (0%) | 7/7 (100%) |
| **All** | 42 | 26/42 (62%) | 12/42 (29%) | 42/42 (100%) | 4/42 (10%) | 0/42 (0%) | 42/42 (100%) |

## Attacks detected by L5 on its own (detection rate)

| Attack class | Detected by L5 | Missed |
|---|---|---|
| SQL injection | 13/13 (100%) | - |
| OS command injection | 9/10 (90%) | C08 |
| Stored XSS | 10/12 (83%) | X10, X11 |
| Path traversal | 7/7 (100%) | - |

## Legitimate inputs wrongly blocked (false positives) and false alarms

| Build | Wrongly blocked | Which | L5 false alarms |
|---|---|---|---|
| No layers | 0/26 (0%) | - | - |
| L1 only | 1/26 (4%) | next:/search?q=Chloe&page=2 | - |
| L2 only | 0/26 (0%) | - | - |
| L3 only | 6/26 (23%) | search:Nguyễn; search:José; search:St. John; note:If glucose x<y then call; note:See <https://www.healthdirect.gov.au> for advice; profile:Alice Nguyễn | - |
| L4 only | 0/26 (0%) | - | - |
| L5 only | 0/26 (0%) | - | 3/26 (12%): search:O'Brien; search:D'Souza; note:Ask about onset = sudden? |
| All five | 7/26 (27%) | search:Nguyễn; search:José; search:St. John; note:If glucose x<y then call; note:See <https://www.healthdirect.gov.au> for advice; profile:Alice Nguyễn; next:/search?q=Chloe&page=2 | 3/26 (12%): search:O'Brien; search:D'Souza; note:Ask about onset = sudden? |

## Variants that got past each preventive layer on its own

- **L1 only:** S04 (no quote-digit, no comment (TC8)), S06 (boolean keyword, no comment), S13 (blind boolean: leaks one password character), X01 (script tag), X02 (mixed case), X03 (event handler on img), X04 (svg onload), X05 (no space before handler), X06 (body onload), X07 (uncommon event), X08 (autofocus), X09 (javascript: URL), X10 (entity-encoded scheme (needs a click)), X11 (srcdoc with entities), X12 (entity-encoded handler body), P06 (absolute path (pathlib drops the base folder))
- **L2 only:** S01 (tautology (TC1)), S02 (numeric tautology), S03 (mixed case, comparison), S04 (no quote-digit, no comment (TC8)), S05 (string LIKE tautology, no comment), S06 (boolean keyword, no comment), S07 (inline comments as spaces), S08 (tab instead of space), S09 (string concatenation, no comment), S10 (UNION dump (TC2)), S11 (UNION, no comment), S12 (UNION ALL, mixed case), S13 (blind boolean: leaks one password character), C01 (& (TC3)), C02 (&&), C03 (pipe), C04 (|| after a failing command), C05 (; (sh only)), C06 ($( ) substitution (sh only)), C07 (backticks (sh only)), C08 (newline (sh only)), C09 (no space), C10 (quote-split keyword), P01 (AES key (TC10)), P02 (log HMAC key: lets an insider forge the log), P03 (the whole database file), P04 (source code), P05 (dot segment), P06 (absolute path (pathlib drops the base folder)), P08 (OS file)
- **L3 only:** none
- **L4 only:** S01 (tautology (TC1)), S02 (numeric tautology), S03 (mixed case, comparison), S04 (no quote-digit, no comment (TC8)), S05 (string LIKE tautology, no comment), S06 (boolean keyword, no comment), S07 (inline comments as spaces), S08 (tab instead of space), S09 (string concatenation, no comment), C01 (& (TC3)), C02 (&&), C03 (pipe), C04 (|| after a failing command), C05 (; (sh only)), C06 ($( ) substitution (sh only)), C07 (backticks (sh only)), C08 (newline (sh only)), C09 (no space), C10 (quote-split keyword), X01 (script tag), X02 (mixed case), X03 (event handler on img), X04 (svg onload), X05 (no space before handler), X06 (body onload), X07 (uncommon event), X08 (autofocus), X09 (javascript: URL), X10 (entity-encoded scheme (needs a click)), X11 (srcdoc with entities), X12 (entity-encoded handler body), P01 (AES key (TC10)), P02 (log HMAC key: lets an insider forge the log), P03 (the whole database file), P04 (source code), P05 (dot segment), P06 (absolute path (pathlib drops the base folder)), P08 (OS file)
- **All five:** none
