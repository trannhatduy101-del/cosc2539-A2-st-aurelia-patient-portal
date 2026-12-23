# Threat model: St Aurelia Patient Portal

Use this to draw the Level-1 DFD in OWASP Threat Dragon (Section 2.2) and to fill the STRIDE table (Section 2.3) and the coverage matrix (Table 3).

## 1. DFD elements

| ID | Threat Dragon shape | Name | Description |
|---|---|---|---|
| E1 | Actor | Patient | Logs in from a browser, views own record, adds notes. Also the attacker's foothold (A3, A4). |
| E2 | Actor | Doctor | Searches own patients, reads records and notes, exports lab results. Victim of A3; a phished doctor account is the attacker's foothold for A1 and A2. |
| E3 | Actor | Attacker site (evil.example) | Third-party web page that tries to make a logged-in browser send forged requests (CSRF, TC6). Optional. |
| P1 | Process | Portal web application (Flask) | Login, session handling, routing, L1/L2/L3/L5 controls. |
| P2 | Process | Patient search | Builds the SQL query from the search box (A1). |
| P3 | Process | Record and notes handler | Shows a record by id, stores and renders notes (A3, A4). |
| P4 | Process | Lab export tool (OS process) | `tools/export_labs.py`, started by P1 through `subprocess` (A2). |
| D1 | Store | Portal database (SQLite) | users, patients (Medicare no. and diagnosis encrypted), lab_results, notes. |
| D2 | Store | Security log | `logs/security_<port>.log`, JSON lines (L5). |
| D3 | Store | Export files | `exports/<ref>_labs.csv`. |
| D4 | Store | Key file | AES-256 key for PII (`data/pii.key` or env variable). |

Tip: in Threat Dragon you can draw P2 and P3 inside P1 as separate processes, or keep a single P1 and note the sub-features in its description. Separate processes make the threats easier to attach to the right element.

## 2. Data flows

| ID | From to | Data | Protocol |
|---|---|---|---|
| F1 | E1 Patient to P1 | Username, password, note text, record id in URL | HTTP(S) |
| F2 | P1 to E1 Patient | Record page (PHI), session cookie | HTTP(S) |
| F3 | E2 Doctor to P1 | Credentials, search term, patient ref for export | HTTP(S) |
| F4 | P1 to E2 Doctor | Search results, record pages incl. notes written by patients | HTTP(S) |
| F5 | P1 to P2 | Search term, doctor id | in-process call |
| F6 | P2 to D1 | SQL SELECT (read-only connection in secure mode) | SQLite |
| F7 | D1 to P2 | Patient directory rows | SQLite |
| F8 | P1 to P3 | Record id, note body, current user | in-process call |
| F9 | P3 to D1 / D1 to P3 | Read record, insert note, read notes (ciphertext for PII) | SQLite |
| F10 | P1 to P4 | Command line with patient ref | OS process (`subprocess`) |
| F11 | P4 to D1 | Read lab results (read-only) | SQLite |
| F12 | P4 to D3 | CSV file | file write |
| F13 | P4 to P1 | Tool stdout shown to the doctor | pipe |
| F14 | P1 to D2 | Security events | file append |
| F15 | D4 to P1 | AES key at start-up | file / env read |
| F16 | E3 to E2's browser to P1 | Forged POST request | HTTP(S) |

## 3. Trust boundaries

Draw these as dashed boundary boxes or lines:

| ID | Boundary | Flows that cross it | Why it matters |
|---|---|---|---|
| TB1 | Internet / user browser to web application | F1, F2, F3, F4, F16 | Everything from a browser is untrusted. Entry point of A1 to A4. |
| TB2 | Web application to database | F6, F7, F9 | Where injected SQL becomes data access (A1). Least-privilege connection sits here. |
| TB3 | Web application to operating system | F10, F12, F13 | Where an injected shell command becomes code execution (A2). |
| TB4 | Patient-controlled content to doctor's browser | F9 then F4 | A note written by one user is rendered in another user's browser (A3). Not a network boundary, but a privilege boundary. |
| TB5 | Application to key store | F15 | Keeps the AES key apart from the encrypted data. |

The four attack entry points on the diagram: A1 on F3/F5 (search box), A2 on F3/F10 (export ref), A3 on F1/F4 (note body), A4 on F1 (record id in URL).

## 4. STRIDE threat table

L = likelihood, I = impact (H/M/L). Risk = L x I.

| ID | DFD element | STRIDE | Threat | Attack | L | I | Risk | Mitigation (layers) |
|---|---|---|---|---|---|---|---|---|
| T1 | F5/F6 search to DB | T, I | SQL in the search box changes the query and returns other doctors' patients | A1 | H | H | Critical | L1 WAF, L3 allowlist + parameterised query, L5 alert |
| T2 | F6 search to DB | I, E | UNION SELECT reads the users table (credentials), turning a doctor into any user | A1 | H | H | Critical | L3, L4 read-only connection + authorizer, L4 scrypt password hashing |
| T3 | F10 app to OS | T, E | Shell metacharacters in the export ref run arbitrary OS commands as the server account | A2 | M | H | High | L1 WAF, L3 ref allowlist + `shell=False` + authz, L2 CSRF on the POST, L5 alert |
| T4 | F12 / D3 | T | Path tricks in the ref write files outside `exports/` | A2 | M | M | Medium | L3 ref allowlist (`P\d{3}`), tool re-validates |
| T5 | F9 then F4 notes | S, I | Stored script runs in the doctor's browser, steals the session cookie and impersonates the doctor | A3 | H | H | High | L3 no-HTML validation, L2 escaping + CSP, L1 HttpOnly cookie, L5 alert |
| T6 | F1 record URL, P3 | I, E | Changing the record id shows another patient's diagnosis and Medicare number | A4 | H | H | Critical | L3 authorisation check, L5 anomaly alert, L1 rate limit slows enumeration |
| T7 | F16 | T, S | A third-party page makes a logged-in browser post a note or an export | CSRF | M | M | Medium | L2 CSRF token, L1 SameSite=Strict |
| T8 | F1/F3 login | S | Password guessing, or a password stolen elsewhere (credential stuffing), used against doctor accounts | Brute force, stolen password | H | H | High | L1 failed-login limit, L3 TOTP second factor, L4 scrypt password hashes, L5 alert |
| T9 | D1 at rest | I | Stolen database file exposes PHI | - | M | H | High | L4 AES-256-GCM on Medicare no. and diagnosis |
| T10 | D2 security log | R | An insider edits or deletes log lines to hide activity | - | L | M | Low | L5 HMAC hash chain makes edits, deletions and reordering detectable (`tools/verify_log.py`); a remote append-only copy and a key held off the web host are future work |
| T11 | P1 | D | Request flooding makes the portal unavailable during a clinic | - | M | H | High | Partly L1 global rate limit; real DoS protection out of scope |
| T12 | D4 key file | I | Key stored on the same disk as the database | - | L | H | Medium | Out of scope: use a KMS / HSM in production |
| T13 | F3 download name, D3/D4 | I | `../` in the export file name reads files outside `exports/`, including the AES key (defeats T9's encryption) | A7 path traversal | M | H | High | L1 WAF `../` rule, L3 file-name allowlist + ownership + stay-inside check, L5 alert |
| T14 | F1 profile form, D1 users | E | Extra form field `role=doctor` is written to the user row (mass assignment), so a patient becomes a doctor | P1 mass assignment | M | H | High | L3 field allowlist, L5 privilege-escalation alert |
| T15 | F2 login redirect | S | `next=` sends a user who just logged in to a look-alike site (phishing that starts on the real portal) | P2 open redirect | M | M | Medium | L3 same-site paths only, L5 alert |
| T16 | F1/F3 login response | I | Different error messages, or different response time, reveal which usernames exist | A8 username enumeration | H | L | Medium | L3 one message + dummy hash for unknown users, L1 login rate limit, L5 alert |
| T17 | F2/F4 page delivery | T, S | evil.example loads a record page in an invisible iframe under a fake button | P3 clickjacking | L | M | Low | L1 X-Frame-Options: DENY, L2 CSP frame-ancestors 'none' |

## 5. Control-to-attack coverage (Table 3)

Matches the code and the ablation results. "Prevent" stops the attack; "limit" reduces the damage; "detect" logs or alerts.

| Layer | Control | A1 SQLi | A2 Cmd inj. | A3 Stored XSS | A4 IDOR | A7 Path trav. | A8 User enum. | P1 Mass assign. | P2 Open redir. | P3 Clickjack |
|---|---|---|---|---|---|---|---|---|---|---|
| L1 Perimeter | WAF-style blocklist, rate limits, headers, HttpOnly + SameSite cookie | prevent | prevent | limit (HttpOnly) | limit (rate limit) | prevent | limit (rate limit) | - | - | prevent |
| L2 Presentation | Jinja2 escaping, CSP, CSRF token | - | limit (CSRF on POST) | prevent | - | - | - | limit (CSRF) | - | prevent |
| L3 Application | Allowlists, parameterised SQL, `shell=False`, authorisation, field allowlist, same-site redirects, uniform login errors | prevent | prevent | prevent | prevent | prevent | prevent | prevent | prevent | - |
| L4 Data | Read-only least-privilege connection, AES-GCM PII, scrypt hashes | prevent (UNION) / limit | limit (tool reads DB read-only) | - | - | - | creates the timing leak (scrypt) | - | - | - |
| L5 Monitoring | Hash-chained security log, alerts, campaign alert, anomaly events | detect | detect | detect | detect | detect | detect | detect | detect | - |

## 6. Test cases (Table 4)

See `results/test_results.md` after running `python attacks.py`. TC1 to TC5 cover A1 to A4; TC6 (CSRF) and TC7 (brute force) are extra cases that exercise L1 and L2 on their own, TC8 is an SQL injection written to bypass the L1 blocklist, and TC9 signs in with a stolen doctor password to test the L3 second factor. TC10 covers A7 path traversal and TC13 covers A8 username enumeration; TC11, TC12 and TC14 are the probes P1 mass assignment, P2 open redirect and P3 clickjacking, and TC15 chains stored XSS, cookie theft, session replay and command injection to find the first step each build breaks.

## 7. Drawing it in Threat Dragon (v2)

1. New threat model, then add a diagram of type **STRIDE**.
2. Drag in actors E1 to E3, processes P1 to P4, stores D1 to D4, and connect them with data flows F1 to F16 (label each flow with its data).
3. Add trust boundary boxes or curves TB1 to TB5 so the flows in section 3 cross them.
4. Click each element and add threats T1 to T12 (type, description, mitigation, status: Mitigated / Open). Mark T10 as Mitigated (partly: hash chain) and T12 as Open (out of scope).
5. Export the diagram as PNG for Figure 2 and the threat list (Report view, print to PDF) for the appendix.
