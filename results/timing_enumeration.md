# Username enumeration by response time

40 wrong-password logins for real usernames and 40 for non-existent ones per build, interleaved; L1 (rate limit) off to isolate the channel.

| Build | Median real (ms) | Median fake (ms) | Difference | Cohen's d | Mann-Whitney p | Attacker accuracy | Same error message? |
|---|---|---|---|---|---|---|---|
| Before: L3 off (L4 scrypt on) | 97.0 | 3.6 | +93.4 ms | 12.35 | 1.4e-14 | 100% | no (leaks on its own) |
| After: L3 + L4 on | 102.3 | 106.1 | -3.8 ms | -0.25 | 0.14 | 48% | yes |

Attacker accuracy: a threshold set on the first half of the samples, tested on the second half. 50% means the attacker can do no better than a coin toss.
Before the fix the hash check itself is the leak: the safer the hash (slower), the clearer the signal. This is a case where one layer (L4) creates a weakness that another layer (L3) has to close.
