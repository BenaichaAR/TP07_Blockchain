# TP7 — MPC basics: secret sharing and secure sum

Five companies want the **total and average** of their monthly fraud losses, without any company revealing
its own figure. Each company is a separate OS process. Parties talk over signed messages (the authenticated
channels of TP2) and post hash commitments of their shares on a small append-only ledger.

| Step | Status | Key result |
|---|---|---|
| 1. Additive sharing over Z_p | done | any 4 of 5 shares: same uniform distribution for secrets 0 and 1,000,000 (chi² 10.8 and 7.5 < 16.9) |
| 2. Secure sum, 5 parties | done | total 62,400, average 12,480, each party sees only random-looking shares |
| 3. Shamir (3, 5) | done | 0/10 pairs reconstruct the secret, 10/10 triples do |
| 4. Fault tolerance | done | 2 parties killed: Shamir still gives 62,400, additive fails |
| 5. Malicious party | done | a wrong share makes the total silently wrong (63,400) |
| 6. Commitments on a ledger | done | the receiver finds the changed share and names the cheater; tampering with the ledger is detected |
| 7. MPyC (11 lines) vs ours, 3/5/10 parties | done | same total; table and plot in `results/benchmark.*` |
| Bonus: secure maximum with MPyC | done | finds the company with the largest loss; 40–160× more traffic than the sum |

## Project layout

```
tp7/sharing.py       additive and Shamir sharing over p = 2^61 - 1 (split, reconstruct, consistency check)
tp7/channel.py       Ed25519-signed messages: the authenticated channel (TP2 idea)
tp7/ledger.py        append-only hash-chained ledger (JSON lines) + hash commitments
tp7/secure_sum.py    the secure-sum protocol, one process per party; also a command-line tool
demo.py              steps 1-6, prints everything            -> results/demo-output.txt, share_distribution.png
mpyc_sum.py          step 7: the same secure sum with MPyC
mpyc_max.py          bonus: who has the largest loss (secure comparison) with MPyC
benchmark.py         step 7: ours vs MPyC for 3, 5, 10 parties -> results/benchmark.md, benchmark.png
tests/test_tp7.py    13 tests
docs/report.md       the report (design, experiments, security analysis) — also docs/report.pdf
docs/tp7-guide.html  study guide (Arabic) with an interactive secure-sum lab (open it in a browser)
```

## How to run

Python 3.11+ on Linux (the ledger uses `fcntl` file locks).

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest                                   # 13 tests, about 1 s
.venv/bin/python demo.py | tee results/demo-output.txt       # steps 1-6, about 6 s
.venv/bin/python benchmark.py                                # step 7, about 25 s
```

One protocol run by hand (parties are numbered 1..n):

```bash
.venv/bin/python -m tp7.secure_sum                                 # 5 companies, additive sharing
.venv/bin/python -m tp7.secure_sum --scheme shamir --kill 2 4      # kill P2 and P4 after sharing
.venv/bin/python -m tp7.secure_sum --cheater 5                     # P5 sends a wrong share to P1
.venv/bin/python -m tp7.secure_sum --scheme shamir --cheater 5 --cheat-mode before_commit
.venv/bin/python mpyc_sum.py -M5                                   # MPyC, 5 parties on localhost
.venv/bin/python mpyc_max.py -M5
```

MPyC prints a warning about `gmpy2`; it is optional (only for speed).
