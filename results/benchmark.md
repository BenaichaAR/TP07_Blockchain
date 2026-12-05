# Step 7 — our secure sum vs MPyC

Median of 3 runs. Every run is a fresh command.

| program | parties | wall-clock (s) | protocol time (s) | bytes sent by party 1 |
|---|---|---|---|---|
| ours, additive | 3 | 0.090 | 0.009 | 485 |
| ours, additive | 5 | 0.089 | 0.014 | 971 |
| ours, additive | 10 | 0.109 | 0.031 | 2,184 |
| ours, Shamir | 3 | 0.087 | 0.009 | 485 |
| ours, Shamir | 5 | 0.091 | 0.014 | 968 |
| ours, Shamir | 10 | 0.113 | 0.030 | 2,186 |
| MPyC, sum | 3 | 0.522 | < 0.001 | 72 |
| MPyC, sum | 5 | 0.751 | 0.002 | 144 |
| MPyC, sum | 10 | 0.987 | 0.051 | 312 |
| MPyC, max (bonus) | 3 | 0.548 | 0.012 | 2,804 |
| MPyC, max (bonus) | 5 | 0.791 | 0.064 | 11,096 |
| MPyC, max (bonus) | 10 | 2.179 | 0.979 | 50,804 |
