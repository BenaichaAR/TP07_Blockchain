# TP7 — MPC Basics: Secret Sharing and Secure Sum

**Course:** Blockchain & MPC — Master 2 · **Team:** BEN AICHA Abderrahmane, HALA Mohammed Islam · **Date:** December 2026

## 1. Objective

Five companies in a consortium want the **total and the average** of their monthly losses to fraud. No company
wants to show its own figure. We build the tools from scratch (additive and Shamir secret sharing), run a
**secure sum** between 5 separate processes, test what happens when parties **crash** or **cheat**, link the
protocol to a **ledger** of commitments, and compare with the **MPyC** framework.

| Tool | Use |
|---|---|
| Python 3.12, `secrets` | field arithmetic and randomness, written from scratch |
| `multiprocessing` | one OS process per party; queues as network links |
| `cryptography` (Ed25519) | signed messages = authenticated channels (as in TP2) |
| SHA-256 | hash commitments and the hash-chained ledger (as in TP3) |
| MPyC 0.11 | step 7 and the bonus |

The private values used everywhere (in EUR): P1 = 12,500, P2 = 8,300, P3 = 21,000, P4 = 4,700, P5 = 15,900.
True total 62,400, average 12,480.

## 2. Design

### 2.1 Sharing library (`tp7/sharing.py`)

All values live in the field **Z_p with p = 2^61 − 1** (a Mersenne prime, much larger than any possible total).

* **Additive (n-out-of-n).** `additive_split(x, n)` draws r_1 … r_{n−1} uniformly in Z_p and sets
  r_n = x − (r_1 + … + r_{n−1}) mod p. All n shares are needed to get x back.
* **Shamir (t-out-of-n).** `shamir_split(x, t, n)` picks a random polynomial f of degree t−1 with f(0) = x and
  gives party k the point (k, f(k)). `shamir_reconstruct(shares)` computes f(0) by **Lagrange interpolation**:
  f(0) = Σ y_i · Π_{j≠i} x_j / (x_j − x_i) mod p, using the modular inverse `pow(d, -1, p)`.
* **Consistency check.** `shamir_consistent(shares, t)` reconstructs from every group of t shares and checks
  that all groups agree, i.e. that all points lie on one polynomial of degree t−1. It needs more than t shares.

Both schemes are **linear**: adding the shares of x and the shares of y, party by party, gives shares of x + y.
This is the property the secure sum uses, and it needs no interaction.

### 2.2 Parties, channels and ledger

```
                 setup (plays the CA): one Ed25519 key pair per party, empty ledger
   P1 ──┐                                                               ┌── ledger.jsonl
   P2 ──┤  signed share messages, one inbox (queue) per party           │   (commitments,
   P3 ──┼──────────────────────────────────────────────────────────────┤    hash-chained)
   P4 ──┤                                                               │
   P5 ──┘── signed partial sums ──> public board (main process) ──> total, average
```

* **Processes.** Each party is a `multiprocessing.Process` that knows only its own value and private key.
  The main process does the setup, plays the public board and the test harness; it never sees a share.
* **Authenticated channel** (`tp7/channel.py`). Every message is a JSON body signed with the sender's Ed25519
  key. The receiver checks the signature against the sender's public key and drops anything that fails, so a
  party cannot be impersonated and a share cannot be changed on the way (tested). This is TP2's idea in a
  smaller form: the setup step hands out the public keys instead of certificates.
* **Ledger** (`tp7/ledger.py`). An append-only file, one JSON block per line. Each block holds the SHA-256
  hash of the previous block, so rewriting any old block breaks the chain. A file lock lets only one process
  write at a time. It stands in for the TP3 chain (no consensus is needed here: it is only a bulletin board).
* **Commitment** to a share s: `SHA-256(s | salt)` with a 128-bit random salt. The salt makes it **hiding**
  (nobody can test guesses of s), SHA-256 makes it **binding** (the party cannot later open it to another s).

### 2.3 The secure-sum protocol (`tp7/secure_sum.py`)

Party i with private value x_i:

1. splits x_i into n shares s_i1 … s_in (additive, or Shamir with t = 3);
2. posts the commitments of its n shares on the ledger, in one block;
3. sends share s_ij to party j, signed (it keeps s_ii);
4. receives one share from every party, checks the signature, then checks each share against the
   sender's commitment on the ledger; a mismatch is reported with the sender's name;
5. adds what it received: S_j = Σ_i s_ij mod p, and publishes S_j (signed) on the board.

The board combines the partial sums: **additive** needs all n and adds them; **Shamir** needs any t and
interpolates, because S_j = F(j) for the polynomial F = f_1 + … + f_n, whose value at 0 is the total.

**Why only the total leaks.** Additive: the n values S_j are uniform numbers whose only constraint is that
they add up to the total. Shamir: the points determine F, whose other coefficients are random, so only F(0) is learned.

A barrier between steps 4 and 5 (each party reports "ready" and waits for "go") lets the harness kill
processes at the exact point where all shares have been delivered but no partial sum has been published.

## 3. Experiments

All outputs are in `results/` (`demo-output.txt`, `benchmark.md`, `test-output.txt`, two plots).

### 3.1 Step 1 — any n−1 additive shares look uniform

We share the secret 0 and the secret 1,000,000 20,000 times each with n = 5, keep a random set of 4 shares each
time, and count in which tenth of [0, p) each kept share falls (80,000 shares, 8,000 expected per bucket).

![share distribution](../results/share_distribution.png)

The two histograms are the same and flat. A chi-square test against the uniform law gives **10.8** (secret 0)
and **7.5** (secret 1,000,000), both below the 5 % critical value 16.9 (9 degrees of freedom) (a truly uniform
source still exceeds it in 1 run out of 20). In theory it is exact: any n−1 shares are independent and uniform.

### 3.2 Step 2 — secure sum between 5 processes

Additive sharing, 5 processes: the board gets 5 random-looking partial sums and outputs
**total = 62,400, average = 12,480**, the true values, in about 20 ms. Each party saw only 4 uniform shares.

### 3.3 Step 3 — Shamir (3, 5)

For the secret 21,000: all **10 pairs** of shares give a wrong, random-looking value (0/10), and all **10
triples** give 21,000 (10/10). Two shares give no information at all: for any guess g, the three points
(0, g), (x_1, y_1), (x_2, y_2) define a valid polynomial of degree 2, so every secret is equally possible.

### 3.4 Step 4 — fault tolerance

The harness kills parties with `SIGKILL` after the sharing phase. The board waits 1 s for partial sums.

| Scheme | Killed | Partial sums received | Result |
|---|---|---|---|
| additive | — | 5 | 62,400 correct |
| additive | P2 | 4 | **fails** (the missing share cannot be replaced) |
| additive | P2, P4 | 3 | **fails** |
| Shamir (3, 5) | — | 5 | 62,400 correct |
| Shamir (3, 5) | P2 | 4 | 62,400 correct |
| Shamir (3, 5) | P2, P4 | 3 | 62,400 correct |

The inputs of the dead parties are still counted, because their shares were delivered before the crash.
Shamir (t, n) tolerates n − t = 2 crashes. Additive sharing tolerates none: one silent party blocks everyone.

### 3.5 Steps 5 and 6 — a malicious party and the commitment ledger

P5 adds 1,000 to the share it sends to P1. We test two versions: **after_commit** (P5 commits to its honest
shares, then sends a changed one) and **before_commit** (P5 changes the share first and commits to the lie).

| Scheme | Cheat | Total | Commitment check | Shamir consistency |
|---|---|---|---|---|
| additive | after_commit | 63,400 (wrong) | **P5 → P1 does not match: cheater named** | — |
| additive | before_commit | 63,400 (wrong) | passes | — |
| Shamir | after_commit | 65,400 (wrong) | **P5 → P1 does not match: cheater named** | **fails: error detected** |
| Shamir | before_commit | 65,400 (wrong) | passes | **fails: error detected** |

* **Semi-honest protocols give no warning.** The output looks normal; nobody can tell it is wrong from the
  total. (With Shamir the error is 3 × 1,000 because P1's Lagrange coefficient in {1, 2, 3} is 3.)
* **Hash commitments on the ledger** catch any share changed after the commitment, and the receiver knows
  who sent it. After the computation the ledger chain still verifies; rewriting one old commitment in a copy
  of the ledger makes `verify()` fail, so nobody can change their commitment afterwards either.
* **Commitments do not prove that the share is correct**, only that it did not change. To catch before_commit,
  one needs **verifiable secret sharing**: in Feldman VSS the dealer publishes g^{a_0}, …, g^{a_{t−1}} for
  its polynomial, and party k checks g^{s_k} = Π (g^{a_m})^{k^m}. A bad share is then caught by its receiver.
  With Shamir and n > t, the redundant shares already show that *something* is wrong (our consistency check),
  and with n ≥ t + 2e one can even correct e bad shares (Reed–Solomon decoding).
* **Additive before_commit is input substitution.** The shares are a valid sharing of 16,900 instead of 15,900:
  P5 has simply lied about its input. No MPC protocol, even a maliciously secure one, can see this. It needs
  input validation outside the protocol: a figure signed by an auditor, or a range proof.

### 3.6 Step 7 — MPyC, and comparison for 3, 5 and 10 parties

`mpyc_sum.py` is the whole secure sum in MPyC (11 lines): `mpc.input(secint(my_loss))` secret-shares each
party's value, `mpc.sum` adds the shares locally, `mpc.output` opens only the total. With `-M5` it prints
62,400 and 12,480. MPyC uses Shamir sharing with threshold ⌊(m−1)/2⌋ (honest majority) over TCP.

Median of 3 runs, every run a fresh command (`results/benchmark.md`):

| Program | 3 parties | 5 parties | 10 parties | Bytes sent by P1 (3 / 5 / 10) |
|---|---|---|---|---|
| ours, additive — wall-clock | 0.09 s | 0.09 s | 0.11 s | 485 / 971 / 2,184 |
| ours, Shamir — wall-clock | 0.09 s | 0.09 s | 0.11 s | 485 / 968 / 2,186 |
| MPyC sum — wall-clock | 0.52 s | 0.75 s | 0.99 s | 72 / 144 / 312 |
| MPyC max (bonus) — wall-clock | 0.55 s | 0.79 s | 2.18 s | 2,804 / 11,096 / 50,804 |

![benchmark](../results/benchmark.png)

* **Wall-clock** is dominated by start-up, not by cryptography. Our parties are forked from one Python process
  and use local queues; MPyC starts one full Python interpreter per party and opens TCP connections between
  all pairs. This is why MPyC is slower in total and grows faster with the number of parties.
* **Protocol time** alone is a few milliseconds for both (ours 9–31 ms including process creation; MPyC's sum
  0–51 ms after all parties are connected, its log has 1 ms resolution, so these numbers are noisy).
* **Traffic.** MPyC sends far fewer bytes (binary encoding, no signatures). Ours sends JSON with a 64-byte
  signature and a salt in each message. Both grow linearly in n per party (n² in total).
* **Code size.** 11 lines with MPyC against about 340 from scratch; ours adds signed messages, ledger
  commitments and the crash test, which MPyC does not do by default.

**Bonus — secure maximum.** `mpyc_max.py` finds which company has the largest loss (P3) and reveals only its
index. It costs 40–160× more traffic than the sum and 1 s of protocol time at 10 parties. The reason: addition of
shares is local (linear), but a comparison a < b is not linear. MPyC must split the secret difference into
bits (with random bits prepared jointly), then combine them with many secure multiplications, and each
multiplication needs a round of communication. `argmax` over n values needs n − 1 such comparisons,
arranged as a tournament of ⌈log₂ n⌉ levels, and each level must wait for the one before.

## 4. Security analysis

**Model.** Parties are **semi-honest** (they follow the protocol but try to learn more) unless stated. The
setup that hands out public keys is trusted. Queues stand for network links.

| Threat | Attacker | Effect in our protocol | Defense here | What is left |
|---|---|---|---|---|
| Learn another company's value | up to n−1 colluders (additive) | nothing beyond the total | n-out-of-n sharing | the output itself leaks (with 2 companies, each learns the other's value) |
| Same, Shamir (t, n) | t − 1 = 2 colluders | nothing | Shamir threshold | **t = 3 colluders can rebuild any party's input**: fault tolerance costs privacy |
| Eavesdropping on links | network observer | none here (local queues) | — | on a real network shares must be **encrypted** too (TLS of TP1, MPyC `--ssl`) |
| Impersonation / changed message | outsider or party | dropped | Ed25519 signature on every message | key distribution must be trusted (CA of TP1–TP2) |
| Crash or refusal to publish | 1–2 parties | additive: no result; Shamir: still correct | Shamir (3, 5) + timeout | more than n − t crashes stop Shamir too |
| Wrong share, changed after commit | 1 party | silently wrong total | ledger commitments: cheater named | exclude the cheater and restart |
| Wrong share from the start | 1 party | silently wrong total | Shamir redundancy detects it | locating the cheater needs VSS (Feldman / Pedersen) |
| Lying about one's own input | 1 party | wrong but "valid" total | none (no MPC can) | certified inputs or range proofs |
| Rewriting the ledger | anyone with file access | detected by `verify()` | hash chain | no consensus: use the TP3 chain or TP4 contract |

**Conclusion.** Additive sharing is the simplest and gives the strongest privacy (n − 1 colluders learn
nothing) but no fault tolerance. Shamir trades privacy for availability: any t parties can finish, but any t
can also collude. Both are secure only against semi-honest parties: a single cheater silently changes the
result. Commitments on a public ledger make cheating *visible* after the fact; verifiable secret sharing (or
a malicious-secure protocol such as SPDZ in TP8) is needed to *prevent* it.
