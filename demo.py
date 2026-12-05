"""TP7 demo: runs steps 1-6 of the statement and prints what happens.

    python demo.py | tee results/demo-output.txt

Step 7 (MPyC comparison) is in benchmark.py.
"""

import json
import secrets
from itertools import combinations

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from tp7.ledger import Ledger  # noqa: E402
from tp7.secure_sum import LOSSES, describe, names, run  # noqa: E402
from tp7.sharing import P, additive_split, shamir_reconstruct, shamir_split  # noqa: E402

LEDGER = "results/ledger.jsonl"


def title(text):
    print(f"\n{'=' * 78}\n{text}\n{'=' * 78}")


def step1_additive_sharing(n=5, trials=20_000, buckets=10):
    title("Step 1 - additive sharing over Z_p: any n-1 shares look uniformly random")
    example = additive_split(LOSSES[0], n)
    print(f"x = {LOSSES[0]:,} split into {n} shares mod p = 2^61 - 1:")
    for s in example:
        print(f"    {s:>26,}")
    print(f"    sum mod p = {sum(example) % P:,}")

    secrets_to_compare = (0, 1_000_000)
    counts = {}
    for secret in secrets_to_compare:
        c = [0] * buckets
        for _ in range(trials):
            shares = additive_split(secret, n)
            del shares[secrets.randbelow(n)]  # keep a random set of n-1 shares
            for s in shares:
                c[s * buckets // P] += 1
        counts[secret] = c

    expected = trials * (n - 1) / buckets
    print(f"\n{trials:,} sharings of each secret; each time {n - 1} of the {n} shares are kept;")
    print(f"we count in which tenth of [0, p) each kept share falls (expected {expected:,.0f} per bucket):")
    print(f"{'bucket':>8} {'secret = 0':>12} {'secret = 1,000,000':>20}")
    for b in range(buckets):
        print(f"{b:>8} {counts[0][b]:>12,} {counts[1_000_000][b]:>20,}")
    for secret, c in counts.items():
        chi2 = sum((o - expected) ** 2 / expected for o in c)
        print(f"chi-square, secret {secret:>9,}: {chi2:5.1f}")
    print("(9 degrees of freedom: a perfectly uniform source stays below 16.9 in 95% of runs and below\n"
          " 21.7 in 99% of runs, so a value a bit above 16.9 now and then is normal chance, not a bias.)")
    print("-> the two distributions are the same: n-1 shares tell nothing about the secret.")

    fig, axes = plt.subplots(1, 2, figsize=(10, 3.5), sharey=True)
    for ax, secret in zip(axes, secrets_to_compare):
        ax.bar(range(buckets), counts[secret], color="#4C72B0")
        ax.axhline(expected, color="red", linestyle="--", label="uniform")
        ax.set_title(f"secret = {secret:,}")
        ax.set_xlabel("bucket (tenth of [0, p))")
    axes[0].set_ylabel("number of shares")
    axes[0].legend()
    fig.suptitle(f"Any {n - 1} of {n} additive shares: same uniform distribution for two different secrets")
    fig.tight_layout()
    fig.savefig("results/share_distribution.png", dpi=120)
    print("plot: results/share_distribution.png")


def step2_secure_sum():
    title("Step 2 - secure sum, 5 companies = 5 processes, additive sharing")
    print("private values (each one known only to its company, printed here only to check the result):")
    print("    " + "   ".join(f"P{i + 1}={v:,}" for i, v in enumerate(LOSSES)))
    r = run(LOSSES, "additive", ledger_path=LEDGER)
    print(describe(r))
    print(f"the public board saw only {len(r['published'])} partial sums, each one uniformly random on its own.")


def step3_shamir(t=3, n=5):
    title(f"Step 3 - Shamir ({t}, {n}) sharing: 2 shares fail, any 3 succeed")
    secret = LOSSES[2]
    shares = shamir_split(secret, t, n)
    print(f"secret = {secret:,}; shares (x, f(x)):")
    for x, y in shares:
        print(f"    ({x}, {y:,})")
    for k in (2, 3):
        ok = 0
        for group in combinations(shares, k):
            value = shamir_reconstruct(group)
            ok += value == secret
            xs = ",".join(str(x) for x, _ in group)
            print(f"  shares {{{xs:>5}}} -> {value:>26,}  {'ok' if value == secret else 'wrong'}")
        print(f"  => with {k} shares: {ok}/{len(list(combinations(shares, k)))} reconstructions correct\n")
    print("With 2 shares, every secret is possible: for any guess g, the 3 points (0, g), (x1, y1), (x2, y2)")
    print("define a valid polynomial of degree 2. So 2 shares give no information at all.")


def step4_fault_tolerance():
    title("Step 4 - fault tolerance: kill 1 or 2 parties after the sharing phase")
    print(f"{'scheme':<10}{'killed':<12}{'published':<22}{'total':<14}result")
    for scheme in ("additive", "shamir"):
        for kill in ([], [1], [1, 3]):
            r = run(LOSSES, scheme, t=3, kill=kill, ledger_path=LEDGER)
            total = "-" if r["total"] is None else f"{r['total']:,}"
            verdict = "correct" if r["correct"] else ("FAILED" if r["total"] is None else "WRONG")
            print(f"{scheme:<10}{names(kill):<12}{names(r['published']):<22}{total:<14}{verdict}")
    print("-> additive sharing needs all n partial sums; Shamir (3, 5) needs only 3, so it survives 2 crashes.")


def step5_6_malicious_and_commitments():
    title("Steps 5-6 - a malicious party (P5 adds 1,000 to the share it sends to P1)")
    print("'after_commit': P5 commits to its honest shares on the ledger, then sends a changed one.")
    print("'before_commit': P5 changes the share first and commits to the changed one.\n")
    for scheme in ("additive", "shamir"):
        for mode in ("after_commit", "before_commit"):
            print(f"--- {scheme}, {mode}")
            print(describe(run(LOSSES, scheme, t=3, cheats={4: mode}, ledger_path=LEDGER)))
    print("""
Without any check the result is silently wrong: the total alone cannot show it.
- after_commit: the hash commitments on the ledger catch it and name the cheater (P5).
- before_commit, Shamir: the commitments pass, but the 5 partial sums do not lie on one
  degree-2 polynomial, so the error is detected (not located). Verifiable secret sharing
  (Feldman/Pedersen) would let P1 check its own share and name P5.
- before_commit, additive: the bad shares are a valid sharing of 16,900 instead of 15,900,
  i.e. P5 just lied about its input. No MPC protocol can see that; it needs input validation
  (a value signed by an auditor, or a range proof).""")

    title("Step 6 - the ledger itself: append-only, hash-chained")
    ledger = Ledger(LEDGER)
    for b in ledger.blocks():
        c = b["data"]["commitments"]
        print(f"  block {b['index']}  author={b['author']}  prev={b['prev'][:12]}..  hash={b['hash'][:12]}..  "
              f"{len(c)} commitments, first = {c[0][:16]}..")
    print(f"chain verifies: {ledger.verify()}")
    blocks = ledger.blocks()
    blocks[1]["data"]["commitments"][0] = "0" * 64  # someone rewrites one old commitment
    tampered = Ledger("results/ledger-tampered.jsonl")
    tampered.path.write_text("".join(json.dumps(b, sort_keys=True) + "\n" for b in blocks))
    print(f"after rewriting one commitment of block 1 (copy in results/ledger-tampered.jsonl): "
          f"chain verifies: {tampered.verify()}")


if __name__ == "__main__":
    step1_additive_sharing()
    step2_secure_sum()
    step3_shamir()
    step4_fault_tolerance()
    step5_6_malicious_and_commitments()
