"""Secure sum with n parties, each one a separate OS process.

Party i holds a private value x_i (its monthly fraud loss) and runs:
  1. split x_i into n shares (additive, or Shamir (t, n))
  2. post a hash commitment of every share on the ledger
  3. send share j to party j, signed (authenticated channel)
  4. receive one share from every party and check it against the sender's commitment
  5. add the received shares -> partial sum s_i, publish s_i (signed) on the public board
The partial sums reveal only the total: additive needs all n of them, Shamir any t of them.

The main process only does the setup (keys, empty ledger), plays the public board, and acts
as the test harness (it can kill parties). It never sees a share.

    python -m tp7.secure_sum                         # 5 companies, additive sharing
    python -m tp7.secure_sum --scheme shamir --kill 1 3
    python -m tp7.secure_sum --cheater 4
"""

import argparse
import json
import multiprocessing as mp
import queue
import secrets
import time

from .channel import new_keypair, open_signed, sign
from .ledger import Ledger, commit
from .sharing import (P, additive_reconstruct, additive_split, shamir_consistent,
                      shamir_reconstruct, shamir_split)

LOSSES = [12_500, 8_300, 21_000, 4_700, 15_900]  # monthly fraud losses (EUR) of the 5 companies
CHEAT_DELTA = 1_000                               # what a malicious party adds to one share


def party(i, value, cfg, private_key, inboxes, board, ready, go):
    n, t, scheme = cfg["n"], cfg["t"], cfg["scheme"]
    cheat = cfg["cheats"].get(i)  # None, "after_commit" or "before_commit"
    victim = (i + 1) % n          # a cheater corrupts the share it sends to the next party
    ledger = Ledger(cfg["ledger"])

    # 1. split the private value
    if scheme == "additive":
        shares = additive_split(value, n)
    else:
        shares = [y for _, y in shamir_split(value, t, n)]
    if cheat == "before_commit":  # lies from the start and commits to the lie
        shares[victim] = (shares[victim] + CHEAT_DELTA) % P

    # 2. commit to every share on the ledger
    salts = [secrets.token_hex(16) for _ in range(n)]
    ledger.append(f"P{i + 1}", {"party": i, "commitments": [commit(s, r) for s, r in zip(shares, salts)]})

    # 3. send share j to party j (party i keeps share i by sending it to itself)
    bytes_sent = 0
    for j in range(n):
        share = shares[j]
        if cheat == "after_commit" and j == victim:  # changes the share after committing
            share = (share + CHEAT_DELTA) % P
        msg = sign(private_key, {"from": i, "to": j, "share": share, "salt": salts[j]})
        bytes_sent += len(json.dumps(msg)) if j != i else 0
        inboxes[j].put(msg)

    # 4. receive one share from every party, check it against the ledger
    received = {}
    while len(received) < n:
        try:
            msg = open_signed(inboxes[i].get(), cfg["public_keys"])
        except ValueError:
            continue  # forged or altered message: dropped
        if msg["to"] == i:
            received[msg["from"]] = msg
    commitments = {b["data"]["party"]: b["data"]["commitments"] for b in ledger.blocks()}
    suspects = [k for k, m in received.items() if commit(m["share"], m["salt"]) != commitments[k][i]]

    # 5. partial sum, published once the main process says go
    partial = sum(m["share"] for m in received.values()) % P
    ready.put(i)
    go[i].get()  # the main process may kill some parties at this point (fault-tolerance test)
    board.put(sign(private_key, {"from": i, "partial": partial, "suspects": suspects, "bytes_sent": bytes_sent}))


def run(values, scheme="additive", t=3, kill=(), cheats=None,
        ledger_path="results/ledger.jsonl", timeout=1.0) -> dict:
    """Run one secure-sum session. Returns what the public learns and a check against the true sum."""
    n = len(values)
    keys = [new_keypair() for _ in range(n)]
    cfg = {"n": n, "t": t, "scheme": scheme, "cheats": cheats or {}, "ledger": str(ledger_path),
           "public_keys": [pk for _, pk in keys]}
    Ledger(ledger_path).reset()
    inboxes = [mp.Queue() for _ in range(n)]
    go = [mp.Queue() for _ in range(n)]
    board, ready = mp.Queue(), mp.Queue()

    start = time.perf_counter()
    procs = [mp.Process(target=party, args=(i, values[i], cfg, keys[i][0], inboxes, board, ready, go))
             for i in range(n)]
    for p in procs:
        p.start()
    for _ in range(n):
        ready.get(timeout=30)  # sharing phase over: every share has been delivered
    for i in kill:
        procs[i].kill()        # crash fault: the party dies before publishing its partial sum
        procs[i].join()
    for q in go:
        q.put("go")

    # the public board: collect signed partial sums until all n arrived or the timeout expires
    partials, suspects, bytes_sent = {}, set(), {}
    deadline = time.monotonic() + timeout
    while len(partials) < n:
        try:
            msg = open_signed(board.get(timeout=max(0.0, deadline - time.monotonic())), cfg["public_keys"])
        except queue.Empty:
            break  # the missing parties are presumed dead
        partials[msg["from"]] = msg["partial"]
        bytes_sent[msg["from"]] = msg["bytes_sent"]
        suspects |= {(cheater, msg["from"]) for cheater in msg["suspects"]}
    for p in procs:
        p.join()
    for q in go:  # stop the queue feeder threads before the next run forks new processes
        q.close()
        q.join_thread()
    seconds = time.perf_counter() - start

    consistent = None
    if scheme == "additive":
        total = additive_reconstruct(partials.values()) if len(partials) == n else None
    else:
        points = [(k + 1, s) for k, s in sorted(partials.items())]  # party k holds f(k + 1)
        total = shamir_reconstruct(points[:t]) if len(points) >= t else None
        if len(points) > t:
            consistent = shamir_consistent(points, t)

    return {
        "scheme": scheme, "n": n, "t": t if scheme == "shamir" else n,
        "killed": sorted(kill), "published": sorted(partials),
        "total": total, "average": None if total is None else total / n,
        "expected": sum(values), "correct": total == sum(values),
        "suspects": sorted(suspects),  # (cheater, reporter): shares that do not match the ledger
        "consistent": consistent,      # Shamir only: do all published partial sums lie on one polynomial?
        "ledger_ok": Ledger(ledger_path).verify(),
        "seconds": seconds,
        "bytes_p1": bytes_sent.get(0),  # bytes of share messages party 1 sent to the others
    }


def names(ids) -> str:
    return "[" + ", ".join(f"P{i + 1}" for i in ids) + "]"


def describe(r: dict) -> str:
    if r["total"] is None:
        result = "FAILED - not enough partial sums to reconstruct"
    else:
        result = f"{r['total']:,} (average {r['average']:,.1f})"
    lines = [
        f"scheme={r['scheme']}  n={r['n']}  t={r['t']}  killed={names(r['killed'])}  "
        f"published={names(r['published'])}",
        f"  total    : {result}",
        f"  expected : {r['expected']:,}  -> {'correct' if r['correct'] else 'WRONG'}",
        "  commitment check: " + (", ".join(f"P{c + 1}'s share to P{v + 1} does not match the ledger"
                                            for c, v in r["suspects"]) or "all shares match the ledger"),
    ]
    if r["consistent"] is not None:
        lines.append(f"  Shamir consistency check: {'ok' if r['consistent'] else 'FAILED - some share is wrong'}")
    lines.append(f"  ledger chain intact: {r['ledger_ok']}   time: {r['seconds']:.3f} s   "
                 f"party 1 sent {r['bytes_p1']} bytes of shares")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Secure sum of private values, one process per party.")
    ap.add_argument("-n", type=int, default=5, help="number of parties (default: the 5 companies)")
    ap.add_argument("--scheme", choices=["additive", "shamir"], default="additive")
    ap.add_argument("-t", type=int, help="Shamir threshold (default: (n - 1) // 2 + 1, honest majority)")
    ap.add_argument("--kill", type=int, nargs="*", default=[], help="parties (1..n) to kill after sharing")
    ap.add_argument("--cheater", type=int, help="party (1..n) that sends a wrong share to the next party")
    ap.add_argument("--cheat-mode", choices=["after_commit", "before_commit"], default="after_commit")
    args = ap.parse_args()

    values = LOSSES if args.n == len(LOSSES) else [secrets.randbelow(50_000) for _ in range(args.n)]
    cheats = {args.cheater - 1: args.cheat_mode} if args.cheater else None
    r = run(values, args.scheme, args.t or (args.n - 1) // 2 + 1, [k - 1 for k in args.kill], cheats)
    print(describe(r))


if __name__ == "__main__":
    main()
