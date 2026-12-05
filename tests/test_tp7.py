from itertools import combinations

import pytest

from tp7.channel import new_keypair, open_signed, sign
from tp7.ledger import Ledger, commit
from tp7.secure_sum import LOSSES, run
from tp7.sharing import (P, additive_reconstruct, additive_split, shamir_consistent,
                         shamir_reconstruct, shamir_split)


# ----------------------------------------------------------------- sharing

def test_additive_roundtrip():
    shares = additive_split(12_500, 5)
    assert len(shares) == 5 and all(0 <= s < P for s in shares)
    assert additive_reconstruct(shares) == 12_500


def test_additive_shares_add_up_to_the_sum():
    a, b = additive_split(100, 3), additive_split(23, 3)
    assert additive_reconstruct(x + y for x, y in zip(a, b)) == 123


def test_shamir_any_3_of_5_work_and_2_fail():
    shares = shamir_split(21_000, 3, 5)
    assert all(shamir_reconstruct(g) == 21_000 for g in combinations(shares, 3))
    assert all(shamir_reconstruct(g) != 21_000 for g in combinations(shares, 2))


def test_shamir_is_linear():
    a, b = shamir_split(100, 3, 5), shamir_split(23, 3, 5)
    summed = [(x, (ya + yb) % P) for (x, ya), (_, yb) in zip(a, b)]
    assert shamir_reconstruct(summed[2:]) == 123


def test_shamir_consistency_check_finds_a_bad_share():
    shares = shamir_split(7, 3, 5)
    assert shamir_consistent(shares, 3)
    shares[0] = (1, (shares[0][1] + 1) % P)
    assert not shamir_consistent(shares, 3)


# ----------------------------------------------------------------- channel and ledger

def test_signed_message_accepted_and_tampering_rejected():
    (sk0, pk0), (_, pk1) = new_keypair(), new_keypair()
    msg = sign(sk0, {"from": 0, "to": 1, "share": 42})
    assert open_signed(msg, [pk0, pk1])["share"] == 42
    msg["body"]["share"] = 43
    with pytest.raises(ValueError):
        open_signed(msg, [pk0, pk1])


def test_impersonation_rejected():
    (sk0, pk0), (_, pk1) = new_keypair(), new_keypair()
    forged = sign(sk0, {"from": 1, "to": 0, "share": 1})  # party 0 pretends to be party 1
    with pytest.raises(ValueError):
        open_signed(forged, [pk0, pk1])


def test_ledger_chain_and_tampering(tmp_path):
    ledger = Ledger(tmp_path / "l.jsonl")
    ledger.reset()
    for i in range(3):
        ledger.append(f"P{i + 1}", {"party": i, "commitments": [commit(i, "salt")]})
    assert ledger.verify() and len(ledger.blocks()) == 3
    text = ledger.path.read_text().replace(commit(1, "salt"), commit(999, "salt"))
    ledger.path.write_text(text)
    assert not ledger.verify()


# ----------------------------------------------------------------- the protocol (real processes)

@pytest.mark.parametrize("scheme", ["additive", "shamir"])
def test_secure_sum_five_parties(scheme, tmp_path):
    r = run(LOSSES, scheme, t=3, ledger_path=tmp_path / "l.jsonl")
    assert r["correct"] and r["total"] == 62_400 and r["average"] == 12_480
    assert r["suspects"] == [] and r["ledger_ok"]


def test_two_crashes_shamir_survives_additive_fails(tmp_path):
    shamir = run(LOSSES, "shamir", t=3, kill=[1, 3], ledger_path=tmp_path / "a.jsonl", timeout=0.5)
    additive = run(LOSSES, "additive", kill=[1], ledger_path=tmp_path / "b.jsonl", timeout=0.5)
    assert shamir["correct"] and shamir["published"] == [0, 2, 4]
    assert additive["total"] is None


def test_cheater_after_commit_is_caught(tmp_path):
    r = run(LOSSES, "additive", cheats={4: "after_commit"}, ledger_path=tmp_path / "l.jsonl")
    assert r["total"] == 62_400 + 1_000          # silently wrong total...
    assert r["suspects"] == [(4, 0)]             # ...but P1 names P5 thanks to the ledger


def test_cheater_before_commit_passes_commitments_but_not_shamir_check(tmp_path):
    r = run(LOSSES, "shamir", t=3, cheats={4: "before_commit"}, ledger_path=tmp_path / "l.jsonl")
    assert not r["correct"] and r["suspects"] == []
    assert r["consistent"] is False
