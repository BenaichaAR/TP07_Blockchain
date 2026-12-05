"""TP7 step 7: the same secure sum with MPyC.   Run: python mpyc_sum.py -M5"""
from mpyc.runtime import mpc

LOSSES = [12_500, 8_300, 21_000, 4_700, 15_900]  # party i only uses its own value

secint = mpc.SecInt(64)
mpc.run(mpc.start())                                   # connect the parties
shares = mpc.input(secint(LOSSES[mpc.pid % 5]))        # every party secret-shares its value
total = mpc.run(mpc.output(mpc.sum(shares)))           # only the total is opened
print(f"total = {total:,}  average = {total / len(mpc.parties):,.1f}")
mpc.run(mpc.shutdown())
