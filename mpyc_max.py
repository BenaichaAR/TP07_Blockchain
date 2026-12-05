"""TP7 bonus: which company has the largest loss, without revealing any loss.   Run: python mpyc_max.py -M5"""
from mpyc.runtime import mpc

LOSSES = [12_500, 8_300, 21_000, 4_700, 15_900]

secint = mpc.SecInt(32)
mpc.run(mpc.start())
shares = mpc.input(secint(LOSSES[mpc.pid % 5]))
index, _ = mpc.argmax(shares)                          # secure comparisons; the maximum stays secret
print(f"largest loss: P{mpc.run(mpc.output(index)) + 1}")
mpc.run(mpc.shutdown())
