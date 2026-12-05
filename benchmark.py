"""TP7 step 7: our secure sum vs MPyC for 3, 5 and 10 parties (+ bonus: MPyC secure maximum).

    python benchmark.py        -> results/benchmark.md and results/benchmark.png

Every program is started as a fresh command, like a user would run it, 3 times; we keep the median.
  wall-clock     = the whole command: Python start-up, imports, starting the parties, protocol
  protocol time  = what the program reports itself:
                   ours -> from starting the party processes to the result
                   MPyC -> from "all parties connected" to shutdown (its own log line)
"""

import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = Path(__file__).parent
SIZES = (3, 5, 10)
REPEAT = 3
PROGRAMS = {
    "ours, additive": [sys.executable, "-m", "tp7.secure_sum", "--scheme", "additive", "-n", "{n}"],
    "ours, Shamir": [sys.executable, "-m", "tp7.secure_sum", "--scheme", "shamir", "-n", "{n}"],
    "MPyC, sum": [sys.executable, "mpyc_sum.py", "-M{n}"],
    "MPyC, max (bonus)": [sys.executable, "mpyc_max.py", "-M{n}"],
}


def measure(cmd):
    start = time.perf_counter()
    out = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True, check=True)
    wall = time.perf_counter() - start
    text = out.stdout + out.stderr
    if m := re.search(r"time: ([\d.]+) s\s+party 1 sent (\d+) bytes", text):  # our program
        return wall, float(m[1]), int(m[2])
    m = re.search(r"elapsed time: (\d+):(\d+):([\d.]+)\|bytes sent: (\d+)", text)  # MPyC log
    return wall, int(m[1]) * 3600 + int(m[2]) * 60 + float(m[3]), int(m[4])


def main():
    rows = []
    for name, template in PROGRAMS.items():
        for n in SIZES:
            cmd = [part.replace("{n}", str(n)) for part in template]
            runs = [measure(cmd) for _ in range(REPEAT)]
            wall = statistics.median(r[0] for r in runs)
            proto = statistics.median(r[1] for r in runs)
            sent = runs[0][2]
            rows.append((name, n, wall, proto, sent))
            print(f"{name:<18} n={n:<3} wall-clock {wall:6.3f} s   protocol {proto:6.3f} s"
                  f"   party 1 sent {sent:,} bytes")

    lines = ["# Step 7 — our secure sum vs MPyC", "",
             f"Median of {REPEAT} runs. Every run is a fresh command.", "",
             "| program | parties | wall-clock (s) | protocol time (s) | bytes sent by party 1 |",
             "|---|---|---|---|---|"]
    for name, n, wall, proto, sent in rows:
        shown = f"{proto:.3f}" if proto >= 0.001 else "< 0.001"  # MPyC logs whole milliseconds
        lines.append(f"| {name} | {n} | {wall:.3f} | {shown} | {sent:,} |")
    (HERE / "results/benchmark.md").write_text("\n".join(lines) + "\n")

    fig, axes = plt.subplots(1, 2, figsize=(11, 4))
    width = 0.2
    for k, name in enumerate(PROGRAMS):
        data = [r for r in rows if r[0] == name]
        xs = [i + (k - 1.5) * width for i in range(len(SIZES))]
        axes[0].bar(xs, [r[2] for r in data], width, label=name)
        axes[1].bar(xs, [max(r[3], 0.001) for r in data], width, label=name)
    for ax, label in zip(axes, ("wall-clock of the whole command (s)", "protocol time (s, log scale)")):
        ax.set_xticks(range(len(SIZES)), [f"{n} parties" for n in SIZES])
        ax.set_ylabel(label)
    axes[1].set_yscale("log")
    axes[0].legend()
    fig.suptitle("Secure sum: from scratch vs MPyC (and MPyC secure maximum)")
    fig.tight_layout()
    fig.savefig(HERE / "results/benchmark.png", dpi=120)
    print("written: results/benchmark.md, results/benchmark.png")


if __name__ == "__main__":
    main()
