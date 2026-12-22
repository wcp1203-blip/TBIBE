"""Compares microbench.csv of two builds of mcl.   python compare_micro.py A1 A2 ... -- B1 B2 ...
Several runs of each build show how much the machine itself varies."""
import csv, statistics, sys
from pathlib import Path

def load(folders):
    runs = [{r["op"]: float(r["median_ns"]) for r in csv.DictReader(open(Path(f) / "microbench.csv", newline=""))} for f in folders]
    return {op: [r[op] for r in runs] for op in runs[0]}

i = sys.argv.index("--"); a, b = load(sys.argv[1:i]), load(sys.argv[i + 1:]); ratios = []
print(f"{'operation':26}{'A median us':>12}{'spread':>8}{'B median us':>12}{'spread':>8}{'A/B':>8}")
for op in a:
    ma, mb = statistics.median(a[op]), statistics.median(b[op]); ratios.append(ma / mb)
    print(f"{op:26}{ma / 1000:12.3f}{max(a[op]) / min(a[op]):8.3f}{mb / 1000:12.3f}{max(b[op]) / min(b[op]):8.3f}{ma / mb:8.3f}")
print(f"\nmedian of A/B over all operations: {statistics.median(ratios):.3f}")
