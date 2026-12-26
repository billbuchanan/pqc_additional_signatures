#!/usr/bin/env python3
"""Reproduce descriptive results from the supplementary summary CSV.

No timing experiments are run. The 'counter' units are uncalibrated; QPC is
a plausible interpretation based on upstream source, not a verified fact
about the original executable. Metadata are published sizes, not measurements.
Requires Python 3.9+, standard library only.

Usage: python pqc_signature_reanalysis.py [pqc_signature_reanalysis.csv]
"""
import csv
import math
import statistics as st
import sys
from pathlib import Path

P = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("pqc_signature_reanalysis.csv")
with P.open(newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))
by_name = {r["method"]: r for r in rows}
OPS = ("keygen", "sign", "verify")
def value(r, field):
    return float(r[field])
def timing(r, op, counter=False):
    return value(r, op + ("_counter_mean" if counter else "_mean_us"))
def cv(r, op, counter=False):
    return value(r, op + ("_counter_sd" if counter else "_sd_us")) / timing(r, op, counter)
def objectives(row, counter=False, sizes=False):
    return tuple(timing(row, o, counter) for o in OPS) + (
        (value(row, "public_key_bytes"), value(row, "signature_bytes")) if sizes else ())
def frontier(group, counter=False, sizes=False):
    vec = {r["method"]: objectives(r, counter, sizes) for r in group}
    def dominates(a, b):
        return all(x <= y for x, y in zip(a, b)) and any(x < y for x, y in zip(a, b))
    return {a for a, av in vec.items() if not any(dominates(bv, av) for b, bv in vec.items() if b != a)}
def median_ratio(pairs, op, counter=False):
    return st.median(timing(a, op, counter) / timing(b, op, counter) for a, b in pairs)
def pair_suffix(first, second, pred=lambda name: True):
    pairs = []
    for name, row in by_name.items():
        if pred(name) and name.endswith(first):
            other = name.removesuffix(first) + second if first else name + second
            if other in by_name and other != name:
                pairs.append((row, by_name[other]))
    return pairs

assert len(rows) == len(by_name) == 293
print("Configurations:", len(rows))
short = [r for r in rows if any(value(r, o+"_iterations") < 10 for o in OPS)]
print("Rows with <10 iterations:", len(short))
ratios = []
for o in OPS:
    rr = [timing(r, o, True)/timing(r, o) for r in rows]
    ratios.extend(rr)
    print(o, "median counter/wall", round(st.median(rr), 7),
          "wall/counter median CV", *(round(st.median(cv(r,o,c) for r in rows), 6) for c in (False, True)),
          "wall/counter CV>1 counts", *(sum(cv(r,o,c)>1 for r in rows) for c in (False, True)))
print("Ratio within 5% of 10:", sum(abs(x-10)<=0.5 for x in ratios), "/", len(ratios))
print("ML-DSA-44 quantisation diagnostic:")
for o in OPS:
    a=by_name["ML-DSA-44"]
    print(o, "wall CV", cv(a,o), "counter CV", cv(a,o,True),
          "effective clock period ms", timing(a,o)*(1+cv(a,o)**2)/1000)
print("SLH-DSA key-generation control (max/min within each underlying parameter):")
groups={}
for r in rows:
    name=r["method"]
    if name.startswith("SLH_DSA_"):
        group=name.split("_PREHASH_",1)[-1] if "_PREHASH_" in name else name.removeprefix("SLH_DSA_PURE_")
        groups.setdefault(group,[]).append(r)
assert len(groups)==12 and all(len(g)==13 for g in groups.values())
for name,g in groups.items():
    print(name, *(round(max(timing(r,"keygen",c) for r in g)/min(timing(r,"keygen",c) for r in g),5) for c in (False,True)))
print("Matched ratios: wall/counter, sign and verify")
pairs = {
    "QR-UOV SHAKE/AES": pair_suffix("-shake","-aes",lambda n:n.startswith("QRUOV")),
    "SNOVA non-AES/AES": pair_suffix("","_AES",lambda n:n.startswith("SNOVA") and not n.endswith("_AES")),
    "UOV pkc/classic": [(r,by_name[n.removesuffix("-pkc")]) for n,r in by_name.items() if n.startswith("OV-") and n.endswith("-pkc")],
    "SDitH short/fast": [(r,by_name[n.replace("-short","-fast")]) for n,r in by_name.items() if n.startswith("SDitH") and "-short" in n],
    "SDitH hash/cipher": pair_suffix("","-cipherpow",lambda n:n.startswith("SDitH") and not n.endswith("-cipherpow"))
}
for name,p in pairs.items():
    print(name,len(p),*(round(median_ratio(p,o,c),6) for o in ("sign","verify") for c in (False,True)))
print("Three-operation global frontiers:")
for counter in (False,True):
    print("counter" if counter else "wall", sorted(frontier(rows,counter)))
    print("minimum by operation", [min(rows,key=lambda r:timing(r,o,counter))["method"] for o in OPS])
print("Workload crossover for 1000 signatures (Falcon-512/ML-DSA-44):")
for c in (False,True):
    f,m=by_name["Falcon-512"],by_name["ML-DSA-44"]
    print("counter" if c else "wall", ((timing(f,"keygen",c)-timing(m,"keygen",c))/1000+timing(f,"sign",c)-timing(m,"sign",c))/(timing(m,"verify",c)-timing(f,"verify",c)))
pure=[r for r in rows if r["category"]]
assert len(pure)==128
print("Category | n | wall | counter | shared")
for category in (1,2,3,5):
    g=[r for r in pure if int(r["category"])==category]
    w=frontier(g,False,True); c=frontier(g,True,True)
    assert w=={r["method"] for r in g if r["wall_size_frontier"]=="1"}
    assert c=={r["method"] for r in g if r["counter_size_frontier"]=="1"}
    print(category,len(g),len(w),len(c),len(w&c))
    print("wall-only",sorted(w-c),"counter-only",sorted(c-w))
