#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Observed Bitcoin key reuse and the SHRINCS stateless-path share: the computation.

Reads the three query results exported from BigQuery as CSV (sql/*.sql; column names as the queries return them) and
writes every figure of the study as JSON. Standard library only.

    python3 compute.py --H 982533 --W 929974 --C 877414 --single-key data/single_key.csv.gz \
        --script data/script.csv.gz --inputs data/inputs_by_type.csv.gz > results.json

Sizes follow the SHRINCS specification (SHRINCS/bips at 19e39029f73ff8a1b096ec67798d8d9675955406, bip-0363.md):
a stateful signature at leaf depth d is 1 + 16 + ceil(min(d, 32) / 8) + 2 + 16 * (32 + d) bytes (L3276-L3280,
L2434); unbalanced depth D signs counter c < D at depth c + 1 and c = D at depth D (L3155-L3177); balanced depth D
signs 2^D counters at depth D; the stateless signature is 5,777 bytes (L482).
"""
import argparse
import csv
import gzip
import json
import math
import sys

SL = 5777
SCHNORR = 64
CAP_N = 2 ** 20 + 1
FAMS = ("p2pkh", "p2wpkh", "p2tr")
SCRIPT_TYPES = ("scripthash", "witness_v0_scripthash")
SINGLE_TYPES = ("pubkey", "pubkeyhash", "witness_v0_keyhash", "witness_v1_taproot")


def sf_size(d):
    return 531 + 16 * d + math.ceil(min(d, 32) / 8)


class Shape:
    def __init__(self, key, label, kind, depth):
        self.key, self.label, self.kind, self.depth = key, label, kind, depth
        self.cap = depth + 1 if kind == "U" else 2 ** depth
        self.prefix = [0]
        for c in range(min(self.cap, 256)):
            self.prefix.append(self.prefix[-1] + self.size(c))

    def size(self, c):
        if self.kind == "B":
            return sf_size(self.depth)
        return sf_size(c + 1) if c < self.depth else sf_size(self.depth)

    def pref(self, k):
        return k * sf_size(self.depth) if self.kind == "B" else self.prefix[k]


SHAPES = (Shape("ux31", "UXMSS depth 31", "U", 31), Shape("ux255", "UXMSS depth 255", "U", 255),
          Shape("bx8", "BXMSS depth 8", "B", 8), Shape("bx20", "BXMSS depth 20", "B", 20))


def read(path, ints):
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", newline="") as f:
        rows = []
        for r in csv.DictReader(f):
            for k in ints:
                if k in r:
                    r[k] = int(r[k])
            if "recent" in r:
                r["recent"] = r["recent"].strip().lower() in ("true", "1")
            rows.append(r)
        return rows


def facts(keys, sigs, k_over, sf, sl, byt):
    mean = byt / sigs if sigs else 0.0
    return {"keys_over": k_over, "keys_over_pct": (100 * k_over / keys) if (k_over is not None and keys) else None,
            "stateful": sf, "stateless": sl, "stateless_pct": 100 * sl / sigs if sigs else 0.0, "bytes": byt,
            "mean_bytes": mean, "vb_per_sig": mean / 4, "x_schnorr": mean / SCHNORR}


def life(rows):
    keys, sigs = sum(r["keys"] for r in rows), sum(r["sigs"] for r in rows)
    out = {"keys": keys, "sigs": sigs, "shapes": {}}
    for s in SHAPES:
        k_over = sf = byt = 0
        for r in rows:
            m = min(r["a"], s.cap)
            sf += r["keys"] * m
            byt += r["keys"] * s.pref(m)
            k_over += r["keys"] if r["a"] > s.cap else 0
        out["shapes"][s.key] = facts(keys, sigs, k_over, sf, sigs - sf, byt + (sigs - sf) * SL)
    return out


def window(rows):
    keys, sigs = sum(r["keys"] for r in rows), sum(r["sigs"] for r in rows)
    out = {"keys": keys, "sigs": sigs, "shapes": {}}
    for s in SHAPES:
        if s.key == "bx20":
            sf = sum(r["sf20"] for r in rows)
            byt = sf * sf_size(20)
        else:
            sf = byt = 0
            for r in rows:
                if r["a"] >= 256:
                    continue
                lo, hi = min(r["a"], s.cap), min(r["a"] + r["b"], s.cap)
                sf += r["keys"] * (hi - lo)
                byt += r["keys"] * (s.pref(hi) - s.pref(lo))
        out["shapes"][s.key] = facts(keys, sigs, None, sf, sigs - sf, byt + (sigs - sf) * SL)
    return out


BANDS = (("1", 1, 1), ("2", 2, 2), ("3-8", 3, 8), ("9-32", 9, 32), ("33-256", 33, 256),
         ("257-1,048,576", 257, 2 ** 20), ("over 1,048,576", 2 ** 20 + 1, None))


def bands(rows):
    keys, sigs = sum(r["keys"] for r in rows), sum(r["sigs"] for r in rows)
    out = []
    for label, lo, hi in BANDS:
        sel = [r for r in rows if r["a"] >= lo and (hi is None or r["a"] <= hi)]
        k, s = sum(r["keys"] for r in sel), sum(r["sigs"] for r in sel)
        out.append({"band": label, "keys": k, "keys_pct": 100 * k / keys, "sigs": s, "sigs_pct": 100 * s / sigs})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--H", type=int, required=True)
    ap.add_argument("--W", type=int, required=True)
    ap.add_argument("--C", type=int, required=True)
    ap.add_argument("--single-key", required=True)
    ap.add_argument("--script", required=True)
    ap.add_argument("--inputs", required=True)
    a = ap.parse_args()
    ints = ("a", "b", "keys", "sigs", "sf20", "pk_and_pkh", "multi_fam", "inputs", "inputs_window", "not_one_address")
    sk, sc, inp = read(a.single_key, ints), read(a.script, ints), read(a.inputs, ints)
    lf = [r for r in sk if r["sec"] == "life"]
    wn = [r for r in sk if r["sec"] == "win"]
    by_type = {r["type"]: r for r in inp}
    all_in = sum(r["inputs"] for r in inp)
    all_win = sum(r["inputs_window"] for r in inp)
    single_in = sum(by_type[t]["inputs"] for t in SINGLE_TYPES if t in by_type)
    single_win = sum(by_type[t]["inputs_window"] for t in SINGLE_TYPES if t in by_type)
    single_not1 = sum(by_type[t]["not_one_address"] for t in SINGLE_TYPES if t in by_type)
    R = {"H": a.H, "W": a.W, "C": a.C,
         "life": life(lf), "life_bands": bands(lf),
         "life_by_fam": {f: life([r for r in lf if r["fam"] == f]) for f in FAMS},
         "win": window(wn), "win_by_fam": {f: window([r for r in wn if r["fam"] == f]) for f in FAMS},
         "cohort": life([r for r in lf if r["recent"]]), "cohort_bands": bands([r for r in lf if r["recent"]]),
         "script_life": {t: life([r for r in sc if r["sec"] == "life" and r["fam"] == t]) for t in SCRIPT_TYPES},
         "script_win": {t: window([r for r in sc if r["sec"] == "win" and r["fam"] == t]) for t in SCRIPT_TYPES},
         "merged_pk_pkh_keys": sum(r["pk_and_pkh"] for r in lf),
         "coverage": {"all_inputs": all_in, "all_window": all_win, "single_inputs": single_in,
                      "single_window": single_win, "single_not_one_address": single_not1,
                      "single_pct": 100 * single_in / all_in, "single_window_pct": 100 * single_win / all_win,
                      "by_type": {t: {k: r[k] for k in ("inputs", "inputs_window", "not_one_address")}
                                  for t, r in sorted(by_type.items(), key=lambda x: -x[1]["inputs"])}},
         "shapes": {s.key: {"label": s.label, "cap": s.cap, "first": s.size(0),
                            "last": s.size(min(s.cap, 256) - 1)} for s in SHAPES}}
    # identities between the independent queries
    assert R["life"]["sigs"] == single_in - single_not1, "lifetime signatures != single-key inputs"
    if single_not1 == 0:
        assert R["win"]["sigs"] == single_win, "window signatures != window inputs"
    assert sum(r["multi_fam"] for r in lf) == 0, "an address spans two key families"
    json.dump(R, sys.stdout, indent=1)


if __name__ == "__main__":
    main()
