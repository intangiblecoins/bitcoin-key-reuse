#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check this copy of the key-reuse study against itself. Standard library only, no network.

    python3 verify.py            # exit 0 = every check passed, 1 = at least one failed

What is checked:
  1. checksums   the three data files against data/SHA256SUMS
  2. data        the shape DATA.md promises (no duplicate rows, caps, sums that must agree)
  3. heights     the three block heights agree in results.json, the queries and the documents
  4. sizes       the signature sizes, recomputed here from the specification's formula
  5. recompute   compute.py run on data/ equals results.json
  6. second sum  the stateful and stateless counts and the bytes, summed again here by a second, shorter routine
  7. tables      every table of README.md, rebuilt from results.json, equals the table on the page
  8. sentences   every sentence of README.md and DATA.md that carries a counted figure, rebuilt the same way
  9. numbers     every number on the README page is accounted for by 7, 8 or the list below

How a figure is written (checks 7 and 8). A count is rounded to a whole number and written with thousands separators.
A percentage is written with one decimal from 0.1% up, two decimals from 0.01%, three from 0.001%, and "<0.001%" below
that; exactly zero is "0%". Mean bytes and witness vbytes are whole numbers; the ratio to a 64-byte signature has one
decimal and an "x".

What cannot be recomputed from the files is in STATED below. Each such statement must still be on the page word for
word, and the run prints the list, so that nothing passes silently.
"""
import csv
import gzip
import hashlib
import json
import math
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
H, W, C = 982533, 929974, 877414
WINDOW_BLOCKS, COHORT_BLOCKS = 52560, 105120
SL = 5777                                    # the stateless signature, bytes (the specification's constant)
DATA = ("inputs_by_type.csv.gz", "script.csv.gz", "single_key.csv.gz")
ROWS = {"single_key.csv.gz": 106379, "script.csv.gz": 31911, "inputs_by_type.csv.gz": 10}
SHAPES = (("ux31", "UXMSS depth 31", "U", 31), ("ux255", "UXMSS depth 255", "U", 255),
          ("bx8", "BXMSS depth 8", "B", 8), ("bx20", "BXMSS depth 20", "B", 20))
FAMS = (("p2pkh", "P2PKH (with P2PK)"), ("p2wpkh", "P2WPKH"), ("p2tr", "P2TR"))
SCRIPTS = (("scripthash", "P2SH"), ("witness_v0_scripthash", "P2WSH"))
SINGLE_TYPES = ("pubkey", "pubkeyhash", "witness_v0_keyhash", "witness_v1_taproot")

# Statements on the page that the files here cannot recompute: dates, the cost of the queries, the comparison with a
# node, and what the specification says. (file, text). Each must be on the page exactly as written here.
STATED = [
    ("README.md", "982,533 (2026-12-31 23:39 UTC)"),
    ("README.md", "blocks, from 2025-12-29)"),
    ("README.md", "or later (from 2025-01-02)"),
    ("README.md", "Inputs by type over blocks 982,234 to 982,533 (2,482,680 inputs) were compared"),
    ("README.md", "The totals are equal and every type matches."),
    ("README.md", "Each scans about 0.198 TiB (about $3.71 for the three at the $6.25 per"),
    ("README.md", "`SHRINCS/bips` at commit `19e39029f73ff8a1b096ec67798d8d9675955406`, file `bip-0363.md` "
                  "(blob `66d8e87fa73bf276adfb66582ab71f21ea414c38`)"),
    ("README.md", "has 1 + 16 + ceil(min(d, 32) / 8) bytes of header and index plus an FXMSS"),
    ("README.md", "signature of 2 + 16(32 + d) bytes"),
    ("README.md", "counter c below D signs at depth c + 1, counter D signs at depth D"),
    ("README.md", "so the capacity is D + 1"),
    ("README.md", "every counter below 2^D"),
    ("README.md", "recommends UXMSS depth 255 for most use cases"),
    ("README.md", "names BXMSS depths"),
    ("README.md", "8 to 20 as typical"),
    ("README.md", "A stateless signature is 5,777 bytes"),
    ("README.md", "with a budget of 2^40 signatures per key"),
    ("README.md", "The 48-byte public key a spend also reveals is not"),
    ("README.md", "Witness vbytes are bytes divided by 4."),
    ("README.md", "This is version 1.0;"),
    ("README.md", "Creative Commons Attribution 4.0"),
    ("DATA.md", "982,533 of mainnet (2026-12-31 23:39 UTC)"),
]
# Numbers that are names, not figures: section numbers, type names, the 64-byte signature the ratio is taken against
NAMES = ["### 1. Lifetime", "### 2. Tree", "### 4. Keys", "### 5. By address type, UXMSS depth 255", "### 6. Sensitivity",
         "### 7. Coverage", "section 6", "section 7", "P2PKH", "P2WPKH", "P2TR", "P2SH", "P2WSH", "P2PK", "P2SH-P2WPKH",
         "SHA256SUMS", "python3", "bip-0363.md", "leaf depth d", "counters 0 to n - 1", "1. Run the three queries",
         "2. `python3 compute.py", "counted per script, UXMSS depth 255"]

fails = []


def check(ok, what, detail=""):
    if not ok:
        fails.append(what)
    print(("  ok    " if ok else "  FAIL  ") + what + ("" if ok or not detail else "\n          " + detail))
    return ok


def n0(x):
    return f"{x:,.0f}"


def pc(x):
    if x is None:
        return "n/a"
    if x == 0:
        return "0%"
    return f"{x:.1f}%" if x >= 0.1 else f"{x:.2f}%" if x >= 0.01 else f"{x:.3f}%" if x >= 0.001 else "<0.001%"


def size(d):
    """bytes of a stateful signature at leaf depth d: header and index, then the FXMSS signature"""
    return 1 + 16 + math.ceil(min(d, 32) / 8) + 2 + 16 * (32 + d)


def cap(kind, depth):
    return depth + 1 if kind == "U" else 2 ** depth


def size_at(kind, depth, c):
    """bytes of the signature at counter c (c below the capacity)"""
    if kind == "B":
        return size(depth)
    return size(c + 1) if c < depth else size(depth)


def read(name):
    with gzip.open(os.path.join(HERE, "data", name), "rt", newline="") as f:
        return list(csv.DictReader(f))


def text(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read()


def flat(s):
    return re.sub(r"\s+", " ", s)


def same(a, b, path=""):
    """parsed JSON equal: integers and strings exactly, floats to twelve digits. Returns the first difference or ''"""
    if isinstance(a, dict) and isinstance(b, dict):
        if list(a) != list(b):
            return f"{path}: keys differ"
        for k in a:
            d = same(a[k], b[k], f"{path}/{k}")
            if d:
                return d
        return ""
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            return f"{path}: length {len(a)} against {len(b)}"
        for i, (x, y) in enumerate(zip(a, b)):
            d = same(x, y, f"{path}[{i}]")
            if d:
                return d
        return ""
    if isinstance(a, bool) or isinstance(b, bool) or a is None or b is None or isinstance(a, str) or isinstance(b, str):
        return "" if a == b and type(a) is type(b) else f"{path}: {a!r} against {b!r}"
    if isinstance(a, int) and isinstance(b, int):
        return "" if a == b else f"{path}: {a} against {b}"
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return "" if math.isclose(a, b, rel_tol=1e-12, abs_tol=0.0) else f"{path}: {a!r} against {b!r}"
    return f"{path}: {type(a).__name__} against {type(b).__name__}"


# ── 1. checksums ────────────────────────────────────────────────────────────────
def check_sums():
    print("1. checksums")
    listed = {}
    for ln in text("data/SHA256SUMS").splitlines():
        if ln.strip():
            digest, name = ln.split(None, 1)
            listed[name.strip().lstrip("*")] = digest
    check(sorted(listed) == sorted(DATA), "data/SHA256SUMS lists the three data files and nothing else", str(sorted(listed)))
    for name in DATA:
        p = os.path.join(HERE, "data", name)
        got = hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.exists(p) else "missing"
        check(got == listed.get(name), f"{name} matches its checksum", f"{got} against {listed.get(name)}")


# ── 2. the shape of the data ────────────────────────────────────────────────────
def check_data():
    print("2. data")
    out = {}
    for name in DATA:
        try:
            rows = read(name)
        except Exception as e:
            check(False, f"{name} reads as gzip CSV", f"{type(e).__name__}: {e}")
            rows = []
        out[name] = rows
        check(len(rows) == ROWS[name], f"{name} has {ROWS[name]:,} rows", f"{len(rows):,}")
    for name in ("single_key.csv.gz", "script.csv.gz"):
        rows = out[name]
        if not rows:
            continue
        fams = {f for f, _ in FAMS} if name.startswith("single") else {f for f, _ in SCRIPTS}
        keys = [(r["sec"], r["fam"], r["recent"], r["a"], r["b"]) for r in rows]
        bad = []
        if len(set(keys)) != len(keys):
            bad.append("two rows share sec, fam, recent, a and b")
        for r in rows:
            a, b, k, s, sf = (int(r[x]) for x in ("a", "b", "keys", "sigs", "sf20"))
            if r["sec"] not in ("life", "win") or r["fam"] not in fams or r["recent"] not in ("true", "false") or k < 1:
                bad.append(f"a row outside the documented values: {r}")
            elif r["sec"] == "life":
                if not (1 <= a <= 2 ** 20 + 1 and b == 0 and sf == 0):
                    bad.append(f"a life row with a, b or sf20 out of range: {r}")
                elif a <= 2 ** 20 and s != a * k:
                    bad.append(f"an uncapped life row whose sigs is not a times keys: {r}")
                elif a == 2 ** 20 + 1 and s < a * k:
                    bad.append(f"a capped life row with too few sigs: {r}")
            else:
                if not (0 <= a <= 256 and 0 <= b and a + b <= 256 and (a < 256 or b == 0)):
                    bad.append(f"a win row with a or b out of range: {r}")
                elif not (b * k <= sf <= s and s >= k and r["recent"] == "false"):
                    bad.append(f"a win row whose counts do not fit: {r}")
                elif a + b < 256 and not (s == b * k == sf and b >= 1):
                    bad.append(f"a win row that ends below counter 256 but has other signatures: {r}")
            if len(bad) > 3:
                break
        check(not bad, f"{name} has the shape DATA.md describes", "; ".join(bad[:3]))
    sk = out["single_key.csv.gz"]
    if sk:
        check(all(int(r["multi_fam"]) == 0 for r in sk), "no address spans two key families")
        check(all(int(r["pk_and_pkh"]) == 0 for r in sk if r["fam"] != "p2pkh" or r["sec"] == "win"),
              "pk_and_pkh is used only on life rows of p2pkh")
    inp = out["inputs_by_type.csv.gz"]
    if inp and sk:
        by = {r["type"]: r for r in inp}
        check(all(t in by for t in SINGLE_TYPES), "inputs_by_type has the four single-key types")
        if all(t in by for t in SINGLE_TYPES):
            life = sum(int(r["sigs"]) for r in sk if r["sec"] == "life")
            win = sum(int(r["sigs"]) for r in sk if r["sec"] == "win")
            check(life == sum(int(by[t]["inputs"]) for t in SINGLE_TYPES),
                  "lifetime signatures equal the single-key inputs", f"{life:,}")
            check(win == sum(int(by[t]["inputs_window"]) for t in SINGLE_TYPES),
                  "last-year signatures equal last year's single-key inputs", f"{win:,}")
            check(all(int(by[t]["not_one_address"]) == 0 for t in SINGLE_TYPES + tuple(f for f, _ in SCRIPTS) if t in by),
                  "every single-key and script input has exactly one address")
    return out


# ── 3. the three heights ────────────────────────────────────────────────────────
def check_heights(R):
    print("3. heights")
    check((R.get("H"), R.get("W"), R.get("C")) == (H, W, C), f"results.json is for H {H}, W {W}, C {C}",
          str((R.get("H"), R.get("W"), R.get("C"))))
    check(H - W + 1 == WINDOW_BLOCKS and H - C + 1 == COHORT_BLOCKS,
          f"the window is {WINDOW_BLOCKS:,} blocks and the cohort {COHORT_BLOCKS:,}")
    want = {"single_key.sql": (f"block_number <= {H}", f"h < {W}", f"h >= {W}", f"first_spend >= {C}"),
            "script.sql": (f"block_number <= {H}", f"h < {W}", f"h >= {W}"),
            "inputs_by_type.sql": (f"block_number <= {H}", f"block_number >= {W}")}
    for name, needles in want.items():
        t = text("sql/" + name)
        nums = set(re.findall(r"\b\d{6}\b", "\n".join(l for l in t.splitlines() if not l.startswith("--"))))
        check(all(n in t for n in needles) and nums <= {str(H), str(W), str(C)}, f"sql/{name} uses the same heights",
              f"six-digit numbers in the query: {sorted(nums)}")
    check(f"--H {H} --W {W} --C {C} " in text("README.md"), "the README's command uses the same heights")


# ── 4. the signature sizes ──────────────────────────────────────────────────────
def check_sizes(R):
    print("4. sizes")
    check((size(1), size(255), size(31), size(8), size(20)) == (548, 4615, 1031, 660, 854),
          "the formula gives 548, 4,615, 1,031, 660 and 854 bytes", str((size(1), size(255), size(31), size(8), size(20))))
    for key, label, kind, depth in SHAPES:
        s = R.get("shapes", {}).get(key, {})
        k = cap(kind, depth)
        want = {"label": label, "cap": k, "first": size_at(kind, depth, 0), "last": size_at(kind, depth, min(k, 256) - 1)}
        check(s == want, f"results.json has the sizes of {label}", f"{s} against {want}")
    src = text("compute.py")
    check(re.search(r"(?m)^SL = 5777$", src) is not None and re.search(r"(?m)^SCHNORR = 64$", src) is not None,
          "compute.py uses 5,777 bytes for the stateless signature and 64 for the comparison")
    check(re.search(r"(?m)^    return 531 \+ 16 \* d \+ math\.ceil\(min\(d, 32\) / 8\)$", src) is not None
          and all(531 + 16 * d + math.ceil(min(d, 32) / 8) == size(d) for d in range(1, 256)),
          "compute.py's size formula is the specification's, for every depth from 1 to 255")


# ── 5. recompute ────────────────────────────────────────────────────────────────
def check_recompute(R):
    print("5. recompute")
    cmd = [sys.executable, "-B", os.path.join(HERE, "compute.py"), "--H", str(H), "--W", str(W), "--C", str(C),
           "--single-key", os.path.join(HERE, "data", "single_key.csv.gz"),
           "--script", os.path.join(HERE, "data", "script.csv.gz"),
           "--inputs", os.path.join(HERE, "data", "inputs_by_type.csv.gz")]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        got = json.loads(p.stdout) if p.returncode == 0 else None
        err = p.stderr.strip().splitlines()[-1] if p.stderr.strip() else f"exit {p.returncode}"
    except Exception as e:
        got, err = None, f"{type(e).__name__}: {e}"
    if not check(got is not None, "compute.py runs on data/", err if got is None else ""):
        return
    d = same(got, R)
    check(not d, "compute.py on data/ equals results.json", d)


# ── 6. a second sum ─────────────────────────────────────────────────────────────
def second(rows, sec):
    """{shape: (stateful, stateless, bytes)} of rows, summed without compute.py"""
    out = {}
    sigs = sum(int(r["sigs"]) for r in rows)
    for key, _label, kind, depth in SHAPES:
        k = cap(kind, depth)
        pref = [0]
        for c in range(min(k, 256)):
            pref.append(pref[-1] + size_at(kind, depth, c))
        sf = byt = 0
        for r in rows:
            a, b, n = int(r["a"]), int(r["b"]), int(r["keys"])
            if sec == "life":
                lo, hi = 0, min(a, k)
            elif k > 256:
                sf += int(r["sf20"])
                byt += int(r["sf20"]) * size(depth)
                continue
            else:
                lo, hi = min(a, k), min(a + b, k)
            sf += n * (hi - lo)
            byt += n * ((hi - lo) * size(depth) if kind == "B" else pref[hi] - pref[lo])
        out[key] = (sf, sigs - sf, byt + (sigs - sf) * SL)
    return out


def check_second(R, data):
    print("6. second sum")
    sk, sc = data["single_key.csv.gz"], data["script.csv.gz"]
    jobs = [("all history", [r for r in sk if r["sec"] == "life"], "life", R.get("life")),
            ("the last year", [r for r in sk if r["sec"] == "win"], "win", R.get("win")),
            ("the two-year cohort", [r for r in sk if r["sec"] == "life" and r["recent"] == "true"], "life", R.get("cohort"))]
    for f, _ in FAMS:
        jobs.append((f"{f}, all history", [r for r in sk if r["sec"] == "life" and r["fam"] == f], "life",
                     R.get("life_by_fam", {}).get(f)))
        jobs.append((f"{f}, the last year", [r for r in sk if r["sec"] == "win" and r["fam"] == f], "win",
                     R.get("win_by_fam", {}).get(f)))
    for t, _ in SCRIPTS:
        jobs.append((f"{t}, all history", [r for r in sc if r["sec"] == "life" and r["fam"] == t], "life",
                     R.get("script_life", {}).get(t)))
        jobs.append((f"{t}, the last year", [r for r in sc if r["sec"] == "win" and r["fam"] == t], "win",
                     R.get("script_win", {}).get(t)))
    bad = []
    for what, rows, sec, ref in jobs:
        mine = second(rows, sec)
        for key, _label, _k, _d in SHAPES:
            v = (ref or {}).get("shapes", {}).get(key, {})
            theirs = (v.get("stateful"), v.get("stateless"), v.get("bytes"))
            if mine[key] != theirs:
                bad.append(f"{what}, {key}: {mine[key]} against {theirs}")
        if ref and (ref.get("keys"), ref.get("sigs")) != (sum(int(r["keys"]) for r in rows), sum(int(r["sigs"]) for r in rows)):
            bad.append(f"{what}: keys or signatures differ")
    check(not bad, f"stateful, stateless and bytes agree for {len(jobs)} populations and four tree shapes", "; ".join(bad[:3]))


# ── 7 and 8. the page ───────────────────────────────────────────────────────────
def table(head, rows):
    return ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"] + \
           ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]


def shape_table(S, keys=True):
    head = ["Tree shape", "Stateful capacity"] + (["Keys beyond capacity", "Share of keys"] if keys else []) + \
           ["Stateless share", "Mean signature bytes", "Witness vbytes", "vs 64-byte BIP 340"]
    rows = []
    for key, label, kind, depth in SHAPES:
        v = S["shapes"][key]
        rows.append([label, n0(cap(kind, depth))] + ([n0(v["keys_over"]), pc(v["keys_over_pct"])] if keys else []) +
                    [pc(v["stateless_pct"]), n0(v["mean_bytes"]), n0(v["vb_per_sig"]), f"{v['x_schnorr']:.1f}x"])
    return table(head, rows)


def band_table(B):
    return table(["Lifetime signatures", "Keys", "Share of keys", "Signatures", "Share of signatures"],
                 [[b["band"], n0(b["keys"]), pc(b["keys_pct"]), n0(b["sigs"]), pc(b["sigs_pct"])] for b in B])


def expected_tables(R):
    life, win, coh, cov = R["life"], R["win"], R["cohort"], R["coverage"]
    ans = table(["Tree shape", "Stateful capacity", "Stateless share, all history", "Mean bytes, all history",
                 "Stateless share, last year", "Mean bytes, last year",
                 "Stateless share, keys first spent in the last two years"],
                [[label, n0(cap(kind, depth)), pc(life["shapes"][k]["stateless_pct"]), n0(life["shapes"][k]["mean_bytes"]),
                  pc(win["shapes"][k]["stateless_pct"]), n0(win["shapes"][k]["mean_bytes"]),
                  pc(coh["shapes"][k]["stateless_pct"])] for k, label, kind, depth in SHAPES])
    fam_rows = []
    for f, label in FAMS:
        a, b = R["life_by_fam"][f], R["win_by_fam"][f]
        sa, sb = a["shapes"]["ux255"], b["shapes"]["ux255"]
        fam_rows.append([label, n0(a["keys"]), n0(a["sigs"]), pc(sa["keys_over_pct"]), pc(sa["stateless_pct"]),
                         n0(sa["mean_bytes"]), n0(b["sigs"]), pc(sb["stateless_pct"]), n0(sb["mean_bytes"])])
    sc_rows = []
    for t, label in SCRIPTS:
        a, b = R["script_life"][t]["shapes"]["ux255"], R["script_win"][t]
        sc_rows.append([label, n0(R["script_life"][t]["keys"]), n0(R["script_life"][t]["sigs"]), pc(a["keys_over_pct"]),
                        pc(a["stateless_pct"]), n0(a["mean_bytes"]), n0(b["sigs"]), pc(b["shapes"]["ux255"]["stateless_pct"])])
    cov_rows = [[f"`{t}`", n0(v["inputs"]), pc(100 * v["inputs"] / cov["all_inputs"]), n0(v["inputs_window"]),
                 pc(100 * v["inputs_window"] / cov["all_window"])] for t, v in cov["by_type"].items()]
    return (ans + band_table(R["life_bands"]) + shape_table(life) + shape_table(win, keys=False) + shape_table(coh)
            + band_table(R["cohort_bands"])
            + table(["Type", "Keys", "Signatures", "Keys beyond 256", "Stateless share, all history",
                     "Mean bytes, all history", "Signatures, last year", "Stateless share, last year",
                     "Mean bytes, last year"], fam_rows)
            + table(["Type", "Scripts", "Spends", "Scripts beyond 256", "Stateless share, all history",
                     "Mean bytes, all history", "Spends, last year", "Stateless share, last year"], sc_rows)
            + table(["Input type", "Inputs, all history", "Share", "Inputs, last year", "Share"], cov_rows))


def expected_sentences(R):
    life, win, coh, cov = R["life"], R["win"], R["cohort"], R["coverage"]
    once = R["life_bands"][0]
    ux = life["shapes"]["ux255"]
    readme = [
        f"counted on all of mainnet through block {n0(H)} (",
        f"Under the key reuse observed on Bitcoin mainnet through block {n0(H)}, what share",
        f"- {n0(life['keys'])} single-key addresses made {n0(life['sigs'])} signatures (one per spent input) through block "
        f"{n0(H)} (",
        f"UTC). {pc(once['keys_pct'])} of these keys signed once; their signatures are {pc(once['sigs_pct'])} of all "
        f"signatures.",
        f"- Under UXMSS depth 255, only {pc(ux['keys_over_pct'])} of keys sign more than 256 times, but their signatures "
        f"beyond the 256th are {pc(ux['stateless_pct'])} of all signatures, every one on the stateless path.",
        f"{n0(size(1))} bytes at d = 1 and {n0(size(255))} at d = 255, the specification's minimum and maximum",
        f"Sizes per counter therefore run from {n0(size(1))} to {n0(size(31))} bytes on UXMSS depth 31 and from "
        f"{n0(size(1))} to {n0(size(255))} bytes on UXMSS depth 255; they are {n0(size(8))} bytes on BXMSS depth 8 and "
        f"{n0(size(20))} bytes on BXMSS depth 20.",
        f"a stateless path with a {n0(SL)}-byte signature",
        f"every non-coinbase input in blocks 0 to {n0(H)}.",
        f"so the two merge: {n0(R['merged_pk_pkh_keys'])} keys were spent both ways.",
        f"- **Last year:** blocks {n0(W)} to {n0(H)} ({n0(H - W + 1)} blocks, from",
        f"- **Two-year cohort:** keys whose first spend is at block {n0(C)} or later (from",
        f"### 3. Last year (blocks {n0(W)} to {n0(H)})",
        f"{n0(win['sigs'])} signatures by {n0(win['keys'])} keys.",
        f"{n0(coh['keys'])} keys, {n0(coh['sigs'])} signatures. These keys have had at most two years to sign",
        f"The main figures cover the single-key types: {pc(cov['single_pct'])} of all inputs and "
        f"{pc(cov['single_window_pct'])} of last year's. Single-key inputs without exactly one address: "
        f"{n0(cov['single_not_one_address'])}.",
        f"holds every height from 0 to {n0(H)}, with no gaps.",
        f"block of the last-year window (`H` minus {n0(H - W)}) and `C` the first block of the two-year cohort (`H` minus "
        f"{n0(H - C)}).",
    ]
    data_md = [
        f"| `H` | {n0(H)} | The last block counted. |",
        f"| `W` | {n0(W)} | The first block of the last-year window ({n0(H - W + 1)} blocks, `W` to `H`). |",
        f"| `C` | {n0(C)} | The first block of the two-year cohort:",
        f"## `data/single_key.csv.gz` ({n0(ROWS['single_key.csv.gz'])} rows)",
        f"## `data/script.csv.gz` ({n0(ROWS['script.csv.gz'])} rows)",
        f"## `data/inputs_by_type.csv.gz` ({n0(ROWS['inputs_by_type.csv.gz'])} rows)",
        f"({n0(life['keys'])}), and summing `sigs` gives every signature they made ({n0(life['sigs'])}).",
        f"`true` when the key's first spend is at block {n0(C)} or later",
        f"the number of signatures the key made before block {n0(W)}",
        f"Inputs of that type in blocks {n0(W)} to {n0(H)}.",
        f"(UXMSS depth 31, {n0(cap('U', 31))} stateful signatures), `ux255` (UXMSS depth 255, {n0(cap('U', 255))}), `bx8` "
        f"(BXMSS depth 8, {n0(cap('B', 8))}) and `bx20` (BXMSS depth 20, {n0(cap('B', 20))}).",
        f"each stateless one at {n0(SL)}.",
    ]
    return readme, data_md


def plain(s):
    """a text without link targets and without line references into the specification, on one line"""
    s = re.sub(r"\]\([^)]*\)", "]", s)
    return flat(re.sub(r"\[L\d+(?:-L\d+)?\]", "", s))


def check_page(R):
    print("7. tables")
    readme = text("README.md")
    lines = readme.splitlines()
    try:
        lo, hi = lines.index("## Download"), lines.index("## Specification facts used")
    except ValueError:
        check(False, "README.md has its Download and Specification sections")
        return
    on_page = [l for i, l in enumerate(lines) if l.startswith("|") and not lo < i < hi]
    try:
        want = expected_tables(R)
    except Exception as e:
        check(False, "the tables can be rebuilt from results.json", f"{type(e).__name__}: {e}")
        return
    diff = [f"line {i + 1}: page {a!r} against {b!r}" for i, (a, b) in enumerate(zip(on_page, want)) if a != b]
    check(len(on_page) == len(want) and not diff, f"the nine tables of README.md ({len(want)} lines) equal results.json",
          (diff[0] if diff else f"{len(on_page)} table lines on the page against {len(want)}"))

    print("8. sentences")
    exp_readme, exp_data = expected_sentences(R)
    fr, fd = flat(readme), flat(text("DATA.md"))
    missing = [s for s in exp_readme if flat(s) not in fr]
    check(not missing, f"{len(exp_readme)} counted sentences of README.md equal results.json", (missing[0] if missing else ""))
    missing = [s for s in exp_data if flat(s) not in fd]
    check(not missing, f"{len(exp_data)} counted statements of DATA.md equal results.json and the data", (missing[0] if missing else ""))
    gone = [f"{name}: {s}" for name, s in STATED if flat(s) not in (fr if name == "README.md" else fd)]
    check(not gone, f"the {len(STATED)} stated facts are on the page as written", (gone[0] if gone else ""))

    print("9. numbers")
    # the page's text without the nine tables, link targets and line references. Every sentence checked above, every
    # stated fact and every name marks the characters it covers; no digit may be left unmarked
    body = plain("\n".join(l for i, l in enumerate(lines) if not l.startswith("|") or lo < i < hi))
    covered = exp_readme + [s for name, s in STATED if name == "README.md"] + [f"--H {H} --W {W} --C {C}"] + NAMES
    mark = bytearray(len(body))
    for s in {plain(x) for x in covered}:
        at = body.find(s)
        while at >= 0:
            mark[at:at + len(s)] = b"\x01" * len(s)
            at = body.find(s, at + 1)
    stray = sorted({body[max(0, m.start() - 30):m.end() + 20] for m in re.finditer(r"\d[\d,.]*", body)
                    if not all(mark[m.start():m.end()])})
    check(not stray, "every number in the README's text is accounted for",
          f"{len(stray)} not accounted for, the first: ..." + (stray[0] if stray else "") + "...")
    return stray


def main():
    try:
        R = json.loads(text("results.json"))
    except Exception as e:
        print(f"results.json does not read: {type(e).__name__}: {e}")
        sys.exit(1)
    check_sums()
    data = check_data()
    check_heights(R)
    check_sizes(R)
    check_recompute(R)
    try:
        check_second(R, data)
    except Exception as e:
        check(False, "the second sum runs", f"{type(e).__name__}: {e}")
    try:
        check_page(R)
    except Exception as e:
        check(False, "the page checks run", f"{type(e).__name__}: {e}")
    print("\nStated on the page, not recomputed here (each is checked only for being there word for word):")
    for name, s in STATED:
        print(f"  {name}: {s}")
    print()
    if fails:
        print(f"FAIL: {len(fails)} check(s) failed")
        for f in fails:
            print("  " + f)
        sys.exit(1)
    print("PASS: every check passed")


if __name__ == "__main__":
    main()
