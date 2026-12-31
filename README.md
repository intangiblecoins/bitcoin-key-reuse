# Bitcoin key reuse: how many signatures a key makes

This repository measures how often Bitcoin keys are reused: how many signatures each key has made over its life,
counted on all of mainnet through block 982,533 (2026-12-31 23:39 UTC). It holds the full histogram, the three queries
that produced it, the script that turns it into every figure below, and a verifier.

The measurement was made for the open review of SHRINCS at [shrincs.review](https://shrincs.review). SHRINCS is a
draft hash-based signature scheme for Bitcoin. Each key has a stateful tree that gives smaller signatures for a limited
number of uses, and a stateless path with a 5,777-byte signature for every use after that. How often real keys sign
decides how often that larger signature would be paid. The histogram itself does not depend on SHRINCS, and it can
answer other questions about address reuse.

All dates are UTC. This is version 1.0; [CHANGELOG.md](CHANGELOG.md) says what changed.

**Question:** Under the key reuse observed on Bitcoin mainnet through block 982,533, what share of signatures would
use the stateless path under each stateful tree shape in the specification?

## Answer

| Tree shape | Stateful capacity | Stateless share, all history | Mean bytes, all history | Stateless share, last year | Mean bytes, last year | Stateless share, keys first spent in the last two years |
|---|---|---|---|---|---|---|
| UXMSS depth 31 | 32 | 39.2% | 2,631 | 59.7% | 3,696 | 47.5% |
| UXMSS depth 255 | 256 | 24.7% | 2,111 | 46.6% | 3,231 | 35.6% |
| BXMSS depth 8 | 256 | 24.7% | 1,922 | 46.6% | 3,043 | 35.6% |
| BXMSS depth 20 | 1,048,576 | 2.2% | 962 | 12.0% | 1,443 | 7.3% |

- 1,103,749,965 single-key addresses made 2,765,460,572 signatures (one per spent input) through block
  982,533 (2026-12-31 23:39 UTC). 91.0% of these keys signed once; their signatures are
  36.3% of all signatures. The rest come from keys that signed more than once.
- Under UXMSS depth 255, only 0.06% of keys sign more than 256 times, but their
  signatures beyond the 256th are 24.7% of all signatures, every one on the
  stateless path.
- These shares are lower bounds. A signer restored from a seed backup signs on the stateless path
  (bip-0363.md, "On Managing State", [L3017](https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md#L3017) onward), and restores are not visible on chain.
- Bytes are signature bytes. Witness vbytes are bytes divided by 4. The 48-byte public key a spend also reveals is not
  counted.

## Download

| File | What it is |
|---|---|
| [`data/single_key.csv.gz`](data/single_key.csv.gz) | The histogram. For every lifetime signature count, the number of single-key addresses (P2PKH with P2PK, P2WPKH, P2TR) that made exactly that many signatures, split by type and by whether the key was first spent in the last two years. A second block of rows places each key's last-year signatures on its counter. |
| [`data/script.csv.gz`](data/script.csv.gz) | The same two blocks for P2SH and P2WSH, counted per script address (the sensitivity in section 6). |
| [`data/inputs_by_type.csv.gz`](data/inputs_by_type.csv.gz) | Every non-coinbase input by type, all history and last year (the coverage in section 7). |
| [`results.json`](results.json) | Every figure on this page, as `compute.py` prints it from the three files above. |
| [`sql/`](sql) | The three BigQuery queries that produced the three files. |
| [`compute.py`](compute.py) | The computation: the three files in, `results.json` out. Standard library only. |
| [`verify.py`](verify.py) | Checks the data against its checksums, recomputes `results.json`, and checks the tables on this page against it. Standard library only. |

Column by column: [DATA.md](DATA.md).

## Reproduce and verify

To check this copy, with no network and no account:

```
python3 verify.py
```

It checks the three data files against `data/SHA256SUMS`, runs `compute.py` on them and requires the result to equal
`results.json`, recomputes the signature sizes from the specification's formula, and rebuilds every table and counted
sentence on this page from `results.json`. It prints the statements it cannot recompute from the files (dates, the
query cost, the comparison with a node) so that nothing is passed silently.

To rebuild the data from the chain:

1. Run the three queries in `sql/` on BigQuery. Each scans about 0.198 TiB (about $3.71 for the three at the $6.25 per
   TiB on-demand rate). Export each result as CSV with its column names.
2. `python3 compute.py --H 982533 --W 929974 --C 877414 --single-key single_key.csv --script script.csv --inputs inputs_by_type.csv`
   prints every figure on this page as JSON.

For a later block, change the three heights in the queries and in the command: `H` is the last block, `W` the first
block of the last-year window (`H` minus 52,559) and `C` the first block of the two-year cohort (`H` minus 105,119).

## Specification facts used

The specification is the SHRINCS draft in `SHRINCS/bips` at commit `19e39029f73ff8a1b096ec67798d8d9675955406`, file
`bip-0363.md` (blob `66d8e87fa73bf276adfb66582ab71f21ea414c38`). The line references below point into that file at that
commit.

- A stateful signature at leaf depth d has 1 + 16 + ceil(min(d, 32) / 8) bytes of header and index plus an FXMSS
  signature of 2 + 16(32 + d) bytes ([L3276-L3280](https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md#L3276-L3280), [L2434](https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md#L2434)): 548 bytes at d = 1 and 4,615 at d = 255, the
  specification's minimum and maximum ([L463-L464](https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md#L463-L464)).
- Leaf selection ([L3155-L3177](https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md#L3155-L3177)). UXMSS depth D: counter c below D signs at depth c + 1, counter D signs at depth D,
  and later counters have no stateful leaf, so the capacity is D + 1 ([L2273](https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md#L2273)). BXMSS depth D: every counter below 2^D
  signs at depth D. The specification recommends UXMSS depth 255 for most use cases ([L2275](https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md#L2275)) and names BXMSS depths
  8 to 20 as typical ([L2305](https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md#L2305)).
- A stateless signature is 5,777 bytes ([L482](https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md#L482)), with a budget of 2^40 signatures per key ([L194](https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md#L194)).

Sizes per counter therefore run from 548 to 1,031 bytes on UXMSS depth 31 and from 548 to 4,615 bytes on UXMSS depth
255; they are 660 bytes on BXMSS depth 8 and 854 bytes on BXMSS depth 20.

## Data and definitions

- **Source:** the public BigQuery dataset `bigquery-public-data.crypto_bitcoin.transactions`: every non-coinbase input
  in blocks 0 to 982,533.
- **Key:** one address of a single-key type: P2PKH, P2WPKH or P2TR (the output key). This dataset gives a P2PK input
  the P2PKH form of its key, so the two merge: 5,633 keys were spent both ways.
- **Signature:** one spent input. A transaction that spends k inputs of one address makes k signatures.
- **Counter:** the number of earlier signatures by the same key. A key with n signatures uses counters 0 to n - 1;
  the order of a key's inputs inside one block does not change any count.
- **Last year:** blocks 929,974 to 982,533 (52,560 blocks, from 2025-12-29). Each signature in the window keeps
  the counter given by the key's full history, so a long-used key enters the window partway through or past its tree.
- **Two-year cohort:** keys whose first spend is at block 877,414 or later (from 2025-01-02).

## Results

### 1. Lifetime signatures per key

| Lifetime signatures | Keys | Share of keys | Signatures | Share of signatures |
|---|---|---|---|---|
| 1 | 1,004,724,969 | 91.0% | 1,004,724,969 | 36.3% |
| 2 | 41,627,726 | 3.8% | 83,255,452 | 3.0% |
| 3-8 | 36,725,920 | 3.3% | 161,730,509 | 5.8% |
| 9-32 | 14,517,482 | 1.3% | 234,008,715 | 8.5% |
| 33-256 | 5,513,487 | 0.5% | 435,950,117 | 15.8% |
| 257-1,048,576 | 640,342 | 0.06% | 744,246,174 | 26.9% |
| over 1,048,576 | 39 | <0.001% | 101,544,636 | 3.7% |

### 2. Tree shapes, all history

| Tree shape | Stateful capacity | Keys beyond capacity | Share of keys | Stateless share | Mean signature bytes | Witness vbytes | vs 64-byte BIP 340 |
|---|---|---|---|---|---|---|---|
| UXMSS depth 31 | 32 | 6,153,868 | 0.6% | 39.2% | 2,631 | 658 | 41.1x |
| UXMSS depth 255 | 256 | 640,381 | 0.06% | 24.7% | 2,111 | 528 | 33.0x |
| BXMSS depth 8 | 256 | 640,381 | 0.06% | 24.7% | 1,922 | 480 | 30.0x |
| BXMSS depth 20 | 1,048,576 | 39 | <0.001% | 2.2% | 962 | 240 | 15.0x |

### 3. Last year (blocks 929,974 to 982,533)

354,132,398 signatures by 93,608,249 keys.

| Tree shape | Stateful capacity | Stateless share | Mean signature bytes | Witness vbytes | vs 64-byte BIP 340 |
|---|---|---|---|---|---|
| UXMSS depth 31 | 32 | 59.7% | 3,696 | 924 | 57.8x |
| UXMSS depth 255 | 256 | 46.6% | 3,231 | 808 | 50.5x |
| BXMSS depth 8 | 256 | 46.6% | 3,043 | 761 | 47.6x |
| BXMSS depth 20 | 1,048,576 | 12.0% | 1,443 | 361 | 22.5x |

### 4. Keys first spent in the last two years

182,371,530 keys, 535,033,875 signatures. These keys have had at most two years to sign, so their lifetime
counts are cut short.

| Tree shape | Stateful capacity | Keys beyond capacity | Share of keys | Stateless share | Mean signature bytes | Witness vbytes | vs 64-byte BIP 340 |
|---|---|---|---|---|---|---|---|
| UXMSS depth 31 | 32 | 1,060,634 | 0.6% | 47.5% | 3,062 | 765 | 47.8x |
| UXMSS depth 255 | 256 | 94,091 | 0.05% | 35.6% | 2,629 | 657 | 41.1x |
| BXMSS depth 8 | 256 | 94,091 | 0.05% | 35.6% | 2,479 | 620 | 38.7x |
| BXMSS depth 20 | 1,048,576 | 19 | <0.001% | 7.3% | 1,214 | 304 | 19.0x |

| Lifetime signatures | Keys | Share of keys | Signatures | Share of signatures |
|---|---|---|---|---|
| 1 | 166,052,524 | 91.1% | 166,052,524 | 31.0% |
| 2 | 6,637,531 | 3.6% | 13,275,062 | 2.5% |
| 3-8 | 6,118,556 | 3.4% | 27,083,296 | 5.1% |
| 9-32 | 2,502,285 | 1.4% | 40,394,041 | 7.5% |
| 33-256 | 966,543 | 0.5% | 73,921,289 | 13.8% |
| 257-1,048,576 | 94,072 | 0.05% | 155,239,447 | 29.0% |
| over 1,048,576 | 19 | <0.001% | 59,068,216 | 11.0% |

### 5. By address type, UXMSS depth 255

| Type | Keys | Signatures | Keys beyond 256 | Stateless share, all history | Mean bytes, all history | Signatures, last year | Stateless share, last year | Mean bytes, last year |
|---|---|---|---|---|---|---|---|---|
| P2PKH (with P2PK) | 592,779,840 | 1,397,277,492 | 0.06% | 17.9% | 1,783 | 30,763,960 | 24.6% | 2,366 |
| P2WPKH | 428,875,228 | 1,041,870,261 | 0.04% | 29.2% | 2,288 | 274,802,272 | 48.7% | 3,301 |
| P2TR | 82,094,897 | 326,312,819 | 0.1% | 39.1% | 2,949 | 48,566,166 | 48.2% | 3,381 |

### 6. Sensitivity: P2SH and P2WSH counted per script, UXMSS depth 255

| Type | Scripts | Spends | Scripts beyond 256 | Stateless share, all history | Mean bytes, all history | Spends, last year | Stateless share, last year |
|---|---|---|---|---|---|---|---|
| P2SH | 385,721,607 | 780,581,368 | 0.04% | 13.3% | 1,487 | 20,744,039 | 22.2% |
| P2WSH | 40,198,235 | 60,116,636 | 0.01% | 16.1% | 1,495 | 9,748,629 | 13.5% |

Each script address is treated as one key that signs once per spend. That is exact for a script holding one key
(P2SH-P2WPKH) and for n-of-n multisig. For other multisig it bounds each key's count from above, because a key need not
sign every spend. These types are not in the main figures.

### 7. Coverage

| Input type | Inputs, all history | Share | Inputs, last year | Share |
|---|---|---|---|---|
| `pubkeyhash` | 1,393,741,234 | 38.5% | 30,762,431 | 7.8% |
| `witness_v0_keyhash` | 1,041,870,261 | 28.8% | 274,802,272 | 69.4% |
| `scripthash` | 780,581,368 | 21.6% | 20,744,039 | 5.2% |
| `witness_v1_taproot` | 326,312,819 | 9.0% | 48,566,166 | 12.3% |
| `witness_v0_scripthash` | 60,116,636 | 1.7% | 9,748,629 | 2.5% |
| `anchor` | 11,052,603 | 0.3% | 11,052,432 | 2.8% |
| `pubkey` | 3,536,258 | 0.10% | 1,529 | <0.001% |
| `multisig` | 341,774 | 0.009% | 52,512 | 0.01% |
| `nonstandard` | 318,000 | 0.009% | 48,593 | 0.01% |
| `witness_unknown` | 98,344 | 0.003% | 98,344 | 0.02% |

The main figures cover the single-key types: 76.4% of all inputs and 89.5%
of last year's. Single-key inputs without exactly one address: 0.

## Checks

- **Block coverage.** The dataset's `blocks` table holds every height from 0 to 982,533, with no gaps.
- **Input counts.** Inputs by type over blocks 982,234 to 982,533 (2,482,680 inputs) were compared with an
  independent full-node index of the same blocks. The totals are equal and every type matches.
- **Identities.** Lifetime signatures equal the single-key input count, last-year signatures equal last year's
  single-key input count, and no address spans two key families. `compute.py` asserts all three.

## Limits

- **Lower bound.** Restores from a seed backup also put signatures on the stateless path and cannot be observed.
- **One key, several addresses.** A key used as P2PKH, P2WPKH and P2SH-P2WPKH counts as three keys, so reuse is
  undercounted.
- **P2TR script path.** Script-path spends are counted as signatures by the output key.
- **Observed behavior, not a forecast.** Signers facing kilobyte signatures may reuse keys less, move to balanced trees
  or spread signing over more keys.
- **No attribution.** The study says nothing about which signers produce the reuse.

## License

The code (`compute.py`, `verify.py`, `sql/`) is under the MIT license in [`LICENSE`](LICENSE). The data and the
documents are under Creative Commons Attribution 4.0 ([`LICENSE-DATA`](LICENSE-DATA)).
