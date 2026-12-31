# The data, column by column

Three files, each the unedited result of one query in `sql/`, exported as CSV and compressed with gzip. All three
cover non-coinbase inputs in blocks 0 to 982,533 of mainnet (2026-12-31 23:39 UTC), read from the public BigQuery
dataset `bigquery-public-data.crypto_bitcoin.transactions`.

Three block heights are fixed in the queries:

| Name | Height | Meaning |
|---|---|---|
| `H` | 982,533 | The last block counted. |
| `W` | 929,974 | The first block of the last-year window (52,560 blocks, `W` to `H`). |
| `C` | 877,414 | The first block of the two-year cohort: a key is in the cohort when its first spend is at `C` or later. |

Words used below:

- A **key** is one address. In `single_key.csv.gz` it is an address of a single-key type. In `script.csv.gz` it is a
  P2SH or P2WSH script address, treated as if it were one key.
- A **signature** is one spent input of that address. A transaction that spends k inputs of one address counts k.
- A key's **counter** for a signature is the number of signatures the same key made before it. A key with n
  signatures uses counters 0 to n - 1.

No file names an address, a transaction or a block. Every row is a count of keys.

## `data/single_key.csv.gz` (106,379 rows)

The file holds two blocks of rows, told apart by `sec`. No two rows share the same `sec`, `fam`, `recent`, `a` and `b`.

| Column | Meaning |
|---|---|
| `sec` | `life` for the lifetime block, `win` for the last-year block. |
| `fam` | The key's type: `p2pkh`, `p2wpkh` or `p2tr`. The dataset gives a P2PK input the P2PKH address of its key, so P2PK and P2PKH spends of one key are one key under `p2pkh`. For `p2tr` the key is the output key, and a script-path spend counts as a signature by it. |
| `recent` | `life` rows: `true` when the key's first spend is at block 877,414 or later, else `false`. `win` rows: always `false` (not used). |
| `a` | `life` rows: the number of signatures the key made in blocks 0 to 982,533. Counts above 1,048,576 are written as 1,048,577, so a row with `a` = 1048577 means "more than 1,048,576". `win` rows: the number of signatures the key made before block 929,974, which is its counter on entering the window. Counts of 256 or more are written as 256. |
| `b` | `life` rows: always 0 (not used). `win` rows: the number of the key's signatures inside the window whose counter is below 256. When `a` is 256 this is 0. `a` + `b` is never above 256. |
| `keys` | The number of keys that share this row's `sec`, `fam`, `recent`, `a` and `b`. |
| `sigs` | `life` rows: the signatures those keys made over their lives, summed exactly. On an uncapped row this is `a` times `keys`. On a capped row (`a` = 1048577) it is the true total, which is why the column exists. `win` rows: the signatures those keys made inside the window, all of them, whatever their counter. |
| `sf20` | `life` rows: always 0 (not used). `win` rows: the number of those window signatures whose counter is below 1,048,576. |
| `pk_and_pkh` | `life` rows: of the row's keys, how many were spent both as P2PK and as P2PKH. It is above 0 only under `p2pkh`. `win` rows: always 0 (not used). |
| `multi_fam` | `life` rows: of the row's keys, how many addresses appeared under more than one `fam`. It is 0 on every row, and `compute.py` stops if it is not. `win` rows: always 0 (not used). |

**The `life` block is a full histogram of lifetime signatures per key.** For each type, and for the cohort and the
rest separately, there is one row for every lifetime count from 1 to 1,048,576 that at least one key has, and one
row for the keys above that. Summing `keys` over the block gives every single-key address that has ever spent
(1,103,749,965), and summing `sigs` gives every signature they made (2,765,460,572). Nothing in this block depends on
SHRINCS: it answers "how many addresses were spent from exactly n times" for any n.

**The `win` block** has one row per type and per pair (`a`, `b`), for keys with at least one signature in the window.
It carries what is needed to place the window's signatures on a tree of up to 256 stateful leaves (`a` and `b`) or
of 1,048,576 (`sf20`) without listing keys. A key that entered the window at counter `a` made `b` window signatures
at counters `a` to `a` + `b` - 1, all below 256, and its other window signatures are at counter 256 or above.

## `data/script.csv.gz` (31,911 rows)

The same two blocks for script addresses, with the same meaning for `sec`, `a`, `b`, `keys`, `sigs` and `sf20`. Here a
"key" is one script address and a "signature" is one spend of it.

| Column | Meaning |
|---|---|
| `fam` | The input type as the dataset names it: `scripthash` (P2SH) or `witness_v0_scripthash` (P2WSH). |
| `recent` | Always `false` (not used: there is no cohort for scripts). |

There are no `pk_and_pkh` and `multi_fam` columns. Counting per script address is exact for a script that holds one
key and for n-of-n multisig. For other multisig it is an upper bound on each key's count.

## `data/inputs_by_type.csv.gz` (10 rows)

Every non-coinbase input in blocks 0 to 982,533, by the type the dataset gives the output it spends.

| Column | Meaning |
|---|---|
| `type` | The dataset's type name: `pubkey`, `pubkeyhash`, `witness_v0_keyhash`, `witness_v1_taproot`, `scripthash`, `witness_v0_scripthash`, `multisig`, `anchor`, `nonstandard`, `witness_unknown`. |
| `inputs` | Inputs of that type in blocks 0 to 982,533. |
| `inputs_window` | Inputs of that type in blocks 929,974 to 982,533. |
| `not_one_address` | Inputs of that type for which the dataset does not give exactly one address. The other two files count only inputs with exactly one address. It is 0 for the four single-key types and for the two script types. |

The four single-key types are `pubkey`, `pubkeyhash`, `witness_v0_keyhash` and `witness_v1_taproot`. Their `inputs`
sum to the signatures of the `life` block of `single_key.csv.gz`, and their `inputs_window` to the signatures of its
`win` block. `compute.py` stops if either sum differs.

## `results.json`

What `compute.py` prints from the three files. Top-level keys:

| Key | Meaning |
|---|---|
| `H`, `W`, `C` | The three block heights, as given on the command line. |
| `life`, `win`, `cohort` | Single-key addresses over all history, in the last-year window, and for the two-year cohort: `keys`, `sigs`, and one entry per tree shape under `shapes`. |
| `life_by_fam`, `win_by_fam` | The same, per type. |
| `life_bands`, `cohort_bands` | Keys and signatures by band of lifetime signatures (sections 1 and 4 of the README). |
| `script_life`, `script_win` | The same as `life` and `win` for `scripthash` and `witness_v0_scripthash`. |
| `merged_pk_pkh_keys` | Keys spent both as P2PK and as P2PKH. |
| `coverage` | Input counts by type and the share the single-key types cover. |
| `shapes` | For each tree shape: its name, its stateful capacity, and the signature bytes at its first and last stateful counter. |

One entry under `shapes` of `life`, `win` or `cohort` holds:

| Key | Meaning |
|---|---|
| `keys_over`, `keys_over_pct` | Keys with more signatures than the shape's stateful capacity, and their share of keys. `null` in window entries. |
| `stateful`, `stateless` | Signatures that fall on a stateful leaf, and those that do not. |
| `stateless_pct` | `stateless` as a percentage of all signatures. |
| `bytes`, `mean_bytes` | Total and mean signature bytes: each stateful signature at the size of its leaf, each stateless one at 5,777. |
| `vb_per_sig` | `mean_bytes` divided by 4. |
| `x_schnorr` | `mean_bytes` divided by 64. |

The tree shapes are `ux31` (UXMSS depth 31, 32 stateful signatures), `ux255` (UXMSS depth 255, 256), `bx8` (BXMSS depth
8, 256) and `bx20` (BXMSS depth 20, 1,048,576).

## `data/SHA256SUMS`

The SHA-256 of each of the three data files, in the format `sha256sum -c` and `shasum -a 256 -c` read. Run it from
inside `data/`.
