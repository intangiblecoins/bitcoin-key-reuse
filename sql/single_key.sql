-- SPDX-License-Identifier: MIT
-- Query 1 of 3: lifetime and last-year signature counts per single-key address.
-- Dataset: bigquery-public-data.crypto_bitcoin (public). H = 982533 (last block), W = 929974 (first block of the last-year window), C = 877414 (first block of the two-year cohort).
-- Export the result as CSV with the column names unchanged, then run compute.py.
WITH ins AS (
  SELECT a AS address, i.type = 'pubkey' AS pk,
         CASE WHEN i.type IN ('pubkey', 'pubkeyhash') THEN 'p2pkh'
              WHEN i.type = 'witness_v0_keyhash' THEN 'p2wpkh' ELSE 'p2tr' END AS fam,
         t.block_number AS h
  FROM `bigquery-public-data.crypto_bitcoin.transactions` t, UNNEST(t.inputs) i, UNNEST(i.addresses) a
  WHERE NOT t.is_coinbase AND t.block_number <= 982533 AND i.type IN ('pubkey','pubkeyhash','witness_v0_keyhash','witness_v1_taproot') AND ARRAY_LENGTH(i.addresses) = 1),
per AS (
  SELECT address, ANY_VALUE(fam) AS fam, COUNT(DISTINCT fam) AS n_fam, COUNT(*) AS n, COUNTIF(pk) AS n_pk,
         MIN(h) AS first_spend, COUNTIF(h < 929974) AS nb, COUNTIF(h >= 929974) AS nk
  FROM ins GROUP BY address)
SELECT 'life' AS sec, fam, first_spend >= 877414 AS recent, LEAST(n, 1048577) AS a, 0 AS b,
       COUNT(*) AS keys, SUM(n) AS sigs, 0 AS sf20,
       COUNTIF(n_pk > 0 AND n_pk < n) AS pk_and_pkh, COUNTIF(n_fam > 1) AS multi_fam
FROM per GROUP BY sec, fam, recent, a, b
UNION ALL
SELECT 'win' AS sec, fam, FALSE AS recent, IF(nb < 256, nb, 256) AS a, IF(nb < 256, LEAST(nk, 256 - nb), 0) AS b,
       COUNT(*) AS keys, SUM(nk) AS sigs, SUM(GREATEST(0, LEAST(nb + nk, 1048576) - nb)) AS sf20,
       0 AS pk_and_pkh, 0 AS multi_fam
FROM per WHERE nk > 0 GROUP BY sec, fam, recent, a, b
