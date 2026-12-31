-- SPDX-License-Identifier: MIT
-- Query 2 of 3: spends per P2SH / P2WSH script address (sensitivity).
-- Dataset: bigquery-public-data.crypto_bitcoin (public). H = 982533 (last block), W = 929974 (first block of the last-year window), C = 877414 (first block of the two-year cohort).
-- Export the result as CSV with the column names unchanged, then run compute.py.
WITH ins AS (
  SELECT a AS address, i.type AS type, t.block_number AS h
  FROM `bigquery-public-data.crypto_bitcoin.transactions` t, UNNEST(t.inputs) i, UNNEST(i.addresses) a
  WHERE NOT t.is_coinbase AND t.block_number <= 982533
    AND i.type IN ('scripthash', 'witness_v0_scripthash') AND ARRAY_LENGTH(i.addresses) = 1),
per AS (
  SELECT address, ANY_VALUE(type) AS type, COUNT(*) AS n, COUNTIF(h < 929974) AS nb, COUNTIF(h >= 929974) AS nk
  FROM ins GROUP BY address)
SELECT 'life' AS sec, type AS fam, FALSE AS recent, LEAST(n, 1048577) AS a, 0 AS b,
       COUNT(*) AS keys, SUM(n) AS sigs, 0 AS sf20
FROM per GROUP BY sec, fam, recent, a, b
UNION ALL
SELECT 'win' AS sec, type AS fam, FALSE AS recent, IF(nb < 256, nb, 256) AS a, IF(nb < 256, LEAST(nk, 256 - nb), 0) AS b,
       COUNT(*) AS keys, SUM(nk) AS sigs, SUM(GREATEST(0, LEAST(nb + nk, 1048576) - nb)) AS sf20
FROM per WHERE nk > 0 GROUP BY sec, fam, recent, a, b
