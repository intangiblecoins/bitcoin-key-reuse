-- SPDX-License-Identifier: MIT
-- Query 3 of 3: all inputs by type (coverage).
-- Dataset: bigquery-public-data.crypto_bitcoin (public). H = 982533 (last block), W = 929974 (first block of the last-year window), C = 877414 (first block of the two-year cohort).
-- Export the result as CSV with the column names unchanged, then run compute.py.
SELECT i.type AS type, COUNT(*) AS inputs, COUNTIF(t.block_number >= 929974) AS inputs_window,
       COUNTIF(ARRAY_LENGTH(i.addresses) != 1) AS not_one_address
FROM `bigquery-public-data.crypto_bitcoin.transactions` t, UNNEST(t.inputs) i
WHERE NOT t.is_coinbase AND t.block_number <= 982533
GROUP BY type
