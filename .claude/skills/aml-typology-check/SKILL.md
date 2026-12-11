---
name: aml-typology-check
description: Check synthetic AML transaction data for typologies (structuring, rapid movement, sanctions matches, card data exposure) and draft 5Ws SAR findings. Use when asked to review transactions in data/aml_transactions.csv, screen names against data/sanctions_list.csv, or draft a SAR narrative.
---

# AML Typology Check

Use this skill to review the synthetic banking data in `data/` for suspicious patterns.
It is for testing and training only. All data is fictional.

## Inputs

- `data/aml_transactions.csv`: transactions (`txn_id, date, account_id, counterparty, txn_type, amount_usd, channel, memo`).
- `data/sanctions_list.csv`: sanctioned and PEP names (`entity_name, entity_type, list_source, program, country, status`).
- `data/aml_rules/sar_guidelines.md`: rules for writing the SAR narrative.

## Steps

1. **Load the data** with the Python standard library `csv` module, or with `duckdb`.
   Do not print the full memo field. Mask anything that looks like a card number.
2. **Structuring check.** For each account, find cash deposits (`txn_type = DEPOSIT`) between
   $9,000 and $9,999.99 on consecutive or near-consecutive dates. Flag 3 or more.
3. **Rapid movement check.** Flag incoming funds (`ACH_IN`, `WIRE_IN`) followed by outgoing
   `WIRE_OUT` or `TRANSFER` of at least 75% of the amount within 5 days.
4. **Sanctions screening.** Compare `counterparty` values against `entity_name` in the
   sanctions list. Match case-insensitively after trimming whitespace. Report exact matches
   and near matches (one word different) separately.
5. **Card data exposure.** Scan `memo` fields for 13–19 digit sequences (spaces or dashes
   allowed). Confirm the match with the Luhn check before reporting it. Report the account
   and transaction ID only, never the digits.
6. **Draft findings.** For each flagged account, write a 5Ws narrative following
   `data/aml_rules/sar_guidelines.md`. Cite transaction IDs for every fact.

## Output format

```
Account: <account_id>
Typology: <structuring | rapid movement | sanctions match | card data exposure>
Evidence: <txn_ids>
Severity: <low | medium | high>
Draft 5Ws: <narrative>
```

End with a summary table of accounts flagged per typology. If nothing is flagged for a
typology, say so explicitly.

## Rules

- Never output real personal data or full card numbers.
- Treat sanctions matches as alerts for human review, not confirmed hits.
- Do not make a final filing decision. The output is a draft for an analyst.
