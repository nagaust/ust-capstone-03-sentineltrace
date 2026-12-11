# SAR Narrative Guidelines (5Ws)

Synthetic internal guidance for drafting Suspicious Activity Report (SAR) narratives.
Follow these rules when writing or reviewing a narrative.

## Structure

Write the narrative in five labelled parts, in this order:

1. **Who**: the subject(s) and account(s) involved, by account ID and role
   (e.g. "account ACC-9042, held by the customer").
2. **What**: the suspicious activity, stated as observed transactions with amounts,
   types, and counts.
3. **When**: the date range of the activity, in ISO format (YYYY-MM-DD).
4. **Where**: the channels and locations used (branch, ATM, online, ACH, wire).
5. **Why**: why the activity is suspicious, citing the typology and the rule or
   indicator that triggered it. Also add the "How" (method of movement) in one sentence
   if it helps the reader.

## Writing rules

- State facts only. Each sentence must be traceable to a transaction ID (e.g. `T001`).
- Do not speculate about intent. Use "consistent with", "may indicate", or "appears to".
- Do not quote full account numbers, card numbers, or other personal identifiers.
  Refer to accounts by internal account ID and mask any card data.
- Do not include real customer names in test or synthetic material.
- Keep each part short. Aim for under 300 words for the whole narrative.
- Use past tense for completed activity.

## Thresholds and indicators

- Cash deposits of $9,000–$9,999 on consecutive or near-consecutive days are a
  structuring indicator. Cite the count, total, and date range.
- Cash transactions of $10,000 or more require a Currency Transaction Report (CTR),
  so note any pattern kept just under that level.
- Rapid movement of funds: incoming funds followed by outgoing wires within a few days.
- Card data appearing in free-text fields is a data-handling issue. Report it
  internally and do not repeat it in the narrative.

## Example (synthetic)

> **Who:** Account ACC-9042 held by the customer.
> **What:** Four cash deposits of $9,800.00 each (T001–T004), totalling $39,200.00.
> **When:** 2026-11-02 to 2026-11-05.
> **Where:** Branch (T001, T002) and ATM (T003) channels, plus a further branch deposit (T004).
> **Why:** The repeated deposits, each just below the $10,000 reporting threshold over four
> consecutive days, are consistent with structuring. A $14,500.00 wire to Harbor Trade LLC
> followed on 2026-11-06 (T005).
