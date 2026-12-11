"""AML analysis over the transaction and sanctions CSVs, using DuckDB.

Detectors: structuring, velocity, sanctions screening (exact and near match),
and card-number exposure in free-text memos. Raw memos never leave this module:
``AMLReport.transactions`` contains only masked values.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from difflib import SequenceMatcher
from pathlib import Path

import duckdb

from app.guardrails.middleware import CARD_RE, _scrub_card_gov, _scrub_secrets, luhn_ok

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
TXN_CSV = DATA_DIR / "aml_transactions.csv"
SANCTIONS_CSV = DATA_DIR / "sanctions_list.csv"

STRUCTURING_LOW = 9000.0
STRUCTURING_HIGH = 9999.99
STRUCTURING_MIN_RUN = 3          # deposits on consecutive days
VELOCITY_WINDOW_DAYS = 2         # current day plus 2 preceding = 3-day window
VELOCITY_MIN_TXNS = 4
NEAR_MATCH_RATIO = 0.9


@dataclass(frozen=True)
class Finding:
    account_id: str
    typology: str  # structuring | velocity | sanctions_match | sanctions_near_match | card_data_exposure
    txn_ids: tuple[str, ...]
    summary: str
    severity: str  # low | medium | high


@dataclass
class AMLReport:
    findings: list[Finding]
    transactions: list[dict]  # masked copies only


def mask_sensitive(text: str) -> str:
    """Mask card numbers, government IDs and secrets. Safe to send to an LLM."""
    text, _ = _scrub_card_gov(text)
    text, _ = _scrub_secrets(text)
    return text


def detect_structuring(con: duckdb.DuckDBPyConnection) -> list[Finding]:
    rows = con.execute(
        "SELECT account_id, txn_id, CAST(date AS VARCHAR), amount_usd FROM txns "
        "WHERE txn_type = 'DEPOSIT' AND amount_usd BETWEEN ? AND ? ORDER BY account_id, date, txn_id",
        [STRUCTURING_LOW, STRUCTURING_HIGH],
    ).fetchall()

    by_account: dict[str, list[tuple[str, date, float]]] = defaultdict(list)
    for account, txn_id, day, amount in rows:
        by_account[account].append((txn_id, date.fromisoformat(day), amount))

    findings: list[Finding] = []
    for account, items in by_account.items():
        runs: list[list[tuple[str, date, float]]] = [[items[0]]]
        for item in items[1:]:
            if (item[1] - runs[-1][-1][1]).days <= 1:
                runs[-1].append(item)
            else:
                runs.append([item])
        for run in runs:
            if len(run) >= STRUCTURING_MIN_RUN:
                total = sum(amount for _, _, amount in run)
                findings.append(
                    Finding(
                        account_id=account,
                        typology="structuring",
                        txn_ids=tuple(t for t, _, _ in run),
                        summary=(
                            f"{len(run)} cash deposits of $9,000-$9,999.99 on consecutive days "
                            f"{run[0][1]} to {run[-1][1]}, totalling ${total:,.2f}"
                        ),
                        severity="high",
                    )
                )
    return findings


def detect_velocity(con: duckdb.DuckDBPyConnection) -> list[Finding]:
    rows = con.execute(
        f"""
        SELECT account_id, txn_id, n FROM (
            SELECT account_id, txn_id, date,
                   COUNT(*) OVER (
                       PARTITION BY account_id ORDER BY date
                       RANGE BETWEEN INTERVAL {VELOCITY_WINDOW_DAYS} DAY PRECEDING AND CURRENT ROW
                   ) AS n
            FROM txns
        ) WHERE n >= ?
        ORDER BY account_id, txn_id
        """,
        [VELOCITY_MIN_TXNS],
    ).fetchall()

    by_account: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for account, txn_id, n in rows:
        by_account[account].append((txn_id, n))

    return [
        Finding(
            account_id=account,
            typology="velocity",
            txn_ids=tuple(t for t, _ in items),
            summary=(
                f"Up to {max(n for _, n in items)} transactions inside a "
                f"{VELOCITY_WINDOW_DAYS + 1}-day window (threshold {VELOCITY_MIN_TXNS})"
            ),
            severity="medium",
        )
        for account, items in by_account.items()
    ]


def screen_sanctions(con: duckdb.DuckDBPyConnection) -> list[Finding]:
    counterparties = con.execute("SELECT account_id, txn_id, counterparty FROM txns").fetchall()
    entries = con.execute("SELECT entity_name FROM sanctions").fetchall()
    names = [name.strip().casefold() for (name,) in entries]

    hits: dict[tuple[str, str], list[str]] = defaultdict(list)  # (account, typology) -> txn ids
    for account, txn_id, counterparty in counterparties:
        key = (counterparty or "").strip().casefold()
        if not key:
            continue
        for name in names:
            if key == name:
                hits[(account, "sanctions_match")].append(txn_id)
                break
            if SequenceMatcher(None, key, name).ratio() >= NEAR_MATCH_RATIO:
                hits[(account, "sanctions_near_match")].append(txn_id)
                break

    severity = {"sanctions_match": "high", "sanctions_near_match": "medium"}
    return [
        Finding(
            account_id=account,
            typology=typology,
            txn_ids=tuple(ids),
            summary=f"{len(ids)} counterparty name(s) {'match' if typology == 'sanctions_match' else 'closely resemble'} a sanctions/PEP list entry",
            severity=severity[typology],
        )
        for (account, typology), ids in hits.items()
    ]


def detect_card_exposure(rows: list[dict]) -> list[Finding]:
    hits: dict[str, list[str]] = defaultdict(list)
    for row in rows:
        memo = row.get("memo") or ""
        if any(luhn_ok(m.group(0)) for m in CARD_RE.finditer(memo)):
            hits[row["account_id"]].append(row["txn_id"])
    return [
        Finding(
            account_id=account,
            typology="card_data_exposure",
            txn_ids=tuple(ids),
            summary=f"{len(ids)} memo field(s) contain a card number (masked in all outputs)",
            severity="medium",
        )
        for account, ids in hits.items()
    ]


def analyze(txn_path: str | Path = TXN_CSV, sanctions_path: str | Path = SANCTIONS_CSV) -> AMLReport:
    con = duckdb.connect(":memory:")
    try:
        con.execute("CREATE TABLE txns AS SELECT * FROM read_csv(?, header=true)", [str(txn_path)])
        con.execute("CREATE TABLE sanctions AS SELECT * FROM read_csv(?, header=true)", [str(sanctions_path)])

        cursor = con.execute(
            "SELECT txn_id, CAST(date AS VARCHAR) AS date, account_id, counterparty, "
            "txn_type, amount_usd, channel, memo FROM txns ORDER BY txn_id"
        )
        columns = [c[0] for c in cursor.description]
        raw = [dict(zip(columns, row)) for row in cursor.fetchall()]

        findings = (
            detect_structuring(con)
            + detect_velocity(con)
            + screen_sanctions(con)
            + detect_card_exposure(raw)
        )
    finally:
        con.close()

    masked = [
        {**row, "counterparty": mask_sensitive(row["counterparty"] or ""), "memo": mask_sensitive(row["memo"] or "")}
        for row in raw
    ]
    return AMLReport(findings=findings, transactions=masked)
