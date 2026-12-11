import csv

import pytest

from app.aml_engine import (
    NEAR_MATCH_RATIO,
    VELOCITY_MIN_TXNS,
    analyze,
    mask_sensitive,
)

TXN_HEADER = ["txn_id", "date", "account_id", "counterparty", "txn_type", "amount_usd", "channel", "memo"]
SAN_HEADER = ["entity_name", "entity_type", "list_source", "program", "country", "status"]


def write_csv(path, header, rows):
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        writer.writerows(rows)
    return path


@pytest.fixture(scope="module")
def report():
    return analyze()  # the synthetic data shipped in data/


def findings_for(report, account, typology):
    return [f for f in report.findings if f.account_id == account and f.typology == typology]


def test_structuring_detected_on_seeded_account(report):
    (finding,) = findings_for(report, "ACC-9042", "structuring")
    assert finding.txn_ids == ("T001", "T002", "T003", "T004")
    assert "$39,200.00" in finding.summary
    assert finding.severity == "high"


def test_no_structuring_on_clean_accounts(report):
    flagged = {f.account_id for f in report.findings if f.typology == "structuring"}
    assert flagged == {"ACC-9042"}


def test_card_exposure_flagged_and_masked(report):
    (finding,) = findings_for(report, "ACC-1177", "card_data_exposure")
    assert finding.txn_ids == ("T011", "T013")
    masked_memos = [t["memo"] for t in report.transactions if t["txn_id"] in ("T011", "T013")]
    for memo in masked_memos:
        assert "[REDACTED:CARD]" in memo
        assert "4111 1111" not in memo and "5555 5555" not in memo


def test_no_raw_card_digits_in_any_output(report):
    blob = " ".join(str(v) for t in report.transactions for v in t.values())
    assert "4111 1111 1111 1111" not in blob
    assert "5555 5555 5555 4444" not in blob


def test_mask_sensitive_covers_cards_ids_and_keys():
    text = mask_sensitive("card 4111 1111 1111 1111 ssn 123-45-6789 key sk-abcdefghijklmnop1234")
    assert "4111" not in text and "123-45-6789" not in text and "sk-abcdefghijklmnop1234" not in text


def test_velocity_flags_burst_of_transactions(tmp_path):
    rows = [
        [f"V{i:03d}", "2026-10-01", "ACC-BURST", "Shop", "CARD_PURCHASE", "50.00", "POS", ""]
        for i in range(VELOCITY_MIN_TXNS)
    ]
    txns = write_csv(tmp_path / "txns.csv", TXN_HEADER, rows)
    sanctions = write_csv(tmp_path / "san.csv", SAN_HEADER, [])
    flagged = findings_for(analyze(txns, sanctions), "ACC-BURST", "velocity")
    assert flagged and len(flagged[0].txn_ids) >= VELOCITY_MIN_TXNS


def test_sanctions_exact_and_near_match(tmp_path):
    rows = [
        ["S001", "2026-10-01", "ACC-A", "Volkov Meridian Holdings", "WIRE_OUT", "100.00", "ONLINE", ""],
        ["S002", "2026-10-02", "ACC-B", "volkov meridian holding", "WIRE_OUT", "100.00", "ONLINE", ""],
        ["S003", "2026-10-03", "ACC-C", "Green Grocers Ltd", "WIRE_OUT", "100.00", "ONLINE", ""],
    ]
    txns = write_csv(tmp_path / "txns.csv", TXN_HEADER, rows)
    sanctions = write_csv(
        tmp_path / "san.csv",
        SAN_HEADER,
        [["Volkov Meridian Holdings", "ENTITY", "SYNTHETIC-TEST", "P", "XX", "SANCTIONED"]],
    )
    report = analyze(txns, sanctions)
    assert findings_for(report, "ACC-A", "sanctions_match")[0].severity == "high"
    assert findings_for(report, "ACC-B", "sanctions_near_match")
    assert not [f for f in report.findings if f.account_id == "ACC-C"]
    assert NEAR_MATCH_RATIO <= 1.0


def test_shipped_data_has_no_sanctions_hits(report):
    assert not [f for f in report.findings if f.typology.startswith("sanctions")]
