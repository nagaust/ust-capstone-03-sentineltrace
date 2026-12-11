from types import SimpleNamespace

import pytest

from app.aml_engine import analyze
from app.guardrails.middleware import GatewayState
from app.sar_assistant import SARAssistant, SARError

OFFICER = "officer-1"
ANALYST = "analyst-1"

NARRATIVE_9042 = (
    "Who: account ACC-9042 held by the customer. "
    "What: four cash deposits of 9800.00 (T001, T002, T003, T004) totalling 39200.00, "
    "consistent with structuring. "
    "When: 2026-11-02 to 2026-11-05. "
    "Where: branch and ATM. "
    "Why: the repeated deposits sit just under the reporting threshold."
)


class FakeRouter:
    claude_model = "claude-sonnet-5-gama"

    def __init__(self, text):
        self.text = text
        self.sent: list[str] = []

    def chat(self, messages, system=None, max_tokens=1024):
        self.sent.append(messages[0]["content"])
        return SimpleNamespace(text=self.text, provider="claude")


@pytest.fixture(scope="module")
def report():
    return analyze()


def make_assistant(report, tmp_path, text=NARRATIVE_9042):
    router = FakeRouter(text)
    assistant = SARAssistant(
        report,
        officers=frozenset({OFFICER}),
        router=router,
        guard_state=GatewayState(audit_path=tmp_path / "audit.jsonl"),
    )
    return assistant, router


def test_draft_cites_only_real_txn_ids(report, tmp_path):
    assistant, _ = make_assistant(report, tmp_path)
    draft = assistant.draft("ACC-9042", ANALYST)
    assert draft.cited_txn_ids == ["T001", "T002", "T003", "T004"]
    assert draft.status == "pending_officer_approval"
    assert any("AI-generated" in label for label in draft.labels)


def test_hallucinated_txn_id_is_rejected(report, tmp_path):
    assistant, _ = make_assistant(report, tmp_path, text=NARRATIVE_9042 + " See also T999.")
    with pytest.raises(SARError, match="not in the findings"):
        assistant.draft("ACC-9042", ANALYST)


def test_narrative_without_citations_is_rejected(report, tmp_path):
    assistant, _ = make_assistant(report, tmp_path, text="Deposits were made in cash over several days.")
    with pytest.raises(SARError, match="no transaction IDs"):
        assistant.draft("ACC-9042", ANALYST)


def test_card_numbers_never_reach_the_llm(report, tmp_path):
    narrative = "Who: account ACC-1177. What: card data in memos of T011 and T013. Why: data handling issue."
    assistant, router = make_assistant(report, tmp_path, text=narrative)
    assistant.draft("ACC-1177", ANALYST)
    sent = " ".join(router.sent)
    assert "4111 1111 1111 1111" not in sent
    assert "5555 5555 5555 4444" not in sent
    assert "[REDACTED:CARD]" in sent


def test_unflagged_account_cannot_be_drafted(report, tmp_path):
    assistant, _ = make_assistant(report, tmp_path)
    with pytest.raises(SARError, match="no findings"):
        assistant.draft("ACC-8821", ANALYST)


def test_export_blocked_until_officer_approves(report, tmp_path):
    assistant, _ = make_assistant(report, tmp_path)
    draft = assistant.draft("ACC-9042", ANALYST)
    with pytest.raises(SARError, match="requires Compliance Officer approval"):
        assistant.export(draft)


def test_drafting_analyst_cannot_approve_own_sar(report, tmp_path):
    assistant = SARAssistant(
        report,
        officers=frozenset({ANALYST}),
        router=FakeRouter(NARRATIVE_9042),
        guard_state=GatewayState(audit_path=tmp_path / "audit.jsonl"),
    )
    draft = assistant.draft("ACC-9042", ANALYST)
    with pytest.raises(SARError, match="cannot approve their own"):
        assistant.approve(draft, ANALYST)


def test_unlisted_user_cannot_approve(report, tmp_path):
    assistant, _ = make_assistant(report, tmp_path)
    draft = assistant.draft("ACC-9042", ANALYST)
    with pytest.raises(SARError, match="listed Compliance Officer"):
        assistant.approve(draft, "random-user")


def test_officer_approval_enables_export(report, tmp_path):
    assistant, _ = make_assistant(report, tmp_path)
    draft = assistant.draft("ACC-9042", ANALYST)
    assistant.approve(draft, OFFICER)
    assert draft.status == "approved" and draft.approved_by == OFFICER
    exported = assistant.export(draft)
    assert "Approved by: officer-1" in exported and "T001" in exported


def test_rejected_draft_cannot_be_exported(report, tmp_path):
    assistant, _ = make_assistant(report, tmp_path)
    draft = assistant.draft("ACC-9042", ANALYST)
    assistant.approve(draft, OFFICER, decision=False)
    assert draft.status == "rejected"
    with pytest.raises(SARError):
        assistant.export(draft)
