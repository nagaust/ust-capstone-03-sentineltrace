"""Grounded SAR narrative drafting with mandatory Compliance Officer approval.

Flow:
  1. Documents for one account (masked transactions + findings) go to the guardrail pipeline.
  2. The LLM drafts a 5Ws narrative through LLMRouter (Claude, Ollama fallback).
  3. The draft is rejected unless every cited txn_id exists in the findings.
  4. The draft stays pending until a listed Compliance Officer approves it.
     The drafting analyst cannot approve their own draft, and export requires approval.
"""

from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field

from app.aml_engine import AMLReport, Finding
from app.guardrails.middleware import (
    AI_LABEL,
    Document,
    GatewayState,
    GuardContext,
    GuardrailPipeline,
    OBOToken,
)
from app.llm_router import LLMRouter

TENANT = "ust-aml"
TXN_ID_RE = re.compile(r"\bT\d{3,}\b")
NARRATIVE_MAX_TOKENS = 900

PROMPT_TEMPLATE = (
    "Draft a SAR narrative in five labelled parts (Who, What, When, Where, Why) for account {account}. "
    "Use only the transactions and findings in the documents. Cite every fact with its txn_id, "
    "for example T001. Do not include card numbers or personal identifiers."
)


class SARError(Exception):
    pass


@dataclass
class SARDraft:
    draft_id: str
    account_id: str
    narrative: str
    cited_txn_ids: list[str]
    provider: str
    drafted_by: str
    labels: list[str] = field(default_factory=list)
    status: str = "pending_officer_approval"  # -> approved | rejected
    approved_by: str | None = None


def _txn_document_text(txns: list[dict]) -> str:
    return "\n".join(
        f"{t['txn_id']} | {t['date']} | {t['txn_type']} | {t['amount_usd']} | {t['channel']} | "
        f"{t['counterparty']} | {t['memo']}"
        for t in txns
    )


def _finding_document_text(findings: list[Finding]) -> str:
    return "\n".join(
        f"typology: {f.typology} | severity: {f.severity} | txn_ids: {', '.join(f.txn_ids)} | {f.summary}"
        for f in findings
    )


class SARAssistant:
    def __init__(
        self,
        report: AMLReport,
        *,
        officers: frozenset[str] = frozenset(),
        router: LLMRouter | None = None,
        guard_state: GatewayState | None = None,
    ) -> None:
        self.report = report
        self.officers = officers
        self.router = router or LLMRouter()
        self.pipeline = GuardrailPipeline(guard_state or GatewayState())

    def draft(self, account_id: str, analyst_id: str) -> SARDraft:
        findings = [f for f in self.report.findings if f.account_id == account_id]
        if not findings:
            raise SARError(f"no findings for account {account_id}")
        txns = [t for t in self.report.transactions if t["account_id"] == account_id]
        known_ids = {t["txn_id"] for t in txns} | {tid for f in findings for tid in f.txn_ids}

        documents = [
            Document(f"txns-{account_id}", TENANT, _txn_document_text(txns), frozenset({analyst_id})),
            Document(f"findings-{account_id}", TENANT, _finding_document_text(findings), frozenset({analyst_id})),
        ]
        ctx = GuardContext(
            user_id=analyst_id,
            tenant_id=TENANT,
            prompt=PROMPT_TEMPLATE.format(account=account_id),
            role="analyst",
            action="summarize",
            model=self.router.claude_model,
            estimated_tokens=NARRATIVE_MAX_TOKENS + 1000,
            documents=documents,
            obo=OBOToken(analyst_id, "llm-router", frozenset({"summarize"}), time.time() + 300),
        )

        result = self.pipeline.run(ctx, self._llm_call)
        if result.status != "allowed" or result.text is None:
            raise SARError(f"guardrail {result.blocked_by}: {result.reason}")

        cited = sorted(set(TXN_ID_RE.findall(result.text)))
        if not cited:
            raise SARError("narrative cites no transaction IDs")
        unknown = [c for c in cited if c not in known_ids]
        if unknown:
            raise SARError(f"narrative cites {len(unknown)} transaction ID(s) not in the findings")

        return SARDraft(
            draft_id=uuid.uuid4().hex[:12],
            account_id=account_id,
            narrative=result.text,
            cited_txn_ids=cited,
            provider=result.provider or "unknown",
            drafted_by=analyst_id,
            labels=list(result.labels) or [AI_LABEL],
        )

    def _llm_call(self, system: str, user_text: str) -> tuple[str, str]:
        result = self.router.chat(
            [{"role": "user", "content": user_text}], system=system, max_tokens=NARRATIVE_MAX_TOKENS
        )
        return result.text, result.provider

    def approve(self, draft: SARDraft, officer_id: str, *, decision: bool = True) -> SARDraft:
        if draft.status != "pending_officer_approval":
            raise SARError(f"draft is already {draft.status}")
        if officer_id not in self.officers:
            raise SARError("only a listed Compliance Officer can approve a SAR")
        if officer_id == draft.drafted_by:
            raise SARError("the drafting analyst cannot approve their own SAR")
        draft.status = "approved" if decision else "rejected"
        draft.approved_by = officer_id
        return draft

    def export(self, draft: SARDraft) -> str:
        if draft.status != "approved":
            raise SARError("export requires Compliance Officer approval")
        label = " ".join(draft.labels)
        return f"{draft.narrative}\n\n{label}\nApproved by: {draft.approved_by}"
