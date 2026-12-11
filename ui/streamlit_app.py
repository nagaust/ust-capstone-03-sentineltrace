"""AML/KYC Investigation Assistant (Streamlit).

Run from the repo root:  streamlit run ui/streamlit_app.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from app.aml_engine import analyze  # noqa: E402
from app.guardrails.middleware import GatewayState  # noqa: E402
from app.llm_router import LLMRouter  # noqa: E402
from app.sar_assistant import SARAssistant, SARError  # noqa: E402

st.set_page_config(page_title="AML/KYC Investigation Assistant", layout="wide")
st.title("AML/KYC Investigation Assistant")
st.caption("Synthetic data only. Drafts require Compliance Officer approval before export.")


@st.cache_data(show_spinner="Running DuckDB analysis...")
def load_report():
    return analyze()


@st.cache_resource
def load_services():
    officers = frozenset(
        o.strip() for o in os.getenv("COMPLIANCE_OFFICERS", "").split(",") if o.strip()
    )
    return {"state": GatewayState(), "router": LLMRouter(), "officers": officers}


report = load_report()
services = load_services()
assistant = SARAssistant(
    report,
    officers=services["officers"],
    router=services["router"],
    guard_state=services["state"],
)

if "drafts" not in st.session_state:
    st.session_state.drafts = {}

with st.sidebar:
    st.header("Identity")
    analyst_id = st.text_input("Analyst ID", value="analyst-1")
    officer_id = st.text_input("Compliance Officer ID", value="")
    if not services["officers"]:
        st.warning("No Compliance Officers configured (COMPLIANCE_OFFICERS). Approval is disabled.")

tab_findings, tab_sar = st.tabs(["Findings", "SAR drafts"])

with tab_findings:
    st.subheader("Detected typologies")
    if report.findings:
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "account": f.account_id,
                        "typology": f.typology,
                        "severity": f.severity,
                        "txn_ids": ", ".join(f.txn_ids),
                        "summary": f.summary,
                    }
                    for f in report.findings
                ]
            ),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No typologies detected.")

    st.subheader("Transactions (masked)")
    st.dataframe(pd.DataFrame(report.transactions), use_container_width=True, hide_index=True)

with tab_sar:
    accounts = sorted({f.account_id for f in report.findings})
    if not accounts:
        st.info("No flagged accounts, so there is nothing to draft.")
    else:
        account = st.selectbox("Flagged account", accounts)
        if st.button("Draft SAR narrative", type="primary"):
            try:
                draft = assistant.draft(account, analyst_id)
                st.session_state.drafts[draft.draft_id] = draft
                st.success(f"Draft {draft.draft_id} created via {draft.provider}. Awaiting approval.")
            except SARError as exc:
                st.error(f"Draft rejected: {exc}")
            except Exception as exc:  # provider failure with no fallback
                st.error(f"Draft failed: {type(exc).__name__}")

        for draft_id, draft in list(st.session_state.drafts.items())[::-1]:
            with st.container(border=True):
                st.markdown(f"**Draft {draft_id}** · account {draft.account_id} · status: `{draft.status}`")
                st.markdown(draft.narrative)
                st.caption(f"Cited: {', '.join(draft.cited_txn_ids)} · " + " ".join(draft.labels))
                if draft.status == "pending_officer_approval":
                    col_a, col_b = st.columns(2)
                    if col_a.button("Approve", key=f"approve-{draft_id}"):
                        try:
                            assistant.approve(draft, officer_id)
                            st.rerun()
                        except SARError as exc:
                            st.error(str(exc))
                    if col_b.button("Reject", key=f"reject-{draft_id}"):
                        try:
                            assistant.approve(draft, officer_id, decision=False)
                            st.rerun()
                        except SARError as exc:
                            st.error(str(exc))
                elif draft.status == "approved":
                    st.download_button(
                        "Export approved SAR",
                        data=assistant.export(draft),
                        file_name=f"sar_{draft_id}.txt",
                        key=f"export-{draft_id}",
                    )
