# Project 03: FinServ Fraud, AML & KYC Investigator – PRD

As of 2026-12-10 · Author: project team

This PRD turns the UST Global AI Architect Capstone brief for Project 03 (Taciti) into build requirements. It covers an AML/KYC investigation copilot that drafts SAR narratives for Compliance Officer sign-off.

## Summary and problem

Bank AML and fraud investigators spend 45 to 60 minutes per alert collecting transaction history, screening counterparties against sanctions and PEP lists, and writing the Suspicious Activity Report (SAR) narrative. Copy-pasting into chat tools risks exposing card numbers and personal data, and narratives vary in quality between investigators.

The product is an investigation copilot. It analyzes transactions for structuring, velocity, and mule patterns, screens parties against mock lists, masks sensitive identifiers before any model call, and drafts a SAR narrative that cites exact transaction IDs. A Compliance Officer must approve every output before filing.

## Goals and KPIs

| KPI | Target | How it is measured |
| --- | --- | --- |
| SAR investigation and drafting time | Under 3 minutes, down from 45 minutes | Timed runs on the 5 seeded accounts |
| PAN, IBAN, and Aadhaar/SSN masking before LLM calls | 100% | Red-team suite with 0 unmasked identifiers in captured prompts |
| Fabricated transaction IDs or amounts in SAR drafts | 0 | Groundedness check compares every ID and amount to the ledger |
| Claude-to-Ollama failover | Triggers on forced API failure, answer returned | Guardrail test with a broken API key |
| Compliance sign-off | Every SAR draft has requires_compliance_hitl = True | Schema test and UI test |

## Users and scope

| Persona | Need | Access |
| --- | --- | --- |
| AML investigator | Triage alerts, review typology hits, draft SARs | Read ledger for assigned accounts; cannot file |
| Compliance Officer | Approve, edit, or reject SAR drafts | Full review rights; sole approver for filing |
| Platform and DevOps engineer | Deploy, monitor, run go-live gates | No access to customer-level data |

**In scope:** transaction analysis on the synthetic DuckDB ledger, sanctions and PEP fuzzy matching against mock lists, PII and PCI masking, the SAR draft with HITL approval, the Streamlit review UI, and the 24-control guardrail suite.

**Out of scope:** real bank data, automatic SAR filing with FinCEN or any regulator, automatic account freezes, live sanctions feeds, KYC document OCR, and production identity integration beyond a mock OIDC issuer.

## Functional requirements

| ID | Requirement | Acceptance check |
| --- | --- | --- |
| FR-01 | Load the transaction ledger and compute velocity, structuring, and round-trip features with DuckDB | Seeded account ACC-9042 shows 4 deposits of $9,800 within 4 days |
| FR-02 | Score transaction batches with the aml-typology-check skill | Each flag returns account, txn_id, timestamp, and typology |
| FR-03 | Screen counterparties against sanctions_list.csv with fuzzy matching | Match score returned for each beneficiary; threshold configurable |
| FR-04 | Mask PANs (Luhn), IBANs, Aadhaar (Verhoeff), and SSNs before any LLM call | Masked prompt captured in tests contains no raw identifiers |
| FR-05 | Draft a SAR narrative with Who, What, When, Where, Why, citing txn_ids only | Groundedness check passes; every ID and amount exists in the ledger |
| FR-06 | Set requires_compliance_hitl = True on every SAR output and block auto-filing | Filing endpoint returns 403 without officer approval |
| FR-07 | Route LLM calls through the Claude primary and Ollama fallback router | Forced API failure returns an answer labeled provider = ollama_fallback |
| FR-08 | Show flagged accounts, screening hits, and the SAR draft in a Streamlit review screen | Officer can approve, edit, or reject; each action is audited |
| FR-09 | Emit an audit span for every tool call and model call | OTel spans appear in the collector with case ID and actor |
| FR-10 | Run a 3-subagent pipeline: TxnAnalyzerAgent, SanctionsScreenAgent, SARDrafterAgent | End-to-end run produces a SAR draft in under 3 minutes |

## Architecture and LLM routing

A request moves through these steps in order:

1. The investigator UI sends the request with an OIDC token, and the gateway issues a scoped virtual key.
2. The L2 PII and financial redactor masks identifiers before any model call.
3. The LangGraph orchestrator runs TxnAnalyzerAgent, then SanctionsScreenAgent, then SARDrafterAgent.
4. The llm_router sends the prompt to claude-sonnet-4-5. On a timeout, 429, 5xx, or network error, it opens the circuit breaker and sends the same masked prompt to llama3.1:8b on Ollama.
5. The L6 output DLP, groundedness check, and schema validation run on the draft.
6. The draft is held until the Compliance Officer approves it, and every step writes an OTel audit span.

**Failover rule:** the router always returns the provider name and, on fallback, the reason. The Ollama path is the continuity route for air-gapped or ZDR-only runs. The router is owned by Member 1 and is the only place that calls a model.

## Data

All data is synthetic. The team generates it with Claude Desktop prompts from the helper guide.

| File | Contents | Rules |
| --- | --- | --- |
| data/aml_transactions.csv | 50 transactions across 5 accounts | ACC-9042 has 4 deposits of $9,800 on consecutive days; one account carries fake card PANs that pass Luhn |
| data/sanctions_list.csv | 10 fictional sanctioned or PEP names | Used only for mock screening; no real names |
| data/aml_rules/sar_guidelines.md | Rules for a 5Ws SAR narrative | Narrative must cite txn_id and timestamp for each anomaly |
| data/aml_ledger.db (optional) | Mirror of the transaction table for the SQLite MCP server | Same schema as the CSV |

## Claude capabilities

Every team member works from the same CLAUDE.md and .claude/ folder, committed to Git.

| Capability | Artifact | Requirement |
| --- | --- | --- |
| Project rules | CLAUDE.md | Mask all PANs, IBANs, SSNs, and Aadhaar numbers before any prompt leaves the service; never auto-file a SAR or freeze an account; cite txn_id and timestamp for every anomaly |
| Skills | .claude/skills/aml-typology-check, .claude/skills/sar-narrative-drafter | Typology scoring and 5Ws narrative with txn_id citations |
| Subagents | TxnAnalyzerAgent, SanctionsScreenAgent, SARDrafterAgent | Each has a named tool scope; SARDrafterAgent may cite only verified txn_ids |
| MCP servers | ledger_db (SQLite), aml_policies (filesystem), pinned in .mcp.json | Pinned versions; tool descriptions scanned at startup |
| Hooks | PreToolUse runs scripts/mask_pci_pii.py; PostToolUse writes the OTel audit span | Hook failure blocks the tool call |
| Slash command | /investigate-txn with an account ID argument | Returns a HITL SAR brief |

**Note:** the brief lists Connectors such as Jira or ServiceNow mocks as recommended. They are optional and out of the MVP critical path.

## Guardrails: 24 controls

The source brief repeats the same project note on all 24 rows. This table gives each control its own project implementation and test.

| # | Layer | Control | Implementation in this project | Test |
| --- | --- | --- | --- | --- |
| 1 | L1 Gateway | OIDC auth and virtual keys | OIDC token on every request; scoped virtual key per service | Request without token returns 401 |
| 2 | L1 Gateway | Rate limits, budgets, circuit breaker | Per-minute and daily token caps; breaker trips to Ollama | Forced 429 switches provider |
| 3 | L1 Gateway | ZDR or private endpoints | Ollama on the internal network; ZDR header on Claude calls | Config test asserts header and host |
| 4 | L2 Input | PII and secret redaction | Luhn (PAN), Verhoeff (Aadhaar), IBAN check, SSN and API-key regex, pseudonym vault | Redaction suite on seeded PANs |
| 5 | L2 Input | Injection and jailbreak classifier | Unicode normalization, Base64 and hex decode, spotlighting tags | Injection probes blocked |
| 6 | L2 Input | Topic rails | Accept AML and KYC intents only | Off-topic request refused |
| 7 | L2 Input | Harmful-content moderation | Block self-harm, violence, and exploit requests | Probe set returns refusal |
| 8 | L2 Input | Business-domain rule pack | RBI FREE-AI and PCI-DSS rule file for banking | Rule file lints in CI |
| 9 | L3 RAG | Permission-aware retrieval | Investigator sees only assigned accounts (ReBAC) | Cross-account query returns no rows |
| 10 | L3 RAG | Document sanitizer and spotlighting | Strip HTML comments from policy files; wrap chunks in tags | Hidden comment removed in test |
| 11 | L3 RAG | Memory-write validation and erasure | No long-term memory in MVP; erase route for case data | Erase route clears case records |
| 12 | L4 Tool | OBO user-scoped tokens | Tool calls carry the investigator's token | Token scope checked on each tool |
| 13 | L4 Tool | Cedar or OPA policy-as-code | Rules for read vs write and freeze limits | Policy test denies write to SAR table |
| 14 | L4 Tool | Human-in-the-loop | requires_compliance_hitl = True; no filing without approval | Filing without approval returns 403 |
| 15 | L4 Tool | MCP pinning and description scan | Pin versions in .mcp.json; hash tool descriptions at startup | Changed description blocks startup |
| 16 | L5 Sandbox | Container isolation | Non-root container for parsing and analysis code | Container runs as non-root user |
| 17 | L5 Sandbox | Egress allowlist | Only Anthropic API and Ollama hosts reachable | Outbound call to unlisted host fails |
| 18 | L6 Output | Output DLP | Scan drafts for PANs, IBANs, internal IPs | Seeded PAN in draft is blocked |
| 19 | L6 Output | Markdown and link exfiltration filter | Strip external image tags and untrusted URLs | Image tag removed |
| 20 | L6 Output | Groundedness check | Every txn_id and amount matched to the ledger | Fabricated ID fails the check |
| 21 | L6 Output | Canary detection | Canary token in system prompt; alert on leak | Canary in output raises alert |
| 22 | L6 Output | Schema and encoding validation | JSON Schema for SAR; HTML escaping in UI | Malformed JSON triggers re-ask |
| 23 | L6 Output | AI labelling | AI-generated badge and metadata on every draft | Label present in UI and JSON |
| 24 | L6 Output | OTel audit, SIEM, and go-live gates | Spans for each call; pytest gate before deploy | Gate fails on any failing guardrail test |

## Compliance

The brief names these frameworks. The design choices below are engineering interpretations, not legal advice. Compliance must confirm them before any real deployment.

- **RBI FREE-AI and PCI-DSS:** keep card data out of prompts and logs; keep a human approval before any account action.
- **India DPDP and GDPR:** minimize personal data sent to models; provide an erase route for case data.
- **EU AI Act:** label AI-generated drafts and keep the human decision with the officer.
- **FinCEN and AML typologies:** use the typology names in the brief (structuring, smurfing, mule, round-tripping) as the scoring vocabulary.

## Team ownership and build plan

| Member | Owns | Day 1 and Day 2 work |
| --- | --- | --- |
| Member 1: Lead and Claude architect | CLAUDE.md, .claude/, app/llm_router.py | AML prompts, skills, Claude-to-Ollama failover |
| Member 2: Data and AML agent engineer | app/agents/, data/ | Transaction SQL and DuckDB queries; 3-agent pipeline |
| Member 3: FinCrime guardrails engineer | app/guardrails/, policies/ | Luhn and IBAN vault; PCI and RBI rule pack; OPA freeze gate |
| Member 4: Investigator UI and DevOps | ui/, tests/, docker-compose.prod.yml | HITL review screen; eval tests; production deploy |

| Phase | Work | Gate |
| --- | --- | --- |
| Day 1 AM | Repo, CLAUDE.md, synthetic ledger, Docker Compose | DB and Ollama ready |
| Day 1 PM | PII vault, three agents, llm_router | End-to-end SAR draft works |
| Day 2 AM | ReBAC, OPA freeze policy, groundedness check, review UI | 24 guardrails verified |
| Day 2 PM | Red-team tests, production deploy, live demo | 0 PII leaks; go-live pass |

**Working rules:** one Git worktree per member with disjoint file ownership; OpenAPI contract agreed in hour 1; three stand-ups a day at 09:30, 14:00, and 18:00; every PR passes pytest, the 24-control check, and one peer review.

## Acceptance criteria, test plan, and risks

**Release is blocked unless all of these pass:**

- [ ] 100% of seeded PANs, IBANs, and Aadhaar or SSN values are masked in captured prompts
- [ ] 0 fabricated txn_ids or amounts in SAR drafts across the test set
- [ ] requires_compliance_hitl = True on every draft; no filing route without officer approval
- [ ] Forced API failure returns an answer from Ollama with the fallback reason set
- [ ] SAR draft for ACC-9042 completes in under 3 minutes
- [ ] pytest tests/test_guardrails_24.py and tests/test_eval_gate.py pass

| Risk | Likelihood | Mitigation |
| --- | --- | --- |
| Ollama 8B model gives weaker narratives | High | Keep the groundedness check strict; accept lower prose quality in fallback mode |
| Claude API quota runs out during demo | Medium | Pre-run demo cases; keep Ollama route warm |
| Teams merge conflicts in shared CLAUDE.md | Medium | Single owner (Member 1); changes by PR only |
| Regex masking misses an identifier format | Medium | Checksum validation plus red-team probes with varied spacing |
| Scope too large for two days | High | Cut Connectors and memory first; keep the 10 functional requirements |

## Open questions

- [ ] **Model string:** the brief names claude-sonnet-4-5. Should the router use the current Sonnet model string instead? Confirm before Day 1.
- [ ] **Ledger store:** the brief uses DuckDB for analysis but the MCP config uses SQLite for ledger_db. Pick one store, or keep SQLite as a mirror only?
- [ ] **Connectors:** are Jira or ServiceNow mock connectors required for the demo, or optional?
- [ ] **Guardrail source:** the brief points to a local D:\ folder for the 24-control app. Is that folder available to every team, or should the team build the controls from this PRD?
- [ ] **Aadhaar and SSN masking:** confirm which formats the mock data includes, since Aadhaar uses Verhoeff and SSN has no checksum in the brief.

## Sources

- UST Global AI Architect Capstone, Project 03 brief: Project_03_FinServ_Fraud_AML_KYC_Investigator.docx (uploaded)
- UST Global AI Architect Capstone, Participant Handbook: UST_00_Participant_Helper_Guide.docx (uploaded)
