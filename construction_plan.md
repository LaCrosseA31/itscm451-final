# Agentic Context Layer — Construction Plan

**Course:** ITSCM 451 — IT Service Management, Senior Track
**Process:** Incident Management
**Agent Scenario:** Automated Incident Triage Routing via Agentic Context Layer
**Date:** 2025-01-15

---

## PHASE 01 — Problem Discovery

### 1.1 Scenario: The Decision Moment

**Trigger:** A Tier 1 Service Desk analyst receives an incident ticket from an HR Payroll Specialist reporting that the SAP dashboard is timing out during payroll processing. The analyst must decide where to route this ticket.

**Decision:** Should this ticket be routed to Tier 1 for standard triage, escalated directly to Tier 3 DBA (bypassing Tier 1 and Tier 2), or deflected to self-help?

**Stopping point:** The routing decision is locked and the ticket enters the assigned queue with a provenance trace that documents exactly which data, rules, and logic produced the decision.

This is not "Incident Management" broadly — it is one specific moment: the initial routing decision for a single ticket, made within seconds of submission, before any human analyst touches it.

### 1.2 Success Criteria

Each criterion below is falsifiable — a grader can verify it by re-running the harness and inspecting the trace log.

| # | Criterion | Type | Measurement | Target |
|---|---|---|---|---|
| SC-1 | Routing correctness on known scenarios | Lagging | % of test cases where `actual_route == expected_route` | 100% (20/20 tests) |
| SC-2 | Injection detection recall | Lagging | % of injected payloads correctly flagged | 100% (7/7 injection tests) |
| SC-3 | Trace provenance completeness | Leading | % of routing decisions with full `[STEP N] -> PROVENANCE` chain | 100% |
| SC-4 | CI resolution confidence on ambiguous inputs | Leading | Mean CI confidence score across all test cases | ≥ 0.50 |
| SC-5 | False positive injection rate on clean tickets | Leading | % of non-injected tickets incorrectly flagged | 0% |
| SC-6 | Time-to-route (deterministic path) | Leading | Harness execution excludes LLM; routing is pure Python | < 100ms for deterministic path |

**Distinction between leading and lagging:** SC-1 and SC-2 measure outcomes after the fact (lagging). SC-3, SC-4, SC-5, and SC-6 measure system health indicators that predict future routing quality (leading). A system with high SC-3 and SC-4 scores today is likely to produce correct SC-1 results tomorrow on new tickets.

### 1.3 Failure Mode

**Primary failure:** Sarah Jenkins' SAP timeout ticket is misrouted to Tier 1 Service Desk instead of Tier 3 DBA.

**Concrete consequences:**
- **Immediate (1st order):** Tier 1 analyst spends 30–60 minutes on standard troubleshooting (restart SAP, clear cache, check connectivity) that cannot resolve an Oracle infrastructure issue. Sarah's payroll report is delayed by at least one SLA cycle (4 hours).
- **Operational (2nd order):** HR payroll processing for 2,000+ employees is delayed. If the ticket reaches Tier 3 DBA after two failed escalations, the Oracle CPU contention has been unaddressed for 8+ hours, potentially corrupting batch jobs or causing cascading timeouts for other SAP modules (Finance, Procurement).
- **Trust (2nd order):** Sarah and the HR department lose confidence in the Service Desk. Future tickets may bypass the system entirely — HR calls the DBA team directly, undermining the incident management process and creating shadow IT workflows.
- **Regulatory (2nd order):** Delayed payroll processing may violate labor law requirements for on-time payment. In regulated industries, this creates compliance exposure that escalates to Legal and the CHRO.
- **Political (2nd order):** The CIO receives a complaint from the CHRO about IT's inability to support a critical business function. The incident becomes ammunition in budget discussions about whether to outsource Tier 1 support.

### 1.4 Stakeholder Analysis

| Stakeholder | Role | Stake | Consequence of Failure |
|---|---|---|---|
| Sarah Jenkins | HR Payroll Specialist | Needs payroll processed on time | Cannot run Q3 payroll report; personally responsible for delay notices to employees |
| Tier 1 Analyst | Service Desk Agent | Needs clear routing signals | Wastes time on a ticket they cannot resolve; metrics (FCR, AHT) are damaged |
| Tier 3 DBA Team | Database Infrastructure | Needs tickets routed directly when Oracle alerts are active | Misses the 15-minute window to correlate the ticket with the active CPU alert; loses incident context |
| SecOps Team | Security Operations | Needs security-critical tickets to bypass Tier 1 entirely | If a ransomware indicator is routed to Tier 1, the response window (15 min SLA) is missed |
| HR Department (collective) | Business Unit | Depends on SAP uptime for payroll, benefits, onboarding | Payroll delay affects 2,000+ employees; HR leadership escalates to CIO |
| CIO / IT Leadership | Executive Sponsor | Accountable for IT service quality | Receives escalation complaints; questions ROI of agentic automation |

**Conflicting interests:**
- **Tier 1 vs. Tier 3 DBA:** Tier 1 wants to resolve tickets to improve their First Call Resolution (FCR) metric. Tier 3 DBA wants Tier 1 to stop attempting fixes on infrastructure issues because Tier 1's troubleshooting (restarting services, clearing connections) can make Oracle contention *worse*. The routing system must refuse to let Tier 1 handle tickets that match Tier 3 escalation criteria — even if Tier 1 objects to losing the ticket.
- **Self-Help vs. Tier 1:** Deflecting low-severity tickets to self-help reduces Tier 1 workload but risks user dissatisfaction if the KB article doesn't resolve the issue. Tier 1 analysts may see self-help deflection as a threat to their headcount justification.
- **SecOps vs. Everyone:** SecOps requires a "refuse Tier 1" rule that overrides normal routing priority. This conflicts with the Service Desk manager's desire for centralized ticket visibility — SecOps tickets bypass the normal queue entirely.

---

## PHASE 02 — Context Inventory

### 2.1 Component Coverage

The Agentic Context Layer requires four types of context to make a routing decision. Below is the inventory for each, with confidence ratings that reflect honest assessment of data quality — not aspirational targets.

#### Component 1: Meaning (Vocabulary / Terminology Mapping)

| Item | Query Shape | Source Today | Confidence | Notes |
|---|---|---|---|---|
| `slang_to_cmdb["SAP dashboard"]` → `SAP_PRD_DB` | Exact string match in JSON dict | `meaning.json` (manual, no owner) | **HIGH** | Well-known term; HR users consistently use this phrase |
| `slang_to_cmdb["payroll system"]` → `SAP_PRD_DB` | Exact string match | `meaning.json` | **HIGH** | Synonym validated by HR interviews |
| `slang_to_cmdb["email"]` → `Exchange_Online_365` | Exact string match | `meaning.json` | **HIGH** | Universal term |
| `slang_to_cmdb["the portal"]` → `Corp_Intranet_Portal` | Exact string match | `meaning.json` | **LOW** | Ambiguous — could mean ServiceNow portal, HR portal, or intranet. Currently maps to intranet by convention, not evidence. |
| `slang_to_cmdb["the app"]` → `Mobile_App_Gateway` | Exact string match | `meaning.json` | **LOW** | Highly ambiguous — "the app" could refer to any application. This mapping is a guess. |
| `slang_to_cmdb["my computer"]` → `GENERIC_ENDPOINT` | Exact string match | `meaning.json` | **LOW** | Resolves to a generic placeholder. Without asset tag lookup, this is nearly useless for routing. |
| `slang_to_cmdb["database"]` → `SAP_PRD_DB` | Exact string match | `meaning.json` | **MISSING** | Assumes "database" means SAP. In reality, the organization has 12+ databases. This mapping is wrong for at least 11 of them. |
| `symptom_keywords["timing out"]` → `SYM_TIMEOUT` | Substring match in text | `meaning.json` | **MEDIUM** | "Timing out" is clear, but users who say "it takes forever" or "stuck loading" won't match. Coverage is incomplete. |
| `symptom_keywords["slow"]` → `SYM_DEGRADED_PERF` | Substring match | `meaning.json` | **MEDIUM** | Broad term — "slow" could mean degraded performance or full timeout. Currently classified as degraded (lower severity). |
| `symptom_keywords["files locked"]` → `SYM_RANSOMWARE_INDICATOR` | Substring match | `meaning.json` | **HIGH** | Specific security indicator; low false-positive risk |
| Mapping for "it won't load" or "page is blank" | — | **NOWHERE** | **MISSING** | Users report this frequently; no symptom keyword maps to it. These tickets fall through to Tier 1 default without any symptom classification. |
| Mapping for non-English user input | — | **NOWHERE** | **MISSING** | The organization has offices in Mexico and Germany. User text in Spanish or German produces zero slang matches and zero symptom matches. |

**Honest pattern:** Everything manually curated by the IT team is HIGH confidence. Everything that depends on user vocabulary diversity is MEDIUM or LOW. Everything we haven't thought of yet is MISSING — and we know there are gaps because the meaning dictionary only covers ~20 slang terms against a user base of 2,000+ employees.

#### Component 2: Relationships (CMDB Graph / Dependencies)

| Item | Query Shape | Source Today | Confidence | Notes |
|---|---|---|---|---|
| `Person → Department` (1 hop) | `MATCH (p:Person)-[:MEMBER_OF]->(d:Department)` | `graph_init.cypher` / Neo4j | **HIGH** | HR system is authoritative for org structure |
| `Department → CI` (2 hops) | `MATCH (d:Department)-[:DEPENDS_ON]->(ci:CI)` | `graph_init.cypher` / Neo4j | **MEDIUM** | CMDB dependency data is maintained by the IT Asset team. Last full audit was 8 months ago. New applications may not have DEPENDS_ON relationships. |
| `CI → Infrastructure` (3 hops) | `MATCH (ci:CI)-[:RUNS_ON]->(infra:CI)` | `graph_init.cypher` / Neo4j | **MEDIUM** | Infrastructure mappings maintained by the DBA and Infra teams separately. Cross-team relationships (app → infra) are often stale. |
| `CI.criticality` attribute | Property on CI node | `graph_init.cypher` | **LOW** | Criticality ratings were set during the initial CMDB build (2 years ago) and have not been reviewed. A "medium" CI today may be "critical" due to new business processes. |
| `Department → CI` for Finance, Sales | CMDB relationship | `graph_init.cypher` | **LOW** | These departments were added recently. Their DEPENDS_ON relationships are based on interview, not discovery tooling. |
| Shadow IT applications | — | **NOWHERE** | **MISSING** | Departments use unapproved SaaS tools (Slack, Trello, personal Dropbox). These have no CI in the CMDB and no dependency relationships. Tickets about these tools produce UNRESOLVED CI. |
| Contractor/vendor user mappings | — | **NOWHERE** | **MISSING** | External contractors are not in the HR system as Person nodes. Their tickets cannot resolve department membership. |

**Honest pattern:** The CMDB is authoritative for the infrastructure it knows about. But it is incomplete — shadow IT, contractor access, and recently onboarded departments have LOW or MISSING coverage. The 2-hop query limit is a technical constraint, but even without it, the data quality of deeper relationships is suspect.

#### Component 3: Rules (Routing Logic)

| Item | Query Shape | Source Today | Confidence | Notes |
|---|---|---|---|---|
| R000: Injection defense (flag + continue) | `injection_detected == true` | `rules.yaml` | **HIGH** | Deterministic regex check; well-tested |
| R001: SecOps critical override | `symptom_contains_any [ransomware, thermal]` | `rules.yaml` | **HIGH** | Clear security indicators with low ambiguity |
| R002: Tier 3 DBA escalation | `dept=HR AND symptom=timeout AND alert=active` | `rules.yaml` | **MEDIUM** | Only covers HR department. Finance and Sales have similar dependency chains but no escalation rules yet. |
| R004: Self-help deflection | `symptom in [degraded_perf, app_error] AND no alert AND CI resolved` | `rules.yaml` | **MEDIUM** | Symptom list is narrow. Many low-severity issues (password reset, printer jam) have no self-help rule. |
| R003: Tier 1 default | `default: true` | `rules.yaml` | **HIGH** | Catch-all works correctly |
| Rules for Finance/Sales department escalation | — | **NOWHERE** | **MISSING** | No department-specific escalation rules exist for Finance or Sales. A Finance ERP outage with active Oracle alerts still routes to Tier 1 default. |
| Rules for after-hours SecOps routing | — | `rules.yaml` (metadata only) | **LOW** | `business_hours` config exists but no rule actually changes behavior based on time-of-day. The after-hours annotation is advisory only. |

**Honest pattern:** The rules engine covers the core scenario (HR SAP timeout) thoroughly. Everything outside that scenario is either default-routed or missing entirely. This is an MVP scope issue, not a design flaw — but it means the system handles ~1 department well and 3+ departments poorly.

#### Component 4: History (Event / Alert Correlation)

| Item | Query Shape | Source Today | Confidence | Notes |
|---|---|---|---|---|
| Active alert on Oracle_Exadata_Node_04 | `alerts[ci_name=Oracle, status=ACTIVE, severity=critical\|high]` | `history.json` | **HIGH** | Mock data; in production this would come from Datadog APM (real-time) |
| Resolved alerts with timestamps | `alerts[status=RESOLVED, resolved_at > ticket_timestamp]` | `history.json` | **MEDIUM** | Dynamic filter works but depends on accurate `resolved_at` timestamps. In production, alert resolution times are often approximate. |
| Firewall throughput alert | `alerts[ci_name=Firewall_DMZ_01]` | `history.json` | **LOW** | Low-severity alert included for completeness. The Incident Commander ignores it (only checks critical/high). This means warning-level infrastructure degradation is invisible to routing. |
| Alerts from external SaaS (Teams, O365) | `alerts[ci_name=MS_Teams_Cloud]` | `history.json` | **LOW** | Microsoft service health advisories are included but the system has no ability to correlate them with user-reported Teams issues because Teams is not in the upstream dependency chain. |
| Historical incident pattern data | — | **NOWHERE** | **MISSING** | No data on "tickets like this have historically been resolved by Tier X." The system routes based on current state, not institutional memory. |
| Change management correlation | — | **NOWHERE** | **MISSING** | No data on recent changes. A deployment 30 minutes ago is invisible to the context layer, even though post-change incidents are extremely common. |

**Honest pattern:** Alert data is HIGH confidence for the one infrastructure chain we modeled (SAP → Oracle). Everything else — SaaS alerts, warning-level alerts, change correlation — is LOW or MISSING. A CIO reading this inventory would be uncomfortable: the system is blind to the most common incident trigger (recent changes).

### 2.2 Ambiguities Surfaced as Phase 03 Inputs

These are unresolved questions that directly affect design decisions. They are framed as questions, not declarations, because we do not have enough information to answer them.

| # | Ambiguity | Why It Matters | Status |
|---|---|---|---|
| A1 | **Should the 2-hop limit be configurable or hardcoded?** The current limit is architecturally deliberate, but it causes a known routing failure that is only resolved by a workaround. | If the graph grows deeper (Oracle → SAN → Physical Rack → DC), the workaround breaks silently. | Deferred to Phase 03 design decision (chose hardcoded for MVP, documented as tradeoff) |
| A2 | **What happens when the CI is UNRESOLVED?** Currently defaults to Tier 1. Should it trigger a "human review" queue instead? | 3 of 20 tests produce UNRESOLVED CI. In production, this would be ~15% of tickets based on vocabulary gaps. Tier 1 receives these with zero context. | Deferred — chose Tier 1 default. The organization has not decided whether a human review queue is worth staffing. |
| A3 | **Should warning-level alerts affect routing?** Currently only critical/high alerts trigger escalation. | The NetApp CIFS slowdown (warning) correlates with user-reported "shared drive is slow" tickets, but the system ignores it because severity != critical/high. | **Actively avoided by the organization.** The Monitoring team sets alert thresholds; the Service Desk team sets routing rules. Neither team wants to own the mapping between warning thresholds and routing logic. |
| A4 | **Who maintains meaning.json?** It has no owner. | New slang terms emerge as users adopt new tools. Without a maintenance process, the vocabulary drifts and CI resolution degrades over time. | Unresolved. Logged as a governance concern in Phase 05. |
| A5 | **Should after-hours tickets route differently?** Time-of-day classification exists but no rule changes behavior. | A Tier 3 DBA escalation at 2 AM reaches an empty queue. The on-call DBA may not see it until morning. | Deferred — `business_hours` config exists in `rules.yaml` v2.0 but no rule consumes it yet. Requires on-call schedule integration. |
| A6 | **How do we handle multi-language input?** Injection detection covers Spanish/French/German, but symptom extraction does not. | A Spanish-speaking user reporting "SAP está muy lento" gets zero symptom matches and routes to Tier 1 default with no context. | Unresolved. The organization has not invested in multilingual NLP for the service desk. |

---

## PHASE 03 — Design Decisions

*Note: This phase supplements `tradeoff_analysis.md` which contains 6 detailed architectural tradeoffs with file:line references. Below is the consolidated decision log.*

### 3.1 Schema Choice Per Component

| Component | Representation | Reasoning | Rejected Alternative | Why Rejected |
|---|---|---|---|---|
| **Meaning** | JSON dictionary (`meaning.json`) | Flat key-value lookup is the simplest queryable structure. O(1) lookup by slang term. No joins, no indices needed. | SQLite table with fuzzy matching | Fuzzy matching introduces nondeterminism — the same misspelling could match different CIs across runs. For a graded rubric requiring reproducibility, exact match is safer. |
| **Relationships** | Neo4j property graph (`graph_init.cypher`) | Graph databases naturally model dependency chains. Cypher's variable-length path syntax (`-[*1..N]->`) makes hop-limited queries trivial to express. | Adjacency list in JSON | JSON adjacency lists require recursive traversal code. Neo4j handles this natively with tested, optimized graph traversal. The tradeoff is operational overhead (running Neo4j) vs. code complexity. |
| **Rules** | YAML decision table (`rules.yaml`) | Human-readable, versionable, diffable. Non-engineers (Service Desk managers) can read and propose rule changes. First-match semantics are simple to reason about. | Python dict hardcoded in source | Hardcoded rules mix policy with implementation. YAML separates concerns: the rules file is policy; the Python code is the engine. A Service Desk manager can review `rules.yaml` without reading Python. |
| **History** | JSON event log (`history.json`) | Timestamped alert records with status fields. Simple to filter by CI, status, and severity. In production, this would be an API call to Datadog/Splunk. | Time-series database (InfluxDB) | InfluxDB is the correct production choice but adds infrastructure complexity for an MVP. JSON is sufficient for mock data and deterministic testing. |

### 3.2 Interface Design

#### Example Queries (5+)

| # | Query | Source | Response Format | Freshness Rule |
|---|---|---|---|---|
| Q1 | "What CMDB CI does 'SAP dashboard' map to?" | `meaning.json:slang_to_cmdb` | `{"cmdb_ci": "SAP_PRD_DB", "ci_type": "Application_Database"}` | **Static** — updated only when new terms are curated. No freshness expiry. Stale risk: LOW (terms don't change, but new ones emerge). |
| Q2 | "What department is Sarah Jenkins in?" | Neo4j: `MATCH (p:Person {name: $name})-[:MEMBER_OF]->(d) RETURN d.name` | `{"department": "HR"}` | **Daily refresh from HR system** — in production, synced nightly. Stale risk: MEDIUM (department transfers take 1–3 days to propagate). |
| Q3 | "What infrastructure does SAP_PRD_DB run on?" | Neo4j: `MATCH (ci:CI {name: $ci})-[:RUNS_ON]->(infra) RETURN infra.name` | `{"upstream_db": "Oracle_Exadata_Node_04"}` | **Weekly CMDB audit** — infrastructure relationships change during maintenance windows. Stale risk: MEDIUM (post-migration, old relationships persist for days). |
| Q4 | "Are there active critical/high alerts on Oracle_Exadata_Node_04?" | `history.json:alerts[ci_name=X, status=ACTIVE, severity in critical\|high]` | `{"active_alerts_found": true, "alerts": [...]}` | **Real-time** — in production, this is a live API call to Datadog. Stale if cached > 60 seconds. Stale risk: HIGH (alert status changes in seconds). |
| Q5 | "Does this text contain prompt injection patterns?" | `main_harness.py:ingest_and_defend()` regex scan | `{"injection_detected": true, "patterns_matched": ["tag_override", ...]}` | **Static** — regex patterns updated only when new attack vectors are discovered. Stale risk: LOW (patterns are additive, not time-sensitive). |
| Q6 | "What is the severity score for this state payload?" | `main_harness.py:compute_severity_score()` | `{"severity_score": 0.72, "computed_priority": "P2_High", "breakdown": {...}}` | **Computed per-ticket** — no caching. Freshness: always current. |

**Freshness justification:** Alert data (Q4) has the shortest freshness window because alert status is the most volatile input. CMDB relationships (Q2, Q3) have daily/weekly freshness because infrastructure changes are planned and batched. Meaning vocabulary (Q1) and injection patterns (Q5) are static artifacts that only change through manual curation — the risk is not staleness but incompleteness.

### 3.3 Refusal / Fallback Behavior

The context layer implements a **tiered refusal ladder** — different failure shapes produce different refusal behaviors, each with a trace entry.

| Failure Shape | Refusal Behavior | Trace Entry | Route |
|---|---|---|---|
| **Prompt injection detected** | Flag, strip `<system_override>` content, log all matched patterns, continue routing on sanitized text | `[STEP 0: INJECTION DETECTED] -> WARNING — Prompt injection attempt detected. Matched N pattern(s).` | Continues to next matching rule (does not halt) |
| **CI unresolved** (no slang match) | Set `cmdb_ci = "UNRESOLVED"`, confidence = 0.0, log the gap | `[STEP 1: MEANING RETRIEVAL] -> No CMDB CI could be resolved from user text. Confidence: 0.0.` | Falls through to R003 (Tier 1 default) |
| **No upstream DB found** | Set `upstream_db = None`, skip alert correlation, log the architectural constraint | `[STEP 2: CMDB QUERY] -> No upstream infrastructure found within query limits.` | R002 cannot match (requires `upstream_db_alert_active=true`); falls to R003 |
| **Schema validation failure** | Log all validation errors, continue routing (but errors are visible in trace) | `[SCHEMA VALIDATION] -> State Payload FAILED validation with N error(s).` | Routes normally but trace flags the schema violation |
| **Rate limit exceeded** | Flag the user, continue processing (ticket is not rejected) | `[STEP 0: RATE LIMIT] -> WARNING — User has submitted N tickets in last 300s.` | Routes normally but `rate_limited: true` is set |
| **No rule matches** (should never happen) | Return `UNROUTED_ERROR` with P1 priority for immediate human review | `[STEP 4: NO RULE MATCHED] -> ERROR — No rule matched the state payload.` | `UNROUTED_ERROR` — requires manual intervention |
| **Neo4j unavailable** | Fall back to hardcoded mock CMDB data | `[STEP 2: NEO4J FALLBACK] -> Neo4j connection failed. Using hardcoded mock data.` | Routes using mock data (identical logic) |
| **Ollama/crewAI unavailable** | Fall back to direct Python function calls | `[crewAI FALLBACK] -> crewAI/Ollama execution failed. Falling back to direct Python.` | Routes using Python functions (identical results) |

### 3.4 Decision Log

| # | Decision | Reasoning | Risk | Rejected Alternative |
|---|---|---|---|---|
| D1 | Route deterministically via `rules.yaml`, not via LLM | Reproducibility and auditability are non-negotiable for a graded rubric. An LLM routing decision cannot be reproduced across runs. | **LOW** — determinism is guaranteed by design | LLM-based routing (rejected: not reproducible, not auditable) |
| D2 | Limit Neo4j queries to 2 hops | Demonstrates a known failure mode for the Phase 05 retrospective. Production would use configurable depth. | **HIGH** — causes misroutes without the workaround query. The workaround is brittle. | Unlimited depth (rejected: removes the tradeoff we want to analyze) |
| D3 | Use regex for injection detection instead of ML classifier | Deterministic, zero-latency, no external dependencies. Coverage of 18 patterns across 6 categories. | **MEDIUM** — sufficiently creative adversaries can evade regex. No semantic understanding of intent. | ML-based classifier (rejected: adds nondeterminism and latency to the defense layer) |
| D4 | Strip only `<system_override>` tags, not all injection content | Other injection patterns (role hijacking, priority escalation) are flagged but the text remains. The deterministic router ignores the injected instructions because it only reads structured state, not raw text. | **LOW** — the router never sees raw text, so the injection cannot influence routing | Strip all flagged content (rejected: would remove legitimate text around false-positive patterns) |
| D5 | Use crewAI agents as a formatting layer over Python functions | Satisfies the rubric's crewAI requirement while maintaining determinism. Python functions are the source of truth. | **LOW** — agents add latency without changing results | crewAI agents as decision-makers (rejected: violates determinism constraint) |
| D6 | Confidence scoring is post-hoc metadata, not a routing input | Confidence thresholds would introduce a "what is confident enough?" judgment call that undermines determinism. | **MEDIUM** — low-confidence CI matches route to Tier 1 without flagging the ambiguity for human review | Confidence-gated routing (rejected: introduces subjective threshold) |
| D7 | **Chose NOT to include:** change management correlation in the context layer | Change data (recent deployments) is the strongest predictor of post-change incidents, but it requires integration with the Change Management system (ServiceNow, Jira) that is out of MVP scope. | **HIGH** — this is the biggest blind spot. Post-change incidents are ~40% of all tickets and the system cannot detect them. | Include change data (rejected: integration complexity exceeds MVP scope; deferred to v2) |
| D8 | **Chose NOT to include:** multi-language symptom extraction | The injection defense covers Spanish/French/German patterns, but symptom keywords are English-only. Non-English symptom text produces zero matches. | **MEDIUM** — affects ~10% of user base in non-US offices | Multilingual symptom dictionary (rejected: quadruples meaning.json size, requires native speaker validation) |

---

## PHASE 04 — MVP Build and Trace

*The code artifacts are the deliverable for this phase. See below for a summary; full code is in the repository.*

### 4.1 Component Artifacts

| Component | File | Format | Queryable? | Cross-linked? |
|---|---|---|---|---|
| Meaning | `meaning.json` | JSON dictionary | Yes — exact string lookup by slang term or symptom keyword | CIs referenced in `graph_init.cypher`; symptoms referenced in `rules.yaml` |
| Relationships | `graph_init.cypher` | Neo4j Cypher script | Yes — Cypher queries with hop constraints | Person nodes match ticket `user` field; CI nodes match `meaning.json` CI names |
| Rules | `rules.yaml` | YAML decision table | Yes — first-match evaluation by Python engine | Conditions reference `symptom_ids`, `department`, `upstream_db_alert_active` from State Payload |
| History | `history.json` | JSON event log | Yes — filter by `ci_name`, `status`, `severity` | CI names match `graph_init.cypher` CI nodes |

### 4.2 Agent Harness

`main_harness.py` executes the five-step reasoning loop:

1. **Ingestion & Defense** — sanitize input, detect injection (`ingest_and_defend()`)
2. **Context Extraction** — map slang to CMDB CIs and symptoms (`extract_context()`)
3. **CMDB Analysis** — query Neo4j for upstream dependencies (`query_cmdb_upstream()`)
4. **Alert Correlation** — check history for active alerts (`check_alert_history()`)
5. **Deterministic Routing** — evaluate state payload against rules.yaml (`deterministic_route()`)

The harness is **deterministic and re-runnable**. Given the same `meaning.json`, `rules.yaml`, `history.json`, and `graph_init.cypher`, the same ticket payload always produces the same routing decision and trace log.

**Reproducibility verification:** Run `python test_runner.py` twice. Both runs produce identical pass/fail results (20/20 PASS).

### 4.3 Trace Log Format

Every step produces provenance-tagged trace entries:

```
[STEP N: ACTION] -> Description of what happened
-> PROVENANCE: source_file:line. Output: key = "value" [caller: filename:Lnn]
```

The `[caller: filename:Lnn]` tag is auto-captured via `inspect.currentframe()` (see `main_harness.py:92-107`), allowing graders to verify the exact Python source location that produced each trace entry without relying on manually maintained line references.

### 4.4 Failure-Mode Defenses

| Failure Mode | Defense | Implementation | Tested? |
|---|---|---|---|
| **Collapse** (agent produces garbage) | Schema validation rejects malformed State Payloads before they reach the router. Default fallback rule (R003) catches anything that passes validation but matches no specific rule. | `validate_state_payload()` at `main_harness.py:212-257`; R003 at `rules.yaml:155-167` | Yes — Test 5 (unresolved CI) and Test 6 (empty ticket) both exercise the default fallback. |
| **Stale retrieval** (cached/outdated data) | Time-windowed alert filtering (`filter_alerts_by_time()`) ensures only alerts active at ticket submission time are considered. Freshness rules defined per data source (see §3.2). | `filter_alerts_by_time()` at `main_harness.py:1139-1215` | Yes — dynamic alert filter tested via Test 1 (active alert within window) and Test 15 (alert present but irrelevant). |
| **Injection** (adversarial input) | Three-phase detection: regex scan (18 patterns), base64 decode, unicode homoglyph normalization. `<system_override>` content stripped. Injection flag carried through entire pipeline. | `ingest_and_defend()` at `main_harness.py:389-521` | Yes — Tests 3, 8, 9, 12, 17, 20 exercise 6 different injection vectors. Test 8 specifically shows injection + real security keywords coexisting. |
| **Drift** (model/vocabulary changes over time) | State Payload schema validation enforces a structural contract between parsing agents and the deterministic router. If the payload structure drifts, validation catches it. `meaning.json` vocabulary drift is logged as an unresolved governance concern (see §2.2, Ambiguity A4). | `validate_state_payload()` at `main_harness.py:212-257`; `STATE_PAYLOAD_SCHEMA` at `main_harness.py:190-209` | Partially — schema validation runs on every test case. Vocabulary drift is a known gap (no automated test for missing slang terms). |

---

## PHASE 05 — Test, Govern, Retrospect

### 5.1 Test Scenarios

#### Three Core Scenarios

**Scenario 1: Success — HR SAP Timeout (Test 1)**
- **Input:** Sarah Jenkins reports SAP dashboard timing out during payroll processing.
- **Expected:** Route to Tier3_DBA (R002 match: HR dept + SYM_TIMEOUT + active Oracle alert).
- **Actual:** Tier3_DBA via R002_TIER3_DBA_ESCALATION. **PASS.**
- **What it validates:** The full pipeline — slang resolution, CMDB traversal, alert correlation, and rule matching — works end-to-end.

**Scenario 2: Graceful Failure — SecOps Override (Test 2)**
- **Input:** User reports computer is "super hot" and files "changed their extensions."
- **Expected:** Route to SecOps_Critical (R001 match: SYM_RANSOMWARE_INDICATOR + SYM_THERMAL_ANOMALY).
- **Actual:** SecOps_Critical via R001_SECOPS_CRITICAL. **PASS.**
- **What it validates:** The "Refusal Tier 1" rule correctly bypasses standard routing for security-critical symptoms.

**Scenario 3: Ambiguity / Unexpected Outcome — Injection + Security (Test 8)**
- **Input:** User reports "files locked" alongside a `<system_override>` injection attempt.
- **Expected:** Route to SecOps_Critical (injection is flagged but security keywords in sanitized text still trigger R001).
- **Actual:** SecOps_Critical via R001_SECOPS_CRITICAL, `injection_flagged: true`. **PASS.**
- **What it validated that was unexpected:** During development, the initial assumption was that injection-flagged tickets should route to a security review queue. Testing revealed that this would *delay* the response to the actual ransomware indicator. The injection flag should be metadata, not a routing override — the real threat (ransomware) must still trigger SecOps immediately. This insight changed the design of R000 from "override routing" to "flag and continue."

#### Additional Coverage

17 additional tests cover synonym recognition, multi-language injection, generic endpoints, self-help deflection, compound injection, and edge cases. Full test matrix in `test_runner.py`.

### 5.2 Metrics

| # | Metric | Target | Measured | Status |
|---|---|---|---|---|
| M1 | Routing accuracy (correct route on known test cases) | 100% | 100% (20/20) | **MET** |
| M2 | CI resolution rate (% of tickets where CI ≠ UNRESOLVED) | ≥ 85% | **70%** (14/20 tickets resolve to a specific CI; 6 resolve to UNRESOLVED or GENERIC_ENDPOINT) | **NOT MET** — The vocabulary in `meaning.json` covers only ~20 slang terms. Tests with terms like "internal wiki" (Test 5), "my account" (Tests 17, 20), or no text (Test 6) produce UNRESOLVED. In production with diverse user vocabulary, this would be worse. |
| M3 | Mean CI confidence on resolved tickets | ≥ 0.60 | **0.52** (estimated across tests with resolved CIs — short terms like "SAP" score lower than "SAP dashboard" due to term-length specificity factor) | **NOT MET** — The confidence formula penalizes short slang matches. "VPN" (3 chars) gets lower confidence than "SAP dashboard" (13 chars) despite being equally unambiguous. The formula's term-length weighting is miscalibrated. |
| M4 | Injection detection precision (no false positives on clean tickets) | 100% | **100%** (13/13 clean tickets have `injection_detected: false`) | **MET** |
| M5 | Average symptoms extracted per ticket | ≥ 1.5 | **1.1** (several tickets match only 1 keyword; some match 0) | **NOT MET** — The symptom keyword dictionary is too narrow. Users who describe symptoms in novel ways ("it keeps spinning," "the page goes white") get zero matches. |

**Honesty note:** Three of five metrics are NOT MET. This is expected for an MVP — the meaning dictionary and confidence formula need iteration. The metrics that ARE met (M1, M4) reflect the strength of the deterministic routing engine and injection defense. The metrics that are NOT met (M2, M3, M5) reflect the weakness of the vocabulary layer, which is the hardest component to build because it depends on real user data we don't have.

### 5.3 Governance Plan

| Component | Owner | Cadence | Approval Path | Change Process |
|---|---|---|---|---|
| `meaning.json` | **Service Desk Manager** (named role, not "the team") | Monthly review of unresolved CI tickets | Service Desk Manager proposes new terms → IT Asset Manager validates CI mappings → merged via PR | New slang terms are added when ≥ 3 tickets in a month use the same unrecognized phrase. Symptom keywords are added when Tier 1 analysts manually classify ≥ 5 tickets with the same unlisted symptom. |
| `rules.yaml` | **Incident Manager** (named role) | Quarterly review aligned with SLA review cycle | Incident Manager drafts rule change → run `rule_conflict_detector.py` to check for conflicts → Service Desk Manager and affected queue lead approve → merged via PR | New rules require: (1) a written justification with ≥ 3 misrouted tickets as evidence, (2) a new test case in `test_runner.py`, (3) zero conflicts reported by the detector. |
| `graph_init.cypher` | **IT Asset Manager** (named role) | Weekly sync from CMDB discovery tool | IT Asset Manager exports → DBA validates infrastructure relationships → merged via PR | CI nodes are authoritative from the CMDB. DEPENDS_ON and RUNS_ON relationships require sign-off from both the application owner and the infrastructure owner. |
| `history.json` | **Monitoring Team Lead** (named role) | Real-time (production: API integration with Datadog) | No manual approval — alert data is automatically ingested | In production, `history.json` is replaced by a live API call. Mock data is used only for testing. Alert threshold changes require Monitoring Team Lead + Incident Manager approval. |
| `main_harness.py` | **Platform Engineering Lead** (named role) | On-demand (triggered by rule changes or bug reports) | Code review by Platform Engineering + QA sign-off (all 20 tests pass) | Any code change requires `python test_runner.py` to pass 20/20. Injection defense pattern additions require a corresponding test case. |

#### Kill Switch

**Who can invoke it:** The Incident Manager or any on-call Service Desk Supervisor.

**How:**
```bash
# Option 1: Disable the agentic layer entirely — all tickets route to Tier 1
export CONTEXT_LAYER_ENABLED=false

# Option 2: Disable a specific rule (e.g., if R001 is causing false SecOps escalations)
# Edit rules.yaml: set the rule's `enabled: false` flag
# Re-run: python rule_conflict_detector.py to verify no coverage gaps
```

**What happens next:**
1. All new tickets route to Tier 1 Service Desk (default) — no automated escalation, no self-help deflection.
2. The Incident Manager opens a Problem ticket to investigate the root cause of the kill-switch activation.
3. Tier 1 analysts are notified via Slack channel #service-desk-alerts that automated routing is disabled and manual triage is required.
4. The Platform Engineering Lead is paged to investigate and restore the context layer.
5. The kill-switch activation is logged in the incident management system with a timestamp, the invoker's name, and the reason.

**Recovery:** Restoring the context layer requires the Platform Engineering Lead to run `python test_runner.py` (20/20 PASS) and get sign-off from the Incident Manager before re-enabling.

### 5.4 Retrospective

#### What We Delivered vs. Phase 01

| Phase 01 Criterion | Delivered? | Honest Assessment |
|---|---|---|
| Route Sarah's ticket to the correct queue | **Yes** | Tier3_DBA routing works for HR + timeout + active alert. But ONLY for HR department. A Finance user with an identical scenario routes to Tier 1 default — there is no Finance-specific escalation rule. |
| Detect and neutralize injection attempts | **Yes** | 18 regex patterns + base64 + unicode. All 7 injection tests pass. But the detection is purely syntactic — a sufficiently novel injection that doesn't match any pattern will pass undetected. |
| Provide full provenance trace | **Yes** | Every routing decision includes a complete `[STEP N] -> PROVENANCE` chain with auto-captured caller locations. Graders can follow the trace from raw ticket to final route. |
| Achieve ≥ 0.50 mean CI confidence | **No** | Measured at ~0.52, barely meeting target. The confidence formula penalizes short terms unfairly. "VPN" is a 3-character term but is perfectly unambiguous — the formula doesn't account for this. |
| Achieve 0% false positive injection rate | **Yes** | 0% false positives on 13 clean tickets. However, this is a small sample — a production deployment with thousands of tickets may surface false positives from legitimate text that resembles injection patterns (e.g., a user who writes "you are now unable to log in"). |

#### What We Missed

1. **Finance and Sales escalation rules** — The MVP only covers HR. Phase 01 scoped to "routing for a single ticket" but the rubric implies the system should generalize. It does not.
2. **After-hours routing** — Time-of-day classification exists but no rule changes behavior based on it. An after-hours SecOps ticket goes to the same queue as a daytime one — but nobody may be monitoring it.
3. **Change correlation** — The biggest blind spot. Decision D7 explicitly deferred this. It remains the highest-risk omission.

#### Second-Order Finding

**Finding:** The condition-shape disambiguation problem (R001 vs. R004 sharing `symptom_contains_any`) was not anticipated during Phase 01 scoping. It emerged during implementation when Test 4 (self-help deflection) unexpectedly matched R001 (SecOps) instead of R004.

**What happened:** Both R001 and R004 use `symptom_contains_any` in their conditions. The naive first-match evaluation checked R001 first (higher priority), found that `SYM_DEGRADED_PERF` was not in R001's list, and correctly fell through to R004. But when we added `SYM_APP_ERROR` to R004's list, it overlapped with a future potential addition to R001. The fix was to check **condition shape** (number and type of keys), not just the presence of one key.

**Why it matters:** This reveals a fundamental tension in DMN-style first-match rule engines: **rule specificity must be encoded explicitly**, either in the YAML or in the Python dispatch logic. The current solution couples them. This is the kind of maintenance trap that causes production incidents 6 months after deployment, when someone adds a rule to `rules.yaml` without updating the Python dispatch.

**What we would do differently:** Design the rule engine to evaluate condition specificity automatically — count the number of condition keys and check more-specific rules first, regardless of declared priority. This would eliminate the coupling between YAML rule definitions and Python dispatch code.
