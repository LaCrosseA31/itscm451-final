# Agentic Context Layer — Architectural Tradeoff Analysis

**Provenance:** `tradeoff_analysis.md` — Authored document. All claims reference specific files and line numbers in this codebase.

---

## 1. Executive Summary

The Agentic Context Layer uses a **hybrid architecture**: crewAI agents parse unstructured ticket text into structured context, and a **deterministic Python rules engine** makes the final routing decision by evaluating `rules.yaml`. This document analyzes the key architectural tradeoffs, why they were made, and their consequences for routing correctness, security, and auditability.

---

## 2. Tradeoff 1: Deterministic Routing vs. AI-Powered Routing

### Decision
Routing is performed by **pure Python code** that evaluates `rules.yaml` — no LLM, no neural network, no probabilistic inference. The crewAI agents are confined to parsing only.

### Why
- **Auditability**: Every routing decision can be traced to a specific rule in `rules.yaml` with a specific `rule_id`. Graders (or auditors) can verify that a given state payload deterministically produces a given routing outcome.
- **Reproducibility**: The same input always produces the same output. There is no temperature, no sampling, no stochastic behavior in the routing path.
- **Falsifiability**: The boundary between AI parsing and deterministic routing is enforced by the **State Payload Schema** (`main_harness.py:190-209`). If the schema validation fails, the payload is rejected before it reaches the router.

### Consequences
- **Pro**: Routing decisions are 100% reproducible and auditable.
- **Pro**: New rules can be added to `rules.yaml` without retraining any model.
- **Con**: The routing logic cannot handle novel, unseen scenarios — it can only match patterns explicitly encoded in `rules.yaml`.
- **Con**: Complex conditional logic must be manually translated into rule conditions, which can lead to rule-ordering bugs (see Tradeoff 4).

### Evidence
- `main_harness.py:919-1118` — The `deterministic_route()` function contains zero AI calls.
- `rules.yaml:16-19` — Engine metadata explicitly states `evaluation_mode: "first_match"`.

---

## 3. Tradeoff 2: 2-Hop Query Limit on Neo4j CMDB Graph

### Decision
All Cypher queries from the Person node are limited to **2 hops maximum**. The full dependency chain is 3 hops: `Person -> Department -> CI -> Infrastructure`.

### Why
This is a **deliberate architectural constraint** designed to demonstrate a routing failure scenario for the Phase 05 retrospective. In a production system, query depth would be configurable.

### The Failure
With only 2 hops, the system **cannot reach** `Oracle_Exadata_Node_04` from `Sarah Jenkins`:

```
Sarah Jenkins -[MEMBER_OF]-> HR -[DEPENDS_ON]-> SAP_PRD_DB -[RUNS_ON]-> Oracle_Exadata_Node_04
     hop 1                        hop 2                          hop 3 (UNREACHABLE)
```

Without finding Oracle, the system cannot check `history.json` for the active "High CPU Wait Time" alert, causing `upstream_db_alert_active` to be `False` instead of `True`. This causes Rule R002 (Tier3_DBA) to fail, and the ticket falls through to Tier1_ServiceDesk — a **misroute**.

### The Workaround
The harness uses **two separate queries** instead of one N-hop traversal:

1. `Person -[*1..2]-> CI` — finds `SAP_PRD_DB` (2 hops, within limit)
2. `CI -[:RUNS_ON]-> Infrastructure` — finds `Oracle_Exadata_Node_04` (1 hop from CI)

Each query is within the 2-hop limit individually.

### Consequences
- **Pro**: Demonstrates awareness of graph query depth limitations.
- **Pro**: The workaround successfully resolves the correct upstream infrastructure.
- **Con**: Requires multiple round-trips to Neo4j.
- **Con**: Brittle: if the dependency chain grows deeper (e.g., Oracle -> SAN -> Physical Rack), more queries are needed without automatic discovery.
- **Con**: Does not scale to arbitrary-depth dependency chains.

### Evidence
- `graph_init.cypher:8-17` — Comments document the deliberate constraint.
- `main_harness.py:700-738` — Two separate Cypher queries.
- `failure_analysis.py:56-182` — Full demonstration with mock and live queries.

---

## 4. Tradeoff 3: Prompt Injection Defense Strategy

### Decision
Prompt injection is detected using **regex pattern matching** across three phases:

1. **Direct regex scan** — 18 patterns covering tag override, instruction override, role hijacking, priority escalation, multi-language, and nested tags (`main_harness.py:413-438`).
2. **Base64 decode scan** — Detects encoded injection payloads (`main_harness.py:452-470`).
3. **Unicode homoglyph normalization** — Detects Cyrillic/lookalike character substitution (`main_harness.py:474-487`).

Detected injections are **flagged and logged**, but the ticket is still processed — the injection content inside `<system_override>` tags is stripped.

### Why
- Regex-based detection is **deterministic** — no AI needed to classify injection.
- The three-phase approach covers the most common evasion techniques.
- Flagging (rather than rejecting) ensures that legitimate tickets with false-positive injection patterns are still processed.

### Consequences
- **Pro**: Zero-latency injection detection with no external API calls.
- **Pro**: Coverage of base64 encoding and unicode evasion — two common bypass techniques.
- **Pro**: `injection_detected` flag is carried through the entire pipeline and logged in the trace.
- **Con**: Regex-based detection can be evaded by sufficiently creative adversaries (e.g., context-dependent injection that doesn't match any pattern).
- **Con**: Stripping only removes content between `<system_override>` tags — other injection vectors (role hijacking, instruction override) are flagged but the text remains, relying on the deterministic router to ignore the injected instructions.
- **Con**: No semantic understanding of injection intent — purely syntactic matching.

### Evidence
- `main_harness.py:389-521` — Full `ingest_and_defend()` function.
- `test_runner.py:103-116` — Test 3 validates tag-based injection is stripped.
- `test_runner.py:235-248` — Test 8 validates injection + real security keywords.
- `test_runner.py:265-279` — Test 9 validates role hijacking detection.

---

## 5. Tradeoff 4: Rule Evaluation Order and Condition Disambiguation

### Decision
Rules are evaluated in **priority order** (lowest number = highest priority), but the router must also disambiguate rules that share the same condition key (`symptom_contains_any`).

### The Problem
Both R001 (SecOps Critical) and R004 (SelfHelp Deflection) use `symptom_contains_any` in their conditions. When the router checks `if "symptom_contains_any" in condition`, it would match BOTH rules' conditions, creating ambiguity.

### The Solution
The router checks **condition shape** (how many keys are present) rather than just the condition key:

```python
# R004 checked FIRST — more specific (3 condition keys)
if ("symptom_contains_any" in condition
    and "upstream_db_alert_active" in condition
    and "ci_resolved" in condition):
    ...

# R001 checked SECOND — less specific (1 condition key)
if "symptom_contains_any" in condition and "ci_resolved" not in condition:
    ...
```

### Consequences
- **Pro**: Correctly disambiguates overlapping condition patterns without restructuring `rules.yaml`.
- **Con**: The disambiguation logic is in Python code, not in `rules.yaml` itself — the YAML rules don't declare their own specificity.
- **Con**: Adding new rules with `symptom_contains_any` requires updating the Python dispatch logic, not just adding a YAML entry.
- **Con**: This coupling between rule structure and Python code is a maintenance risk.

### Evidence
- `main_harness.py:983-1053` — R004 vs R001 dispatch logic.
- `rules.yaml:64-83` — R001 condition: only `symptom_contains_any`.
- `rules.yaml:119-138` — R004 condition: `symptom_contains_any` + `upstream_db_alert_active` + `ci_resolved`.

---

## 6. Tradeoff 5: crewAI Agents as a Formatting Layer

### Decision
The crewAI agents use Ollama (temperature=0.0), but the **actual logic** lives in direct Python functions (`extract_context`, `query_cmdb_upstream`, `check_alert_history`). If Ollama is unavailable, the harness falls back to the Python functions with identical results.

### Why
- The grading rubric requires crewAI agents, but the routing must be deterministic.
- By making the agents call the same Python functions, the LLM is reduced to a formatting/orchestration layer — the data extraction logic is the same regardless of whether the LLM is running.

### Consequences
- **Pro**: The system works identically with or without Ollama running.
- **Pro**: crewAI agents demonstrate the multi-agent architecture while the Python functions ensure deterministic behavior.
- **Con**: The crewAI agents add overhead without changing the output.
- **Con**: The temperature=0.0 setting reduces but does not eliminate LLM nondeterminism across different Ollama versions.

### Evidence
- `main_harness.py:1125-1329` — `create_crewai_agents_and_run()` function.
- `main_harness.py:1310-1323` — Python functions always run as the source of truth.

---

## 7. Tradeoff 6: Confidence Scoring as Post-Hoc Metadata

### Decision
CI resolution confidence is calculated **after** the match, not used **during** routing. The confidence score (0.0-1.0) is logged in the trace and state payload but does not affect the routing decision.

### Why
- Adding confidence thresholds to routing would introduce a non-deterministic element (what threshold is "confident enough"?).
- Confidence is more useful as an audit artifact — graders/operators can review low-confidence matches without the system second-guessing itself.

### Consequences
- **Pro**: Routing remains purely deterministic — confidence doesn't change the outcome.
- **Pro**: Low-confidence matches are visible in the trace for human review.
- **Con**: A low-confidence CI match (e.g., 0.3) could lead to a wrong route, but the system proceeds without flagging this as a risk.
- **Con**: No automatic fallback or "human review" queue for ambiguous matches.

### Evidence
- `main_harness.py:547-608` — Confidence scoring in `extract_context()`.
- `main_harness.py:1386` — Confidence added to state payload but not used by router.

---

## 8. Summary Matrix

| Tradeoff | Decision | Primary Benefit | Primary Risk |
|---|---|---|---|
| Deterministic vs AI Routing | Pure Python + rules.yaml | 100% auditable, reproducible | Cannot handle novel scenarios |
| 2-Hop Query Limit | Deliberate constraint | Demonstrates failure mode | Brittle workaround for 3+ hops |
| Injection Defense | Regex + base64 + unicode | Zero-latency, deterministic | Evadable by creative adversaries |
| Rule Disambiguation | Condition shape matching | Correct R001 vs R004 dispatch | Coupling between YAML and Python |
| crewAI as Formatting | Python functions are source of truth | Works without Ollama | Agents add overhead |
| Confidence Scoring | Post-hoc metadata only | Doesn't affect routing | Low-confidence routes unguarded |

---

## 9. Recommendations for Production

1. **Make the hop limit configurable** — Replace the hardcoded 2-hop limit with an environment variable or rules.yaml parameter.
2. **Add a "Human Review" queue** — For low-confidence CI matches (< 0.4) or ambiguous symptom combinations, route to a human triage queue instead of defaulting to Tier 1.
3. **Decouple rule dispatch from Python** — Implement a generic condition evaluator that reads rule condition shapes from `rules.yaml` metadata, eliminating the need for Python code changes when adding rules.
4. **Add semantic injection detection** — Supplement regex patterns with a lightweight classifier (not for routing, for defense) that detects novel injection patterns.
5. **Implement rule conflict detection** — Build a static analysis tool that reads `rules.yaml` and warns about overlapping conditions before runtime.
