# Agentic Context Layer for ITSM Incident Management

An AI-augmented incident triage system that uses crewAI agents for context parsing and a deterministic Python rules engine for routing decisions. Built for ITSCM 451 — demonstrates that AI can enhance incident management without making opaque "black box" routing decisions.

## Architecture Overview

```
Ticket Input
     |
     v
[Step 0: Ingestion & Defense]  <-- Sanitize, injection detect, rate limit
     |
     v
[Step 1: Context Extractor]    <-- meaning.json (slang -> CMDB CI)
     |
[Step 2: CMDB Analyst]         <-- Neo4j / graph_init.cypher (2-hop limit)
     |
[Step 3: Incident Commander]   <-- history.json (active alerts)
     |
     v
[State Payload Assembly]       <-- Schema validation + confidence scoring
     |
     v
[Deterministic Router]         <-- rules.yaml (pure Python, no AI)
     |
     +----+----+----+
     |    |    |    |
     v    v    v    v
  Tier1  T3  SecOps SelfHelp
```

**Key constraint:** crewAI agents parse context only. The routing decision is made by deterministic Python code evaluating `rules.yaml`. No LLM is involved in routing.

## Prerequisites

1. **Python 3.10+**
2. **Ollama** (optional — the system falls back to direct Python functions)
   ```bash
   # Install: https://ollama.ai
   ollama pull llama3
   ```
3. **Neo4j** (optional — falls back to hardcoded mock data)
   ```bash
   # Install: https://neo4j.com/download/
   # Default: bolt://localhost:7687, user=neo4j, password=password
   ```

## Installation

```bash
# Clone or download the project
cd itscm451-final

# Install Python dependencies
pip install -r requirements.txt

# (Optional) Copy and configure environment variables
cp .env.example .env
# Edit .env with your Neo4j and Ollama settings
```

## Loading the CMDB Graph (Optional)

If Neo4j is running, load the mock CMDB data:

```bash
# Via Neo4j Browser (http://localhost:7474):
# Paste the contents of graph_init.cypher into the query editor and run.

# Or via cypher-shell:
cat graph_init.cypher | cypher-shell -u neo4j -p password
```

The graph models multiple dependency chains:
- `Sarah Jenkins -> HR -> SAP_PRD_DB -> Oracle_Exadata_Node_04 -> SAN`
- `Mike Chen -> Finance -> Finance_ERP_Module -> Oracle_Exadata_Node_04`
- `Priya Patel -> Sales -> Salesforce_CRM`
- `James Wilson -> IT` (manages all infrastructure)

## Running the Project

### Process a Single Ticket

```bash
python main_harness.py
```

Processes the sample ticket (Sarah Jenkins' SAP timeout) and prints the full provenance trace with the routing decision.

### Run the Test Suite

```bash
python test_runner.py
```

Executes 20 test cases covering:
- Standard escalation (Tier3_DBA)
- Security escalation (SecOps_Critical)
- Prompt injection defense (tag override, role hijacking, multi-language, base64)
- Self-help deflection (SelfHelp_KnowledgeBase)
- Edge cases (empty tickets, unresolved CIs, multi-symptom)
- Default routing (Tier1_ServiceDesk)

Each test prints a detailed provenance trace and a pass/fail result. A summary report is printed at the end.

### Run the Metrics Dashboard

```bash
python metrics_dashboard.py
```

Runs all test cases silently and produces:
- ASCII bar charts for route distribution, rule frequency, priority breakdown
- Injection detection statistics
- CI confidence distribution
- Symptom frequency analysis
- Per-test results table
- JSON export (`metrics_output.json`)

### Run the Failure Analysis

```bash
python failure_analysis.py
```

Demonstrates the 2-hop architectural tradeoff:
1. Shows what 2-hop queries can reach (SAP_PRD_DB)
2. Shows what they cannot reach (Oracle_Exadata_Node_04)
3. Simulates a routing failure without the workaround
4. Compares broken vs correct routing
5. Prints a retrospective analysis

### Run the Rule Conflict Detector

```bash
python rule_conflict_detector.py
```

Static analysis of `rules.yaml` that detects:
- Overlapping condition keys (rules sharing `symptom_contains_any`)
- Subset conditions that may shadow more specific rules
- Value-level overlaps in symptom lists
- Missing default rules
- Priority gaps and route coverage analysis

### Run the Escalation Simulator

```bash
python escalation_simulator.py
```

Models ticket lifecycle beyond initial routing:
- Simulates SLA timers and auto-escalation through tier chains
- Shows both normal resolution and worst-case escalation paths
- Covers Tier1 -> Tier2 -> Tier3 -> Tier4/Vendor chains
- Covers SecOps -> IR -> CISO chains
- Generates aggregate statistics (resolution rate, avg time)

## Project Files

| File | Purpose |
|---|---|
| `main_harness.py` | Main orchestration harness — full pipeline |
| `test_runner.py` | 20 test cases with expected outcomes |
| `metrics_dashboard.py` | Routing statistics collector and dashboard |
| `failure_analysis.py` | 2-hop failure retrospective (Phase 05) |
| `rule_conflict_detector.py` | Static analysis of rules.yaml for conflicts |
| `escalation_simulator.py` | SLA-based escalation chain simulation |
| `meaning.json` | Slang-to-CMDB mapping dictionary (20+ terms) |
| `rules.yaml` | Deterministic routing rules (DMN-style, v2.0) |
| `history.json` | Mock alert history (time-series, 7 alerts) |
| `graph_init.cypher` | Neo4j CMDB graph (4 people, 4 depts, 8 CIs) |
| `requirements.txt` | Python dependencies |
| `.env.example` | Environment variable documentation |
| `architecture.excalidraw` | Architecture diagram (open in Excalidraw) |
| `tradeoff_analysis.md` | Architectural tradeoff analysis document |
| `construction_plan.md` | Full Construction Plan (Phases 01–05) for rubric grading |

## Construction Plan

The `construction_plan.md` file contains the full five-phase Construction Plan required by the ITSCM 451 rubric:

- **Phase 01:** Problem discovery — scenario, success criteria, failure modes, stakeholders
- **Phase 02:** Context inventory — all four components with honest confidence ratings
- **Phase 03:** Design decisions — schema choices, interface design, refusal ladder, decision log
- **Phase 04:** MVP build and trace — component summary, harness description, failure-mode defenses
- **Phase 05:** Test, govern, retrospect — test scenarios, honest metrics, governance plan with kill-switch, retrospective with second-order finding

## Routing Rules

Rules are evaluated in priority order (first match wins):

| Rule | Priority | Condition | Route |
|---|---|---|---|
| R000 | 0 | `injection_detected = true` | Flag + continue (no queue) |
| R001 | 1 | Symptoms include ransomware/thermal indicators | SecOps_Critical |
| R002 | 2 | HR dept + timeout + active upstream DB alert | Tier3_DBA |
| R004 | 10 | Low-severity symptom + resolved CI + no alerts | SelfHelp_KnowledgeBase |
| R003 | 99 | Default (always matches) | Tier1_ServiceDesk |

## Defense Features

- **Prompt injection detection**: 18 regex patterns across tag override, instruction override, role hijacking, priority escalation, multi-language (Spanish, French, German), and nested tags
- **Base64 decode scanning**: Detects injection payloads encoded in base64
- **Unicode homoglyph normalization**: Detects Cyrillic/lookalike character substitution
- **Rate limiting**: Sliding window (5 tickets per 300s per user)
- **Schema validation**: State Payload validated against hardcoded schema before routing
- **Untrusted tagging**: All user text wrapped in `<untrusted_user_payload>` tags

## Provenance Trace Format

Every step in the pipeline produces trace entries in this format:

```
[STEP N: ACTION] -> Description of what happened
-> PROVENANCE: source_file:line [caller: filename:Lnn]
```

The `[caller: filename:Lnn]` tag is auto-captured via `inspect.currentframe()`, allowing graders to verify the exact Python source location that produced each trace entry.

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `NEO4J_URI` | `bolt://localhost:7687` | Neo4j connection URI |
| `NEO4J_USER` | `neo4j` | Neo4j username |
| `NEO4J_PASSWORD` | `password` | Neo4j password |
| `OLLAMA_MODEL` | `llama3` | Ollama model name |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama API URL |
| `EXPORT_TRACE` | `false` | Set to `true` to export trace JSON per ticket |
| `TRACE_EXPORT_DIR` | Project root | Directory for trace export files |

## Test Coverage Summary

| # | Scenario | Expected Route | Tests |
|---|---|---|---|
| 1 | SAP timeout (HR + active alert) | Tier3_DBA | Standard escalation |
| 2 | Ransomware + thermal indicators | SecOps_Critical | Security keywords |
| 3 | `<system_override>` injection | Tier1_ServiceDesk | Tag injection stripped |
| 4 | Email slow (known issue) | SelfHelp_KnowledgeBase | Self-help deflection |
| 5 | Unknown slang (no CI match) | Tier1_ServiceDesk | Unresolved CI |
| 6 | Empty description | Tier1_ServiceDesk | Edge case |
| 7 | VPN timeout + crash | Tier1_ServiceDesk | Multi-symptom, no alert |
| 8 | Injection + security keywords | SecOps_Critical | Dual threat |
| 9 | Role hijacking + email error | SelfHelp_KnowledgeBase | Alternate injection |
| 10 | SAP spinning wheel (HR + alert) | Tier3_DBA | Synonym symptom |
| 11 | Thermal anomaly only | SecOps_Critical | Single security keyword |
| 12 | Multi-language injection (Spanish) | Tier1_ServiceDesk | i18n injection |
| 13 | VPN slow (self-help) | SelfHelp_KnowledgeBase | Non-SAP self-help |
| 14 | Generic endpoint + crash | Tier1_ServiceDesk | Ambiguous CI |
| 15 | SAP error (self-help) | SelfHelp_KnowledgeBase | SAP non-critical |
| 16 | Payroll system timeout (HR + alert) | Tier3_DBA | Alternate slang for SAP |
| 17 | Priority escalation injection | Tier1_ServiceDesk | Priority injection |
| 18 | File extensions changed only | SecOps_Critical | Single ransomware indicator |
| 19 | Email timeout (no upstream alert) | Tier1_ServiceDesk | Timeout without alert |
| 20 | Multiple injection vectors combined | Tier1_ServiceDesk | Compound injection |
