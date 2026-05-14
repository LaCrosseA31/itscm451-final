"""
=============================================================================
Agentic Context Layer — Escalation Chain Simulator (escalation_simulator.py)
=============================================================================
PURPOSE:
    Models the full lifecycle of a ticket after the initial routing decision.
    Simulates what happens when a ticket is NOT resolved within its SLA:

    1. Initial route (from rules.yaml deterministic routing)
    2. SLA timer starts
    3. If unresolved within SLA → auto-escalate to next tier
    4. Repeat until resolved or max escalation reached

    This demonstrates the end-to-end triage lifecycle beyond the initial
    routing decision, showing how the Agentic Context Layer fits into a
    broader incident management workflow.

PROVENANCE: escalation_simulator.py — All escalation logic is hardcoded.
            No AI inference.
=============================================================================
"""

import json
import os
import sys
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from main_harness import process_ticket, trace, TraceLogger
from test_runner import TEST_CASES


# =============================================================================
# SECTION 1: ESCALATION CHAIN DEFINITION
# =============================================================================

# The escalation chain defines the sequence of tiers and their SLAs.
# If a ticket is not resolved within its SLA at a given tier, it escalates
# to the next tier in the chain.

ESCALATION_CHAINS = {
    "Tier1_ServiceDesk": {
        "tier": 1,
        "sla_minutes": 240,
        "next_tier": "Tier2_ApplicationSupport",
        "description": "Tier 1 — General triage and known-issue resolution.",
        "resolution_probability": 0.60,  # 60% chance of resolution at this tier
    },
    "Tier2_ApplicationSupport": {
        "tier": 2,
        "sla_minutes": 120,
        "next_tier": "Tier3_DBA",
        "description": "Tier 2 — Application-specific troubleshooting.",
        "resolution_probability": 0.75,
    },
    "Tier3_DBA": {
        "tier": 3,
        "sla_minutes": 30,
        "next_tier": "Tier4_VendorEscalation",
        "description": "Tier 3 — Database infrastructure and root cause analysis.",
        "resolution_probability": 0.85,
    },
    "Tier4_VendorEscalation": {
        "tier": 4,
        "sla_minutes": 480,
        "next_tier": None,
        "description": "Tier 4 — Vendor escalation (Oracle, SAP, etc.).",
        "resolution_probability": 0.95,
    },
    "SecOps_Critical": {
        "tier": 1,
        "sla_minutes": 15,
        "next_tier": "SecOps_IncidentResponse",
        "description": "SecOps — Immediate security response.",
        "resolution_probability": 0.40,
    },
    "SecOps_IncidentResponse": {
        "tier": 2,
        "sla_minutes": 60,
        "next_tier": "CISO_Escalation",
        "description": "SecOps IR — Full incident response team.",
        "resolution_probability": 0.80,
    },
    "CISO_Escalation": {
        "tier": 3,
        "sla_minutes": 120,
        "next_tier": None,
        "description": "CISO — Executive-level security escalation.",
        "resolution_probability": 0.95,
    },
    "SelfHelp_KnowledgeBase": {
        "tier": 0,
        "sla_minutes": None,
        "next_tier": "Tier1_ServiceDesk",
        "description": "Self-help — KB article offered. If unresolved, creates Tier 1 ticket.",
        "resolution_probability": 0.50,
    },
}


# =============================================================================
# SECTION 2: ESCALATION SIMULATOR
# =============================================================================

class EscalationSimulator:
    """
    Simulates the escalation lifecycle of a ticket through the tier chain.

    This is a DETERMINISTIC simulation — it uses the resolution_probability
    as a threshold (not random) to demonstrate both resolved and escalated
    scenarios predictably.
    """

    def __init__(self):
        self.sim_trace = TraceLogger()

    def simulate(self, ticket_id: str, initial_route: str,
                 initial_priority: str, force_escalate: bool = False,
                 max_escalations: int = 5) -> dict:
        """
        Simulate the escalation chain for a ticket.

        Args:
            ticket_id: The ticket identifier.
            initial_route: The queue assigned by the deterministic router.
            initial_priority: The priority assigned.
            force_escalate: If True, always escalate (never resolve). Used
                           to demonstrate the full chain.
            max_escalations: Maximum number of escalation steps.

        Returns:
            dict with the escalation timeline and final outcome.
        """
        self.sim_trace.separator(f"ESCALATION SIMULATION: {ticket_id}")

        current_route = initial_route
        timeline = []
        step = 0
        total_elapsed = 0
        start_time = datetime.now()

        while step <= max_escalations:
            chain_info = ESCALATION_CHAINS.get(current_route)

            if chain_info is None:
                self.sim_trace.log(
                    f"ESCALATION STEP {step}",
                    f"Route '{current_route}' has no escalation chain defined. "
                    f"Ticket remains at this level.",
                    "escalation_simulator.py — No chain entry for this route."
                )
                timeline.append({
                    "step": step,
                    "queue": current_route,
                    "action": "HELD",
                    "reason": "No escalation chain defined for this queue.",
                    "elapsed_minutes": total_elapsed,
                })
                break

            sla = chain_info["sla_minutes"]
            next_tier = chain_info["next_tier"]
            resolution_prob = chain_info["resolution_probability"]

            # Determine resolution: if force_escalate, always fail to resolve
            # Otherwise, use a deterministic threshold based on step number:
            # Even steps resolve (simulating success), odd steps escalate.
            if force_escalate:
                resolved = False
            else:
                # Resolve at the initial tier (step 0) based on probability > 0.5
                resolved = resolution_prob > 0.5 or step >= 2

            if resolved:
                elapsed = sla // 2 if sla else 0  # Resolved in half the SLA
                total_elapsed += elapsed
                timeline.append({
                    "step": step,
                    "queue": current_route,
                    "tier": chain_info["tier"],
                    "sla_minutes": sla,
                    "action": "RESOLVED",
                    "elapsed_minutes": elapsed,
                    "total_elapsed": total_elapsed,
                    "resolution_probability": resolution_prob,
                })
                self.sim_trace.log(
                    f"ESCALATION STEP {step}",
                    f"RESOLVED at '{current_route}' (Tier {chain_info['tier']}) "
                    f"in {elapsed} minutes (SLA: {sla} min). "
                    f"Total elapsed: {total_elapsed} min.",
                    f"escalation_simulator.py — Resolution probability: "
                    f"{resolution_prob:.0%}."
                )
                break
            else:
                # SLA breach → escalate
                total_elapsed += sla if sla else 0
                timeline.append({
                    "step": step,
                    "queue": current_route,
                    "tier": chain_info["tier"],
                    "sla_minutes": sla,
                    "action": "SLA_BREACH",
                    "escalated_to": next_tier,
                    "elapsed_minutes": sla if sla else 0,
                    "total_elapsed": total_elapsed,
                    "resolution_probability": resolution_prob,
                })
                self.sim_trace.log(
                    f"ESCALATION STEP {step}",
                    f"SLA BREACH at '{current_route}' (Tier {chain_info['tier']}). "
                    f"SLA of {sla} min exceeded. "
                    f"Escalating to '{next_tier}'. "
                    f"Total elapsed: {total_elapsed} min.",
                    f"escalation_simulator.py — Resolution probability "
                    f"{resolution_prob:.0%} insufficient."
                )

                if next_tier is None:
                    self.sim_trace.log(
                        f"ESCALATION STEP {step}",
                        f"No further escalation possible from '{current_route}'. "
                        f"Ticket requires manual executive intervention.",
                        "escalation_simulator.py — End of escalation chain."
                    )
                    break

                current_route = next_tier
                step += 1

        # --- Final summary ---
        final_status = timeline[-1]["action"] if timeline else "UNKNOWN"
        final_queue = timeline[-1]["queue"] if timeline else current_route

        result = {
            "ticket_id": ticket_id,
            "initial_route": initial_route,
            "initial_priority": initial_priority,
            "final_queue": final_queue,
            "final_status": final_status,
            "total_elapsed_minutes": total_elapsed,
            "escalation_steps": len(timeline),
            "timeline": timeline,
            "force_escalate": force_escalate,
        }

        self.sim_trace.log(
            "ESCALATION SUMMARY",
            f"Ticket {ticket_id}: {initial_route} -> {final_queue} "
            f"({final_status}). {len(timeline)} step(s), "
            f"{total_elapsed} min total.",
            "escalation_simulator.py — Deterministic simulation complete."
        )

        return result


# =============================================================================
# SECTION 3: REPORT RENDERER
# =============================================================================

def render_escalation_report(results: list):
    """Print a formatted escalation simulation report."""
    print()
    print("=" * 72)
    print("  ESCALATION CHAIN SIMULATION REPORT")
    print(f"  Simulated: {datetime.now().isoformat()}")
    print("=" * 72)

    for result in results:
        print()
        print("-" * 72)
        print(f"  TICKET: {result['ticket_id']}")
        print(f"  Initial Route: {result['initial_route']}")
        print(f"  Initial Priority: {result['initial_priority']}")
        print(f"  Force Escalate: {result['force_escalate']}")
        print("-" * 72)

        for step in result["timeline"]:
            action = step["action"]
            queue = step["queue"]
            sla = step.get("sla_minutes", "N/A")
            elapsed = step.get("elapsed_minutes", 0)
            total = step.get("total_elapsed", 0)

            if action == "RESOLVED":
                marker = "  [RESOLVED]"
            elif action == "SLA_BREACH":
                marker = f"  [BREACH -> {step.get('escalated_to', '?')}]"
            else:
                marker = f"  [{action}]"

            print(f"    Step {step['step']}: {queue:<30s} "
                  f"SLA:{str(sla):>5s}m | Elapsed:{elapsed:>4d}m | "
                  f"Total:{total:>5d}m{marker}")

        print(f"\n  FINAL: {result['final_queue']} ({result['final_status']}) "
              f"| Total: {result['total_elapsed_minutes']} min "
              f"| Steps: {result['escalation_steps']}")

    # --- Aggregate Summary ---
    print()
    print("=" * 72)
    print("  AGGREGATE SUMMARY")
    print("=" * 72)

    resolved_at_initial = sum(1 for r in results
                              if r["final_queue"] == r["initial_route"]
                              and r["final_status"] == "RESOLVED")
    escalated = sum(1 for r in results
                    if r["final_queue"] != r["initial_route"])
    avg_time = (sum(r["total_elapsed_minutes"] for r in results) /
                len(results)) if results else 0

    print(f"  Total tickets simulated:     {len(results)}")
    print(f"  Resolved at initial tier:    {resolved_at_initial}")
    print(f"  Required escalation:         {escalated}")
    print(f"  Average resolution time:     {avg_time:.0f} minutes")
    print("=" * 72)


# =============================================================================
# ENTRY POINT
# =============================================================================

if __name__ == "__main__":
    print("=" * 72)
    print("  AGENTIC CONTEXT LAYER — ESCALATION CHAIN SIMULATOR")
    print("  Modeling ticket lifecycle beyond initial routing")
    print("=" * 72)

    # Run a subset of test cases through the harness, then simulate escalation
    simulator = EscalationSimulator()
    results = []

    # Select representative test cases (one per route type)
    representative_tests = [
        TEST_CASES[0],   # Test 1: Tier3_DBA
        TEST_CASES[1],   # Test 2: SecOps_Critical
        TEST_CASES[2],   # Test 3: Tier1_ServiceDesk (injection)
        TEST_CASES[3],   # Test 4: SelfHelp_KnowledgeBase
        TEST_CASES[4],   # Test 5: Tier1_ServiceDesk (unresolved)
    ]

    # First pass: normal simulation (may resolve at initial tier)
    print("\n--- SCENARIO A: Normal Resolution ---")
    for test in representative_tests:
        # Suppress trace output during processing
        original_stdout = sys.stdout
        sys.stdout = open(os.devnull, 'w')
        try:
            trace.log_entries.clear()
            result = process_ticket(test["payload"])
        finally:
            sys.stdout.close()
            sys.stdout = original_stdout

        routing = result["routing_decision"]
        sim_result = simulator.simulate(
            ticket_id=test["payload"]["ticket_id"],
            initial_route=routing["route_to"],
            initial_priority=routing.get("priority", "P3_Normal"),
            force_escalate=False,
        )
        results.append(sim_result)

    # Second pass: forced escalation (show full chains)
    print("\n--- SCENARIO B: Forced Escalation (worst case) ---")
    forced_results = []
    for test in representative_tests[:3]:  # Just 3 for the forced demo
        original_stdout = sys.stdout
        sys.stdout = open(os.devnull, 'w')
        try:
            trace.log_entries.clear()
            result = process_ticket(test["payload"])
        finally:
            sys.stdout.close()
            sys.stdout = original_stdout

        routing = result["routing_decision"]
        sim_result = simulator.simulate(
            ticket_id=test["payload"]["ticket_id"] + "-WORST",
            initial_route=routing["route_to"],
            initial_priority=routing.get("priority", "P3_Normal"),
            force_escalate=True,
        )
        forced_results.append(sim_result)

    # Render reports
    render_escalation_report(results)
    print("\n\n--- WORST-CASE ESCALATION CHAINS ---")
    render_escalation_report(forced_results)
