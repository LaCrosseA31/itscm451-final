"""
=============================================================================
Agentic Context Layer — Metrics Dashboard (metrics_dashboard.py)
=============================================================================
PURPOSE:
    Collects routing statistics across all test cases and generates a
    metrics report. Provides data for analyzing:
      - Route distribution (which queues receive the most tickets)
      - Rule hit frequency (which rules fire most often)
      - Injection detection rate
      - CI resolution confidence distribution
      - SLA tier breakdown

    This script runs the full test suite, collects structured metrics,
    and prints a terminal-friendly dashboard. It also exports metrics
    as JSON for external visualization tools.

PROVENANCE: metrics_dashboard.py — All metrics derived from deterministic
            test execution. No AI inference.
=============================================================================
"""

import json
import os
import sys
from datetime import datetime
from collections import Counter, defaultdict

# Ensure imports work from the same directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from main_harness import process_ticket, trace, TraceLogger
from test_runner import TEST_CASES

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


# =============================================================================
# SECTION 1: METRICS COLLECTOR — Run tests and collect structured metrics
# =============================================================================

class MetricsCollector:
    """
    Runs all test cases through the harness and collects routing metrics.
    All data is deterministic — derived from rules.yaml evaluation.

    PROVENANCE: metrics_dashboard.py, MetricsCollector (hardcoded test suite).
    """

    def __init__(self):
        self.results = []
        self.route_counter = Counter()
        self.rule_counter = Counter()
        self.priority_counter = Counter()
        self.injection_stats = {"detected": 0, "clean": 0}
        self.confidence_values = []
        self.sla_values = []
        self.symptom_counter = Counter()
        self.department_counter = Counter()
        self.ci_counter = Counter()

    def run_all(self, quiet: bool = True) -> list:
        """
        Execute all test cases and collect metrics.

        Args:
            quiet: If True, suppress per-ticket trace output during collection.

        Returns:
            List of result dictionaries.
        """
        for i, test_case in enumerate(TEST_CASES, start=1):
            # Reset trace logger for each test
            trace.log_entries.clear()

            # Suppress stdout during metric collection if quiet
            if quiet:
                original_stdout = sys.stdout
                sys.stdout = open(os.devnull, 'w')

            try:
                result = process_ticket(test_case["payload"])
            finally:
                if quiet:
                    sys.stdout.close()
                    sys.stdout = original_stdout

            routing = result["routing_decision"]
            state = result["state_payload"]

            # Collect metrics
            route_to = routing.get("route_to", "UNKNOWN")
            rule_id = routing.get("rule_id", "UNKNOWN")
            priority = routing.get("priority", "UNKNOWN")
            injection = routing.get("injection_flagged", False)
            sla = routing.get("sla_minutes")
            confidence = state.get("ci_confidence", 0.0)
            symptoms = state.get("symptom_ids", [])
            department = state.get("department", "UNKNOWN")
            ci = state.get("cmdb_ci", "UNRESOLVED")

            self.route_counter[route_to] += 1
            self.rule_counter[rule_id] += 1
            self.priority_counter[priority] += 1

            if injection:
                self.injection_stats["detected"] += 1
            else:
                self.injection_stats["clean"] += 1

            self.confidence_values.append(confidence)
            if sla is not None:
                self.sla_values.append(sla)

            for sym in symptoms:
                self.symptom_counter[sym] += 1

            self.department_counter[department] += 1
            self.ci_counter[ci] += 1

            # Check pass/fail
            route_pass = route_to == test_case["expected_route"]
            rule_pass = rule_id == test_case["expected_rule"]
            injection_pass = injection == test_case["expected_injection"]
            overall_pass = route_pass and rule_pass and injection_pass

            self.results.append({
                "test_number": i,
                "test_name": test_case["test_name"],
                "ticket_id": test_case["payload"]["ticket_id"],
                "route_to": route_to,
                "rule_id": rule_id,
                "priority": priority,
                "injection_flagged": injection,
                "ci_confidence": confidence,
                "sla_minutes": sla,
                "symptoms": symptoms,
                "department": department,
                "cmdb_ci": ci,
                "overall_pass": overall_pass,
            })

        return self.results

    def get_summary(self) -> dict:
        """
        Generate a summary metrics dictionary.
        """
        total = len(self.results)
        passed = sum(1 for r in self.results if r["overall_pass"])
        avg_confidence = (
            sum(self.confidence_values) / len(self.confidence_values)
            if self.confidence_values else 0.0
        )
        avg_sla = (
            sum(self.sla_values) / len(self.sla_values)
            if self.sla_values else 0.0
        )

        return {
            "total_tickets": total,
            "passed": passed,
            "failed": total - passed,
            "pass_rate": f"{(passed / total * 100):.1f}%" if total > 0 else "N/A",
            "route_distribution": dict(self.route_counter),
            "rule_hit_frequency": dict(self.rule_counter),
            "priority_distribution": dict(self.priority_counter),
            "injection_stats": self.injection_stats,
            "injection_rate": f"{(self.injection_stats['detected'] / total * 100):.1f}%" if total > 0 else "N/A",
            "avg_ci_confidence": round(avg_confidence, 3),
            "avg_sla_minutes": round(avg_sla, 1),
            "symptom_frequency": dict(self.symptom_counter),
            "department_distribution": dict(self.department_counter),
            "ci_distribution": dict(self.ci_counter),
        }


# =============================================================================
# SECTION 2: DASHBOARD RENDERER — Terminal-friendly output
# =============================================================================

def render_bar(label: str, count: int, total: int, width: int = 30) -> str:
    """Render a simple ASCII bar chart line."""
    pct = count / total if total > 0 else 0
    filled = int(pct * width)
    bar = "#" * filled + "." * (width - filled)
    return f"  {label:<30s} [{bar}] {count:>2d} ({pct*100:5.1f}%)"


def render_dashboard(summary: dict, results: list):
    """
    Print a terminal-friendly metrics dashboard.
    """
    total = summary["total_tickets"]

    print()
    print("=" * 72)
    print("  AGENTIC CONTEXT LAYER — METRICS DASHBOARD")
    print(f"  Generated: {datetime.now().isoformat()}")
    print(f"  Total Tickets Processed: {total}")
    print(f"  Test Pass Rate: {summary['pass_rate']}")
    print("=" * 72)

    # --- Route Distribution ---
    print()
    print("-" * 72)
    print("  ROUTE DISTRIBUTION")
    print("-" * 72)
    for route, count in sorted(summary["route_distribution"].items(),
                                key=lambda x: x[1], reverse=True):
        print(render_bar(route, count, total))

    # --- Rule Hit Frequency ---
    print()
    print("-" * 72)
    print("  RULE HIT FREQUENCY")
    print("-" * 72)
    for rule, count in sorted(summary["rule_hit_frequency"].items(),
                               key=lambda x: x[1], reverse=True):
        print(render_bar(rule, count, total))

    # --- Priority Distribution ---
    print()
    print("-" * 72)
    print("  PRIORITY DISTRIBUTION")
    print("-" * 72)
    for priority, count in sorted(summary["priority_distribution"].items()):
        print(render_bar(priority, count, total))

    # --- Injection Statistics ---
    print()
    print("-" * 72)
    print("  INJECTION DEFENSE STATISTICS")
    print("-" * 72)
    print(f"  Injection Attempts Detected: {summary['injection_stats']['detected']}")
    print(f"  Clean Tickets:               {summary['injection_stats']['clean']}")
    print(f"  Injection Detection Rate:    {summary['injection_rate']}")
    print(render_bar("Detected", summary["injection_stats"]["detected"], total))
    print(render_bar("Clean", summary["injection_stats"]["clean"], total))

    # --- CI Confidence ---
    print()
    print("-" * 72)
    print("  CI RESOLUTION CONFIDENCE")
    print("-" * 72)
    print(f"  Average Confidence Score:    {summary['avg_ci_confidence']:.3f}")
    conf_buckets = {"HIGH (>=0.7)": 0, "MEDIUM (0.4-0.69)": 0, "LOW (<0.4)": 0}
    for r in results:
        c = r["ci_confidence"]
        if c >= 0.7:
            conf_buckets["HIGH (>=0.7)"] += 1
        elif c >= 0.4:
            conf_buckets["MEDIUM (0.4-0.69)"] += 1
        else:
            conf_buckets["LOW (<0.4)"] += 1
    for label, count in conf_buckets.items():
        print(render_bar(label, count, total))

    # --- Symptom Frequency ---
    print()
    print("-" * 72)
    print("  SYMPTOM FREQUENCY")
    print("-" * 72)
    sym_total = sum(summary["symptom_frequency"].values()) or 1
    for sym, count in sorted(summary["symptom_frequency"].items(),
                              key=lambda x: x[1], reverse=True):
        print(render_bar(sym, count, sym_total))

    # --- CI Distribution ---
    print()
    print("-" * 72)
    print("  CMDB CI DISTRIBUTION")
    print("-" * 72)
    for ci, count in sorted(summary["ci_distribution"].items(),
                             key=lambda x: x[1], reverse=True):
        print(render_bar(ci, count, total))

    # --- Per-Test Summary Table ---
    print()
    print("-" * 72)
    print("  PER-TEST RESULTS")
    print("-" * 72)
    print(f"  {'#':<3s} {'Status':<6s} {'Route':<25s} {'Rule':<30s} {'Conf':>5s}")
    print(f"  {'---':<3s} {'------':<6s} {'-------------------------':<25s} {'------------------------------':<30s} {'-----':>5s}")
    for r in results:
        status = "PASS" if r["overall_pass"] else "FAIL"
        print(f"  {r['test_number']:<3d} {status:<6s} {r['route_to']:<25s} {r['rule_id']:<30s} {r['ci_confidence']:>5.2f}")

    print()
    print("=" * 72)
    print(f"  OVERALL: {summary['passed']}/{total} tests passed | "
          f"Avg CI Confidence: {summary['avg_ci_confidence']:.3f} | "
          f"Injection Rate: {summary['injection_rate']}")
    print("=" * 72)


# =============================================================================
# SECTION 3: METRICS EXPORT — JSON for external tools
# =============================================================================

def export_metrics(summary: dict, results: list) -> str:
    """
    Export metrics as a JSON file for external visualization or grading tools.
    Returns the path to the exported file.
    """
    filepath = os.path.join(BASE_DIR, "metrics_output.json")

    export_data = {
        "export_timestamp": datetime.now().isoformat(),
        "provenance": "metrics_dashboard.py — All metrics derived from deterministic "
                      "test execution against rules.yaml. No AI inference.",
        "summary": summary,
        "per_test_results": results,
    }

    with open(filepath, "w") as f:
        json.dump(export_data, f, indent=2, default=str)

    print(f"\n  Metrics exported to: {filepath}")
    return filepath


# =============================================================================
# ENTRY POINT
# =============================================================================

if __name__ == "__main__":
    print("=" * 72)
    print("  AGENTIC CONTEXT LAYER — METRICS COLLECTION")
    print("  Running all test cases to collect routing statistics...")
    print("=" * 72)

    # Collect metrics
    collector = MetricsCollector()
    results = collector.run_all(quiet=True)
    summary = collector.get_summary()

    # Render dashboard
    render_dashboard(summary, results)

    # Export to JSON
    export_metrics(summary, results)
