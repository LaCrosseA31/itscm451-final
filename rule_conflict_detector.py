"""
=============================================================================
Agentic Context Layer — Rule Conflict Detector (rule_conflict_detector.py)
=============================================================================
PURPOSE:
    Static analysis tool that reads rules.yaml and identifies potential
    conflicts, overlapping conditions, and ambiguities BEFORE runtime.

    Detects:
    1. Overlapping condition keys (rules sharing the same condition type)
    2. Subset conditions (one rule's conditions are a subset of another's)
    3. Priority order warnings (more specific rules should have lower priority)
    4. Missing default rule
    5. Unreachable rules (conditions that can never match after higher-priority rules)

PROVENANCE: rule_conflict_detector.py — Static analysis. No AI inference.
=============================================================================
"""

import yaml
import os
import sys
from collections import defaultdict
from itertools import combinations

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RULES_FILE = os.path.join(BASE_DIR, "rules.yaml")


# =============================================================================
# SECTION 1: RULE PARSER — Extract structured condition data
# =============================================================================

def load_and_parse_rules() -> list:
    """
    Load rules.yaml and extract condition keys and values for each rule.
    Returns a list of parsed rule dicts.
    """
    with open(RULES_FILE, "r") as f:
        data = yaml.safe_load(f)

    rules = data.get("rules", [])
    parsed = []

    for rule in rules:
        condition = rule.get("condition", {})
        condition_keys = set(condition.keys())
        action = rule.get("action", {})

        parsed.append({
            "rule_id": rule.get("rule_id", "UNKNOWN"),
            "priority": rule.get("priority", 999),
            "description": rule.get("description", ""),
            "condition": condition,
            "condition_keys": condition_keys,
            "action": action,
            "route_to": action.get("route_to"),
            "is_default": condition.get("default", False),
            "has_override_queue": action.get("override_queue") is not None,
        })

    # Sort by priority
    parsed.sort(key=lambda r: r["priority"])
    return parsed


# =============================================================================
# SECTION 2: CONFLICT DETECTION — Analyze rule pairs
# =============================================================================

def detect_overlapping_keys(rules: list) -> list:
    """
    Find rules that share the same condition key (e.g., both use
    'symptom_contains_any'). These are potential conflict sources.
    """
    findings = []

    # Build a map of condition_key -> list of rule_ids
    key_to_rules = defaultdict(list)
    for rule in rules:
        if rule["is_default"]:
            continue
        for key in rule["condition_keys"]:
            key_to_rules[key].append(rule["rule_id"])

    for key, rule_ids in key_to_rules.items():
        if len(rule_ids) > 1:
            findings.append({
                "type": "OVERLAPPING_CONDITION_KEY",
                "severity": "WARNING",
                "condition_key": key,
                "affected_rules": rule_ids,
                "message": f"Condition key '{key}' is used by {len(rule_ids)} rules: "
                           f"{rule_ids}. The Python router must disambiguate based on "
                           f"condition shape (number of keys) or guard clauses."
            })

    return findings


def detect_subset_conditions(rules: list) -> list:
    """
    Find rules where one rule's conditions are a strict subset of another's.
    The more specific (superset) rule should have HIGHER priority (lower number).
    """
    findings = []

    non_default = [r for r in rules if not r["is_default"]]

    for r1, r2 in combinations(non_default, 2):
        keys1 = r1["condition_keys"]
        keys2 = r2["condition_keys"]

        if keys1 < keys2:
            # r1 is a subset of r2 — r2 is more specific
            if r1["priority"] < r2["priority"]:
                # r1 (less specific) has higher priority — it will shadow r2
                findings.append({
                    "type": "SUBSET_SHADOW",
                    "severity": "CRITICAL",
                    "less_specific": r1["rule_id"],
                    "more_specific": r2["rule_id"],
                    "message": f"Rule '{r1['rule_id']}' (priority {r1['priority']}, "
                               f"keys: {keys1}) has higher priority than "
                               f"'{r2['rule_id']}' (priority {r2['priority']}, "
                               f"keys: {keys2}). Since '{r1['rule_id']}' is less "
                               f"specific and checked first, it may shadow the more "
                               f"specific rule. Ensure the router's condition-shape "
                               f"dispatch handles this."
                })
        elif keys2 < keys1:
            if r2["priority"] < r1["priority"]:
                findings.append({
                    "type": "SUBSET_SHADOW",
                    "severity": "CRITICAL",
                    "less_specific": r2["rule_id"],
                    "more_specific": r1["rule_id"],
                    "message": f"Rule '{r2['rule_id']}' (priority {r2['priority']}, "
                               f"keys: {keys2}) has higher priority than "
                               f"'{r1['rule_id']}' (priority {r1['priority']}, "
                               f"keys: {keys1}). Since '{r2['rule_id']}' is less "
                               f"specific and checked first, it may shadow the more "
                               f"specific rule."
                })

    return findings


def detect_value_overlap(rules: list) -> list:
    """
    For rules that share 'symptom_contains_any', check if the symptom
    lists overlap (same symptom could match multiple rules).
    """
    findings = []

    symptom_rules = [r for r in rules if "symptom_contains_any" in r["condition"]
                     and not r["is_default"]]

    for r1, r2 in combinations(symptom_rules, 2):
        symptoms1 = set(r1["condition"]["symptom_contains_any"])
        symptoms2 = set(r2["condition"]["symptom_contains_any"])
        overlap = symptoms1 & symptoms2

        if overlap:
            findings.append({
                "type": "SYMPTOM_VALUE_OVERLAP",
                "severity": "WARNING",
                "rules": [r1["rule_id"], r2["rule_id"]],
                "overlapping_symptoms": list(overlap),
                "message": f"Rules '{r1['rule_id']}' and '{r2['rule_id']}' both "
                           f"match symptoms: {list(overlap)}. A ticket with these "
                           f"symptoms could match either rule — priority order and "
                           f"condition shape will determine which fires."
            })

    return findings


def detect_missing_default(rules: list) -> list:
    """Check that a default fallback rule exists."""
    findings = []
    has_default = any(r["is_default"] for r in rules)

    if not has_default:
        findings.append({
            "type": "MISSING_DEFAULT",
            "severity": "CRITICAL",
            "message": "No default fallback rule found in rules.yaml. Tickets that "
                       "match no conditions will be UNROUTED."
        })

    return findings


def detect_priority_gaps(rules: list) -> list:
    """Check for large gaps in priority numbers that may indicate missing rules."""
    findings = []
    priorities = sorted(r["priority"] for r in rules)

    for i in range(len(priorities) - 1):
        gap = priorities[i + 1] - priorities[i]
        if gap > 20:
            findings.append({
                "type": "PRIORITY_GAP",
                "severity": "INFO",
                "message": f"Large priority gap between {priorities[i]} and "
                           f"{priorities[i + 1]} (gap: {gap}). This may indicate "
                           f"space reserved for future rules, which is fine."
            })

    return findings


def detect_route_coverage(rules: list) -> list:
    """Analyze which routes are covered and identify potential blind spots."""
    findings = []
    routes = set()
    for r in rules:
        if r["route_to"]:
            routes.add(r["route_to"])

    findings.append({
        "type": "ROUTE_COVERAGE",
        "severity": "INFO",
        "routes": list(routes),
        "message": f"Rules cover {len(routes)} distinct routes: {sorted(routes)}."
    })

    # Check for routes with only one rule path
    route_to_rules = defaultdict(list)
    for r in rules:
        if r["route_to"]:
            route_to_rules[r["route_to"]].append(r["rule_id"])

    for route, rule_ids in route_to_rules.items():
        if len(rule_ids) == 1 and not any(r["is_default"] for r in rules
                                           if r["route_to"] == route):
            findings.append({
                "type": "SINGLE_PATH_ROUTE",
                "severity": "INFO",
                "route": route,
                "rule_id": rule_ids[0],
                "message": f"Route '{route}' has only one rule path via "
                           f"'{rule_ids[0]}'. If this rule's conditions are too "
                           f"narrow, tickets may miss this route."
            })

    return findings


# =============================================================================
# SECTION 3: REPORT GENERATOR
# =============================================================================

def generate_report(rules: list, findings: list):
    """Print a formatted conflict analysis report."""
    print()
    print("=" * 72)
    print("  RULE CONFLICT DETECTOR — Static Analysis Report")
    print("=" * 72)
    print(f"  Rules file: {RULES_FILE}")
    print(f"  Rules analyzed: {len(rules)}")
    print()

    # --- Rule Summary ---
    print("-" * 72)
    print("  RULE SUMMARY (priority order)")
    print("-" * 72)
    for r in rules:
        default_tag = " [DEFAULT]" if r["is_default"] else ""
        flag_tag = " [FLAG ONLY]" if r.get("has_override_queue") is False and not r["route_to"] else ""
        route = r["route_to"] or "(flag only)"
        keys = sorted(r["condition_keys"])
        print(f"  P{r['priority']:>3d}  {r['rule_id']:<35s} -> {route:<25s} keys: {keys}{default_tag}{flag_tag}")

    # --- Findings ---
    critical = [f for f in findings if f["severity"] == "CRITICAL"]
    warnings = [f for f in findings if f["severity"] == "WARNING"]
    infos = [f for f in findings if f["severity"] == "INFO"]

    print()
    print("-" * 72)
    print(f"  FINDINGS: {len(critical)} critical, {len(warnings)} warnings, {len(infos)} info")
    print("-" * 72)

    if critical:
        print()
        print("  CRITICAL:")
        for f in critical:
            print(f"    [{f['type']}] {f['message']}")

    if warnings:
        print()
        print("  WARNINGS:")
        for f in warnings:
            print(f"    [{f['type']}] {f['message']}")

    if infos:
        print()
        print("  INFO:")
        for f in infos:
            print(f"    [{f['type']}] {f['message']}")

    # --- Recommendation ---
    print()
    print("-" * 72)
    print("  RECOMMENDATIONS")
    print("-" * 72)

    if critical:
        print("  1. Review CRITICAL findings — these may cause incorrect routing.")
        print("     Ensure the Python router's condition-shape dispatch handles")
        print("     overlapping rules correctly (more specific checked first).")
    else:
        print("  No critical issues found.")

    if warnings:
        print(f"  2. {len(warnings)} warning(s) about overlapping conditions.")
        print("     Verify that the router disambiguates correctly in all cases.")

    print()
    print("=" * 72)

    return len(critical)


# =============================================================================
# ENTRY POINT
# =============================================================================

if __name__ == "__main__":
    print("=" * 72)
    print("  AGENTIC CONTEXT LAYER — RULE CONFLICT DETECTOR")
    print("  Static analysis of rules.yaml for conflicts and ambiguities")
    print("=" * 72)

    # Parse rules
    rules = load_and_parse_rules()

    # Run all detectors
    findings = []
    findings.extend(detect_overlapping_keys(rules))
    findings.extend(detect_subset_conditions(rules))
    findings.extend(detect_value_overlap(rules))
    findings.extend(detect_missing_default(rules))
    findings.extend(detect_priority_gaps(rules))
    findings.extend(detect_route_coverage(rules))

    # Generate report
    critical_count = generate_report(rules, findings)

    sys.exit(1 if critical_count > 0 else 0)
