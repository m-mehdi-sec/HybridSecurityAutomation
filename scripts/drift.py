"""Compare validated system collections and their security findings."""

import json
from collections.abc import Callable


def _system_identity(system: dict[str, object]) -> tuple[str, str]:
    hostname = system["hostname"]
    operating_system = system["os"]
    if not isinstance(hostname, str) or not isinstance(operating_system, str):
        raise ValueError("System identity requires a string hostname and OS.")
    return hostname.casefold(), operating_system


def compare_systems(
    previous_systems: list[dict[str, object]],
    current_systems: list[dict[str, object]],
    analyze_system: Callable[
        [dict[str, object]],
        list[dict[str, str]],
    ],
) -> dict[str, object]:
    """Compare validated systems using the supplied security analyzer."""
    previous_by_identity = {
        _system_identity(system): system for system in previous_systems
    }
    current_by_identity = {
        _system_identity(system): system for system in current_systems
    }
    identities = sorted(previous_by_identity.keys() | current_by_identity.keys())

    def analyze_findings(
        systems_by_identity: dict[tuple[str, str], dict[str, object]],
    ) -> dict[tuple[str, str], dict[str, dict[str, str]]]:
        findings_by_identity = {}
        for identity in sorted(systems_by_identity):
            findings_by_identity[identity] = {
                finding["rule_id"]: finding
                for finding in analyze_system(systems_by_identity[identity])
            }
        return findings_by_identity

    previous_findings = analyze_findings(previous_by_identity)
    current_findings = analyze_findings(current_by_identity)

    system_states = ("MATCHED", "NEW", "MISSING")
    finding_states = ("NEW", "RESOLVED", "PERSISTENT", "UNVERIFIED")
    system_counts = {state: 0 for state in system_states}
    finding_counts = {state: 0 for state in finding_states}
    system_results = []
    finding_results = []
    raw_changes = []

    for identity in identities:
        previous_system = previous_by_identity.get(identity)
        current_system = current_by_identity.get(identity)

        if previous_system is None:
            system_state = "NEW"
            displayed_system = current_system
        elif current_system is None:
            system_state = "MISSING"
            displayed_system = previous_system
        else:
            system_state = "MATCHED"
            displayed_system = current_system

        if displayed_system is None:
            raise ValueError("System identity has no corresponding system.")

        system_counts[system_state] += 1
        hostname = displayed_system["hostname"]
        operating_system = displayed_system["os"]
        system_results.append({
            "hostname": hostname,
            "os": operating_system,
            "state": system_state,
        })

        if previous_system is not None and current_system is not None:
            for field in ("firewall_enabled", "disk_free_percent"):
                previous_value = previous_system[field]
                current_value = current_system[field]
                if previous_value != current_value:
                    raw_changes.append({
                        "hostname": hostname,
                        "os": operating_system,
                        "field": field,
                        "previous": previous_value,
                        "current": current_value,
                    })

        previous_system_findings = previous_findings.get(identity, {})
        current_system_findings = current_findings.get(identity, {})
        rule_ids = sorted(
            previous_system_findings.keys() | current_system_findings.keys()
        )

        for rule_id in rule_ids:
            previous_finding = previous_system_findings.get(rule_id)
            current_finding = current_system_findings.get(rule_id)

            if previous_system is None:
                finding_state = "NEW"
            elif current_system is None:
                finding_state = "UNVERIFIED"
            elif previous_finding is None:
                finding_state = "NEW"
            elif current_finding is None:
                finding_state = "RESOLVED"
            else:
                finding_state = "PERSISTENT"

            finding_counts[finding_state] += 1
            finding_results.append({
                "hostname": hostname,
                "os": operating_system,
                "rule_id": rule_id,
                "state": finding_state,
                "previous": previous_finding,
                "current": current_finding,
            })

    return {
        "systems": system_results,
        "findings": finding_results,
        "raw_changes": raw_changes,
        "summary": {
            "systems": system_counts,
            "findings": finding_counts,
        },
    }


def _safe_report_value(value: object) -> str:
    return json.dumps(value, ensure_ascii=True)


def _format_finding_details(finding: dict[str, str]) -> str:
    return (
        f"severity={_safe_report_value(finding['severity'])}; "
        f"description={_safe_report_value(finding['description'])}"
    )


def _format_raw_value(field: str, value: object) -> str:
    if field == "firewall_enabled" and isinstance(value, bool):
        return "Enabled" if value else "Disabled"
    if (
        field == "disk_free_percent"
        and not isinstance(value, bool)
        and isinstance(value, (int, float))
    ):
        return f"{value}%"
    return _safe_report_value(value)


def format_drift_report(
    baseline_snapshot: dict[str, object],
    current_snapshot: dict[str, object],
    comparison: dict[str, object],
) -> str:
    """Format validated snapshots and their comparison as a plain-text report."""
    system_counts = comparison["summary"]["systems"]
    finding_counts = comparison["summary"]["findings"]
    systems = comparison["systems"]
    findings = comparison["findings"]
    raw_changes = comparison["raw_changes"]

    lines = [
        "SECURITY DRIFT REPORT",
        "",
        "Snapshot Information",
        (
            "Baseline: "
            f"ID={_safe_report_value(baseline_snapshot['snapshot_id'])}; "
            f"captured_at={_safe_report_value(baseline_snapshot['captured_at'])}; "
            f"schema_version={_safe_report_value(baseline_snapshot['schema_version'])}; "
            f"source={_safe_report_value(baseline_snapshot['source'])}"
        ),
        (
            "Current: "
            f"ID={_safe_report_value(current_snapshot['snapshot_id'])}; "
            f"captured_at={_safe_report_value(current_snapshot['captured_at'])}; "
            f"schema_version={_safe_report_value(current_snapshot['schema_version'])}; "
            f"source={_safe_report_value(current_snapshot['source'])}"
        ),
        "",
        "Executive Summary",
        "System counts:",
    ]

    for state in ("MATCHED", "NEW", "MISSING"):
        lines.append(f"  {state}: {system_counts[state]}")

    lines.append("Finding counts:")
    for state in ("NEW", "RESOLVED", "PERSISTENT", "UNVERIFIED"):
        lines.append(f"  {state}: {finding_counts[state]}")

    lines.extend([
        f"Total raw field changes: {len(raw_changes)}",
        "",
        "System Status",
    ])

    if systems:
        for system in systems:
            lines.append(
                f"  Hostname={_safe_report_value(system['hostname'])}; "
                f"OS={_safe_report_value(system['os'])}; "
                f"State={_safe_report_value(system['state'])}"
            )
    else:
        lines.append("  No systems are present in the comparison result.")

    lines.extend(["", "Security Findings"])
    for state in ("NEW", "RESOLVED", "PERSISTENT", "UNVERIFIED"):
        state_findings = [
            finding for finding in findings if finding["state"] == state
        ]
        lines.append(f"  {state}:")
        if not state_findings:
            lines.append("    No findings in this group.")
            continue

        for finding in state_findings:
            lines.append(
                f"    Hostname={_safe_report_value(finding['hostname'])}; "
                f"OS={_safe_report_value(finding['os'])}; "
                f"Rule ID={_safe_report_value(finding['rule_id'])}; "
                f"State={_safe_report_value(finding['state'])}"
            )
            if state == "NEW":
                lines.append("      Previous: No previous finding was recorded.")
                lines.append(
                    f"      Current: {_format_finding_details(finding['current'])}"
                )
            elif state == "RESOLVED":
                lines.append(
                    f"      Previous: {_format_finding_details(finding['previous'])}"
                )
                lines.append("      Current: The finding is no longer detected.")
            elif state == "PERSISTENT":
                lines.append(
                    f"      Previous: {_format_finding_details(finding['previous'])}"
                )
                lines.append(
                    f"      Current: {_format_finding_details(finding['current'])}"
                )
            else:
                lines.append(
                    f"      Previous: {_format_finding_details(finding['previous'])}"
                )
                lines.append(
                    "      Current: The system is missing from the current "
                    "snapshot, so the finding cannot be verified."
                )

    lines.extend(["", "Raw Security Changes"])
    if raw_changes:
        for change in raw_changes:
            field = change["field"]
            lines.append(
                f"  Hostname={_safe_report_value(change['hostname'])}; "
                f"OS={_safe_report_value(change['os'])}; "
                f"Field={_safe_report_value(field)}; "
                f"Previous={_format_raw_value(field, change['previous'])}; "
                f"Current={_format_raw_value(field, change['current'])}"
            )
    else:
        lines.append("  No raw security changes were recorded.")

    lines.extend([
        "",
        "Analysis Limitations",
        "  - This report compares two point-in-time snapshots.",
        "  - Changes between snapshot captures may not be detected.",
        "  - Findings reflect the existing security rules.",
        "  - Raw changes cover supported security fields on matched systems.",
        "  - Missing systems cannot be verified.",
        "  - System identity uses case-insensitive hostname and operating "
        "system; renames and replacements cannot be reliably distinguished.",
        "",
    ])
    return "\n".join(lines)
