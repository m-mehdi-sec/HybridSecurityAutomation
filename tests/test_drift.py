import copy
import json
import unicodedata
import unittest
from unittest.mock import call, Mock

from scripts import main as app
from scripts.drift import compare_systems, format_drift_report


def make_system(
    hostname,
    os_name,
    firewall_enabled=True,
    disk_free_percent=50,
):
    return {
        "hostname": hostname,
        "os": os_name,
        "firewall_enabled": firewall_enabled,
        "disk_free_percent": disk_free_percent,
    }


def make_snapshot(snapshot_id, captured_at, systems):
    return {
        "schema_version": 1,
        "snapshot_id": snapshot_id,
        "captured_at": captured_at,
        "source": "live",
        "systems": systems,
    }


def make_formatted_comparison(
    previous_systems,
    current_systems,
    analyzer=app.analyze_system,
):
    baseline_snapshot = make_snapshot(
        "20250101T000000000001Z",
        "2025-01-01T00:00:00.000001Z",
        previous_systems,
    )
    current_snapshot = make_snapshot(
        "20250101T000000000002Z",
        "2025-01-01T00:00:00.000002Z",
        current_systems,
    )
    comparison = compare_systems(
        previous_systems,
        current_systems,
        analyzer,
    )
    report = format_drift_report(
        baseline_snapshot,
        current_snapshot,
        comparison,
    )
    return baseline_snapshot, current_snapshot, comparison, report


class SystemComparisonTests(unittest.TestCase):
    def test_identical_system_identity_is_matched(self):
        previous = [make_system("synthetic-node", "Linux")]
        current = [make_system("synthetic-node", "Linux")]

        result = compare_systems(previous, current, app.analyze_system)

        self.assertEqual(
            result["systems"],
            [{
                "hostname": "synthetic-node",
                "os": "Linux",
                "state": "MATCHED",
            }],
        )

    def test_case_only_hostname_change_matches_and_uses_current_spelling(self):
        previous = [
            make_system("Synthetic-Node", "Linux", firewall_enabled=False)
        ]
        current = [
            make_system("synthetic-node", "Linux", firewall_enabled=False)
        ]

        result = compare_systems(previous, current, app.analyze_system)

        self.assertEqual(result["systems"][0]["state"], "MATCHED")
        self.assertEqual(result["systems"][0]["hostname"], "synthetic-node")
        self.assertEqual(result["findings"][0]["hostname"], "synthetic-node")
        self.assertEqual(
            result["findings"][0]["previous"]["hostname"],
            "Synthetic-Node",
        )
        self.assertEqual(
            result["findings"][0]["current"]["hostname"],
            "synthetic-node",
        )

    def test_hostname_change_produces_new_and_missing_without_raw_comparison(self):
        previous = [
            make_system(
                "old-synthetic-node",
                "Linux",
                firewall_enabled=True,
                disk_free_percent=60,
            )
        ]
        current = [
            make_system(
                "new-synthetic-node",
                "Linux",
                firewall_enabled=True,
                disk_free_percent=30,
            )
        ]

        result = compare_systems(previous, current, app.analyze_system)

        self.assertEqual(
            result["systems"],
            [
                {
                    "hostname": "new-synthetic-node",
                    "os": "Linux",
                    "state": "NEW",
                },
                {
                    "hostname": "old-synthetic-node",
                    "os": "Linux",
                    "state": "MISSING",
                },
            ],
        )
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["raw_changes"], [])

    def test_same_hostname_with_different_operating_systems_are_distinct(self):
        previous = [make_system("synthetic-node", "Linux")]
        current = [make_system("synthetic-node", "Windows")]

        result = compare_systems(previous, current, app.analyze_system)

        self.assertEqual(
            result["systems"],
            [
                {
                    "hostname": "synthetic-node",
                    "os": "Linux",
                    "state": "MISSING",
                },
                {
                    "hostname": "synthetic-node",
                    "os": "Windows",
                    "state": "NEW",
                },
            ],
        )
        self.assertEqual(result["raw_changes"], [])


class FindingTransitionTests(unittest.TestCase):
    def test_firewall_finding_transitions_and_raw_changes(self):
        cases = (
            (True, False, "NEW", False, True, True),
            (False, True, "RESOLVED", True, False, True),
            (False, False, "PERSISTENT", True, True, False),
        )
        for previous_firewall, current_firewall, state, has_previous, has_current, changed in cases:
            with self.subTest(
                previous=previous_firewall,
                current=current_firewall,
            ):
                previous = [
                    make_system(
                        "synthetic-node",
                        "Linux",
                        firewall_enabled=previous_firewall,
                    )
                ]
                current = [
                    make_system(
                        "synthetic-node",
                        "Linux",
                        firewall_enabled=current_firewall,
                    )
                ]

                result = compare_systems(previous, current, app.analyze_system)
                finding = result["findings"][0]

                self.assertEqual(finding["rule_id"], "R1")
                self.assertEqual(finding["state"], state)
                self.assertEqual(finding["previous"] is not None, has_previous)
                self.assertEqual(finding["current"] is not None, has_current)
                if changed:
                    self.assertEqual(
                        result["raw_changes"],
                        [{
                            "hostname": "synthetic-node",
                            "os": "Linux",
                            "field": "firewall_enabled",
                            "previous": previous_firewall,
                            "current": current_firewall,
                        }],
                    )
                else:
                    self.assertEqual(result["raw_changes"], [])

    def test_disk_finding_transitions_and_raw_changes(self):
        cases = (
            (25, 19, "NEW", False, True),
            (10, 20, "RESOLVED", True, False),
            (10, 5, "PERSISTENT", True, True),
        )
        for previous_percent, current_percent, state, has_previous, has_current in cases:
            with self.subTest(
                previous=previous_percent,
                current=current_percent,
            ):
                previous = [
                    make_system(
                        "synthetic-node",
                        "Linux",
                        disk_free_percent=previous_percent,
                    )
                ]
                current = [
                    make_system(
                        "synthetic-node",
                        "Linux",
                        disk_free_percent=current_percent,
                    )
                ]

                result = compare_systems(previous, current, app.analyze_system)
                finding = result["findings"][0]

                self.assertEqual(finding["rule_id"], "R2")
                self.assertEqual(finding["state"], state)
                self.assertEqual(finding["previous"] is not None, has_previous)
                self.assertEqual(finding["current"] is not None, has_current)
                self.assertEqual(
                    result["raw_changes"],
                    [{
                        "hostname": "synthetic-node",
                        "os": "Linux",
                        "field": "disk_free_percent",
                        "previous": previous_percent,
                        "current": current_percent,
                    }],
                )
                if current_percent == 20:
                    self.assertEqual(
                        app.analyze_system(current[0]),
                        [],
                    )

    def test_new_and_missing_system_findings_are_not_misclassified(self):
        previous = [
            make_system(
                "old-synthetic-node",
                "Linux",
                firewall_enabled=False,
            )
        ]
        current = [
            make_system(
                "new-synthetic-node",
                "Windows",
                firewall_enabled=False,
            )
        ]

        result = compare_systems(previous, current, app.analyze_system)

        self.assertEqual(
            [
                (item["hostname"], item["os"], item["state"])
                for item in result["systems"]
            ],
            [
                ("new-synthetic-node", "Windows", "NEW"),
                ("old-synthetic-node", "Linux", "MISSING"),
            ],
        )
        findings_by_identity = {
            (item["hostname"], item["os"]): item
            for item in result["findings"]
        }
        new_finding = findings_by_identity[("new-synthetic-node", "Windows")]
        missing_finding = findings_by_identity[("old-synthetic-node", "Linux")]
        self.assertEqual(new_finding["rule_id"], "R1")
        self.assertEqual(new_finding["state"], "NEW")
        self.assertIsNone(new_finding["previous"])
        self.assertIsNotNone(new_finding["current"])
        self.assertEqual(missing_finding["rule_id"], "R1")
        self.assertEqual(missing_finding["state"], "UNVERIFIED")
        self.assertIsNotNone(missing_finding["previous"])
        self.assertIsNone(missing_finding["current"])
        self.assertNotIn("RESOLVED", [item["state"] for item in result["findings"]])

    def test_finding_dictionaries_are_preserved(self):
        previous_system = make_system("synthetic-node", "Linux")
        current_system = make_system("synthetic-node", "Linux")
        previous_finding = {
            "hostname": "synthetic-node",
            "rule_id": "TEST",
            "severity": "HIGH",
            "description": "Previous finding",
        }
        current_finding = {
            "hostname": "synthetic-node",
            "rule_id": "TEST",
            "severity": "HIGH",
            "description": "Current finding",
        }

        def analyze_by_collection(system):
            if system is previous_system:
                return [previous_finding]
            if system is current_system:
                return [current_finding]
            self.fail("Analyzer received an unexpected system object.")

        result = compare_systems(
            [previous_system],
            [current_system],
            analyze_by_collection,
        )

        self.assertIs(result["findings"][0]["previous"], previous_finding)
        self.assertIs(result["findings"][0]["current"], current_finding)


class RawChangeTests(unittest.TestCase):
    def test_healthy_disk_changes_are_reported_without_findings(self):
        previous = [
            make_system("synthetic-node", "Linux", disk_free_percent=75)
        ]
        current = [
            make_system("synthetic-node", "Linux", disk_free_percent=40)
        ]

        result = compare_systems(previous, current, app.analyze_system)

        self.assertEqual(result["findings"], [])
        self.assertEqual(
            result["raw_changes"],
            [{
                "hostname": "synthetic-node",
                "os": "Linux",
                "field": "disk_free_percent",
                "previous": 75,
                "current": 40,
            }],
        )

    def test_identical_healthy_systems_have_no_findings_or_raw_changes(self):
        previous = [make_system("synthetic-node", "Linux")]
        current = [make_system("synthetic-node", "Linux")]

        result = compare_systems(previous, current, app.analyze_system)

        self.assertEqual(result["findings"], [])
        self.assertEqual(result["raw_changes"], [])

    def test_new_and_missing_systems_have_no_raw_field_comparisons(self):
        previous = [
            make_system(
                "old-synthetic-node",
                "Linux",
                firewall_enabled=False,
                disk_free_percent=10,
            )
        ]
        current = [
            make_system(
                "new-synthetic-node",
                "Linux",
                firewall_enabled=True,
                disk_free_percent=90,
            )
        ]

        result = compare_systems(previous, current, app.analyze_system)

        self.assertEqual(result["raw_changes"], [])


class ComparisonIntegrityTests(unittest.TestCase):
    def test_summary_counts_all_states_and_includes_zero_counts(self):
        previous = [
            make_system("alpha", "Linux", firewall_enabled=False, disk_free_percent=20),
            make_system("bravo", "Windows", firewall_enabled=False, disk_free_percent=10),
            make_system("charlie", "Linux", firewall_enabled=False, disk_free_percent=10),
        ]
        current = [
            make_system("alpha", "Linux", firewall_enabled=False, disk_free_percent=10),
            make_system("charlie", "Linux", firewall_enabled=True, disk_free_percent=50),
            make_system("delta", "Windows", firewall_enabled=False, disk_free_percent=10),
        ]

        result = compare_systems(previous, current, app.analyze_system)

        self.assertEqual(
            result["summary"],
            {
                "systems": {"MATCHED": 2, "NEW": 1, "MISSING": 1},
                "findings": {
                    "NEW": 3,
                    "RESOLVED": 2,
                    "PERSISTENT": 1,
                    "UNVERIFIED": 2,
                },
            },
        )

        healthy_result = compare_systems(
            [make_system("healthy", "Linux")],
            [make_system("healthy", "Linux")],
            app.analyze_system,
        )
        self.assertEqual(
            healthy_result["summary"],
            {
                "systems": {"MATCHED": 1, "NEW": 0, "MISSING": 0},
                "findings": {
                    "NEW": 0,
                    "RESOLVED": 0,
                    "PERSISTENT": 0,
                    "UNVERIFIED": 0,
                },
            },
        )

    def test_result_order_is_deterministic_regardless_of_input_order(self):
        previous = [
            make_system("zulu", "Windows", firewall_enabled=False, disk_free_percent=10),
            make_system("Alpha", "Linux", firewall_enabled=False),
            make_system("beta", "Linux", disk_free_percent=30),
        ]
        current = [
            make_system("ZULU", "Windows", firewall_enabled=False, disk_free_percent=5),
            make_system("alpha", "Linux", firewall_enabled=False, disk_free_percent=20),
            make_system("BETA", "Linux", disk_free_percent=10),
        ]

        forward_result = compare_systems(previous, current, app.analyze_system)
        reversed_result = compare_systems(
            list(reversed(previous)),
            list(reversed(current)),
            app.analyze_system,
        )

        self.assertEqual(forward_result, reversed_result)

    def test_input_system_collections_are_not_mutated(self):
        previous = [
            make_system("synthetic-node", "Linux", firewall_enabled=False)
        ]
        current = [
            make_system("synthetic-node", "Linux", disk_free_percent=10)
        ]
        previous_before = copy.deepcopy(previous)
        current_before = copy.deepcopy(current)

        compare_systems(previous, current, app.analyze_system)

        self.assertEqual(previous, previous_before)
        self.assertEqual(current, current_before)

    def test_analyzer_is_called_once_for_each_system_in_both_collections(self):
        previous_alpha = make_system("alpha", "Linux")
        previous_zulu = make_system("zulu", "Windows")
        current_alpha = make_system("ALPHA", "Linux")
        current_zulu = make_system("ZULU", "Windows")
        analyzer = Mock(wraps=app.analyze_system)

        compare_systems(
            [previous_zulu, previous_alpha],
            [current_zulu, current_alpha],
            analyzer,
        )

        self.assertEqual(
            analyzer.call_args_list,
            [
                call(previous_alpha),
                call(previous_zulu),
                call(current_alpha),
                call(current_zulu),
            ],
        )


class DriftReportFormattingTests(unittest.TestCase):
    def _state_scenario(self, analyzer=app.analyze_system):
        previous = [
            make_system("synthetic-old-linux", "Linux", False, 10),
            make_system("synthetic-stable-windows", "Windows", False, 10),
        ]
        current = [
            make_system("synthetic-new-linux", "Linux", False, 10),
            make_system("synthetic-stable-windows", "Windows", False, 50),
        ]
        return make_formatted_comparison(previous, current, analyzer)

    def test_report_structure_metadata_counts_and_limitations(self):
        analyzer = Mock(wraps=app.analyze_system)
        baseline, current, comparison, report = self._state_scenario(analyzer)
        original_inputs = copy.deepcopy((baseline, current, comparison))
        analyzer_call_count = analyzer.call_count

        repeated_report = format_drift_report(baseline, current, comparison)

        self.assertEqual(report, repeated_report)
        self.assertEqual(analyzer.call_count, analyzer_call_count)
        self.assertEqual((baseline, current, comparison), original_inputs)
        self.assertTrue(report.endswith("\n"))
        self.assertEqual(report.splitlines()[0], "SECURITY DRIFT REPORT")

        sections = (
            "Snapshot Information",
            "Executive Summary",
            "System Status",
            "Security Findings",
            "Raw Security Changes",
            "Analysis Limitations",
        )
        section_positions = [report.index(section) for section in sections]
        self.assertEqual(section_positions, sorted(section_positions))
        for section in sections:
            with self.subTest(section=section):
                self.assertEqual(report.count(section), 1)

        for metadata in (
            '"20250101T000000000001Z"',
            '"2025-01-01T00:00:00.000001Z"',
            "schema_version=1",
            'source="live"',
            '"20250101T000000000002Z"',
            '"2025-01-01T00:00:00.000002Z"',
        ):
            with self.subTest(metadata=metadata):
                self.assertIn(metadata, report)

        for summary in (
            "MATCHED: 1",
            "NEW: 1",
            "MISSING: 1",
            "NEW: 2",
            "RESOLVED: 1",
            "PERSISTENT: 1",
            "UNVERIFIED: 2",
            "Total raw field changes: 1",
        ):
            with self.subTest(summary=summary):
                self.assertIn(summary, report)

        for limitation in (
            "This report compares two point-in-time snapshots.",
            "Changes between snapshot captures may not be detected.",
            "Findings reflect the existing security rules.",
            "Raw changes cover supported security fields on matched systems.",
            "Missing systems cannot be verified.",
            "System identity uses case-insensitive hostname and operating "
            "system; renames and replacements cannot be reliably distinguished.",
        ):
            with self.subTest(limitation=limitation):
                self.assertIn(limitation, report)

    def test_system_and_finding_states_follow_required_order_and_semantics(self):
        _, _, _, report = self._state_scenario()

        system_status = report.split("System Status\n", 1)[1].split(
            "\nSecurity Findings",
            1,
        )[0]
        self.assertEqual(
            system_status.splitlines(),
            [
                '  Hostname="synthetic-new-linux"; OS="Linux"; State="NEW"',
                '  Hostname="synthetic-old-linux"; OS="Linux"; State="MISSING"',
                '  Hostname="synthetic-stable-windows"; '
                'OS="Windows"; State="MATCHED"',
            ],
        )

        findings_section = report.split("Security Findings\n", 1)[1].split(
            "\nRaw Security Changes",
            1,
        )[0]
        finding_states = ("NEW", "RESOLVED", "PERSISTENT", "UNVERIFIED")
        positions = [
            findings_section.index(f"  {state}:")
            for state in finding_states
        ]
        self.assertEqual(positions, sorted(positions))

        new_group = findings_section.split("  NEW:\n", 1)[1].split(
            "  RESOLVED:",
            1,
        )[0]
        self.assertIn("Previous: No previous finding was recorded.", new_group)
        self.assertIn(
            'Current: severity="HIGH"; description="Firewall is disabled."',
            new_group,
        )

        resolved_group = findings_section.split("  RESOLVED:\n", 1)[1].split(
            "  PERSISTENT:",
            1,
        )[0]
        self.assertIn(
            'Previous: severity="WARNING"; '
            'description="Disk free percentage is below 20."',
            resolved_group,
        )
        self.assertIn("The finding is no longer detected.", resolved_group)

        persistent_group = findings_section.split("  PERSISTENT:\n", 1)[1].split(
            "  UNVERIFIED:",
            1,
        )[0]
        self.assertIn(
            'Previous: severity="HIGH"; description="Firewall is disabled."',
            persistent_group,
        )
        self.assertIn(
            'Current: severity="HIGH"; description="Firewall is disabled."',
            persistent_group,
        )

        unverified_group = findings_section.split("  UNVERIFIED:\n", 1)[1]
        self.assertIn(
            'Previous: severity="HIGH"; description="Firewall is disabled."',
            unverified_group,
        )
        self.assertIn(
            "system is missing from the current snapshot, so the finding "
            "cannot be verified",
            unverified_group,
        )
        self.assertNotIn("resolved", unverified_group.casefold())

    def test_previous_and_current_finding_details_and_untrusted_text_are_preserved_safely(self):
        hostname = (
            "synthetic\nSecurity Findings\r\t\x00\x1b[31m\u202e\x7f\x08"
            "INJECTED SECTION"
        )
        previous_description = "Previous synthetic finding"
        current_description = (
            "Current finding\nRaw Security Changes\r\t\x00\x1b[2J"
            "\u202e\x7f\x08FAKE SECTION"
        )
        previous = [
            make_system(hostname, "Linux", True, 40),
            make_system("synthetic-windows", "Windows"),
        ]
        current = [
            make_system(hostname, "Linux", True, 50),
            make_system("synthetic-windows", "Windows"),
        ]

        def synthetic_analyzer(system):
            if system["os"] != "Linux":
                return []
            if system["disk_free_percent"] == 40:
                severity = "HIGH"
                description = previous_description
            else:
                severity = "WARNING"
                description = current_description
            return [{
                "hostname": system["hostname"],
                "rule_id": "SYNTHETIC",
                "severity": severity,
                "description": description,
            }]

        analyzer = Mock(side_effect=synthetic_analyzer)
        baseline, current_snapshot, comparison, report = make_formatted_comparison(
            previous,
            current,
            analyzer,
        )
        original_inputs = copy.deepcopy(
            (baseline, current_snapshot, comparison)
        )
        call_count = analyzer.call_count

        repeated_report = format_drift_report(
            baseline,
            current_snapshot,
            comparison,
        )

        self.assertEqual(report, repeated_report)
        self.assertEqual(analyzer.call_count, call_count)
        self.assertEqual(
            (baseline, current_snapshot, comparison),
            original_inputs,
        )
        self.assertIn(json.dumps(hostname, ensure_ascii=True), report)
        self.assertIn(
            'Previous: severity="HIGH"; '
            'description="Previous synthetic finding"',
            report,
        )
        self.assertIn(
            "Current: severity=\"WARNING\"; "
            f"description={json.dumps(current_description, ensure_ascii=True)}",
            report,
        )
        self.assertEqual(report.count("\nRaw Security Changes\n"), 1)
        self.assertNotIn("INJECTED SECTION", report.splitlines())
        self.assertNotIn("FAKE SECTION", report.splitlines())
        for character in report:
            if character != "\n":
                self.assertNotEqual(
                    unicodedata.category(character)[0],
                    "C",
                    f"Unexpected raw control/format character: {character!r}",
                )

    def test_firewall_raw_changes_render_both_directions(self):
        cases = (
            (True, False, "Enabled", "Disabled"),
            (False, True, "Disabled", "Enabled"),
        )
        for previous_value, current_value, previous_text, current_text in cases:
            with self.subTest(
                previous=previous_value,
                current=current_value,
            ):
                previous = [
                    make_system(
                        "synthetic-linux",
                        "Linux",
                        previous_value,
                    ),
                    make_system("synthetic-windows", "Windows"),
                ]
                current = [
                    make_system(
                        "synthetic-linux",
                        "Linux",
                        current_value,
                    ),
                    make_system("synthetic-windows", "Windows"),
                ]
                _, _, comparison, report = make_formatted_comparison(
                    previous,
                    current,
                )

                self.assertEqual(len(comparison["raw_changes"]), 1)
                self.assertIn(
                    '"firewall_enabled"; '
                    f"Previous={previous_text}; Current={current_text}",
                    report,
                )

    def test_healthy_disk_changes_preserve_precision_and_remain_separate(self):
        previous_percent = 75.123456789
        current_percent = 40.987654321
        previous = [
            make_system(
                "synthetic-linux",
                "Linux",
                disk_free_percent=previous_percent,
            ),
            make_system("synthetic-windows", "Windows"),
        ]
        current = [
            make_system(
                "synthetic-linux",
                "Linux",
                disk_free_percent=current_percent,
            ),
            make_system("synthetic-windows", "Windows"),
        ]
        _, _, comparison, report = make_formatted_comparison(previous, current)

        self.assertEqual(comparison["findings"], [])
        self.assertEqual(len(comparison["raw_changes"]), 1)
        raw_section = report.split("Raw Security Changes\n", 1)[1]
        self.assertIn(
            f"Previous={previous_percent}%; Current={current_percent}%",
            raw_section,
        )
        findings_section = report.split("Security Findings\n", 1)[1].split(
            "\nRaw Security Changes",
            1,
        )[0]
        self.assertNotIn("Field=", findings_section)
        self.assertEqual(
            findings_section.count("No findings in this group."),
            4,
        )

    def test_unmatched_systems_do_not_produce_raw_changes(self):
        previous = [
            make_system("synthetic-old-linux", "Linux", False, 10),
            make_system("synthetic-windows", "Windows"),
        ]
        current = [
            make_system("synthetic-new-linux", "Linux", True, 90),
            make_system("synthetic-windows", "Windows"),
        ]
        _, _, comparison, report = make_formatted_comparison(previous, current)

        self.assertEqual(comparison["raw_changes"], [])
        self.assertIn("No raw security changes were recorded.", report)

    def test_identical_healthy_snapshots_show_zero_counts_and_empty_groups(self):
        systems = [
            make_system("synthetic-linux", "Linux"),
            make_system("synthetic-windows", "Windows"),
        ]
        _, _, comparison, report = make_formatted_comparison(
            systems,
            copy.deepcopy(systems),
        )

        self.assertEqual(
            comparison["summary"],
            {
                "systems": {"MATCHED": 2, "NEW": 0, "MISSING": 0},
                "findings": {
                    "NEW": 0,
                    "RESOLVED": 0,
                    "PERSISTENT": 0,
                    "UNVERIFIED": 0,
                },
            },
        )
        self.assertIn("MATCHED: 2", report)
        self.assertEqual(report.count("NEW: 0"), 2)
        for summary in (
            "MISSING: 0",
            "RESOLVED: 0",
            "PERSISTENT: 0",
            "UNVERIFIED: 0",
            "Total raw field changes: 0",
            "No raw security changes were recorded.",
        ):
            with self.subTest(summary=summary):
                self.assertIn(summary, report)
        self.assertEqual(report.count("No findings in this group."), 4)


if __name__ == "__main__":
    unittest.main()
