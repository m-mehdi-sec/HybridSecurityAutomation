import contextlib
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import errno
import io
import json
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts import main as app
from scripts import snapshots as snapshot_module


def _deny_unexpected_subprocess(*args, **kwargs):
    raise AssertionError("Unexpected subprocess execution during tests")


_SUBPROCESS_GUARD = patch.object(
    app.subprocess,
    "Popen",
    side_effect=_deny_unexpected_subprocess,
)


def setUpModule():
    _SUBPROCESS_GUARD.start()


def tearDownModule():
    _SUBPROCESS_GUARD.stop()


def make_system(hostname, os_name, firewall_enabled=True, disk_free_percent=50):
    return {
        "hostname": hostname,
        "os": os_name,
        "firewall_enabled": firewall_enabled,
        "disk_free_percent": disk_free_percent,
    }


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


@contextlib.contextmanager
def patched_project_paths(root):
    root = Path(root)
    paths = {
        "base": root,
        "linux_input": root / "input" / "linux.json",
        "windows_input": root / "input" / "windows.json",
        "report": root / "output" / "security_report.txt",
        "linux_live": root / "local" / "linux_live.json",
        "windows_live": root / "local" / "windows_live.json",
        "live_report": root / "output" / "live" / "security_report.txt",
        "live_drift_report": root / "output" / "live" / "drift_report.txt",
    }
    constants = {
        "BASE_DIR": "base",
        "LINUX_FILE": "linux_input",
        "WINDOWS_FILE": "windows_input",
        "REPORT_FILE": "report",
        "LINUX_LIVE_FILE": "linux_live",
        "WINDOWS_LIVE_FILE": "windows_live",
        "LIVE_REPORT_FILE": "live_report",
        "LIVE_DRIFT_REPORT_FILE": "live_drift_report",
    }

    with ExitStack() as stack:
        for constant, key in constants.items():
            stack.enter_context(patch.object(app, constant, paths[key]))
        yield paths


SNAPSHOT_ID_OLDER = "20250101T000000000001Z"
SNAPSHOT_ID_BASELINE = "20250101T000000000002Z"
SNAPSHOT_ID_CURRENT = "20250101T000000000003Z"


def make_snapshot_fixture(snapshot_id, systems=None):
    captured_at = datetime.strptime(
        snapshot_id,
        "%Y%m%dT%H%M%S%fZ",
    ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if systems is None:
        systems = [
            make_system("synthetic-linux", "Linux"),
            make_system("synthetic-windows", "Windows"),
        ]
    return {
        "schema_version": snapshot_module.SNAPSHOT_SCHEMA_VERSION,
        "snapshot_id": snapshot_id,
        "captured_at": captured_at,
        "source": "live",
        "systems": [dict(system) for system in systems],
    }


def snapshot_directory(paths):
    return paths["base"] / "local" / "snapshots"


def write_snapshot_fixture(paths, snapshot_id, snapshot=None, content=None):
    path = snapshot_directory(paths) / f"{snapshot_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    if content is not None:
        path.write_bytes(content)
    else:
        write_json(
            path,
            make_snapshot_fixture(snapshot_id) if snapshot is None else snapshot,
        )
    return path


def snapshot_directory_state(directory):
    directory = Path(directory)
    if not directory.exists():
        return None
    return tuple(
        (
            entry.name,
            entry.read_bytes() if entry.is_file() else "directory",
        )
        for entry in sorted(directory.iterdir())
    )


@contextlib.contextmanager
def block_cli_workflows():
    names = (
        "discover_snapshot_ids",
        "select_snapshots",
        "compare_systems",
        "load_json_file",
        "collect_linux_data",
        "collect_windows_data",
        "collect_linux_live_data",
        "collect_windows_live_data",
    )
    with ExitStack() as stack:
        mocks = {
            name: stack.enter_context(
                patch.object(
                    app,
                    name,
                    side_effect=AssertionError(
                        f"CLI validation unexpectedly called {name}"
                    ),
                )
            )
            for name in names
        }
        yield mocks


@contextlib.contextmanager
def block_collectors():
    names = (
        "collect_linux_data",
        "collect_windows_data",
        "collect_linux_live_data",
        "collect_windows_live_data",
    )
    with ExitStack() as stack:
        mocks = {
            name: stack.enter_context(
                patch.object(
                    app,
                    name,
                    side_effect=AssertionError(
                        f"Snapshot workflow unexpectedly called {name}"
                    ),
                )
            )
            for name in names
        }
        yield mocks


LIVE_COLLECTORS = (
    {
        "name": "Linux",
        "function": app.collect_linux_live_data,
        "path_key": "linux_live",
        "executable": "bash",
        "script": "collect_linux_live.sh",
        "arguments": ["--output-file", "local/linux_live.json"],
        "system": make_system("synthetic-linux", "Linux"),
    },
    {
        "name": "Windows",
        "function": app.collect_windows_live_data,
        "path_key": "windows_live",
        "executable": "pwsh",
        "script": "collect_windows_live.ps1",
        "arguments": [
            "-NoProfile",
            "-File",
            None,
            "-OutputFile",
            "local/windows_live.json",
        ],
        "system": make_system("synthetic-windows", "Windows"),
    },
)


class JsonLoadingTests(unittest.TestCase):
    def test_loads_valid_json(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "data.json"
            write_json(path, [{"hostname": "synthetic-host"}])

            self.assertEqual(
                app.load_json_file(path),
                [{"hostname": "synthetic-host"}],
            )

    def test_rejects_malformed_json(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "malformed.json"
            path.write_text("{", encoding="utf-8")

            with self.assertRaises(json.JSONDecodeError):
                app.load_json_file(path)

    def test_reports_missing_json_file(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "missing.json"

            with self.assertRaises(FileNotFoundError):
                app.load_json_file(path)


class SystemValidationTests(unittest.TestCase):
    def test_accepts_valid_linux_and_windows_systems(self):
        app.validate_system(make_system("synthetic-linux", "Linux"))
        app.validate_system(make_system("synthetic-windows", "Windows"))

    def test_rejects_non_dictionary_system_objects(self):
        for system in (None, [], "not a system"):
            with self.subTest(system=system):
                with self.assertRaises(ValueError):
                    app.validate_system(system)

    def test_rejects_each_missing_required_field(self):
        valid = make_system("synthetic-host", "Linux")
        for field in ("hostname", "os", "firewall_enabled", "disk_free_percent"):
            with self.subTest(field=field):
                system = dict(valid)
                del system[field]
                with self.assertRaises(ValueError):
                    app.validate_system(system)

    def test_rejects_invalid_hostnames(self):
        for hostname in (None, "", "   "):
            with self.subTest(hostname=hostname):
                with self.assertRaises(ValueError):
                    app.validate_system(make_system(hostname, "Linux"))

    def test_rejects_invalid_operating_system(self):
        with self.assertRaises(ValueError):
            app.validate_system(make_system("synthetic-host", "Other"))

    def test_rejects_invalid_firewall_value_types(self):
        for firewall_enabled in (1, "true", None):
            with self.subTest(firewall_enabled=firewall_enabled):
                with self.assertRaises(ValueError):
                    app.validate_system(
                        make_system("synthetic-host", "Linux", firewall_enabled)
                    )

    def test_rejects_invalid_disk_percentage_types_and_ranges(self):
        for disk_free_percent in ("50", None, -0.01, 100.01):
            with self.subTest(disk_free_percent=disk_free_percent):
                with self.assertRaises(ValueError):
                    app.validate_system(
                        make_system(
                            "synthetic-host",
                            "Linux",
                            disk_free_percent=disk_free_percent,
                        )
                    )

    def test_rejects_boolean_disk_percentage(self):
        with self.assertRaises(ValueError):
            app.validate_system(
                make_system("synthetic-host", "Linux", disk_free_percent=True)
            )

    def test_accepts_disk_percentage_boundaries(self):
        for disk_free_percent in (0, 100):
            with self.subTest(disk_free_percent=disk_free_percent):
                app.validate_system(
                    make_system(
                        "synthetic-host",
                        "Linux",
                        disk_free_percent=disk_free_percent,
                    )
                )


class SecurityAnalysisTests(unittest.TestCase):
    def test_healthy_system_has_no_findings(self):
        self.assertEqual(
            app.analyze_system(make_system("synthetic-healthy", "Linux", True, 50)),
            [],
        )

    def test_disabled_firewall_produces_r1_high(self):
        self.assertEqual(
            app.analyze_system(
                make_system("synthetic-firewall-off", "Linux", False, 50)
            ),
            [{
                "hostname": "synthetic-firewall-off",
                "rule_id": "R1",
                "severity": "HIGH",
                "description": "Firewall is disabled.",
            }],
        )

    def test_findings_preserve_original_hostname_spelling(self):
        hostname = "Synthetic-MixedCase"
        findings = app.analyze_system(
            make_system(hostname, "Linux", firewall_enabled=False)
        )

        self.assertEqual(findings[0]["hostname"], hostname)

    def test_disk_threshold_is_strictly_below_twenty(self):
        self.assertEqual(
            app.analyze_system(make_system("synthetic-at-threshold", "Linux", True, 20)),
            [],
        )
        self.assertEqual(
            app.analyze_system(
                make_system("synthetic-below-threshold", "Linux", True, 19.99)
            ),
            [{
                "hostname": "synthetic-below-threshold",
                "rule_id": "R2",
                "severity": "WARNING",
                "description": "Disk free percentage is below 20.",
            }],
        )

    def test_both_conditions_produce_two_findings(self):
        findings = app.analyze_system(
            make_system("synthetic-unhealthy", "Linux", False, 10)
        )

        self.assertEqual([finding["rule_id"] for finding in findings], ["R1", "R2"])
        self.assertEqual(len(findings), 2)


class LiveCollectorTests(unittest.TestCase):
    def _discovery(self, executable):
        return lambda candidate: executable if candidate == executable else None

    def _prepare_local_directory(self, paths):
        paths["linux_live"].parent.mkdir(parents=True, exist_ok=True)

    def test_collectors_load_output_and_inherit_interactive_streams(self):
        for collector in LIVE_COLLECTORS:
            with self.subTest(collector=collector["name"]):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        self._prepare_local_directory(paths)
                        output_path = paths[collector["path_key"]]

                        def run_collector(command, **kwargs):
                            write_json(output_path, [collector["system"]])
                            return subprocess.CompletedProcess(command, 0)

                        with (
                            patch.object(
                                app.shutil,
                                "which",
                                side_effect=self._discovery(collector["executable"]),
                            ) as which,
                            patch.object(
                                app.subprocess,
                                "run",
                                side_effect=run_collector,
                            ) as run,
                        ):
                            result = collector["function"]()

                        self.assertEqual(result, [collector["system"]])
                        which.assert_called_once_with(collector["executable"])
                        command = run.call_args.args[0]
                        self.assertEqual(command[0], collector["executable"])
                        script_path = (
                            paths["base"] / "scripts" / collector["script"]
                        ).resolve()
                        if collector["name"] == "Linux":
                            self.assertEqual(Path(command[1]), script_path)
                            self.assertEqual(command[2:], collector["arguments"])
                        else:
                            expected = list(collector["arguments"])
                            expected[2] = str(script_path)
                            self.assertEqual(command[1:], expected)
                        self.assertEqual(run.call_args.kwargs, {"check": True})

    def test_collectors_fail_when_executable_is_missing(self):
        for collector in LIVE_COLLECTORS:
            with self.subTest(collector=collector["name"]):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        self._prepare_local_directory(paths)
                        with (
                            patch.object(app.shutil, "which", return_value=None),
                            patch.object(app.sys, "platform", "linux"),
                        ):
                            with self.assertRaises(FileNotFoundError):
                                collector["function"]()

    def test_collectors_propagate_failed_process_exit(self):
        for collector in LIVE_COLLECTORS:
            with self.subTest(collector=collector["name"]):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        self._prepare_local_directory(paths)
                        with (
                            patch.object(
                                app.shutil,
                                "which",
                                side_effect=self._discovery(collector["executable"]),
                            ),
                            patch.object(
                                app.subprocess,
                                "run",
                                side_effect=subprocess.CalledProcessError(
                                    1, ["synthetic-collector"]
                                ),
                            ),
                        ):
                            with self.assertRaises(subprocess.CalledProcessError):
                                collector["function"]()

    def test_collectors_require_generated_output_files(self):
        for collector in LIVE_COLLECTORS:
            with self.subTest(collector=collector["name"]):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        self._prepare_local_directory(paths)
                        with (
                            patch.object(
                                app.shutil,
                                "which",
                                side_effect=self._discovery(collector["executable"]),
                            ),
                            patch.object(app.subprocess, "run") as run,
                        ):
                            with self.assertRaises(FileNotFoundError):
                                collector["function"]()
                        run.assert_called_once()

    def test_collectors_reject_malformed_output_json(self):
        for collector in LIVE_COLLECTORS:
            with self.subTest(collector=collector["name"]):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        paths[collector["path_key"]].parent.mkdir(parents=True)
                        paths[collector["path_key"]].write_text("{", encoding="utf-8")
                        with (
                            patch.object(
                                app.shutil,
                                "which",
                                side_effect=self._discovery(collector["executable"]),
                            ),
                            patch.object(app.subprocess, "run") as run,
                        ):
                            with self.assertRaises(json.JSONDecodeError):
                                collector["function"]()
                        run.assert_called_once()


class LivePathSafetyTests(unittest.TestCase):
    def _create_symlink_or_skip(self, link, target, target_is_directory=False):
        try:
            link.symlink_to(target, target_is_directory=target_is_directory)
        except (NotImplementedError, OSError) as error:
            self.skipTest(
                "Symlink creation is unavailable; Windows may require Developer "
                f"Mode or privileges: {error}"
            )

    def test_reparse_point_attribute_is_recognized(self):
        reparse_stat = type(
            "ReparseStat",
            (),
            {
                "st_mode": stat.S_IFDIR,
                "st_file_attributes": app.REPARSE_POINT_ATTRIBUTE,
            },
        )()
        with patch.object(Path, "lstat", return_value=reparse_stat):
            self.assertTrue(app._is_redirected_path(Path("synthetic-junction")))

    def test_cleanup_rejects_redirected_local_root_before_deleting(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            project_root = Path(temporary_directory) / "project"
            outside_directory = Path(temporary_directory) / "outside"
            project_root.mkdir()
            outside_directory.mkdir()
            with patched_project_paths(project_root) as paths:
                write_json(
                    outside_directory / "linux_live.json",
                    [make_system("synthetic-linux", "Linux")],
                )
                write_json(
                    outside_directory / "windows_live.json",
                    [make_system("synthetic-windows", "Windows")],
                )
                write_json(paths["live_report"], {"stale": True})
                self._create_symlink_or_skip(
                    project_root / "local",
                    outside_directory,
                    target_is_directory=True,
                )

                with self.assertRaisesRegex(ValueError, "redirected"):
                    app.clear_live_outputs()

                self.assertTrue((outside_directory / "linux_live.json").is_file())
                self.assertTrue((outside_directory / "windows_live.json").is_file())
                self.assertTrue(paths["live_report"].is_file())

    def test_cleanup_rejects_redirected_report_parent_before_deleting(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            project_root = Path(temporary_directory) / "project"
            outside_directory = Path(temporary_directory) / "outside"
            project_root.mkdir()
            outside_directory.mkdir()
            with patched_project_paths(project_root) as paths:
                write_json(
                    paths["linux_live"],
                    [make_system("synthetic-linux", "Linux")],
                )
                write_json(
                    paths["windows_live"],
                    [make_system("synthetic-windows", "Windows")],
                )
                outside_report = outside_directory / "security_report.txt"
                outside_report.write_text("stale report", encoding="utf-8")
                output_root = project_root / "output"
                output_root.mkdir()
                self._create_symlink_or_skip(
                    output_root / "live",
                    outside_directory,
                    target_is_directory=True,
                )

                with self.assertRaisesRegex(ValueError, "redirected"):
                    app.clear_live_outputs()

                self.assertTrue(paths["linux_live"].is_file())
                self.assertTrue(paths["windows_live"].is_file())
                self.assertEqual(
                    outside_report.read_text(encoding="utf-8"),
                    "stale report",
                )

    def test_cleanup_rejects_redirected_report_file_before_deleting(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            project_root = Path(temporary_directory) / "project"
            outside_directory = Path(temporary_directory) / "outside"
            project_root.mkdir()
            outside_directory.mkdir()
            with patched_project_paths(project_root) as paths:
                write_json(
                    paths["linux_live"],
                    [make_system("synthetic-linux", "Linux")],
                )
                write_json(
                    paths["windows_live"],
                    [make_system("synthetic-windows", "Windows")],
                )
                outside_report = outside_directory / "security_report.txt"
                outside_report.write_text("stale report", encoding="utf-8")
                paths["live_report"].parent.mkdir(parents=True)
                self._create_symlink_or_skip(paths["live_report"], outside_report)

                with self.assertRaisesRegex(ValueError, "redirected"):
                    app.clear_live_outputs()

                self.assertTrue(paths["linux_live"].is_file())
                self.assertTrue(paths["windows_live"].is_file())
                self.assertEqual(
                    outside_report.read_text(encoding="utf-8"),
                    "stale report",
                )

    def test_collectors_reject_destination_symlinks_before_execution(self):
        for collector in LIVE_COLLECTORS:
            with self.subTest(collector=collector["name"]):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    project_root = Path(temporary_directory) / "project"
                    outside_directory = Path(temporary_directory) / "outside"
                    project_root.mkdir()
                    outside_directory.mkdir()
                    with patched_project_paths(project_root) as paths:
                        paths["linux_live"].parent.mkdir(parents=True)
                        outside_file = outside_directory / "sentinel.json"
                        outside_file.write_text("sentinel", encoding="utf-8")
                        self._create_symlink_or_skip(
                            paths[collector["path_key"]],
                            outside_file,
                        )

                        with (
                            patch.object(
                                app.shutil,
                                "which",
                                return_value=collector["executable"],
                            ) as which,
                            patch.object(app.subprocess, "run") as run,
                        ):
                            with self.assertRaisesRegex(ValueError, "redirected"):
                                collector["function"]()

                        which.assert_not_called()
                        run.assert_not_called()
                        self.assertEqual(
                            outside_file.read_text(encoding="utf-8"),
                            "sentinel",
                        )


class LiveWorkflowTests(unittest.TestCase):
    def _seed_stale_live_outputs(self, paths):
        write_json(paths["linux_live"], [make_system("stale-linux", "Linux")])
        write_json(paths["windows_live"], [make_system("stale-windows", "Windows")])
        paths["live_report"].parent.mkdir(parents=True, exist_ok=True)
        paths["live_report"].write_text("stale report", encoding="utf-8")

    def _collect_fresh(self, path, systems):
        write_json(path, systems)
        return systems

    def test_successful_live_analysis_clears_stale_files_and_writes_report(self):
        linux = [make_system("synthetic-linux", "Linux", False, 10)]
        windows = [make_system("synthetic-windows", "Windows", True, 20)]

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                self._seed_stale_live_outputs(paths)

                def collect_linux():
                    self.assertFalse(paths["linux_live"].exists())
                    self.assertFalse(paths["windows_live"].exists())
                    self.assertFalse(paths["live_report"].exists())
                    return self._collect_fresh(paths["linux_live"], linux)

                def collect_windows():
                    self.assertTrue(paths["linux_live"].is_file())
                    self.assertFalse(paths["windows_live"].exists())
                    self.assertFalse(paths["live_report"].exists())
                    return self._collect_fresh(paths["windows_live"], windows)

                stdout = io.StringIO()
                stderr = io.StringIO()
                with (
                    patch.object(app, "collect_linux_live_data", side_effect=collect_linux),
                    patch.object(app, "collect_windows_live_data", side_effect=collect_windows),
                    redirect_stdout(stdout),
                    redirect_stderr(stderr),
                ):
                    result = app.main(["--live"])

                self.assertEqual(result, 0)
                self.assertEqual(stderr.getvalue(), "")
                report = paths["live_report"].read_text(encoding="utf-8")
                self.assertIn(
                    "Data source: Live collection (real system data)", report
                )
                self.assertIn("Total systems: 2", report)
                self.assertIn("Total findings: 2", report)
                self.assertIn("HIGH findings: 1", report)
                self.assertIn("WARNING findings: 1", report)
                self.assertIn("synthetic-linux | R1 | HIGH", report)
                self.assertIn("synthetic-linux | R2 | WARNING", report)
                self.assertIn(str(paths["live_report"]), stdout.getvalue())

    def test_invalid_live_counts_os_and_duplicate_hosts_do_not_write_report(self):
        linux = make_system("synthetic-linux", "Linux")
        windows = make_system("synthetic-windows", "Windows")
        cases = (
            ("missing Linux result", [], [windows]),
            ("extra Windows result", [linux], [windows, make_system("windows-2", "Windows")]),
            ("unexpected Linux OS", [make_system("wrong-os", "Windows")], [windows]),
            ("unexpected Windows OS", [linux], [make_system("wrong-os", "Linux")]),
            (
                "duplicate hostname",
                [make_system("synthetic-shared", "Linux")],
                [make_system("synthetic-shared", "Windows")],
            ),
        )

        for name, linux_data, windows_data in cases:
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        self._seed_stale_live_outputs(paths)
                        stdout = io.StringIO()
                        stderr = io.StringIO()
                        with (
                            patch.object(
                                app,
                                "collect_linux_live_data",
                                side_effect=lambda: self._collect_fresh(
                                    paths["linux_live"], linux_data
                                ),
                            ),
                            patch.object(
                                app,
                                "collect_windows_live_data",
                                side_effect=lambda: self._collect_fresh(
                                    paths["windows_live"], windows_data
                                ),
                            ),
                            patch.object(app, "analyze_system") as analyze,
                            redirect_stdout(stdout),
                            redirect_stderr(stderr),
                        ):
                            result = app.main(["--live"])

                        self.assertEqual(result, 1)
                        self.assertFalse(paths["live_report"].exists())
                        analyze.assert_not_called()
                        self.assertIn("Error:", stderr.getvalue())

    def test_case_insensitive_duplicate_detection_preserves_original_hostname(self):
        linux = [make_system("Synthetic-Node", "Linux")]
        windows = [make_system("synthetic-node", "Windows")]

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                paths["linux_live"].parent.mkdir(parents=True)
                stderr = io.StringIO()
                with (
                    patch.object(
                        app,
                        "collect_linux_live_data",
                        return_value=linux,
                    ),
                    patch.object(
                        app,
                        "collect_windows_live_data",
                        return_value=windows,
                    ),
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(stderr),
                ):
                    result = app.main(["--live"])

                self.assertEqual(result, 1)
                self.assertIn(
                    "Duplicate hostname detected: synthetic-node",
                    stderr.getvalue(),
                )
                self.assertEqual(linux[0]["hostname"], "Synthetic-Node")
                self.assertEqual(windows[0]["hostname"], "synthetic-node")
                self.assertFalse(paths["live_report"].exists())

    def test_failed_live_collector_never_analyzes_stale_data_or_writes_report(self):
        linux = [make_system("synthetic-linux", "Linux")]

        for failed_collector in ("linux", "windows"):
            with self.subTest(collector=failed_collector):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        self._seed_stale_live_outputs(paths)

                        def collect_linux():
                            self.assertFalse(paths["linux_live"].exists())
                            self.assertFalse(paths["windows_live"].exists())
                            self.assertFalse(paths["live_report"].exists())
                            if failed_collector == "linux":
                                raise subprocess.CalledProcessError(
                                    1, ["synthetic-linux-collector"]
                                )
                            return self._collect_fresh(paths["linux_live"], linux)

                        def collect_windows():
                            self.assertTrue(paths["linux_live"].is_file())
                            self.assertFalse(paths["windows_live"].exists())
                            self.assertFalse(paths["live_report"].exists())
                            raise subprocess.CalledProcessError(
                                1, ["synthetic-windows-collector"]
                            )

                        stdout = io.StringIO()
                        stderr = io.StringIO()
                        with (
                            patch.object(
                                app,
                                "collect_linux_live_data",
                                side_effect=collect_linux,
                            ),
                            patch.object(
                                app,
                                "collect_windows_live_data",
                                side_effect=collect_windows,
                            ) as windows_collector,
                            patch.object(app, "analyze_system") as analyze,
                            redirect_stdout(stdout),
                            redirect_stderr(stderr),
                        ):
                            result = app.main(["--live"])

                        self.assertEqual(result, 1)
                        self.assertFalse(paths["live_report"].exists())
                        analyze.assert_not_called()
                        if failed_collector == "linux":
                            windows_collector.assert_not_called()

    def test_keyboard_interrupt_is_reported_without_creating_report(self):
        for interrupted_collector in ("linux", "windows"):
            with self.subTest(collector=interrupted_collector):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        self._seed_stale_live_outputs(paths)
                        linux = [make_system("synthetic-linux", "Linux")]

                        def collect_linux():
                            if interrupted_collector == "linux":
                                raise KeyboardInterrupt
                            return self._collect_fresh(paths["linux_live"], linux)

                        def collect_windows():
                            raise KeyboardInterrupt

                        stderr = io.StringIO()
                        with (
                            patch.object(
                                app,
                                "collect_linux_live_data",
                                side_effect=collect_linux,
                            ),
                            patch.object(
                                app,
                                "collect_windows_live_data",
                                side_effect=collect_windows,
                            ),
                            redirect_stderr(stderr),
                            redirect_stdout(io.StringIO()),
                        ):
                            result = app.main(["--live"])

                        self.assertEqual(result, 1)
                        self.assertFalse(paths["live_report"].exists())
                        self.assertIn("cancelled by user", stderr.getvalue())


class SnapshotGenerationTests(unittest.TestCase):
    def _run_live_workflow(
        self,
        linux_result,
        windows_result,
        snapshot=True,
        report_failure=None,
        fail_temporary_cleanup=False,
    ):
        def collector_action(result):
            def collect():
                if isinstance(result, BaseException):
                    raise result
                return result

            return collect

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                paths["linux_live"].parent.mkdir(parents=True)
                stdout = io.StringIO()
                stderr = io.StringIO()
                real_create_snapshot = app.create_snapshot
                real_validate_snapshot = app.validate_snapshot
                real_save_snapshot = app.save_snapshot
                real_write_text = Path.write_text
                real_unlink = Path.unlink

                def save_after_report(snapshot_data, destination):
                    self.assertTrue(paths["live_report"].is_file())
                    return real_save_snapshot(snapshot_data, destination)

                def write_report(path, data, *args, **kwargs):
                    if path == paths["live_report"] and report_failure is not None:
                        raise report_failure
                    return real_write_text(path, data, *args, **kwargs)

                def unlink_temporary_file(path, *args, **kwargs):
                    if (
                        fail_temporary_cleanup
                        and path.parent == paths["base"] / "local" / "snapshots"
                        and path.suffix == ".tmp"
                    ):
                        raise PermissionError("synthetic temporary cleanup failure")
                    return real_unlink(path, *args, **kwargs)

                with (
                    patch.object(Path, "write_text", new=write_report),
                    patch.object(Path, "unlink", new=unlink_temporary_file),
                    patch.object(
                        app,
                        "collect_linux_live_data",
                        side_effect=collector_action(linux_result),
                    ),
                    patch.object(
                        app,
                        "collect_windows_live_data",
                        side_effect=collector_action(windows_result),
                    ),
                    patch.object(
                        app,
                        "create_snapshot",
                        wraps=real_create_snapshot,
                    ) as create_snapshot,
                    patch.object(
                        app,
                        "validate_snapshot",
                        wraps=real_validate_snapshot,
                    ) as validate_snapshot,
                    patch.object(
                        app,
                        "save_snapshot",
                        side_effect=save_after_report,
                    ) as save_snapshot,
                    redirect_stdout(stdout),
                    redirect_stderr(stderr),
                ):
                    arguments = ["--live", "--snapshot"] if snapshot else ["--live"]
                    result = app.main(arguments)

                snapshot_directory = paths["base"] / "local" / "snapshots"
                snapshot_files = (
                    sorted(snapshot_directory.glob("*.json"))
                    if snapshot_directory.is_dir()
                    else []
                )
                temporary_files = (
                    sorted(snapshot_directory.glob("*.tmp"))
                    if snapshot_directory.is_dir()
                    else []
                )
                snapshot_state = {
                    "directory_created": snapshot_directory.is_dir(),
                    "expected_directory": str(snapshot_directory.resolve()),
                    "file_names": tuple(path.name for path in snapshot_files),
                    "contents": tuple(
                        json.loads(path.read_text(encoding="utf-8"))
                        for path in snapshot_files
                    ),
                    "temporary_file_names": tuple(
                        path.name for path in temporary_files
                    ),
                    "save_snapshot": save_snapshot,
                }
                return (
                    result,
                    create_snapshot,
                    validate_snapshot,
                    stdout.getvalue(),
                    stderr.getvalue(),
                    snapshot_state,
                )

    def test_valid_live_collection_persists_snapshot_once(self):
        linux = [make_system("synthetic-linux", "Linux")]
        windows = [make_system("synthetic-windows", "Windows")]

        (
            result,
            create_snapshot,
            validate_snapshot,
            stdout,
            stderr,
            snapshot_state,
        ) = self._run_live_workflow(linux, windows)

        self.assertEqual(result, 0)
        create_snapshot.assert_called_once_with(linux + windows)
        validate_snapshot.assert_called_once()
        generated_snapshot = validate_snapshot.call_args.args[0]
        self.assertIsInstance(generated_snapshot, dict)
        self.assertEqual(generated_snapshot["systems"], linux + windows)
        save_snapshot = snapshot_state["save_snapshot"]
        save_snapshot.assert_called_once()
        self.assertIs(save_snapshot.call_args.args[0], generated_snapshot)
        self.assertEqual(
            save_snapshot.call_args.args[1].parent,
            Path(snapshot_state["expected_directory"]),
        )
        self.assertEqual(
            snapshot_state["file_names"],
            (f"{generated_snapshot['snapshot_id']}.json",),
        )
        self.assertEqual(snapshot_state["contents"], (generated_snapshot,))
        self.assertEqual(snapshot_state["temporary_file_names"], ())
        self.assertIn(
            f"Snapshot {generated_snapshot['snapshot_id']} saved successfully.",
            stdout,
        )
        self.assertNotIn("persistence is not yet enabled", stdout)
        self.assertEqual(stderr, "")
        self.assertTrue(snapshot_state["directory_created"])

    def test_live_collection_without_snapshot_flag_skips_snapshot_generation(self):
        (
            result,
            create_snapshot,
            validate_snapshot,
            stdout,
            stderr,
            snapshot_state,
        ) = self._run_live_workflow(
            [make_system("synthetic-linux", "Linux")],
            [make_system("synthetic-windows", "Windows")],
            snapshot=False,
        )

        self.assertEqual(result, 0)
        create_snapshot.assert_not_called()
        validate_snapshot.assert_not_called()
        snapshot_state["save_snapshot"].assert_not_called()
        self.assertFalse(snapshot_state["directory_created"])
        self.assertEqual(snapshot_state["file_names"], ())
        self.assertNotIn("Snapshot generated", stdout)
        self.assertEqual(stderr, "")

    def test_linux_collector_failure_prevents_snapshot_generation(self):
        result, create_snapshot, _, _, stderr, snapshot_state = self._run_live_workflow(
            subprocess.CalledProcessError(1, ["synthetic-linux-collector"]),
            [make_system("synthetic-windows", "Windows")],
        )

        self.assertEqual(result, 1)
        create_snapshot.assert_not_called()
        snapshot_state["save_snapshot"].assert_not_called()
        self.assertEqual(snapshot_state["file_names"], ())
        self.assertIn("Error:", stderr)

    def test_windows_collector_failure_prevents_snapshot_generation(self):
        result, create_snapshot, _, _, stderr, snapshot_state = self._run_live_workflow(
            [make_system("synthetic-linux", "Linux")],
            subprocess.CalledProcessError(1, ["synthetic-windows-collector"]),
        )

        self.assertEqual(result, 1)
        create_snapshot.assert_not_called()
        snapshot_state["save_snapshot"].assert_not_called()
        self.assertEqual(snapshot_state["file_names"], ())
        self.assertIn("Error:", stderr)

    def test_missing_collector_output_prevents_snapshot_generation(self):
        result, create_snapshot, _, _, stderr, snapshot_state = self._run_live_workflow(
            FileNotFoundError("synthetic collector output missing"),
            [make_system("synthetic-windows", "Windows")],
        )

        self.assertEqual(result, 1)
        create_snapshot.assert_not_called()
        snapshot_state["save_snapshot"].assert_not_called()
        self.assertEqual(snapshot_state["file_names"], ())
        self.assertIn("Error:", stderr)

    def test_malformed_collector_json_prevents_snapshot_generation(self):
        result, create_snapshot, _, _, stderr, snapshot_state = self._run_live_workflow(
            json.JSONDecodeError("invalid synthetic JSON", "{", 0),
            [make_system("synthetic-windows", "Windows")],
        )

        self.assertEqual(result, 1)
        create_snapshot.assert_not_called()
        snapshot_state["save_snapshot"].assert_not_called()
        self.assertEqual(snapshot_state["file_names"], ())
        self.assertIn("Error:", stderr)

    def test_incorrect_live_system_count_prevents_snapshot_generation(self):
        result, create_snapshot, _, _, stderr, snapshot_state = self._run_live_workflow(
            [
                make_system("synthetic-linux-1", "Linux"),
                make_system("synthetic-linux-2", "Linux"),
            ],
            [make_system("synthetic-windows", "Windows")],
        )

        self.assertEqual(result, 1)
        create_snapshot.assert_not_called()
        snapshot_state["save_snapshot"].assert_not_called()
        self.assertEqual(snapshot_state["file_names"], ())
        self.assertIn("Error:", stderr)

    def test_invalid_firewall_field_prevents_snapshot_generation(self):
        result, create_snapshot, _, _, stderr, snapshot_state = self._run_live_workflow(
            [make_system("synthetic-linux", "Linux", firewall_enabled="true")],
            [make_system("synthetic-windows", "Windows")],
        )

        self.assertEqual(result, 1)
        create_snapshot.assert_not_called()
        snapshot_state["save_snapshot"].assert_not_called()
        self.assertEqual(snapshot_state["file_names"], ())
        self.assertIn("Error:", stderr)

    def test_invalid_disk_percentage_prevents_snapshot_generation(self):
        result, create_snapshot, _, _, stderr, snapshot_state = self._run_live_workflow(
            [make_system("synthetic-linux", "Linux", disk_free_percent=101)],
            [make_system("synthetic-windows", "Windows")],
        )

        self.assertEqual(result, 1)
        create_snapshot.assert_not_called()
        snapshot_state["save_snapshot"].assert_not_called()
        self.assertEqual(snapshot_state["file_names"], ())
        self.assertIn("Error:", stderr)

    def test_incorrect_source_os_prevents_snapshot_generation(self):
        result, create_snapshot, _, _, stderr, snapshot_state = self._run_live_workflow(
            [make_system("synthetic-linux", "Windows")],
            [make_system("synthetic-windows", "Windows")],
        )

        self.assertEqual(result, 1)
        create_snapshot.assert_not_called()
        snapshot_state["save_snapshot"].assert_not_called()
        self.assertEqual(snapshot_state["file_names"], ())
        self.assertIn("Error:", stderr)

    def test_case_insensitive_duplicate_hostnames_prevent_snapshot_generation(self):
        result, create_snapshot, _, _, stderr, snapshot_state = self._run_live_workflow(
            [make_system("Synthetic-Node", "Linux")],
            [make_system("synthetic-node", "Windows")],
        )

        self.assertEqual(result, 1)
        create_snapshot.assert_not_called()
        snapshot_state["save_snapshot"].assert_not_called()
        self.assertEqual(snapshot_state["file_names"], ())
        self.assertIn("Error:", stderr)

    def test_report_writing_failure_prevents_snapshot_generation_and_publication(self):
        result, create_snapshot, _, stdout, stderr, snapshot_state = (
            self._run_live_workflow(
                [make_system("synthetic-linux", "Linux")],
                [make_system("synthetic-windows", "Windows")],
                report_failure=OSError("synthetic report write failure"),
            )
        )

        self.assertEqual(result, 1)
        create_snapshot.assert_not_called()
        snapshot_state["save_snapshot"].assert_not_called()
        self.assertEqual(snapshot_state["file_names"], ())
        self.assertNotIn("Snapshot ", stdout)
        self.assertIn("synthetic report write failure", stderr)
        self.assertNotIn("Security report was updated", stderr)

    def test_publication_failure_has_no_misleading_success_message(self):
        with patch.object(
            snapshot_module.os,
            "link",
            side_effect=OSError("synthetic publication failure"),
        ):
            result, create_snapshot, _, stdout, stderr, snapshot_state = (
                self._run_live_workflow(
                    [make_system("synthetic-linux", "Linux")],
                    [make_system("synthetic-windows", "Windows")],
                )
            )

        self.assertEqual(result, 1)
        create_snapshot.assert_called_once()
        snapshot_state["save_snapshot"].assert_called_once()
        self.assertEqual(snapshot_state["file_names"], ())
        self.assertEqual(snapshot_state["temporary_file_names"], ())
        self.assertNotIn("saved successfully", stdout)
        self.assertIn("synthetic publication failure", stderr)
        self.assertIn("Security report was updated", stderr)

    def test_cleanup_failure_reports_published_snapshot_without_success_message(self):
        result, create_snapshot, _, stdout, stderr, snapshot_state = (
            self._run_live_workflow(
                [make_system("synthetic-linux", "Linux")],
                [make_system("synthetic-windows", "Windows")],
                fail_temporary_cleanup=True,
            )
        )

        self.assertEqual(result, 1)
        create_snapshot.assert_called_once()
        snapshot_state["save_snapshot"].assert_called_once()
        self.assertEqual(len(snapshot_state["file_names"]), 1)
        self.assertEqual(len(snapshot_state["contents"]), 1)
        self.assertEqual(len(snapshot_state["temporary_file_names"]), 1)
        self.assertIn("published successfully", stderr)
        self.assertIn("temporary-file cleanup failed", stderr)
        self.assertNotIn("saved successfully", stdout)
        self.assertIn("Security report was updated", stderr)


class SnapshotDestinationTests(unittest.TestCase):
    def test_prepare_snapshot_destination_returns_confined_destination(self):
        snapshot_id = "20251218T120000123456Z"
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                destination = app.prepare_snapshot_destination(snapshot_id)

                expected_directory = paths["base"] / "local" / "snapshots"
                self.assertEqual(
                    destination,
                    expected_directory.resolve() / f"{snapshot_id}.json",
                )
                self.assertTrue(expected_directory.is_dir())

    def test_prepare_snapshot_destination_preserves_existing_snapshot(self):
        snapshot_id = "20251218T120000123456Z"
        original_content = b"existing snapshot content\n"
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                snapshot_directory = paths["base"] / "local" / "snapshots"
                snapshot_directory.mkdir(parents=True)
                existing_snapshot = snapshot_directory / f"{snapshot_id}.json"
                existing_snapshot.write_bytes(original_content)

                destination = app.prepare_snapshot_destination(snapshot_id)

                self.assertEqual(destination, existing_snapshot.resolve())
                self.assertEqual(existing_snapshot.read_bytes(), original_content)

    def test_prepare_snapshot_destination_rejects_path_traversal_ids(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory):
                for snapshot_id in ("../outside", "..\\outside", "20251218/../../x"):
                    with self.subTest(snapshot_id=snapshot_id):
                        with self.assertRaises(ValueError):
                            app.prepare_snapshot_destination(snapshot_id)

    def test_prepare_snapshot_destination_rejects_invalid_snapshot_id(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory):
                with self.assertRaises(ValueError):
                    app.prepare_snapshot_destination("not-a-snapshot-id")

    def test_prepare_snapshot_destination_rejects_non_directory_local_path(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                local_path = paths["base"] / "local"
                local_path.write_text("not a directory", encoding="utf-8")

                with self.assertRaisesRegex(ValueError, "not a directory"):
                    app.prepare_snapshot_destination("20251218T120000123456Z")

    def test_prepare_snapshot_destination_rejects_non_directory_snapshots_path(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                local_path = paths["base"] / "local"
                local_path.mkdir()
                (local_path / "snapshots").write_text(
                    "not a directory",
                    encoding="utf-8",
                )

                with self.assertRaisesRegex(ValueError, "not a directory"):
                    app.prepare_snapshot_destination("20251218T120000123456Z")

    def test_prepare_snapshot_destination_rejects_redirected_directories(self):
        snapshot_id = "20251218T120000123456Z"
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                local_path = paths["base"] / "local"
                local_path.mkdir()
                snapshots_path = local_path / "snapshots"

                for redirected_path in (local_path, snapshots_path):
                    with self.subTest(path=redirected_path):
                        with patch.object(
                            app,
                            "_is_redirected_path",
                            side_effect=lambda path, target=redirected_path: (
                                Path(path) == target
                            ),
                        ):
                            with self.assertRaisesRegex(ValueError, "redirected"):
                                app.prepare_snapshot_destination(snapshot_id)


class DriftReportPersistenceTests(unittest.TestCase):
    def test_creates_missing_directories_and_writes_exact_utf8_lf_bytes(self):
        report_text = "SECURITY DRIFT REPORT\nRésumé — Δ\n"
        expected_bytes = report_text.encode("utf-8")

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                self.assertFalse((paths["base"] / "output").exists())

                published_path = app.publish_drift_report(report_text)

                self.assertEqual(published_path, paths["live_drift_report"])
                self.assertEqual(published_path.read_bytes(), expected_bytes)
                self.assertTrue((paths["base"] / "output").is_dir())
                self.assertTrue(published_path.parent.is_dir())

    def test_replaces_existing_report_and_preserves_other_reports_and_temp_files(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                report_path = paths["live_drift_report"]
                report_path.parent.mkdir(parents=True)
                report_path.write_bytes(b"previous drift report")

                security_report = paths["live_report"]
                security_report.write_bytes(b"existing live security report")
                simulated_report = paths["report"]
                simulated_report.parent.mkdir(parents=True, exist_ok=True)
                simulated_report.write_bytes(b"existing simulated report")
                unrelated_temporary = report_path.parent / "unrelated.tmp"
                unrelated_temporary.write_bytes(b"keep this file")
                security_contents = security_report.read_bytes()
                simulated_contents = simulated_report.read_bytes()
                new_report = "replacement report\n"

                result = app.publish_drift_report(new_report)

                self.assertEqual(result, report_path)
                self.assertEqual(report_path.read_bytes(), new_report.encode("utf-8"))
                self.assertEqual(security_report.read_bytes(), security_contents)
                self.assertEqual(simulated_report.read_bytes(), simulated_contents)
                self.assertEqual(
                    unrelated_temporary.read_bytes(),
                    b"keep this file",
                )
                self.assertEqual(
                    [
                        path.name
                        for path in report_path.parent.glob(".drift_report.*.tmp")
                    ],
                    [],
                )

    def test_rejects_destination_outside_output_live(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                outside_path = paths["base"] / "reports" / "drift_report.txt"
                with patch.object(app, "LIVE_DRIFT_REPORT_FILE", outside_path):
                    with self.assertRaises(ValueError):
                        app.publish_drift_report("synthetic report\n")

                self.assertFalse(outside_path.parent.exists())
                self.assertFalse((paths["base"] / "output").exists())

    def test_rejects_redirected_output_directories_and_destination(self):
        for component in ("output", "live", "destination"):
            with self.subTest(component=component):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        report_path = paths["live_drift_report"]
                        report_path.parent.mkdir(parents=True)
                        report_path.write_bytes(b"preserve me")
                        redirected_path = {
                            "output": paths["base"] / "output",
                            "live": report_path.parent,
                            "destination": report_path,
                        }[component]

                        with (
                            patch.object(
                                app,
                                "_is_redirected_path",
                                side_effect=lambda path: (
                                    Path(path) == redirected_path
                                ),
                            ),
                            patch.object(
                                app.tempfile,
                                "NamedTemporaryFile",
                            ) as create_temp,
                        ):
                            with self.assertRaisesRegex(ValueError, "redirected"):
                                app.publish_drift_report("new report\n")

                        create_temp.assert_not_called()
                        self.assertEqual(report_path.read_bytes(), b"preserve me")

    def test_rejects_symbolic_link_destination_without_modifying_target(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            synthetic_root = Path(temporary_directory)
            project_root = synthetic_root / "project"
            project_root.mkdir()
            outside_sentinel = synthetic_root / "outside-sentinel.bin"
            sentinel_contents = b"synthetic outside sentinel"
            outside_sentinel.write_bytes(sentinel_contents)

            with patched_project_paths(project_root) as paths:
                report_path = paths["live_drift_report"]
                report_path.parent.mkdir(parents=True)
                try:
                    report_path.symlink_to(outside_sentinel)
                except NotImplementedError as error:
                    self.skipTest(f"Symbolic links are unavailable: {error}")
                except OSError as error:
                    unsupported_errnos = {errno.EACCES, errno.EPERM}
                    for name in ("ENOSYS", "ENOTSUP", "EOPNOTSUPP"):
                        error_number = getattr(errno, name, None)
                        if error_number is not None:
                            unsupported_errnos.add(error_number)
                    if (
                        error.errno in unsupported_errnos
                        or getattr(error, "winerror", None) in (5, 50, 1314)
                    ):
                        self.skipTest(
                            f"Symbolic link creation is unavailable: {error}"
                        )
                    raise

                original_link_target = report_path.readlink()
                try:
                    with self.assertRaisesRegex(ValueError, "redirected"):
                        app.publish_drift_report(
                            "synthetic replacement report\n"
                        )

                    self.assertEqual(
                        outside_sentinel.read_bytes(),
                        sentinel_contents,
                    )
                    self.assertTrue(report_path.is_symlink())
                    self.assertEqual(
                        report_path.readlink(),
                        original_link_target,
                    )
                    self.assertTrue(report_path.samefile(outside_sentinel))
                    self.assertEqual(
                        list(
                            report_path.parent.glob(".drift_report.*.tmp")
                        ),
                        [],
                    )
                finally:
                    if report_path.is_symlink():
                        report_path.unlink()

    def test_rejects_non_directory_parents_and_directory_destination(self):
        for component in ("output", "live", "destination"):
            with self.subTest(component=component):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        output_directory = paths["base"] / "output"
                        if component == "output":
                            output_directory.write_bytes(b"not a directory")
                            preserved_path = output_directory
                        else:
                            output_directory.mkdir()
                            live_directory = output_directory / "live"
                            if component == "live":
                                live_directory.write_bytes(b"not a directory")
                                preserved_path = live_directory
                            else:
                                live_directory.mkdir()
                                paths["live_drift_report"].mkdir()
                                preserved_path = paths["live_drift_report"]
                        before = (
                            preserved_path.read_bytes()
                            if preserved_path.is_file()
                            else None
                        )

                        with self.assertRaises(ValueError):
                            app.publish_drift_report("synthetic report\n")

                        self.assertEqual(
                            preserved_path.read_bytes()
                            if preserved_path.is_file()
                            else None,
                            before,
                        )
                        self.assertEqual(
                            preserved_path.is_dir(),
                            component == "destination",
                        )

    def test_rejects_non_regular_destination(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                report_path = paths["live_drift_report"]
                report_path.parent.mkdir(parents=True)
                report_path.write_bytes(b"synthetic special file")
                real_lstat = Path.lstat

                def report_fifo(path, *args, **kwargs):
                    if path == report_path:
                        return SimpleNamespace(
                            st_mode=stat.S_IFIFO | 0o600,
                            st_file_attributes=0,
                        )
                    return real_lstat(path, *args, **kwargs)

                with (
                    patch.object(Path, "lstat", new=report_fifo),
                    patch.object(
                        app.tempfile,
                        "NamedTemporaryFile",
                    ) as create_temp,
                ):
                    with self.assertRaisesRegex(ValueError, "regular file"):
                        app.publish_drift_report("new report\n")

                create_temp.assert_not_called()
                self.assertEqual(report_path.read_bytes(), b"synthetic special file")

    def test_invalid_utf8_encoding_fails_before_filesystem_changes(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                with self.assertRaises(UnicodeEncodeError):
                    app.publish_drift_report("invalid surrogate: \ud800")

                self.assertFalse((paths["base"] / "output").exists())

    def test_temporary_file_creation_failure_preserves_existing_report(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                report_path = paths["live_drift_report"]
                report_path.parent.mkdir(parents=True)
                report_path.write_bytes(b"previous report")

                with patch.object(
                    app.tempfile,
                    "NamedTemporaryFile",
                    side_effect=PermissionError("synthetic temp creation failure"),
                ):
                    with self.assertRaisesRegex(
                        PermissionError,
                        "synthetic temp creation failure",
                    ):
                        app.publish_drift_report("replacement\n")

                self.assertEqual(report_path.read_bytes(), b"previous report")
                self.assertEqual(
                    list(report_path.parent.glob(".drift_report.*.tmp")),
                    [],
                )

    def test_temporary_write_and_incomplete_write_failures_clean_up(self):
        for failure in ("write", "incomplete"):
            with self.subTest(failure=failure):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        report_path = paths["live_drift_report"]
                        report_path.parent.mkdir(parents=True)
                        report_path.write_bytes(b"previous report")
                        created_paths = []
                        real_named_temporary_file = app.tempfile.NamedTemporaryFile

                        def create_partial_writer(*args, **kwargs):
                            real_file = real_named_temporary_file(*args, **kwargs)
                            created_paths.append(Path(real_file.name))

                            class PartialWriter:
                                name = real_file.name

                                def __enter__(self):
                                    real_file.__enter__()
                                    return self

                                def __exit__(self, exc_type, exc_value, traceback):
                                    return real_file.__exit__(
                                        exc_type,
                                        exc_value,
                                        traceback,
                                    )

                                def write(self, data):
                                    partial = data[:1] if failure == "write" else data[:-1]
                                    real_file.write(partial)
                                    if failure == "write":
                                        raise OSError("synthetic temp write failure")
                                    return len(data) - 1

                                def flush(self):
                                    return real_file.flush()

                            return PartialWriter()

                        with patch.object(
                            app.tempfile,
                            "NamedTemporaryFile",
                            side_effect=create_partial_writer,
                        ):
                            with self.assertRaises(OSError):
                                app.publish_drift_report("replacement report\n")

                        self.assertEqual(report_path.read_bytes(), b"previous report")
                        self.assertEqual(len(created_paths), 1)
                        self.assertFalse(created_paths[0].exists())
                        self.assertEqual(
                            list(report_path.parent.glob(".drift_report.*.tmp")),
                            [],
                        )

    def test_replace_failure_preserves_report_and_cleans_temporary_file(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                report_path = paths["live_drift_report"]
                report_path.parent.mkdir(parents=True)
                report_path.write_bytes(b"previous report")
                unrelated_temporary = report_path.parent / "unrelated.tmp"
                unrelated_temporary.write_bytes(b"unrelated")

                with patch.object(
                    app.os,
                    "replace",
                    side_effect=OSError("synthetic replacement failure"),
                ):
                    with self.assertRaisesRegex(
                        OSError,
                        "synthetic replacement failure",
                    ):
                        app.publish_drift_report("replacement report\n")

                self.assertEqual(report_path.read_bytes(), b"previous report")
                self.assertEqual(unrelated_temporary.read_bytes(), b"unrelated")
                self.assertEqual(
                    list(report_path.parent.glob(".drift_report.*.tmp")),
                    [],
                )

    def test_cleanup_failure_does_not_mask_original_failure(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                report_path = paths["live_drift_report"]
                report_path.parent.mkdir(parents=True)
                report_path.write_bytes(b"previous report")
                created_paths = []
                real_named_temporary_file = app.tempfile.NamedTemporaryFile
                real_unlink = Path.unlink

                def record_temporary_file(*args, **kwargs):
                    temporary_file = real_named_temporary_file(*args, **kwargs)
                    created_paths.append(Path(temporary_file.name))
                    return temporary_file

                def fail_temporary_cleanup(path, *args, **kwargs):
                    if path in created_paths:
                        raise OSError("synthetic cleanup failure")
                    return real_unlink(path, *args, **kwargs)

                stderr = io.StringIO()
                with (
                    patch.object(
                        app.tempfile,
                        "NamedTemporaryFile",
                        side_effect=record_temporary_file,
                    ),
                    patch.object(
                        app.os,
                        "replace",
                        side_effect=OSError("synthetic original failure"),
                    ),
                    patch.object(
                        Path,
                        "unlink",
                        new=fail_temporary_cleanup,
                    ),
                    redirect_stderr(stderr),
                ):
                    with self.assertRaisesRegex(
                        OSError,
                        "synthetic original failure",
                    ):
                        app.publish_drift_report("replacement report\n")

                self.assertIn("synthetic cleanup failure", stderr.getvalue())
                self.assertEqual(report_path.read_bytes(), b"previous report")
                self.assertEqual(len(created_paths), 1)
                self.assertTrue(created_paths[0].is_file())
                created_paths[0].unlink()


class HistoricalSnapshotLoadingTests(unittest.TestCase):
    snapshot_id = "20251218T120000123456Z"
    alternate_snapshot_id = "20251218T120001123456Z"
    captured_at = "2025-12-18T12:00:00.123456Z"
    alternate_captured_at = "2025-12-18T12:00:01.123456Z"

    def _valid_snapshot(self, snapshot_id=None, captured_at=None):
        return {
            "schema_version": snapshot_module.SNAPSHOT_SCHEMA_VERSION,
            "snapshot_id": snapshot_id or self.snapshot_id,
            "captured_at": captured_at or self.captured_at,
            "source": "live",
            "systems": [
                make_system("synthetic-linux", "Linux"),
                make_system("synthetic-windows", "Windows"),
            ],
        }

    def _snapshot_directory(self, paths):
        return paths["base"] / "local" / "snapshots"

    def _write_snapshot(self, paths, snapshot_id, snapshot=None, content=None):
        snapshot_path = (
            self._snapshot_directory(paths) / f"{snapshot_id}.json"
        )
        snapshot_path.parent.mkdir(parents=True, exist_ok=True)
        if content is not None:
            snapshot_path.write_bytes(content)
        else:
            write_json(
                snapshot_path,
                self._valid_snapshot() if snapshot is None else snapshot,
            )
        return snapshot_path

    def _directory_state(self, directory):
        if not directory.exists():
            return None
        if not directory.is_dir():
            return ("not-directory", directory.read_bytes())
        return tuple(
            (
                path.name,
                path.read_bytes() if path.is_file() else "directory",
            )
            for path in sorted(directory.iterdir())
        )

    def test_valid_snapshot_is_preserved_and_fully_validated_before_return(self):
        snapshot = self._valid_snapshot()
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                snapshot_path = self._write_snapshot(
                    paths,
                    self.snapshot_id,
                    snapshot=snapshot,
                )
                original_content = snapshot_path.read_bytes()
                validation_order = []
                real_validate_snapshot = app.validate_snapshot
                real_validate_system = app.validate_system

                def validate_envelope(value):
                    validation_order.append("envelope")
                    return real_validate_snapshot(value)

                def validate_system_fields(system):
                    validation_order.append(system["hostname"])
                    return real_validate_system(system)

                with (
                    patch.object(
                        app,
                        "validate_snapshot",
                        side_effect=validate_envelope,
                    ) as validate_snapshot,
                    patch.object(
                        app,
                        "validate_system",
                        side_effect=validate_system_fields,
                    ) as validate_system,
                ):
                    loaded_snapshot = app.load_snapshot(self.snapshot_id)

                self.assertEqual(loaded_snapshot, snapshot)
                self.assertEqual(
                    validation_order,
                    ["envelope", "synthetic-linux", "synthetic-windows"],
                )
                validate_snapshot.assert_called_once_with(snapshot)
                self.assertEqual(validate_system.call_count, 2)
                self.assertEqual(snapshot_path.read_bytes(), original_content)

    def test_invalid_ids_and_traversal_are_rejected_before_json_loading(self):
        invalid_ids = (
            "not-a-snapshot-id",
            "../outside",
            "..\\outside",
            "20251218/../../outside",
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                with (
                    patch.object(app, "load_json_file") as load_json,
                    patch.object(
                        app,
                        "validate_live_output_path",
                    ) as validate_path,
                ):
                    for snapshot_id in invalid_ids:
                        with self.subTest(snapshot_id=snapshot_id):
                            with self.assertRaises(ValueError):
                                app.load_snapshot(snapshot_id)

                load_json.assert_not_called()
                validate_path.assert_not_called()
                self.assertFalse((paths["base"] / "local").exists())

    def test_missing_snapshot_directory_is_rejected_without_creation(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                with patch.object(app, "load_json_file") as load_json:
                    with self.assertRaises(ValueError):
                        app.load_snapshot(self.snapshot_id)

                load_json.assert_not_called()
                self.assertFalse((paths["base"] / "local").exists())

    def test_missing_file_does_not_fall_back_to_an_alternative_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                alternate_snapshot = self._valid_snapshot(
                    self.alternate_snapshot_id,
                    self.alternate_captured_at,
                )
                alternate_path = self._write_snapshot(
                    paths,
                    self.alternate_snapshot_id,
                    snapshot=alternate_snapshot,
                )
                before = self._directory_state(alternate_path.parent)

                with self.assertRaises(FileNotFoundError):
                    app.load_snapshot(self.snapshot_id)

                self.assertEqual(
                    self._directory_state(alternate_path.parent),
                    before,
                )
                self.assertFalse(
                    (alternate_path.parent / f"{self.snapshot_id}.json").exists()
                )

    def test_malformed_json_is_rejected_without_modifying_snapshot_files(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                snapshot_path = self._write_snapshot(
                    paths,
                    self.snapshot_id,
                    content=b"{",
                )
                before = self._directory_state(snapshot_path.parent)

                with self.assertRaises(json.JSONDecodeError):
                    app.load_snapshot(self.snapshot_id)

                self.assertEqual(
                    self._directory_state(snapshot_path.parent),
                    before,
                )

    def test_invalid_utf8_is_rejected_without_modifying_snapshot_files(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                snapshot_path = self._write_snapshot(
                    paths,
                    self.snapshot_id,
                    content=b"\xff",
                )
                before = self._directory_state(snapshot_path.parent)

                with self.assertRaises(UnicodeDecodeError):
                    app.load_snapshot(self.snapshot_id)

                self.assertEqual(
                    self._directory_state(snapshot_path.parent),
                    before,
                )

    def test_permission_errors_propagate_from_snapshot_read(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                snapshot_path = self._write_snapshot(paths, self.snapshot_id)
                before = self._directory_state(snapshot_path.parent)
                real_open = Path.open

                def deny_snapshot_open(path, *args, **kwargs):
                    if path == snapshot_path:
                        raise PermissionError("synthetic snapshot read denial")
                    return real_open(path, *args, **kwargs)

                with patch.object(Path, "open", new=deny_snapshot_open):
                    with self.assertRaisesRegex(
                        PermissionError,
                        "synthetic snapshot read denial",
                    ):
                        app.load_snapshot(self.snapshot_id)

                self.assertEqual(
                    self._directory_state(snapshot_path.parent),
                    before,
                )

    def test_unsupported_schema_versions_are_rejected_without_file_changes(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                for schema_version in (2, True, 1.0, "1"):
                    with self.subTest(schema_version=schema_version):
                        snapshot = self._valid_snapshot()
                        snapshot["schema_version"] = schema_version
                        snapshot_path = self._write_snapshot(
                            paths,
                            self.snapshot_id,
                            snapshot=snapshot,
                        )
                        before = self._directory_state(snapshot_path.parent)

                        with self.assertRaises(ValueError):
                            app.load_snapshot(self.snapshot_id)

                        self.assertEqual(
                            self._directory_state(snapshot_path.parent),
                            before,
                        )

    def test_internal_snapshot_id_must_match_requested_filename(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                mismatched_snapshot = self._valid_snapshot(
                    self.alternate_snapshot_id,
                    self.alternate_captured_at,
                )
                snapshot_path = self._write_snapshot(
                    paths,
                    self.snapshot_id,
                    snapshot=mismatched_snapshot,
                )
                before = self._directory_state(snapshot_path.parent)

                with self.assertRaisesRegex(ValueError, "does not match"):
                    app.load_snapshot(self.snapshot_id)

                self.assertEqual(
                    self._directory_state(snapshot_path.parent),
                    before,
                )

    def test_invalid_system_fields_are_rejected_without_file_changes(self):
        invalid_cases = (
            (
                "missing required field",
                lambda system: system.pop("firewall_enabled"),
            ),
            (
                "invalid firewall",
                lambda system: system.__setitem__("firewall_enabled", "true"),
            ),
            (
                "out-of-range disk",
                lambda system: system.__setitem__("disk_free_percent", 101),
            ),
            (
                "boolean disk",
                lambda system: system.__setitem__("disk_free_percent", True),
            ),
            (
                "NaN disk",
                lambda system: system.__setitem__(
                    "disk_free_percent",
                    float("nan"),
                ),
            ),
            (
                "infinite disk",
                lambda system: system.__setitem__(
                    "disk_free_percent",
                    float("inf"),
                ),
            ),
            (
                "negative infinite disk",
                lambda system: system.__setitem__(
                    "disk_free_percent",
                    float("-inf"),
                ),
            ),
        )

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                for label, invalidate_system in invalid_cases:
                    with self.subTest(case=label):
                        snapshot = self._valid_snapshot()
                        invalidate_system(snapshot["systems"][0])
                        snapshot_path = self._write_snapshot(
                            paths,
                            self.snapshot_id,
                            snapshot=snapshot,
                        )
                        before = self._directory_state(snapshot_path.parent)

                        with self.assertRaises(ValueError):
                            app.load_snapshot(self.snapshot_id)

                        self.assertEqual(
                            self._directory_state(snapshot_path.parent),
                            before,
                        )

    def test_redirected_local_snapshots_and_final_paths_are_rejected(self):
        for component in ("local", "snapshots", "final"):
            with self.subTest(component=component):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        snapshot_path = self._write_snapshot(
                            paths,
                            self.snapshot_id,
                        )
                        local_path = paths["base"] / "local"
                        snapshots_path = snapshot_path.parent
                        redirected_path = {
                            "local": local_path,
                            "snapshots": snapshots_path,
                            "final": snapshot_path,
                        }[component]
                        before = self._directory_state(snapshots_path)
                        redirected_checks = []

                        def is_redirected(path):
                            path = Path(path)
                            redirected_checks.append(path)
                            return path == redirected_path

                        with (
                            patch.object(
                                app,
                                "_is_redirected_path",
                                side_effect=is_redirected,
                            ),
                            patch.object(app, "load_json_file") as load_json,
                        ):
                            with self.assertRaisesRegex(ValueError, "redirected"):
                                app.load_snapshot(self.snapshot_id)

                        self.assertIn(redirected_path, redirected_checks)
                        load_json.assert_not_called()
                        self.assertEqual(
                            self._directory_state(snapshots_path),
                            before,
                        )

    def test_non_directory_parent_components_are_rejected(self):
        for component in ("local", "snapshots"):
            with self.subTest(component=component):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        local_path = paths["base"] / "local"
                        if component == "local":
                            local_path.write_bytes(b"local file")
                            path_to_check = local_path
                        else:
                            local_path.mkdir()
                            path_to_check = local_path / "snapshots"
                            path_to_check.write_bytes(b"snapshots file")
                        before = path_to_check.read_bytes()

                        with patch.object(app, "load_json_file") as load_json:
                            with self.assertRaisesRegex(
                                ValueError,
                                "not a directory",
                            ):
                                app.load_snapshot(self.snapshot_id)

                        load_json.assert_not_called()
                        self.assertEqual(path_to_check.read_bytes(), before)

    def test_directory_at_final_snapshot_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                snapshot_path = self._snapshot_directory(paths) / (
                    f"{self.snapshot_id}.json"
                )
                snapshot_path.mkdir(parents=True)
                before = self._directory_state(snapshot_path.parent)

                with patch.object(app, "load_json_file") as load_json:
                    with self.assertRaisesRegex(ValueError, "destination is a directory"):
                        app.load_snapshot(self.snapshot_id)

                load_json.assert_not_called()
                self.assertEqual(
                    self._directory_state(snapshot_path.parent),
                    before,
                )

    def test_non_regular_snapshot_file_is_rejected_before_json_loading(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                snapshot_path = self._write_snapshot(paths, self.snapshot_id)
                before = self._directory_state(snapshot_path.parent)
                real_lstat = Path.lstat

                def report_fifo(path, *args, **kwargs):
                    if path == snapshot_path:
                        return SimpleNamespace(
                            st_mode=stat.S_IFIFO | 0o600,
                            st_file_attributes=0,
                        )
                    return real_lstat(path, *args, **kwargs)

                with (
                    patch.object(Path, "lstat", new=report_fifo),
                    patch.object(app, "load_json_file") as load_json,
                ):
                    with self.assertRaisesRegex(ValueError, "regular file"):
                        app.load_snapshot(self.snapshot_id)

                load_json.assert_not_called()
                self.assertEqual(
                    self._directory_state(snapshot_path.parent),
                    before,
                )


class SnapshotDiscoveryTests(unittest.TestCase):
    def test_missing_and_empty_snapshot_directories_return_empty(self):
        cases = ("missing local", "missing snapshots", "empty snapshots")
        for case in cases:
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        local_directory = paths["base"] / "local"
                        if case != "missing local":
                            local_directory.mkdir()
                        if case == "empty snapshots":
                            snapshot_directory(paths).mkdir()
                        before = snapshot_directory_state(local_directory)

                        self.assertEqual(app.discover_snapshot_ids(), [])

                        self.assertEqual(
                            snapshot_directory_state(local_directory),
                            before,
                        )

    def test_sorts_candidates_ignores_unrelated_entries_and_never_loads_json(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                directory = snapshot_directory(paths)
                directory.mkdir(parents=True)
                for snapshot_id in (
                    SNAPSHOT_ID_CURRENT,
                    SNAPSHOT_ID_OLDER,
                    SNAPSHOT_ID_BASELINE,
                ):
                    (directory / f"{snapshot_id}.json").write_bytes(b"not JSON")
                (directory / f"{SNAPSHOT_ID_OLDER}.json.tmp").write_bytes(b"temp")
                (directory / "notes.txt").write_text("unrelated", encoding="utf-8")
                before = snapshot_directory_state(directory)

                with patch.object(app, "load_json_file") as load_json:
                    discovered = app.discover_snapshot_ids()

                self.assertEqual(
                    discovered,
                    [
                        SNAPSHOT_ID_OLDER,
                        SNAPSHOT_ID_BASELINE,
                        SNAPSHOT_ID_CURRENT,
                    ],
                )
                load_json.assert_not_called()
                self.assertEqual(snapshot_directory_state(directory), before)

    def test_rejects_malformed_snapshot_filenames(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                directory = snapshot_directory(paths)
                directory.mkdir(parents=True)
                (directory / "not-a-snapshot.json").write_text(
                    "{}",
                    encoding="utf-8",
                )

                with self.assertRaises(ValueError):
                    app.discover_snapshot_ids()

    def test_rejects_noncanonical_json_extension(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                directory = snapshot_directory(paths)
                directory.mkdir(parents=True)
                (directory / f"{SNAPSHOT_ID_BASELINE}.JSON").write_text(
                    "{}",
                    encoding="utf-8",
                )

                with self.assertRaisesRegex(ValueError, "exact form"):
                    app.discover_snapshot_ids()

    def test_rejects_directories_and_non_regular_snapshot_entries(self):
        for file_type in ("directory", "fifo"):
            with self.subTest(file_type=file_type):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        directory = snapshot_directory(paths)
                        directory.mkdir(parents=True)
                        candidate = directory / f"{SNAPSHOT_ID_BASELINE}.json"
                        if file_type == "directory":
                            candidate.mkdir()
                            path_lstat_patch = contextlib.nullcontext()
                        else:
                            candidate.write_bytes(b"synthetic special file")
                            real_lstat = Path.lstat

                            def report_fifo(path, *args, **kwargs):
                                if path == candidate:
                                    return SimpleNamespace(
                                        st_mode=stat.S_IFIFO | 0o600,
                                        st_file_attributes=0,
                                    )
                                return real_lstat(path, *args, **kwargs)

                            path_lstat_patch = patch.object(
                                Path,
                                "lstat",
                                new=report_fifo,
                            )

                        with (
                            path_lstat_patch,
                            patch.object(app, "load_json_file") as load_json,
                        ):
                            with self.assertRaisesRegex(
                                ValueError,
                                "regular file",
                            ):
                                app.discover_snapshot_ids()

                        load_json.assert_not_called()

    def test_rejects_redirected_directories_candidates_and_non_directory_parents(self):
        for component in ("local", "snapshots", "candidate"):
            with self.subTest(component=component):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        candidate = write_snapshot_fixture(
                            paths,
                            SNAPSHOT_ID_BASELINE,
                        )
                        redirected_path = {
                            "local": paths["base"] / "local",
                            "snapshots": candidate.parent,
                            "candidate": candidate,
                        }[component]

                        with patch.object(
                            app,
                            "_is_redirected_path",
                            side_effect=lambda path: Path(path) == redirected_path,
                        ):
                            with self.assertRaisesRegex(ValueError, "redirected"):
                                app.discover_snapshot_ids()

        for component in ("local", "snapshots"):
            with self.subTest(non_directory=component):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        local_directory = paths["base"] / "local"
                        if component == "local":
                            local_directory.write_bytes(b"not a directory")
                            non_directory = local_directory
                        else:
                            local_directory.mkdir()
                            non_directory = local_directory / "snapshots"
                            non_directory.write_bytes(b"not a directory")

                        with self.assertRaisesRegex(ValueError, "not a directory"):
                            app.discover_snapshot_ids()

    def test_propagates_snapshot_directory_permission_errors(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                directory = snapshot_directory(paths)
                directory.mkdir(parents=True)
                real_iterdir = Path.iterdir

                def deny_directory_read(path):
                    if path == directory:
                        raise PermissionError("synthetic directory read denial")
                    return real_iterdir(path)

                with patch.object(Path, "iterdir", new=deny_directory_read):
                    with self.assertRaisesRegex(
                        PermissionError,
                        "synthetic directory read denial",
                    ):
                        app.discover_snapshot_ids()


class SnapshotSelectionTests(unittest.TestCase):
    def test_automatic_selection_rejects_empty_or_single_snapshot_history(self):
        for history_size in (0, 1):
            with self.subTest(history_size=history_size):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        if history_size:
                            write_snapshot_fixture(paths, SNAPSHOT_ID_OLDER)

                        with self.assertRaisesRegex(ValueError, "At least two"):
                            app.select_snapshots()

    def test_automatic_selection_loads_only_the_two_latest_snapshots(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                older_path = write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_OLDER,
                    content=b"corrupt and deliberately unselected",
                )
                baseline_path = write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_BASELINE,
                )
                current_path = write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_CURRENT,
                )
                before = snapshot_directory_state(baseline_path.parent)
                real_loader = app.load_json_file

                with patch.object(
                    app,
                    "load_json_file",
                    wraps=real_loader,
                ) as load_json:
                    baseline, current = app.select_snapshots()

                self.assertEqual(baseline["snapshot_id"], SNAPSHOT_ID_BASELINE)
                self.assertEqual(current["snapshot_id"], SNAPSHOT_ID_CURRENT)
                self.assertEqual(
                    [call.args[0] for call in load_json.call_args_list],
                    [baseline_path, current_path],
                )
                self.assertEqual(older_path.read_bytes(), b"corrupt and deliberately unselected")
                self.assertEqual(snapshot_directory_state(baseline_path.parent), before)

    def test_manual_selection_loads_only_requested_fully_validated_snapshots(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                unrelated_path = write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_OLDER,
                    content=b"unrelated corrupt JSON",
                )
                baseline_path = write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_BASELINE,
                )
                current_path = write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_CURRENT,
                )
                before = snapshot_directory_state(baseline_path.parent)
                real_loader = app.load_json_file
                real_validate_snapshot = app.validate_snapshot
                real_validate_system = app.validate_system

                with (
                    patch.object(
                        app,
                        "discover_snapshot_ids",
                        side_effect=AssertionError(
                            "Manual selection must not discover snapshots"
                        ),
                    ) as discover,
                    patch.object(
                        app,
                        "load_json_file",
                        wraps=real_loader,
                    ) as load_json,
                    patch.object(
                        app,
                        "validate_snapshot",
                        wraps=real_validate_snapshot,
                    ) as validate_snapshot,
                    patch.object(
                        app,
                        "validate_system",
                        wraps=real_validate_system,
                    ) as validate_system,
                ):
                    baseline, current = app.select_snapshots(
                        SNAPSHOT_ID_BASELINE,
                        SNAPSHOT_ID_CURRENT,
                    )

                self.assertEqual(baseline["snapshot_id"], SNAPSHOT_ID_BASELINE)
                self.assertEqual(current["snapshot_id"], SNAPSHOT_ID_CURRENT)
                discover.assert_not_called()
                self.assertEqual(
                    [call.args[0] for call in load_json.call_args_list],
                    [baseline_path, current_path],
                )
                self.assertEqual(validate_snapshot.call_count, 2)
                self.assertEqual(validate_system.call_count, 4)
                self.assertEqual(
                    unrelated_path.read_bytes(),
                    b"unrelated corrupt JSON",
                )
                self.assertEqual(snapshot_directory_state(baseline_path.parent), before)

    def test_rejects_incomplete_invalid_identical_and_reversed_selections(self):
        cases = (
            ("missing baseline", None, SNAPSHOT_ID_CURRENT),
            ("missing current", SNAPSHOT_ID_BASELINE, None),
            ("invalid baseline", "../outside", SNAPSHOT_ID_CURRENT),
            ("invalid current", SNAPSHOT_ID_BASELINE, ""),
            ("identical IDs", SNAPSHOT_ID_BASELINE, SNAPSHOT_ID_BASELINE),
            ("reversed IDs", SNAPSHOT_ID_CURRENT, SNAPSHOT_ID_BASELINE),
        )
        for label, baseline_id, current_id in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory):
                        with (
                            patch.object(app, "discover_snapshot_ids") as discover,
                            patch.object(app, "load_json_file") as load_json,
                        ):
                            with self.assertRaises(ValueError):
                                app.select_snapshots(baseline_id, current_id)

                        discover.assert_not_called()
                        load_json.assert_not_called()

    def test_missing_selected_snapshot_fails_without_fallback(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                alternative_path = write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_CURRENT,
                )
                before = snapshot_directory_state(alternative_path.parent)

                with self.assertRaises(FileNotFoundError):
                    app.select_snapshots(
                        SNAPSHOT_ID_BASELINE,
                        SNAPSHOT_ID_CURRENT,
                    )

                self.assertEqual(snapshot_directory_state(alternative_path.parent), before)
                self.assertFalse(
                    (alternative_path.parent / f"{SNAPSHOT_ID_BASELINE}.json").exists()
                )

    def test_corrupt_automatic_selection_fails_without_trying_an_older_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                older_path = write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_OLDER,
                )
                baseline_path = write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_BASELINE,
                )
                current_path = write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_CURRENT,
                    content=b"{",
                )
                before = snapshot_directory_state(current_path.parent)
                real_loader = app.load_json_file

                with patch.object(
                    app,
                    "load_json_file",
                    wraps=real_loader,
                ) as load_json:
                    with self.assertRaises(json.JSONDecodeError):
                        app.select_snapshots()

                self.assertEqual(
                    [call.args[0] for call in load_json.call_args_list],
                    [baseline_path, current_path],
                )
                self.assertTrue(older_path.is_file())
                self.assertEqual(snapshot_directory_state(current_path.parent), before)

    def test_selected_snapshots_reject_invalid_full_system_fields(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                invalid_snapshot = make_snapshot_fixture(SNAPSHOT_ID_BASELINE)
                invalid_snapshot["systems"][0]["firewall_enabled"] = "false"
                baseline_path = write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_BASELINE,
                    snapshot=invalid_snapshot,
                )
                write_snapshot_fixture(paths, SNAPSHOT_ID_CURRENT)
                before = snapshot_directory_state(baseline_path.parent)

                with self.assertRaisesRegex(ValueError, "firewall_enabled"):
                    app.select_snapshots(
                        SNAPSHOT_ID_BASELINE,
                        SNAPSHOT_ID_CURRENT,
                    )

                self.assertEqual(snapshot_directory_state(baseline_path.parent), before)


class SnapshotCLIArgumentTests(unittest.TestCase):
    def _assert_invalid_arguments_do_not_dispatch(self, arguments):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory):
                with (
                    block_cli_workflows() as workflows,
                    redirect_stderr(io.StringIO()),
                ):
                    with self.assertRaises(SystemExit) as raised:
                        app.main(arguments)

                self.assertEqual(raised.exception.code, 2)
                for workflow in workflows.values():
                    workflow.assert_not_called()

    def test_help_lists_snapshot_cli_options(self):
        with (
            block_cli_workflows() as workflows,
            redirect_stdout(io.StringIO()) as stdout,
        ):
            with self.assertRaises(SystemExit) as raised:
                app.main(["--help"])

        self.assertEqual(raised.exception.code, 0)
        for option in ("--list-snapshots", "--compare", "--baseline", "--current"):
            with self.subTest(option=option):
                self.assertIn(option, stdout.getvalue())
        for workflow in workflows.values():
            workflow.assert_not_called()

    def test_snapshot_modes_are_mutually_exclusive(self):
        modes = ("--direct", "--live", "--list-snapshots", "--compare")
        combinations = (
            (left, right)
            for index, left in enumerate(modes)
            for right in modes[index + 1:]
        )
        for left, right in combinations:
            with self.subTest(left=left, right=right):
                self._assert_invalid_arguments_do_not_dispatch([left, right])

    def test_snapshot_modifier_requires_live_mode(self):
        cases = (
            ["--snapshot"],
            ["--direct", "--snapshot"],
            ["--compare", "--snapshot"],
            ["--list-snapshots", "--snapshot"],
        )
        for arguments in cases:
            with self.subTest(arguments=arguments):
                self._assert_invalid_arguments_do_not_dispatch(arguments)

    def test_baseline_and_current_arguments_require_complete_compare_selection(self):
        cases = (
            ["--baseline", SNAPSHOT_ID_BASELINE],
            ["--current", SNAPSHOT_ID_CURRENT],
            ["--baseline", SNAPSHOT_ID_BASELINE, "--current", SNAPSHOT_ID_CURRENT],
            ["--compare", "--baseline", SNAPSHOT_ID_BASELINE],
            ["--compare", "--current", SNAPSHOT_ID_CURRENT],
        )
        for arguments in cases:
            with self.subTest(arguments=arguments):
                self._assert_invalid_arguments_do_not_dispatch(arguments)

    def test_invalid_explicit_ids_exit_two_before_workflows(self):
        cases = (
            [
                "--compare",
                "--baseline",
                "",
                "--current",
                SNAPSHOT_ID_CURRENT,
            ],
            [
                "--compare",
                "--baseline",
                "not-an-id",
                "--current",
                SNAPSHOT_ID_CURRENT,
            ],
            [
                "--compare",
                "--baseline",
                SNAPSHOT_ID_BASELINE,
                "--current",
                "../outside",
            ],
        )
        for arguments in cases:
            with self.subTest(arguments=arguments):
                self._assert_invalid_arguments_do_not_dispatch(arguments)

    def test_identical_and_reversed_ids_exit_two_before_workflows(self):
        cases = (
            [
                "--compare",
                "--baseline",
                SNAPSHOT_ID_BASELINE,
                "--current",
                SNAPSHOT_ID_BASELINE,
            ],
            [
                "--compare",
                "--baseline",
                SNAPSHOT_ID_CURRENT,
                "--current",
                SNAPSHOT_ID_BASELINE,
            ],
        )
        for arguments in cases:
            with self.subTest(arguments=arguments):
                self._assert_invalid_arguments_do_not_dispatch(arguments)


class SnapshotCLIWorkflowTests(unittest.TestCase):
    def _comparison_pair(self, paths):
        baseline = make_snapshot_fixture(
            SNAPSHOT_ID_BASELINE,
            systems=[
                make_system("synthetic-old-linux", "Linux", False, 10),
                make_system("synthetic-stable-windows", "Windows", False, 10),
            ],
        )
        current = make_snapshot_fixture(
            SNAPSHOT_ID_CURRENT,
            systems=[
                make_system("synthetic-new-linux", "Linux", False, 10),
                make_system("synthetic-stable-windows", "Windows", False, 50),
            ],
        )
        baseline_path = write_snapshot_fixture(
            paths,
            SNAPSHOT_ID_BASELINE,
            snapshot=baseline,
        )
        current_path = write_snapshot_fixture(
            paths,
            SNAPSHOT_ID_CURRENT,
            snapshot=current,
        )
        return baseline, current, baseline_path, current_path

    def test_empty_listing_succeeds_without_creating_directories(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                output = io.StringIO()
                with (
                    block_collectors() as collectors,
                    patch.object(app, "load_json_file") as load_json,
                    redirect_stdout(output),
                ):
                    result = app.main(["--list-snapshots"])

                self.assertEqual(result, 0)
                self.assertIn("No snapshot files found", output.getvalue())
                self.assertIn("not fully validated", output.getvalue())
                self.assertFalse((paths["base"] / "local").exists())
                self.assertFalse((paths["base"] / "output").exists())
                load_json.assert_not_called()
                for collector in collectors.values():
                    collector.assert_not_called()

    def test_listing_shows_sorted_utc_timestamps_without_loading_contents(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                directory = snapshot_directory(paths)
                directory.mkdir(parents=True)
                for snapshot_id in (SNAPSHOT_ID_CURRENT, SNAPSHOT_ID_OLDER):
                    (directory / f"{snapshot_id}.json").write_bytes(b"not JSON")
                (directory / f"{SNAPSHOT_ID_BASELINE}.json.tmp").write_bytes(b"temp")
                before = snapshot_directory_state(directory)
                paths["report"].parent.mkdir(parents=True)
                paths["report"].write_bytes(b"existing simulated report")
                paths["live_report"].parent.mkdir(parents=True)
                paths["live_report"].write_bytes(b"existing live report")
                report_contents = {
                    paths["report"]: paths["report"].read_bytes(),
                    paths["live_report"]: paths["live_report"].read_bytes(),
                }
                output = io.StringIO()

                with (
                    block_collectors() as collectors,
                    patch.object(app, "load_json_file") as load_json,
                    redirect_stdout(output),
                ):
                    result = app.main(["--list-snapshots"])

                self.assertEqual(result, 0)
                text = output.getvalue()
                self.assertIn("not fully validated", text)
                expected_rows = (
                    f"{SNAPSHOT_ID_OLDER} | 2025-01-01T00:00:00.000001Z",
                    f"{SNAPSHOT_ID_CURRENT} | 2025-01-01T00:00:00.000003Z",
                )
                self.assertLess(text.index(expected_rows[0]), text.index(expected_rows[1]))
                for row in expected_rows:
                    self.assertIn(row, text)
                load_json.assert_not_called()
                self.assertEqual(snapshot_directory_state(directory), before)
                for report_path, original_contents in report_contents.items():
                    self.assertEqual(report_path.read_bytes(), original_contents)
                for collector in collectors.values():
                    collector.assert_not_called()

    def test_automatic_comparison_reports_counts_and_preserves_reports(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                _, _, baseline_path, current_path = self._comparison_pair(paths)
                snapshot_before = snapshot_directory_state(baseline_path.parent)
                paths["report"].parent.mkdir(parents=True)
                paths["report"].write_bytes(b"existing simulated report")
                paths["live_report"].parent.mkdir(parents=True)
                paths["live_report"].write_bytes(b"existing live report")
                report_contents = {
                    paths["report"]: paths["report"].read_bytes(),
                    paths["live_report"]: paths["live_report"].read_bytes(),
                }
                output = io.StringIO()
                real_loader = app.load_json_file

                with (
                    block_collectors() as collectors,
                    patch.object(
                        app,
                        "load_json_file",
                        wraps=real_loader,
                    ) as load_json,
                    redirect_stdout(output),
                ):
                    result = app.main(["--compare"])

                self.assertEqual(result, 0)
                text = output.getvalue()
                drift_report = paths["live_drift_report"].read_text(
                    encoding="utf-8"
                )
                self.assertIn(SNAPSHOT_ID_BASELINE, text)
                self.assertIn("2025-01-01T00:00:00.000002Z", text)
                self.assertIn(SNAPSHOT_ID_CURRENT, text)
                self.assertIn("2025-01-01T00:00:00.000003Z", text)
                self.assertIn(
                    f"Drift report published to {paths['live_drift_report']}",
                    text,
                )
                expected_counts = (
                    "MATCHED systems: 1",
                    "NEW systems: 1",
                    "MISSING systems: 1",
                    "NEW findings: 2",
                    "RESOLVED findings: 1",
                    "PERSISTENT findings: 1",
                    "UNVERIFIED findings: 2",
                    "Total raw field changes: 1",
                )
                for expected in expected_counts:
                    with self.subTest(summary=expected):
                        self.assertIn(expected, text)
                self.assertNotIn("not yet implemented", text)
                self.assertIn("SECURITY DRIFT REPORT", drift_report)
                self.assertIn(f'ID="{SNAPSHOT_ID_BASELINE}"', drift_report)
                self.assertIn(f'ID="{SNAPSHOT_ID_CURRENT}"', drift_report)
                self.assertIn(
                    'captured_at="2025-01-01T00:00:00.000002Z"',
                    drift_report,
                )
                self.assertIn(
                    'captured_at="2025-01-01T00:00:00.000003Z"',
                    drift_report,
                )
                self.assertIn(
                    f"schema_version={snapshot_module.SNAPSHOT_SCHEMA_VERSION}",
                    drift_report,
                )
                self.assertIn('source="live"', drift_report)
                report_counts = (
                    "System counts:\n"
                    "  MATCHED: 1\n"
                    "  NEW: 1\n"
                    "  MISSING: 1",
                    "Finding counts:\n"
                    "  NEW: 2\n"
                    "  RESOLVED: 1\n"
                    "  PERSISTENT: 1\n"
                    "  UNVERIFIED: 2",
                    "Total raw field changes: 1",
                )
                for expected in report_counts:
                    with self.subTest(report_summary=expected):
                        self.assertIn(expected, drift_report)
                self.assertIn('Rule ID="R1"; State="NEW"', drift_report)
                self.assertIn(
                    'Current: severity="HIGH"; '
                    'description="Firewall is disabled."',
                    drift_report,
                )
                self.assertEqual(
                    [call.args[0] for call in load_json.call_args_list],
                    [baseline_path, current_path],
                )
                self.assertEqual(snapshot_directory_state(baseline_path.parent), snapshot_before)
                for report_path, original_contents in report_contents.items():
                    self.assertEqual(report_path.read_bytes(), original_contents)
                for collector in collectors.values():
                    collector.assert_not_called()

    def test_manual_comparison_matches_automatic_comparison_output(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                _, _, baseline_path, _ = self._comparison_pair(paths)
                snapshot_before = snapshot_directory_state(baseline_path.parent)
                automatic_output = io.StringIO()
                manual_output = io.StringIO()

                with block_collectors():
                    with redirect_stdout(automatic_output):
                        automatic_result = app.main(["--compare"])
                    with redirect_stdout(manual_output):
                        manual_result = app.main([
                            "--compare",
                            "--baseline",
                            SNAPSHOT_ID_BASELINE,
                            "--current",
                            SNAPSHOT_ID_CURRENT,
                        ])

                self.assertEqual(automatic_result, 0)
                self.assertEqual(manual_result, 0)
                self.assertEqual(automatic_output.getvalue(), manual_output.getvalue())
                self.assertIn(
                    f"Drift report published to {paths['live_drift_report']}",
                    manual_output.getvalue(),
                )
                self.assertIn(
                    "SECURITY DRIFT REPORT",
                    paths["live_drift_report"].read_text(encoding="utf-8"),
                )
                self.assertEqual(
                    snapshot_directory_state(baseline_path.parent),
                    snapshot_before,
                )

    def test_comparison_prints_zero_counts(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                systems = [
                    make_system("synthetic-linux", "Linux"),
                    make_system("synthetic-windows", "Windows"),
                ]
                write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_BASELINE,
                    snapshot=make_snapshot_fixture(
                        SNAPSHOT_ID_BASELINE,
                        systems,
                    ),
                )
                write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_CURRENT,
                    snapshot=make_snapshot_fixture(
                        SNAPSHOT_ID_CURRENT,
                        systems,
                    ),
                )
                output = io.StringIO()

                with block_collectors(), redirect_stdout(output):
                    result = app.main(["--compare"])

                self.assertEqual(result, 0)
                self.assertTrue(paths["live_drift_report"].is_file())
                for expected in (
                    "NEW systems: 0",
                    "MISSING systems: 0",
                    "NEW findings: 0",
                    "RESOLVED findings: 0",
                    "PERSISTENT findings: 0",
                    "UNVERIFIED findings: 0",
                    "Total raw field changes: 0",
                ):
                    with self.subTest(summary=expected):
                        self.assertIn(expected, output.getvalue())

    def test_insufficient_history_returns_operational_failure(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                stderr = io.StringIO()
                with (
                    block_collectors() as collectors,
                    redirect_stderr(stderr),
                ):
                    result = app.main(["--compare"])

                self.assertEqual(result, 1)
                self.assertIn("At least two snapshots", stderr.getvalue())
                self.assertFalse((paths["base"] / "output").exists())
                for collector in collectors.values():
                    collector.assert_not_called()

    def test_invalid_selected_snapshots_fail_before_comparison(self):
        cases = ("malformed JSON", "invalid system")
        for case in cases:
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        write_snapshot_fixture(paths, SNAPSHOT_ID_BASELINE)
                        if case == "malformed JSON":
                            current_path = write_snapshot_fixture(
                                paths,
                                SNAPSHOT_ID_CURRENT,
                                content=b"{",
                            )
                        else:
                            invalid_snapshot = make_snapshot_fixture(
                                SNAPSHOT_ID_CURRENT,
                            )
                            invalid_snapshot["systems"][0][
                                "disk_free_percent"
                            ] = True
                            current_path = write_snapshot_fixture(
                                paths,
                                SNAPSHOT_ID_CURRENT,
                                snapshot=invalid_snapshot,
                            )
                        before = snapshot_directory_state(current_path.parent)
                        previous_report = paths["live_drift_report"]
                        previous_report.parent.mkdir(parents=True)
                        previous_report.write_bytes(b"previous synthetic report")
                        previous_report_contents = previous_report.read_bytes()
                        comparison = io.StringIO()
                        stderr = io.StringIO()

                        with (
                            block_collectors(),
                            patch.object(app, "compare_systems") as compare,
                            redirect_stdout(comparison),
                            redirect_stderr(stderr),
                        ):
                            result = app.main(["--compare"])

                        self.assertEqual(result, 1)
                        compare.assert_not_called()
                        self.assertTrue(stderr.getvalue())
                        self.assertIn(
                            "No new drift report was published.",
                            stderr.getvalue(),
                        )
                        self.assertIn(
                            "Any previous drift report is not the result "
                            "of this failed comparison.",
                            stderr.getvalue(),
                        )
                        self.assertNotIn(
                            "Drift report published to",
                            comparison.getvalue(),
                        )
                        self.assertEqual(
                            previous_report.read_bytes(),
                            previous_report_contents,
                        )
                        self.assertEqual(
                            snapshot_directory_state(current_path.parent),
                            before,
                        )

    def test_prepublication_failures_preserve_previous_report(self):
        operations = (
            ("selection", "select_snapshots", ValueError),
            ("comparison", "compare_systems", ValueError),
            ("formatting", "format_drift_report", ValueError),
            ("publication", "publish_drift_report", OSError),
        )
        real_operations = {
            name: getattr(app, name)
            for _, name, _ in operations
        }

        for stage, failing_operation, error_type in operations:
            with self.subTest(stage=stage):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory) as paths:
                        self._comparison_pair(paths)
                        previous_report = paths["live_drift_report"]
                        previous_report.parent.mkdir(parents=True)
                        previous_report.write_bytes(b"previous report")
                        previous_report_contents = previous_report.read_bytes()
                        snapshot_before = snapshot_directory_state(
                            snapshot_directory(paths)
                        )
                        stdout = io.StringIO()
                        stderr = io.StringIO()
                        mocks = {}

                        with ExitStack() as stack:
                            for _, name, _ in operations:
                                if name == failing_operation:
                                    mocked_operation = stack.enter_context(
                                        patch.object(
                                            app,
                                            name,
                                            side_effect=error_type(
                                                f"synthetic {stage} failure"
                                            ),
                                        )
                                    )
                                else:
                                    mocked_operation = stack.enter_context(
                                        patch.object(
                                            app,
                                            name,
                                            wraps=real_operations[name],
                                        )
                                    )
                                mocks[name] = mocked_operation

                            with (
                                block_collectors(),
                                redirect_stdout(stdout),
                                redirect_stderr(stderr),
                            ):
                                result = app.main([
                                    "--compare",
                                    "--baseline",
                                    SNAPSHOT_ID_BASELINE,
                                    "--current",
                                    SNAPSHOT_ID_CURRENT,
                                ])

                        self.assertEqual(result, 1)
                        self.assertIn(
                            f"synthetic {stage} failure",
                            stderr.getvalue(),
                        )
                        self.assertIn(
                            "No new drift report was published.",
                            stderr.getvalue(),
                        )
                        self.assertIn(
                            "Any previous drift report is not the result "
                            "of this failed comparison.",
                            stderr.getvalue(),
                        )
                        self.assertNotIn(
                            "Drift report published to",
                            stdout.getvalue(),
                        )
                        self.assertEqual(
                            previous_report.read_bytes(),
                            previous_report_contents,
                        )
                        self.assertEqual(
                            snapshot_directory_state(snapshot_directory(paths)),
                            snapshot_before,
                        )
                        failing_index = next(
                            index
                            for index, (_, name, _) in enumerate(operations)
                            if name == failing_operation
                        )
                        for index, (_, name, _) in enumerate(operations):
                            if index <= failing_index:
                                mocks[name].assert_called_once()
                            else:
                                mocks[name].assert_not_called()

    def test_postpublication_console_failure_reports_published_state(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                _, _, baseline_path, _ = self._comparison_pair(paths)
                snapshot_before = snapshot_directory_state(baseline_path.parent)
                report_path = paths["live_drift_report"]
                stdout = io.StringIO()
                stderr = io.StringIO()
                real_print = print

                def fail_stdout_print(*args, **kwargs):
                    if kwargs.get("file") is stderr:
                        return real_print(*args, **kwargs)
                    raise OSError("synthetic console failure")

                with (
                    block_collectors(),
                    redirect_stdout(stdout),
                    redirect_stderr(stderr),
                    patch("builtins.print", new=fail_stdout_print),
                ):
                    result = app.main(["--compare"])

                self.assertEqual(result, 1)
                self.assertTrue(report_path.is_file())
                self.assertIn(
                    "SECURITY DRIFT REPORT",
                    report_path.read_text(encoding="utf-8"),
                )
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn("synthetic console failure", stderr.getvalue())
                self.assertIn(
                    f"Drift report was published to {report_path} "
                    "before the subsequent error.",
                    stderr.getvalue(),
                )
                self.assertNotIn(
                    "No new drift report was published.",
                    stderr.getvalue(),
                )
                self.assertEqual(
                    snapshot_directory_state(baseline_path.parent),
                    snapshot_before,
                )

    def test_manual_comparison_ignores_unrelated_corrupt_snapshot_and_is_read_only(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                unrelated_path = write_snapshot_fixture(
                    paths,
                    SNAPSHOT_ID_OLDER,
                    content=b"unrelated corrupt JSON",
                )
                _, _, baseline_path, current_path = self._comparison_pair(paths)
                snapshot_before = snapshot_directory_state(baseline_path.parent)
                live_config = paths["base"] / "local" / "live_config.json"
                live_config.write_text("synthetic config sentinel", encoding="utf-8")
                live_config_contents = live_config.read_bytes()
                output = io.StringIO()
                real_loader = app.load_json_file

                with (
                    block_collectors() as collectors,
                    patch.object(
                        app,
                        "load_json_file",
                        wraps=real_loader,
                    ) as load_json,
                    redirect_stdout(output),
                ):
                    listing_result = app.main(["--list-snapshots"])
                    comparison_result = app.main([
                        "--compare",
                        "--baseline",
                        SNAPSHOT_ID_BASELINE,
                        "--current",
                        SNAPSHOT_ID_CURRENT,
                    ])

                self.assertEqual(listing_result, 0)
                self.assertEqual(comparison_result, 0)
                self.assertIn(SNAPSHOT_ID_OLDER, output.getvalue())
                self.assertIn(
                    f"Drift report published to {paths['live_drift_report']}",
                    output.getvalue(),
                )
                loaded_paths = [call.args[0] for call in load_json.call_args_list]
                self.assertEqual(loaded_paths, [baseline_path, current_path])
                self.assertNotIn(live_config, loaded_paths)
                self.assertEqual(unrelated_path.read_bytes(), b"unrelated corrupt JSON")
                self.assertEqual(snapshot_directory_state(baseline_path.parent), snapshot_before)
                self.assertEqual(live_config.read_bytes(), live_config_contents)
                self.assertTrue(paths["live_drift_report"].is_file())
                self.assertIn(
                    "SECURITY DRIFT REPORT",
                    paths["live_drift_report"].read_text(encoding="utf-8"),
                )
                for collector in collectors.values():
                    collector.assert_not_called()


class CliRegressionTests(unittest.TestCase):
    def test_process_errors_distinguish_stderr_capture_states(self):
        cases = (
            ("synthetic stderr failure", "synthetic stderr failure"),
            ("", "captured stderr was empty"),
            (None, "stderr was not captured; subprocess streams were inherited"),
        )

        for stderr_value, expected_detail in cases:
            with self.subTest(stderr=stderr_value):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    with patched_project_paths(temporary_directory):
                        stderr = io.StringIO()
                        failure = subprocess.CalledProcessError(
                            23,
                            ["synthetic-collector"],
                            stderr=stderr_value,
                        )
                        with (
                            patch.object(
                                app,
                                "collect_linux_data",
                                side_effect=failure,
                            ),
                            redirect_stdout(io.StringIO()),
                            redirect_stderr(stderr),
                        ):
                            result = app.main(["--direct"])

                        self.assertEqual(result, 1)
                        self.assertIn("exit code 23", stderr.getvalue())
                        self.assertIn(expected_detail, stderr.getvalue())

    def test_default_mode_loads_simulated_files_and_preserves_report_format(self):
        linux = [
            make_system("synthetic-linux-1", "Linux"),
            make_system("synthetic-linux-2", "Linux"),
        ]
        windows = [
            make_system("synthetic-windows-1", "Windows"),
            make_system("synthetic-windows-2", "Windows"),
        ]

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                write_json(paths["linux_input"], linux)
                write_json(paths["windows_input"], windows)
                with redirect_stdout(io.StringIO()):
                    result = app.main([])

                self.assertEqual(result, 0)
                self.assertEqual(
                    paths["report"].read_text(encoding="utf-8"),
                    "Security Report\n"
                    "Total systems: 4\n"
                    "Total findings: 0\n"
                    "HIGH findings: 0\n"
                    "WARNING findings: 0\n\n",
                )

    def test_direct_mode_uses_mocked_collectors(self):
        linux = [
            make_system("synthetic-linux-1", "Linux"),
            make_system("synthetic-linux-2", "Linux"),
        ]
        windows = [
            make_system("synthetic-windows-1", "Windows"),
            make_system("synthetic-windows-2", "Windows"),
        ]
        call_order = []

        def collect_linux():
            call_order.append("linux")
            return linux

        def collect_windows():
            call_order.append("windows")
            return windows

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                with (
                    patch.object(app, "collect_linux_data", side_effect=collect_linux),
                    patch.object(
                        app,
                        "collect_windows_data",
                        side_effect=collect_windows,
                    ),
                    redirect_stdout(io.StringIO()),
                ):
                    result = app.main(["--direct"])

                self.assertEqual(result, 0)
                self.assertEqual(call_order, ["linux", "windows"])
                self.assertTrue(paths["report"].is_file())

    def test_simulated_mode_still_requires_two_systems_per_source(self):
        linux = [make_system("synthetic-linux", "Linux")]
        windows = [
            make_system("synthetic-windows-1", "Windows"),
            make_system("synthetic-windows-2", "Windows"),
        ]

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory) as paths:
                write_json(paths["linux_input"], linux)
                write_json(paths["windows_input"], windows)
                with (
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(io.StringIO()),
                ):
                    result = app.main([])

                self.assertEqual(result, 1)
                self.assertFalse(paths["report"].exists())

    def test_direct_and_live_options_are_mutually_exclusive(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            with patched_project_paths(temporary_directory):
                with redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as raised:
                        app.main(["--direct", "--live"])

                self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
