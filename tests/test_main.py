import contextlib
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts import main as app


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
    }
    constants = {
        "BASE_DIR": "base",
        "LINUX_FILE": "linux_input",
        "WINDOWS_FILE": "windows_input",
        "REPORT_FILE": "report",
        "LINUX_LIVE_FILE": "linux_live",
        "WINDOWS_LIVE_FILE": "windows_live",
        "LIVE_REPORT_FILE": "live_report",
    }

    with ExitStack() as stack:
        for constant, key in constants.items():
            stack.enter_context(patch.object(app, constant, paths[key]))
        yield paths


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
