import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

if __package__:
    from .drift import compare_systems, format_drift_report
    from .snapshots import (
        create_snapshot,
        save_snapshot,
        validate_snapshot,
        validate_snapshot_id,
    )
else:
    from drift import compare_systems, format_drift_report
    from snapshots import (
        create_snapshot,
        save_snapshot,
        validate_snapshot,
        validate_snapshot_id,
    )


BASE_DIR = Path(__file__).resolve().parent.parent
LINUX_FILE = BASE_DIR / "input" / "linux.json"
WINDOWS_FILE = BASE_DIR / "input" / "windows.json"
REPORT_FILE = BASE_DIR / "output" / "security_report.txt"
LINUX_LIVE_FILE = BASE_DIR / "local" / "linux_live.json"
WINDOWS_LIVE_FILE = BASE_DIR / "local" / "windows_live.json"
LIVE_REPORT_FILE = BASE_DIR / "output" / "live" / "security_report.txt"
LIVE_DRIFT_REPORT_FILE = BASE_DIR / "output" / "live" / "drift_report.txt"
REPARSE_POINT_ATTRIBUTE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _is_redirected_path(path):
    try:
        file_stat = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(file_stat.st_mode) or bool(
        getattr(file_stat, "st_file_attributes", 0) & REPARSE_POINT_ATTRIBUTE
    )


def _path_is_within(path, parent):
    try:
        common_path = os.path.commonpath(
            [os.path.normcase(str(path)), os.path.normcase(str(parent))]
        )
    except ValueError:
        return False
    return common_path == os.path.normcase(str(parent))


def validate_live_output_path(path, allowed_directory, require_directory=False):
    project_root = BASE_DIR.resolve(strict=True)
    if not project_root.is_dir():
        raise ValueError("The project root is not a directory.")

    allowed_path = project_root / allowed_directory
    current_path = project_root
    for component in Path(allowed_directory).parts:
        current_path = current_path / component
        if _is_redirected_path(current_path):
            raise ValueError(f"Unsafe redirected live output directory: {current_path}")
        try:
            component_stat = current_path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(component_stat.st_mode):
            raise ValueError(f"Live output parent is not a directory: {current_path}")
    if require_directory and not allowed_path.is_dir():
        raise ValueError(f"Required live output directory is missing: {allowed_path}")

    candidate = Path(os.path.abspath(path))
    if not _path_is_within(candidate, allowed_path) or candidate == allowed_path:
        raise ValueError(f"Live output must remain inside {allowed_path}: {candidate}")

    relative_path = Path(os.path.relpath(candidate, allowed_path))
    current_path = allowed_path
    for index, component in enumerate(relative_path.parts):
        current_path = current_path / component
        if _is_redirected_path(current_path):
            raise ValueError(f"Unsafe redirected live output path: {current_path}")
        try:
            component_stat = current_path.lstat()
        except FileNotFoundError:
            continue
        if index < len(relative_path.parts) - 1 and not stat.S_ISDIR(component_stat.st_mode):
            raise ValueError(f"Live output parent is not a directory: {current_path}")
        if index == len(relative_path.parts) - 1 and stat.S_ISDIR(component_stat.st_mode):
            raise ValueError(f"Live output destination is a directory: {current_path}")

    canonical_allowed = allowed_path.resolve(strict=False)
    canonical_candidate = candidate.resolve(strict=False)
    if not _path_is_within(canonical_allowed, project_root) or not _path_is_within(
        canonical_candidate, canonical_allowed
    ):
        raise ValueError(f"Live output resolves outside {allowed_path}: {candidate}")
    return canonical_candidate


def publish_drift_report(report_text: str) -> Path:
    """Atomically publish a drift report to its fixed, confined destination."""
    report_bytes = report_text.encode("utf-8")
    allowed_directory = Path("output") / "live"

    def validate_destination(require_directory: bool = False) -> Path:
        destination = validate_live_output_path(
            LIVE_DRIFT_REPORT_FILE,
            allowed_directory,
            require_directory=require_directory,
        )
        try:
            destination_stat = destination.lstat()
        except FileNotFoundError:
            return destination
        if _is_redirected_path(destination):
            raise ValueError(f"Unsafe redirected drift report: {destination}")
        if not stat.S_ISREG(destination_stat.st_mode):
            raise ValueError(
                f"Drift report destination is not a regular file: {destination}"
            )
        return destination

    destination = validate_destination()
    for directory in (
        BASE_DIR / "output",
        BASE_DIR / "output" / "live",
    ):
        validate_destination()
        if _is_redirected_path(directory):
            raise ValueError(f"Unsafe redirected drift report directory: {directory}")
        try:
            directory_stat = directory.lstat()
        except FileNotFoundError:
            validate_live_output_path(
                LIVE_DRIFT_REPORT_FILE,
                allowed_directory,
            )
            directory.mkdir()
        else:
            if not stat.S_ISDIR(directory_stat.st_mode):
                raise ValueError(
                    f"Drift report parent is not a directory: {directory}"
                )
        validate_destination()

    destination = validate_destination(require_directory=True)
    temporary_path = None
    published = False
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            prefix=".drift_report.",
            suffix=".tmp",
            dir=destination.parent,
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            written_bytes = temporary_file.write(report_bytes)
            if written_bytes != len(report_bytes):
                raise OSError("Incomplete write of temporary drift report.")
            temporary_file.flush()

        validate_live_output_path(
            temporary_path,
            allowed_directory,
            require_directory=True,
        )
        temporary_stat = temporary_path.lstat()
        if _is_redirected_path(temporary_path):
            raise ValueError(
                f"Unsafe redirected temporary drift report: {temporary_path}"
            )
        if not stat.S_ISREG(temporary_stat.st_mode):
            raise ValueError(
                f"Temporary drift report is not a regular file: {temporary_path}"
            )

        destination = validate_destination(require_directory=True)
        os.replace(temporary_path, destination)
        published = True
    finally:
        if temporary_path is not None and not published:
            active_exception = sys.exc_info()[1]
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
            except OSError as cleanup_error:
                if active_exception is None:
                    raise
                cleanup_message = (
                    "Failed to clean up temporary drift report "
                    f"{temporary_path}: {cleanup_error}"
                )
                try:
                    sys.stderr.write(f"Warning: {cleanup_message}\n")
                except (OSError, ValueError):
                    add_note = getattr(active_exception, "add_note", None)
                    if add_note is not None:
                        add_note(cleanup_message)

    return destination


def prepare_snapshot_destination(snapshot_id: str) -> Path:
    """Create and validate the confined destination for a snapshot file."""
    validate_snapshot_id(snapshot_id)

    local_directory = BASE_DIR / "local"
    snapshot_directory = local_directory / "snapshots"
    destination = snapshot_directory / f"{snapshot_id}.json"

    # Validate the intended path before creating either directory.
    validate_live_output_path(destination, "local")

    for directory in (local_directory, snapshot_directory):
        if _is_redirected_path(directory):
            raise ValueError(f"Unsafe redirected snapshot directory: {directory}")
        try:
            directory_stat = directory.lstat()
        except FileNotFoundError:
            validate_live_output_path(destination, "local")
            directory.mkdir()
        else:
            if not stat.S_ISDIR(directory_stat.st_mode):
                raise ValueError(
                    f"Snapshot path component is not a directory: {directory}"
                )
        validate_live_output_path(destination, "local")

    return validate_live_output_path(
        destination,
        snapshot_directory.relative_to(BASE_DIR),
    )


def load_json_file(path):
    # json.load() reads and parses JSON directly from an open file.
    with path.open("r", encoding="utf-8") as json_file:
        return json.load(json_file)


def validate_system(system):
    if not isinstance(system, dict):
        raise ValueError("Each system must be a dictionary.")

    required_fields = (
        "hostname",
        "os",
        "firewall_enabled",
        "disk_free_percent",
    )
    missing_fields = [field for field in required_fields if field not in system]
    if missing_fields:
        raise ValueError(
            f"System is missing required fields: {', '.join(missing_fields)}"
        )

    hostname = system["hostname"]
    if not isinstance(hostname, str) or not hostname.strip():
        raise ValueError("hostname must be a non-empty string.")

    if system["os"] not in ("Linux", "Windows"):
        raise ValueError("os must be either Linux or Windows.")

    # bool is a subclass of int in Python, so check it before allowing numeric values.
    if not isinstance(system["firewall_enabled"], bool):
        raise ValueError("firewall_enabled must be a boolean.")

    disk_free_percent = system["disk_free_percent"]
    if (
        isinstance(disk_free_percent, bool)
        or not isinstance(disk_free_percent, (int, float))
        or not 0 <= disk_free_percent <= 100
    ):
        raise ValueError(
            "disk_free_percent must be an int or float between 0 and 100."
        )


def load_snapshot(snapshot_id: str) -> dict[str, object]:
    """Load and fully validate one snapshot selected by its ID."""
    validate_snapshot_id(snapshot_id)

    snapshot_path = (
        BASE_DIR / "local" / "snapshots" / f"{snapshot_id}.json"
    )
    validated_path = validate_live_output_path(
        snapshot_path,
        Path("local") / "snapshots",
        require_directory=True,
    )

    snapshot_stat = validated_path.lstat()
    if _is_redirected_path(validated_path):
        raise ValueError(f"Unsafe redirected snapshot file: {validated_path}")
    if not stat.S_ISREG(snapshot_stat.st_mode):
        raise ValueError("Snapshot path is not a regular file.")

    snapshot = load_json_file(validated_path)
    validate_snapshot(snapshot)
    if snapshot["snapshot_id"] != snapshot_id:
        raise ValueError("Snapshot ID does not match the requested ID.")

    for system in snapshot["systems"]:
        validate_system(system)

    return snapshot


def discover_snapshot_ids() -> list[str]:
    """Return IDs for validly named snapshot files in the confined directory."""
    snapshot_directory = BASE_DIR / "local" / "snapshots"
    allowed_directory = Path("local") / "snapshots"
    project_root = BASE_DIR.resolve(strict=True)
    if not project_root.is_dir():
        raise ValueError("The project root is not a directory.")

    for directory in (BASE_DIR / "local", snapshot_directory):
        if _is_redirected_path(directory):
            raise ValueError(f"Unsafe redirected snapshot directory: {directory}")
        try:
            directory_stat = directory.lstat()
        except FileNotFoundError:
            return []
        if not stat.S_ISDIR(directory_stat.st_mode):
            raise ValueError(f"Snapshot path is not a directory: {directory}")
        canonical_directory = directory.resolve(strict=True)
        if not _path_is_within(canonical_directory, project_root):
            raise ValueError(
                f"Snapshot directory resolves outside the project: {directory}"
            )

    snapshot_ids = []
    for candidate in snapshot_directory.iterdir():
        candidate_name = candidate.name
        if candidate_name.casefold().endswith(".tmp"):
            continue
        if not candidate_name.casefold().endswith(".json"):
            continue

        snapshot_id = candidate_name[:-len(".json")]
        validate_snapshot_id(snapshot_id)
        if candidate_name != f"{snapshot_id}.json":
            raise ValueError(
                f"Snapshot filename must use the exact form "
                f"{snapshot_id}.json."
            )

        candidate_stat = candidate.lstat()
        if _is_redirected_path(candidate):
            raise ValueError(f"Unsafe redirected snapshot file: {candidate}")
        if not stat.S_ISREG(candidate_stat.st_mode):
            raise ValueError(f"Snapshot path is not a regular file: {candidate}")

        validate_live_output_path(
            candidate,
            allowed_directory,
            require_directory=True,
        )
        snapshot_ids.append(snapshot_id)

    return sorted(snapshot_ids)


def select_snapshots(
    baseline_id: str | None = None,
    current_id: str | None = None,
) -> tuple[dict[str, object], dict[str, object]]:
    """Load a chronological snapshot pair automatically or by explicit IDs."""
    if baseline_id is None and current_id is None:
        snapshot_ids = discover_snapshot_ids()
        if len(snapshot_ids) < 2:
            raise ValueError(
                "At least two snapshots are required for comparison."
            )
        baseline_id, current_id = snapshot_ids[-2:]
    else:
        if baseline_id is None or current_id is None:
            raise ValueError(
                "Both baseline and current snapshot IDs must be supplied."
            )
        validate_snapshot_id(baseline_id)
        validate_snapshot_id(current_id)
        if baseline_id >= current_id:
            raise ValueError(
                "The baseline snapshot ID must be older than the current ID."
            )

    baseline_snapshot = load_snapshot(baseline_id)
    current_snapshot = load_snapshot(current_id)
    return baseline_snapshot, current_snapshot


def _format_snapshot_timestamp(snapshot_id: str) -> str:
    """Format a validated UTC snapshot ID as an ISO timestamp."""
    return datetime.strptime(
        snapshot_id,
        "%Y%m%dT%H%M%S%fZ",
    ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def analyze_system(system):
    findings = []

    if system["firewall_enabled"] is False:
        findings.append({
            "hostname": system["hostname"],
            "rule_id": "R1",
            "severity": "HIGH",
            "description": "Firewall is disabled.",
        })

    if system["disk_free_percent"] < 20:
        findings.append({
            "hostname": system["hostname"],
            "rule_id": "R2",
            "severity": "WARNING",
            "description": "Disk free percentage is below 20.",
        })

    return findings


def find_bash_executable():
    bash_path = shutil.which("bash")

    # On Windows, fall back to the verified Git Bash installation if bash is not on PATH.
    if bash_path is None and sys.platform == "win32":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            bash_path = str(git_bash)

    if bash_path is None:
        raise FileNotFoundError("Bash executable not found")
    return bash_path


def collect_linux_data():
    bash_path = find_bash_executable()

    linux_script = (BASE_DIR / "scripts" / "collect_linux.sh").resolve()
    # capture_output captures stdout/stderr, text decodes as text, check raises on failure,
    # and timeout limits execution to 15 seconds.
    result = subprocess.run(
        [bash_path, str(linux_script)],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )

    # json.loads() parses JSON data from the text returned in stdout.
    return json.loads(result.stdout)


def collect_linux_live_data():
    validate_live_output_path(LINUX_LIVE_FILE, "local", require_directory=True)
    bash_path = find_bash_executable()
    linux_script = (BASE_DIR / "scripts" / "collect_linux_live.sh").resolve()

    # Unset subprocess streams preserve interactive SSH and sudo authentication.
    subprocess.run(
        [
            bash_path,
            str(linux_script),
            "--output-file",
            "local/linux_live.json",
        ],
        check=True,
    )
    if not LINUX_LIVE_FILE.is_file():
        raise FileNotFoundError(f"Live Linux collector did not create {LINUX_LIVE_FILE}")
    return load_json_file(LINUX_LIVE_FILE)


def collect_windows_data():
    pwsh_path = shutil.which("pwsh")
    if pwsh_path is None:
        raise FileNotFoundError("PowerShell 7 (pwsh) executable not found")

    windows_script = (BASE_DIR / "scripts" / "collect_windows.ps1").resolve()
    result = subprocess.run(
        [
            pwsh_path,
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(windows_script),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )

    return json.loads(result.stdout)


def collect_windows_live_data():
    validate_live_output_path(WINDOWS_LIVE_FILE, "local", require_directory=True)
    pwsh_path = shutil.which("pwsh")
    if pwsh_path is None:
        raise FileNotFoundError("PowerShell 7 (pwsh) executable not found")

    windows_script = (BASE_DIR / "scripts" / "collect_windows_live.ps1").resolve()
    subprocess.run(
        [
            pwsh_path,
            "-NoProfile",
            "-File",
            str(windows_script),
            "-OutputFile",
            "local/windows_live.json",
        ],
        check=True,
    )
    if not WINDOWS_LIVE_FILE.is_file():
        raise FileNotFoundError(
            f"Live Windows collector did not create {WINDOWS_LIVE_FILE}"
        )
    return load_json_file(WINDOWS_LIVE_FILE)


def clear_live_outputs():
    paths = (
        validate_live_output_path(LINUX_LIVE_FILE, "local", require_directory=True),
        validate_live_output_path(WINDOWS_LIVE_FILE, "local", require_directory=True),
        validate_live_output_path(LIVE_REPORT_FILE, "output"),
    )
    for path in paths:
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Analyze simulated or live Linux and Windows system data.",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--direct",
        action="store_true",
        help="Collect systems directly instead of loading saved JSON files.",
    )
    mode_group.add_argument(
        "--live",
        action="store_true",
        help="Collect live Linux and Windows system data before analysis.",
    )
    mode_group.add_argument(
        "--list-snapshots",
        action="store_true",
        help="List available historical snapshots.",
    )
    mode_group.add_argument(
        "--compare",
        action="store_true",
        help="Compare two historical snapshots.",
    )
    parser.add_argument(
        "--snapshot",
        action="store_true",
        help="Save a validated snapshot; requires --live.",
    )
    parser.add_argument(
        "--baseline",
        metavar="ID",
        help="Baseline snapshot ID for --compare.",
    )
    parser.add_argument(
        "--current",
        metavar="ID",
        help="Current snapshot ID for --compare.",
    )
    args = parser.parse_args(argv)
    if args.snapshot and not args.live:
        parser.error("--snapshot requires --live.")
    if (args.baseline is not None or args.current is not None) and not args.compare:
        parser.error("--baseline and --current require --compare.")
    if args.compare and ((args.baseline is None) != (args.current is None)):
        parser.error("--compare requires both --baseline and --current.")

    for option, snapshot_id in (
        ("--baseline", args.baseline),
        ("--current", args.current),
    ):
        if snapshot_id is not None:
            try:
                validate_snapshot_id(snapshot_id)
            except ValueError as error:
                parser.error(f"{option} must be a valid snapshot ID: {error}")

    if (
        args.baseline is not None
        and args.current is not None
        and args.baseline >= args.current
    ):
        parser.error(
            "--baseline must be strictly older than --current."
        )

    drift_report_destination: Path | None = None
    live_report_written = False

    try:
        if args.list_snapshots:
            snapshot_ids = discover_snapshot_ids()
            print(
                "Snapshot IDs and timestamps (UTC); contents are not "
                "fully validated during listing:"
            )
            if not snapshot_ids:
                print("No snapshot files found.")
                return 0

            for snapshot_id in snapshot_ids:
                timestamp = _format_snapshot_timestamp(snapshot_id)
                print(f"{snapshot_id} | {timestamp}")
            return 0

        if args.compare:
            baseline_snapshot, current_snapshot = select_snapshots(
                args.baseline,
                args.current,
            )
            comparison = compare_systems(
                baseline_snapshot["systems"],
                current_snapshot["systems"],
                analyze_system,
            )
            report_text = format_drift_report(
                baseline_snapshot,
                current_snapshot,
                comparison,
            )
            drift_report_destination = publish_drift_report(report_text)

            print(
                f"Baseline: {baseline_snapshot['snapshot_id']} "
                f"({baseline_snapshot['captured_at']})"
            )
            print(
                f"Current: {current_snapshot['snapshot_id']} "
                f"({current_snapshot['captured_at']})"
            )

            system_counts = comparison["summary"]["systems"]
            finding_counts = comparison["summary"]["findings"]
            print("Comparison summary:")
            print(f"MATCHED systems: {system_counts['MATCHED']}")
            print(f"NEW systems: {system_counts['NEW']}")
            print(f"MISSING systems: {system_counts['MISSING']}")
            print(f"NEW findings: {finding_counts['NEW']}")
            print(f"RESOLVED findings: {finding_counts['RESOLVED']}")
            print(f"PERSISTENT findings: {finding_counts['PERSISTENT']}")
            print(f"UNVERIFIED findings: {finding_counts['UNVERIFIED']}")
            print(f"Total raw field changes: {len(comparison['raw_changes'])}")
            print(f"Drift report published to {drift_report_destination}")
            return 0

        if args.live:
            clear_live_outputs()
            linux_systems = collect_linux_live_data()
            windows_systems = collect_windows_live_data()
        elif args.direct:
            linux_systems = collect_linux_data()
            windows_systems = collect_windows_data()
        else:
            linux_systems = load_json_file(LINUX_FILE)
            windows_systems = load_json_file(WINDOWS_FILE)

        expected_count = 1 if args.live else 2
        if not isinstance(linux_systems, list):
            raise ValueError("Linux data must contain a list.")
        if not isinstance(windows_systems, list):
            raise ValueError("Windows data must contain a list.")
        if len(linux_systems) != expected_count:
            raise ValueError(
                f"Linux data must contain exactly {expected_count} system objects; "
                f"found {len(linux_systems)}."
            )
        if len(windows_systems) != expected_count:
            raise ValueError(
                f"Windows data must contain exactly {expected_count} system objects; "
                f"found {len(windows_systems)}."
            )

        systems = linux_systems + windows_systems
        hostnames = set()

        for system in linux_systems:
            validate_system(system)
            if args.live and system["os"] != "Linux":
                raise ValueError("The Linux live collector returned a non-Linux system.")
        for system in windows_systems:
            validate_system(system)
            if args.live and system["os"] != "Windows":
                raise ValueError(
                    "The Windows live collector returned a non-Windows system."
                )

        for system in systems:
            hostname = system["hostname"]
            hostname_key = hostname.casefold()
            if hostname_key in hostnames:
                raise ValueError(f"Duplicate hostname detected: {hostname}")
            hostnames.add(hostname_key)

        findings = []
        for system in systems:
            findings.extend(analyze_system(system))

        high_count = sum(
            1 for finding in findings if finding["severity"] == "HIGH"
        )
        warning_count = sum(
            1 for finding in findings if finding["severity"] == "WARNING"
        )

        report_file = LIVE_REPORT_FILE if args.live else REPORT_FILE
        if args.live:
            report_file = validate_live_output_path(report_file, "output")
        report_file.parent.mkdir(parents=True, exist_ok=True)
        if args.live:
            report_file = validate_live_output_path(LIVE_REPORT_FILE, "output")
        report_lines = ["Security Report"]
        if args.live:
            report_lines.append("Data source: Live collection (real system data)")
        report_lines.extend([
            f"Total systems: {len(systems)}",
            f"Total findings: {len(findings)}",
            f"HIGH findings: {high_count}",
            f"WARNING findings: {warning_count}",
            "",
        ])
        for finding in findings:
            report_lines.append(
                f"{finding['hostname']} | {finding['rule_id']} | "
                f"{finding['severity']} | {finding['description']}"
            )

        report_file.write_text(
            "\n".join(report_lines) + "\n",
            encoding="utf-8",
        )
        live_report_written = args.live

        if args.snapshot:
            snapshot = create_snapshot(systems)
            validate_snapshot(snapshot)
            snapshot_id = snapshot["snapshot_id"]
            if not isinstance(snapshot_id, str):
                raise ValueError("Generated snapshot ID must be a string.")
            snapshot_destination = prepare_snapshot_destination(snapshot_id)
            save_snapshot(snapshot, snapshot_destination)
            print(f"Snapshot {snapshot_id} saved successfully.")

        print(
            f"Analyzed {len(systems)} systems and created "
            f"{len(findings)} findings in {report_file}"
        )
        return 0

    except KeyboardInterrupt:
        print("Error: operation cancelled by user.", file=sys.stderr)
    except subprocess.CalledProcessError as exc:
        if exc.stderr is None:
            stderr = "stderr was not captured; subprocess streams were inherited"
        elif exc.stderr.strip():
            stderr = exc.stderr.strip()
        else:
            stderr = "captured stderr was empty"
        print(
            f"Error: process failed with exit code {exc.returncode}: {stderr}",
            file=sys.stderr,
        )
    except subprocess.TimeoutExpired as exc:
        print(
            f"Error: process timed out after {exc.timeout} seconds",
            file=sys.stderr,
        )
    except FileNotFoundError as exc:
        missing_name = exc.filename if exc.filename else str(exc)
        print(f"Error: required executable or file not found: {missing_name}", file=sys.stderr)
    except json.JSONDecodeError as exc:
        print(
            f"Error: malformed JSON at line {exc.lineno}, "
            f"column {exc.colno}: {exc.msg}",
            file=sys.stderr,
        )
    except OSError as exc:
        print(f"Error: file operation failed: {exc}", file=sys.stderr)
    except ValueError as exc:
        print(f"Error: invalid data: {exc}", file=sys.stderr)
    except TypeError as exc:
        print(f"Error: unexpected data type: {exc}", file=sys.stderr)

    if args.compare:
        if drift_report_destination is not None:
            print(
                f"Drift report was published to {drift_report_destination} "
                "before the subsequent error.",
                file=sys.stderr,
            )
        else:
            print(
                "No new drift report was published. Any previous drift report "
                "is not the result of this failed comparison.",
                file=sys.stderr,
            )
    elif args.snapshot and live_report_written:
        print(
            "Security report was updated before the subsequent error.",
            file=sys.stderr,
        )

    return 1


if __name__ == "__main__":
    sys.exit(main())
