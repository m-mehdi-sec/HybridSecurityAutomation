import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
LINUX_FILE = BASE_DIR / "input" / "linux.json"
WINDOWS_FILE = BASE_DIR / "input" / "windows.json"
REPORT_FILE = BASE_DIR / "output" / "security_report.txt"
LINUX_LIVE_FILE = BASE_DIR / "local" / "linux_live.json"
WINDOWS_LIVE_FILE = BASE_DIR / "local" / "windows_live.json"
LIVE_REPORT_FILE = BASE_DIR / "output" / "live" / "security_report.txt"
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
    args = parser.parse_args(argv)

    try:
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

    return 1


if __name__ == "__main__":
    sys.exit(main())