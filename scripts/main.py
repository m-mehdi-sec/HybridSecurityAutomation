import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
LINUX_FILE = BASE_DIR / "input" / "linux.json"
WINDOWS_FILE = BASE_DIR / "input" / "windows.json"
REPORT_FILE = BASE_DIR / "output" / "security_report.txt"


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


def collect_linux_data():
    bash_path = shutil.which("bash")

    # On Windows, fall back to the verified Git Bash installation if bash is not on PATH.
    if bash_path is None and sys.platform == "win32":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            bash_path = str(git_bash)

    if bash_path is None:
        raise FileNotFoundError("Bash executable not found")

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


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Analyze simulated Linux and Windows systems.",
    )
    parser.add_argument(
        "--direct",
        action="store_true",
        help="Collect systems directly instead of loading saved JSON files.",
    )
    args = parser.parse_args(argv)

    try:
        if args.direct:
            linux_systems = collect_linux_data()
            windows_systems = collect_windows_data()
        else:
            linux_systems = load_json_file(LINUX_FILE)
            windows_systems = load_json_file(WINDOWS_FILE)

        if not isinstance(linux_systems, list):
            raise ValueError("Linux data must contain a list.")
        if not isinstance(windows_systems, list):
            raise ValueError("Windows data must contain a list.")
        if len(linux_systems) != 2:
            raise ValueError(
                f"Linux data must contain exactly 2 system objects; "
                f"found {len(linux_systems)}."
            )
        if len(windows_systems) != 2:
            raise ValueError(
                f"Windows data must contain exactly 2 system objects; "
                f"found {len(windows_systems)}."
            )

        systems = linux_systems + windows_systems
        hostnames = set()

        for system in systems:
            validate_system(system)
            hostname = system["hostname"]
            if hostname in hostnames:
                raise ValueError(f"Duplicate hostname detected: {hostname}")
            hostnames.add(hostname)

        findings = []
        for system in systems:
            findings.extend(analyze_system(system))

        high_count = sum(
            1 for finding in findings if finding["severity"] == "HIGH"
        )
        warning_count = sum(
            1 for finding in findings if finding["severity"] == "WARNING"
        )

        REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
        report_lines = [
            "Security Report",
            f"Total systems: {len(systems)}",
            f"Total findings: {len(findings)}",
            f"HIGH findings: {high_count}",
            f"WARNING findings: {warning_count}",
            "",
        ]
        for finding in findings:
            report_lines.append(
                f"{finding['hostname']} | {finding['rule_id']} | "
                f"{finding['severity']} | {finding['description']}"
            )

        REPORT_FILE.write_text(
            "\n".join(report_lines) + "\n",
            encoding="utf-8",
        )

        print(
            f"Analyzed {len(systems)} systems and created "
            f"{len(findings)} findings in {REPORT_FILE}"
        )
        return 0

    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.strip() if exc.stderr else "no stderr output"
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