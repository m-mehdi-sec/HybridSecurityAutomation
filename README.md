# HybridSecurityAutomation

A hybrid security automation toolkit integrating Bash, PowerShell,
and Python for simulated and live security data collection,
validation, rule-based analysis, and structured reporting.

## Project Overview

HybridSecurityAutomation demonstrates how multiple scripting
languages can work together through a shared JSON data contract
to support centralized security analysis.

The toolkit provides three execution modes:

| Mode | Data Source | Collection Method |
|---|---|---|
| File-based | Simulated | Predefined JSON files |
| Direct | Simulated | Bash and PowerShell subprocesses |
| Live | Real systems | SSH and PowerShell Direct |

Bash handles Linux security data collection, PowerShell handles
Windows security data collection, and the
[Python analysis engine](scripts/main.py) handles orchestration,
validation, rule-based analysis, error handling, and reporting.

Version 1.1.0 extends the original simulated implementation
with on-demand, read-only collection from real Linux and
Windows systems in a Microsoft Hyper-V lab.

No automatic remediation or security configuration changes
are performed.

## Key Features

- Bash-based Linux security data collection
- PowerShell-based Windows security data collection
- Centralized Python orchestration and analysis engine
- File-based, direct, and live integration modes
- Remote Linux collection through SSH
- Windows collection through PowerShell Direct
- Interactive authentication for live collection
- Shared JSON data contract
- Strict input and source-specific validation
- Case-insensitive duplicate hostname detection
- Independent security rules with severity classification
- Structured security reporting
- Separate simulated and live report destinations
- Local handling of private configuration and collected data
- Output path validation and stale live output cleanup
- Error handling with non-zero exit codes
- Automated unit and integration testing
- No external Python dependencies

## Architecture and Data Flow

### File-Based Integration

![File-Based Architecture](assets/file-based-architecture.svg)

The Python engine loads predefined JSON files containing
simulated Linux and Windows security data.

### Direct Integration

![Direct Integration Architecture](assets/direct-integration-architecture.svg)

Python executes the simulated Bash and PowerShell collectors,
captures their JSON output, and performs centralized analysis.

### Live Collection

![Live Collection Architecture](assets/live-collection-architecture.svg)

Python orchestrates sequential execution of the live collectors.
Bash connects to Ubuntu Server through SSH, while PowerShell
connects to the Windows 11 endpoint through PowerShell Direct.

Each collector writes its result to a private local JSON file.
Python loads and validates the collected data before applying
the security rules and generating a separate live report.

OPNsense provides supporting lab infrastructure and is not
a monitored endpoint.

## Project Structure

```text
HybridSecurityAutomation/
├── assets/
│   ├── file-based-architecture.svg
│   ├── direct-integration-architecture.svg
│   ├── live-collection-architecture.svg
│   └── linkedin.svg
├── input/
│   ├── linux.json
│   └── windows.json
├── scripts/
│   ├── collect_linux.sh
│   ├── collect_windows.ps1
│   ├── collect_linux_live.sh
│   ├── collect_windows_live.ps1
│   └── main.py
├── tests/
│   └── test_main.py
├── local/
│   ├── live_config.json
│   ├── linux_live.json
│   └── windows_live.json
├── output/
│   ├── security_report.txt
│   └── live/
│       └── security_report.txt
├── DEVELOPMENT.md
├── .gitignore
└── README.md
```

The `local/` and `output/` directories are excluded from
version control through [.gitignore](.gitignore).

The local configuration must be created manually before
using live mode. Collected JSON files and security reports
are generated at runtime.

## File Reference

| File | Description |
|---|---|
| [collect_linux.sh](scripts/collect_linux.sh) | Generates simulated Linux security data |
| [collect_windows.ps1](scripts/collect_windows.ps1) | Generates simulated Windows security data |
| [collect_linux_live.sh](scripts/collect_linux_live.sh) | Collects real Linux security data through SSH |
| [collect_windows_live.ps1](scripts/collect_windows_live.ps1) | Collects real Windows security data through PowerShell Direct |
| [main.py](scripts/main.py) | Orchestration, validation, analysis, and reporting |
| [test_main.py](tests/test_main.py) | Automated tests using synthetic data and mocked subprocesses |
| [linux.json](input/linux.json) | Simulated Linux system data |
| [windows.json](input/windows.json) | Simulated Windows system data |
| [DEVELOPMENT.md](DEVELOPMENT.md) | Development process, issues, resolutions, and technical verification |
| [.gitignore](.gitignore) | Git exclusion rules |

## Technology Responsibilities

| Technology | Responsibility |
|---|---|
| Bash | Linux collection, SSH execution, and Linux-specific command processing |
| PowerShell | Windows collection, PowerShell Direct, firewall and volume queries |
| Python | Central orchestration, JSON handling, validation, security analysis, and reporting |
| JSON | Shared structured data contract between collectors and the analysis engine |
| Microsoft Hyper-V | Virtualization platform for the tested live collection environment |
| Git | Version control and development history |

The live Bash collector also uses Python for supporting
configuration validation, output path validation, and JSON
serialization. Bash remains responsible for the Linux
collection workflow.

## JSON Data Contract

All execution modes use the same JSON data contract.

Each data source returns a JSON array containing system objects.

| Mode | Linux Objects | Windows Objects | Total |
|---|---:|---:|---:|
| File-based | 2 | 2 | 4 |
| Direct | 2 | 2 | 4 |
| Live | 1 | 1 | 2 |

| Field | Data Type | Validation |
|---|---|---|
| hostname | String | Non-empty and case-insensitively unique |
| os | String | Linux or Windows |
| firewall_enabled | Boolean | true or false |
| disk_free_percent | Number | Between 0 and 100 |

Boolean values are not accepted as numeric disk percentages.

Live mode additionally verifies that each collector returns
the expected operating system.

Example using simulated data:

```json
[
  {
    "hostname": "LINUX02",
    "os": "Linux",
    "firewall_enabled": false,
    "disk_free_percent": 12
  }
]
```

This example illustrates the data contract. The required
number of objects depends on the selected execution mode.

## Security Rules

| Rule | Condition | Severity |
|---|---|---|
| R1 | Firewall is disabled | HIGH |
| R2 | Free disk space is below 20% | WARNING |

Both rules are evaluated independently in
[main.py](scripts/main.py), allowing a system to generate
multiple findings.

Exactly 20% free disk space does not trigger R2.

### Live Firewall Evaluation

- Linux: UFW (Uncomplicated Firewall) must report an active
  firewall status.
- Windows: Domain, Private, and Public firewall profiles
  must all be enabled.

Collection or parsing failures are treated as execution
errors rather than being interpreted as a disabled firewall.

### Live Disk Space Evaluation

- Linux: Available space on the root filesystem (`/`).
- Windows: Remaining space on the `C:` volume.

Disk availability is calculated as a percentage of the
reported total capacity.

## Requirements

### General Requirements

- Python 3
- Bash or Git Bash
- PowerShell 7
- Git for version control

No additional Python packages are required.

### Additional Live Collection Requirements

- Windows management host with Microsoft Hyper-V
- Running Linux and Windows target systems
- SSH client and accessible Linux SSH server
- Configured SSH authentication
- Linux account authorized to query UFW status through sudo
- GNU `df` on the Linux target
- PowerShell Direct access to the Windows target
- Appropriate Hyper-V and target system permissions
- Interactive terminal for authentication

The tested Linux collector uses UFW and GNU `df`.

PowerShell Direct requires a compatible Windows guest
running on the local Hyper-V host.

### Tested Environment

| Component | Environment |
|---|---|
| Central Management Host | Windows 11 Pro |
| Virtualization Platform | Microsoft Hyper-V |
| Linux Target | Ubuntu Server 24.04 LTS |
| Windows Target | Windows 11 |
| Supporting Infrastructure | OPNsense Firewall |
| Python | 3.13.17 |
| PowerShell | PowerShell 7 |
| Bash | Git Bash for Windows |
| Remote Linux Access | SSH |
| Remote Windows Access | PowerShell Direct |
| Editor | Visual Studio Code |

## Getting Started

Clone the repository:

```powershell
git clone https://github.com/m-mehdi-sec/HybridSecurityAutomation.git
cd HybridSecurityAutomation
```

### File-Based Integration

Run the analysis using the included
[Linux dataset](input/linux.json) and
[Windows dataset](input/windows.json):

```powershell
python scripts/main.py
```

To regenerate the simulated input data on Windows:

```powershell
& "C:\Program Files\Git\bin\bash.exe" scripts/collect_linux.sh > input/linux.json
pwsh -NoProfile -File scripts/collect_windows.ps1 > input/windows.json
```

Adjust the Git Bash path if installed in a different location.

### Direct Integration

Run the simulated collectors automatically through Python:

```powershell
python scripts/main.py --direct
```

Direct integration uses subprocess execution, captures JSON
from stdout, checks process exit status, and applies a
15-second timeout to each collector.

### Live Collection

Live mode requires an existing and appropriately configured
lab environment.

The following setup uses illustrative configuration values.
Replace them with the values for your own authorized systems.

Create the private local directory:

```powershell
New-Item -ItemType Directory -Path local -Force
```

Create `local/live_config.json` with the following structure:

```json
{
  "windows": {
    "vm_name": "EXAMPLE-WINDOWS-VM"
  },
  "linux": {
    "host": "192.0.2.10",
    "username": "labuser"
  }
}
```

The example IP address belongs to a documentation-only
address range and must be replaced with a reachable
Linux target address.

The configuration file contains target connection details,
not passwords or SSH private keys.

Ensure the target systems are running and open PowerShell 7
with the permissions required for Hyper-V access.

Run:

```powershell
python scripts/main.py --live
```

During the tested live workflow, authentication is requested
interactively:

1. SSH key passphrase, when required.
2. Linux sudo password, when required.
3. Windows credentials for PowerShell Direct.

Verify the SSH host key when establishing trust with a
previously unknown Linux target.

The collectors run sequentially, starting with Linux
and followed by Windows.

Collected JSON files are stored locally:

```text
local/linux_live.json
local/windows_live.json
```

The live report is generated at:

```text
output/live/security_report.txt
```

Live collection does not modify firewall settings, user
accounts, disk configurations, or other target security
settings.

### Command-Line Options

```powershell
python scripts/main.py --help
```

| Command | Execution Mode |
|---|---|
| `python scripts/main.py` | File-based |
| `python scripts/main.py --direct` | Direct |
| `python scripts/main.py --live` | Live |

The `--direct` and `--live` arguments are mutually exclusive.

### View the Reports

Simulated analysis:

```powershell
Get-Content output/security_report.txt
```

Live analysis:

```powershell
Get-Content output/live/security_report.txt
```

## Expected Security Report

### Simulated Analysis

Both simulated integration modes produce the following
report when using the original datasets:

```text
Security Report
Total systems: 4
Total findings: 4
HIGH findings: 2
WARNING findings: 2

LINUX02 | R1 | HIGH | Firewall is disabled.
LINUX02 | R2 | WARNING | Disk free percentage is below 20.
WIN01 | R1 | HIGH | Firewall is disabled.
WIN01 | R2 | WARNING | Disk free percentage is below 20.
```

### Live Analysis

Live findings depend on the actual security state of the
collected systems.

The following is an illustrative report using a synthetic
hostname, not an exported live report:

```text
Security Report
Data source: Live collection (real system data)
Total systems: 2
Total findings: 1
HIGH findings: 0
WARNING findings: 1

EXAMPLE-WINDOWS | R2 | WARNING | Disk free percentage is below 20.
```

Actual live reports are retained locally and excluded
from version control.

## Security Analysis Results

### Simulated Dataset

| System | Firewall | Free Disk | Findings |
|---|---|---|---|
| LINUX01 | Enabled | 28% | 0 |
| LINUX02 | Disabled | 12% | 2 |
| WIN01 | Disabled | 18% | 2 |
| WIN02 | Enabled | 35% | 0 |
| **Total** | | | **4** |

### Live Collection Verification

The live workflow was successfully executed against one
Linux system and one Windows system.

Verification confirmed that:

- Both collectors completed successfully.
- Collected data matched the shared JSON contract.
- Firewall and disk availability values were evaluated
  using the existing security rules.
- Generated findings matched the collected system data.
- The live report was stored separately from simulated reports.
- Private runtime files remained excluded from Git.

Actual hostnames, network addresses, collected measurements,
and live report contents are not published.

## Security and Data Protection

The live workflow includes safeguards intended to reduce
the risk of misleading reports and unintended publication
of private system data.

| Safeguard | Purpose |
|---|---|
| Read-only collection | Avoid modifying target security configurations |
| Interactive authentication | Avoid storing passwords in collector configuration |
| Output path validation | Restrict live outputs to intended project directories |
| Symlink and reparse point checks | Reject detected redirected output paths |
| Stale output cleanup | Prevent reuse of previous live collection files |
| Source-specific validation | Reject unexpected system counts and operating systems |
| Duplicate hostname detection | Prevent ambiguous system identification |
| Separate report destinations | Distinguish simulated and live analysis |
| Git exclusion rules | Keep private runtime files outside version control |
| Mocked subprocess testing | Prevent automated tests from contacting real systems |

The live workflow validates its output paths before
collection and removes previous live JSON files and
the previous live report before starting a new collection.

If a collector fails, the workflow stops rather than
continuing with incomplete or stale data.

Git exclusion rules are not a substitute for reviewing
files and staged changes before publication.

## Validation and Test Results

### Manual Testing - v1.0.0

Seven isolated manual test cases were executed successfully
during the original implementation.

| Test | Scenario | Expected Result | Status |
|---|---|---|---|
| A | Firewall status changed | 3 findings | PASS |
| B | Disk space changed to exactly 20% | 3 findings | PASS |
| C | Boolean replaced with a string | Validation error | PASS |
| D | Required field removed | Validation error | PASS |
| E | Malformed JSON | JSON parsing error | PASS |
| F | Missing input file | File error | PASS |
| G | Empty JSON array | Validation error | PASS |

Additional verification confirmed that:

- Both simulated integration modes produced identical reports.
- Repeated execution did not duplicate findings.
- Failed input validation returned exit code 1.
- SHA-256 hash comparisons confirmed that the existing
  simulated report remained unchanged during tests C, D, E, and G.
- A controlled collector failure was detected in direct mode.
- Original input data was restored after each test.

### Automated Testing - v1.1.0

The automated test suite is implemented in
[test_main.py](tests/test_main.py) using Python's standard
library `unittest` and `unittest.mock`.

Run the complete test suite:

```powershell
python -B -m unittest discover -s tests -v
```

| Metric | Result |
|---|---:|
| Total tests | 37 |
| Passed | 37 |
| Failures | 0 |
| Errors | 0 |
| Skipped | 0 |
| Pass rate | 100% |

The test suite covers:

- JSON loading and parsing errors
- Required fields, data types, and numeric boundaries
- Independent security rule evaluation
- Mocked collector execution and failure handling
- Missing and malformed collector output
- Live output path validation
- Redirected path rejection
- Stale live output cleanup
- Source-specific system validation
- Case-insensitive duplicate hostname detection
- Subprocess error reporting
- Interrupted live execution
- File-based and direct regression behavior
- Mutually exclusive command-line arguments

Tests use synthetic data, temporary directories, and
mocked subprocesses. Unexpected subprocess execution
is blocked by a test-level guard.

The automated tests do not establish SSH sessions or
PowerShell Direct connections to real systems.

The reported pass rate represents the executed test
suite, not measured source code coverage.

### Final Functional Verification - v1.1.0

| Verification | Result |
|---|---|
| Automated test suite | 37/37 PASS |
| Windows live collector | PASS |
| Linux live collector | PASS |
| Windows collector output directory restriction | PASS |
| Linux collector output directory restriction | PASS |
| File-based regression test | PASS |
| Direct regression test | PASS |
| Integrated live collection | PASS |
| Live report consistency | PASS |
| Git exclusion verification | PASS |

Both simulated modes retained their original results:
four analyzed systems, four findings, two HIGH findings,
and two WARNING findings.

The integrated live workflow successfully analyzed
two real systems.

## Error Handling

The analysis engine handles:

- Missing files and executables
- Malformed JSON
- Invalid data types
- Missing required fields
- Duplicate hostnames
- Incorrect numbers of system objects
- Unexpected operating systems in live mode
- Invalid or redirected live output paths
- File operation errors
- Subprocess execution failures
- Subprocess timeouts in simulated direct mode
- Interrupted execution

Subprocess error reporting distinguishes between captured
stderr, empty captured stderr, and inherited subprocess
streams.

| Exit Code | Meaning |
|---|---|
| 0 | Successful analysis |
| 1 | Handled analysis or execution failure |
| 2 | Invalid command-line arguments |

In simulated modes, input and collector failures stop
the analysis before a new report is written. An existing
report represents the last successful analysis.

In live mode, previous live outputs are removed before
collection after successful output path validation.

A failed live execution must not be interpreted as a
successful current assessment. Partial collection files
may remain, and an early cleanup or validation failure
may leave previous outputs in place.

Always verify the process exit code before using a report.

## Limitations

- Live collection is on-demand, not continuous monitoring.
- Live mode supports one configured Linux system and
  one configured Windows system per execution.
- Simulated modes expect two system objects per data source.
- Only two predefined security rules are implemented.
- Linux collection currently depends on UFW and GNU `df`.
- Windows collection uses PowerShell Direct and requires
  a compatible Microsoft Hyper-V environment.
- Live authentication is interactive.
- Live collectors do not enforce a fixed subprocess timeout.
- Simulated subprocess timeout handling has not been
  independently verified through an actual timeout.
- SSH host key trust must be verified by the operator.
- Concurrent live executions are not supported because
  they share fixed local output paths.
- Output path safeguards do not provide complete protection
  against concurrent filesystem manipulation or hard links.
- Redirected path rejection was tested in the Python engine.
  Standalone collector tests verified output directory
  restrictions, not every possible redirected path scenario.
- Report writing is not atomic; a write failure could
  leave an incomplete report.
- Automated tests mock remote collector execution.
  Actual remote connectivity was verified separately.
- Source-specific operating system enforcement applies
  to live mode.
- Runtime verification was performed on the documented
  Windows-based lab environment.
- No automatic remediation, historical snapshots,
  or security drift detection is implemented in v1.1.0.

## Version History and Roadmap

| Version | Scope | Status |
|---|---|---|
| v1.0.0 | Simulated file-based and direct integration | Completed |
| v1.1.0 | Live collection, security safeguards, and automated testing | Completed |
| v1.2.0 | Security snapshots and drift detection | Planned |

The planned next version will focus on storing security
state snapshots locally and comparing system states
between successful collection runs.

Planned functionality is not part of the current
implementation.

## Development

HybridSecurityAutomation was developed incrementally
with a focus on practical security automation, reliable
data collection, validation, and reproducible analysis.

GitHub Copilot was used to assist with script development.
The implementations were manually reviewed and tested.

See [DEVELOPMENT.md](DEVELOPMENT.md) for documented
development issues, resolutions, technical decisions,
verification results, and known limitations.

## Author

**Muhammad Mehdi**

IT Security Developer Student

Focused on SOC operations, Blue Team security, threat detection, and security automation.

[![GitHub](https://img.shields.io/badge/GitHub-24292F?style=flat-square&logo=github&logoColor=white)](https://github.com/m-mehdi-sec)
[![LinkedIn](assets/linkedin.svg)](https://www.linkedin.com/in/m-mehdi-sec)
