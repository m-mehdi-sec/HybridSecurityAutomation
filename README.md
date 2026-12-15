# HybridSecurityAutomation

A hybrid security automation toolkit integrating Bash, PowerShell,
and Python for security data collection, validation, rule-based
analysis, and structured reporting.

## Project Overview

HybridSecurityAutomation demonstrates how multiple scripting
languages can work together through a shared JSON data contract
to support centralized security monitoring.

[Bash](scripts/collect_linux.sh) and [PowerShell](scripts/collect_windows.ps1) generate simulated Linux and Windows security
data, while the [Python analysis engine](scripts/main.py) handles validation, analysis, error handling,
and report generation.

All system data is simulated. No real systems or security
configurations are modified.

## Key Features

- Bash-based Linux security data collection
- PowerShell-based Windows security data collection
- Centralized Python analysis engine
- Shared JSON data contract
- Strict input validation
- Independent security rules with severity classification
- File-based and direct subprocess integration
- Structured security reporting
- Error handling with non-zero exit codes
- Protection against misleading reports when input validation fails
- No external Python dependencies

## Architecture and Data Flow

### File-Based Integration

```mermaid
flowchart TD
    A[Bash Collector] --> B[linux.json]
    C[PowerShell Collector] --> D[windows.json]
    B --> E[Python Engine]
    D --> E
    E --> F[Data Validation]
    F --> G[Security Rules]
    G --> H[Security Report]
```

### Direct Integration

```mermaid
flowchart TD
    A[Python Orchestrator] --> B[Bash Collector]
    A --> C[PowerShell Collector]
    B --> D[JSON stdout]
    C --> D
    D --> E[Data Validation]
    E --> F[Security Analysis]
    F --> G[Security Report]
```

## Project Structure

```text
HybridSecurityAutomation/
├── assets/
│   └── linkedin.svg
├── input/
│   ├── linux.json
│   └── windows.json
├── scripts/
│   ├── collect_linux.sh
│   ├── collect_windows.ps1
│   └── main.py
├── output/
│   └── security_report.txt
├── DEVELOPMENT.md
├── .gitignore
└── README.md
```

The output directory and security report are generated at runtime and excluded from version control through [.gitignore](.gitignore).

## File Reference

| File | Description |
|---|---|
| [collect_linux.sh](scripts/collect_linux.sh) | Generates simulated Linux security data |
| [collect_windows.ps1](scripts/collect_windows.ps1) | Generates simulated Windows security data |
| [main.py](scripts/main.py) | Validation, analysis, orchestration, and reporting |
| [linux.json](input/linux.json) | Simulated Linux system data |
| [windows.json](input/windows.json) | Simulated Windows system data |
| [DEVELOPMENT.md](DEVELOPMENT.md) | Development process and technical documentation |
| [.gitignore](.gitignore) | Git exclusion rules |
| [linkedin.svg](assets/linkedin.svg) | LinkedIn profile badge |

## JSON Data Contract

Each data source must contain exactly two system objects.

| Field | Data Type | Validation |
|---|---|---|
| hostname | String | Non-empty and unique |
| os | String | Linux or Windows |
| firewall_enabled | Boolean | true or false |
| disk_free_percent | Number | Between 0 and 100 |

Example:

```json
{
  "hostname": "LINUX02",
  "os": "Linux",
  "firewall_enabled": false,
  "disk_free_percent": 12
}
```

## Security Rules

| Rule | Condition | Severity |
|---|---|---|
| R1 | Firewall is disabled | HIGH |
| R2 | Free disk space is below 20% | WARNING |

Both rules are evaluated independently in [main.py](scripts/main.py), allowing a system
to generate multiple findings.

## Requirements

- Python 3
- Bash or Git Bash
- PowerShell 7
- Git for version control

No additional Python packages are required.

### Tested Environment

| Component | Environment |
|---|---|
| Operating System | Windows 11 |
| Python | 3.13.17 |
| PowerShell | PowerShell 7 |
| Bash | Git Bash for Windows |
| Editor | Visual Studio Code |

## Getting Started

Clone the repository:

```powershell
git clone https://github.com/m-mehdi-sec/HybridSecurityAutomation.git
cd HybridSecurityAutomation
```

### File-Based Integration

Run the analysis using the included [Linux dataset](input/linux.json) and [Windows dataset](input/windows.json):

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

Run the [Linux collector](scripts/collect_linux.sh) and [Windows collector](scripts/collect_windows.ps1) automatically through Python:

```powershell
python scripts/main.py --direct
```

Direct integration uses subprocess execution, captures JSON
from stdout, checks process exit status, and applies a
15-second timeout to each collector.

### View the Report

```powershell
Get-Content output/security_report.txt
```

## Expected Security Report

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

## Security Analysis Results

| System | Firewall | Free Disk | Findings |
|---|---|---|---|
| LINUX01 | Enabled | 28% | 0 |
| LINUX02 | Disabled | 12% | 2 |
| WIN01 | Disabled | 18% | 2 |
| WIN02 | Enabled | 35% | 0 |
| **Total** | | | **4** |

## Validation and Test Results

Seven isolated manual test cases were executed successfully.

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

- Both integration modes produce identical reports.
- Repeated execution does not duplicate findings.
- Failed input validation returns exit code 1.
- SHA-256 hash comparisons confirmed that the existing report
  remained unchanged during tests C, D, E, and G.
- A controlled collector failure was detected in direct mode.
- Original input data was restored after each test.

## Error Handling

The analysis engine handles:

- Missing files and executables
- Malformed JSON
- Invalid data types
- Missing required fields
- Duplicate hostnames
- Incorrect numbers of system objects
- File operation errors
- Subprocess execution failures
- Subprocess timeouts

| Exit Code | Meaning |
|---|---|
| 0 | Successful analysis |
| 1 | Analysis or execution failure |

Input and collector failures stop the analysis before a new
report is written. An existing report represents the last
successful analysis, not the failed execution.

## Limitations

- All security data is simulated.
- No live endpoint monitoring or remote collection is implemented.
- Each data source is expected to contain exactly two systems.
- Only two predefined security rules are implemented.
- Runtime verification was performed on Windows 11.
- Subprocess timeout handling is implemented but has not been
  independently tested.
- Operating system values are validated but are not restricted
  to their respective data sources.
- Report writing is not atomic; a write failure could leave
  an incomplete report.

## Development

GitHub Copilot was used to assist with script development. The scripts were manually reviewed and tested.

See [DEVELOPMENT.md](DEVELOPMENT.md) for further details.

## Author

**Muhammad Mehdi**

IT Security Developer Student

Focused on SOC operations, Blue Team security, threat detection, and security automation.

[![GitHub](https://img.shields.io/badge/GitHub-24292F?style=flat-square&logo=github&logoColor=white)](https://github.com/m-mehdi-sec)
[![LinkedIn](assets/linkedin.svg)](https://www.linkedin.com/in/m-mehdi-sec)
