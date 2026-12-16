# Development Documentation

The initial sections document version 1.0.0 and are retained as development history.

## Development Approach

HybridSecurityAutomation was developed incrementally using
Bash, PowerShell, and Python.

Each component was reviewed and tested before integration.
The development process focused on correctness, data validation,
error handling, and reproducible security analysis.

## Development Tools

GitHub Copilot was used to assist with script development.
The scripts were manually reviewed and tested.
## Development Issues and Resolutions

### DEV-01 - Bash Executable Not Found

- Issue: The bash command was not available through PATH in PowerShell.
- Impact: The Linux collector could not be launched using the standard bash command.
- Resolution: Used the verified Git Bash executable at its absolute path.
- Improvement: Added executable discovery and a Windows-specific Git Bash fallback in Python.
- Status: Resolved.

### DEV-02 - Copilot Terminal Execution Failure

- Issue: GitHub Copilot attempted to execute the Linux collector using bash and returned exit code 1.
- Likely cause: Bash was not available through PATH.
- Resolution: Executed the collector using the verified Git Bash path.
- Status: Resolved.

### DEV-03 - Copilot File Path Error

- Issue: GitHub Copilot attempted to read an invalid file path and encountered an EINVAL error.
- Resolution: Copilot corrected the path and accessed scripts/main.py successfully.
- Impact: No known source code or data corruption.
- Status: Resolved.

### DEV-04 - Incomplete Data Source Validation

- Issue: The initial validation accepted empty JSON arrays.
- Risk: Incomplete input could produce a misleading security report.
- Resolution: Added source-specific validation requiring exactly two system objects per data source.
- Verification: An empty JSON array was rejected with exit code 1, and the existing report remained unchanged.
- Status: Resolved.

## Additional Improvements

Beyond the initial file-based implementation, the following
improvements were introduced:

- Direct collector execution through subprocess.
- Executable discovery and Git Bash fallback.
- Process exit status verification.
- A 15-second timeout per collector.
- Source-specific system count validation.
- SHA-256 report integrity comparisons during negative testing.

## Verification Summary

| Verification | Result |
|---|---|
| File-based integration | PASS |
| Direct integration | PASS |
| Report equivalence | PASS |
| Repeated execution | PASS |
| Manual test matrix A-G | 7/7 PASS |
| Controlled subprocess failure | PASS |
| Input restoration | PASS |

## Known Limitations

- Subprocess timeout handling has not been independently tested.
- Operating system values are not restricted to their respective data sources.
- Report writing is not atomic.
- Runtime verification was performed on Windows 11.
- All system data is simulated.

## Development Principles

- Understand and review script implementations.
- Make targeted changes rather than unnecessary refactoring.
- Verify behavior through actual execution.
- Preserve original data during negative testing.
- Document known limitations and development issues.
- Never include credentials or real customer information.

## Final Status

Version 1.0.0 provides a verified hybrid security automation
implementation with two integration modes, seven successful
manual test cases, and structured security reporting.

---

## Version 1.1.0 - Live Collection and Security Analysis

### Development Objective

Version 1.1.0 extends the original simulated security automation
workflow with read-only collection from real Linux and Windows
systems.

The existing file-based and direct integration modes were preserved
to maintain backward compatibility and provide reproducible
analysis using simulated data.

The main objectives were:

- Introduce live Linux and Windows security data collection.
- Preserve the existing JSON data contract and security rules.
- Integrate interactive remote authentication.
- Separate simulated and real system data.
- Improve validation, error handling, and output path protection.
- Introduce automated testing.
- Verify that existing functionality remains unchanged.

### Development Environment

| Component | Technology |
|---|---|
| Central Management Host | Windows 11 Pro |
| Virtualization Platform | Microsoft Hyper-V |
| Linux Target | Ubuntu Server 24.04 LTS |
| Windows Target | Windows 11 |
| Supporting Infrastructure | OPNsense Firewall |
| Linux Collection | Bash and SSH |
| Windows Collection | PowerShell and PowerShell Direct |
| Orchestration and Analysis | Python |
| Development Environment | Visual Studio Code |
| Development Assistance | GitHub Copilot |
| Version Control | Git and GitHub |

OPNsense was part of the supporting lab infrastructure.
It was not included as a monitored endpoint.

### Implementation Phases

| Phase | Scope | Status |
|---|---|---|
| 1 | Environment preparation | Completed |
| 2 | Remote collection verification | Completed |
| 3 | Live collector implementation | Completed |
| 4 | Python integration and live analysis | Completed |
| 5 | Automated testing and security review | Completed |
| 6 | Documentation and release preparation | Completed |

### Architecture Decisions

#### Separation of Technology Responsibilities

Bash remains responsible for Linux collection, SSH execution,
and processing Linux-specific command output.

PowerShell remains responsible for Windows collection through
PowerShell Direct and querying Windows security settings.

Python provides centralized orchestration, validation,
rule-based analysis, and report generation.

Supporting Python code within the Bash collector is limited
to configuration validation, output path validation, and
JSON serialization.

#### Interactive Authentication

Live collection uses interactive authentication rather than
storing passwords or removing existing authentication controls.

The tested workflow requires SSH key authentication,
sudo authentication when necessary, and Windows credentials
for PowerShell Direct.

Existing SSH key passphrase protection and sudo policies
were preserved.

No authentication policies were weakened to simplify automation.

#### Private Runtime Data

Live configuration and collected JSON files are stored under
the local directory.

Generated reports are stored under the output directory.

Both directories are excluded from Git through
[.gitignore](.gitignore).

The published repository contains simulated datasets rather
than actual collected system information.

#### Sequential Execution

The Python orchestrator executes the Linux collector first
and the Windows collector second.

Interactive subprocess streams are inherited so that the
operator can respond to authentication prompts.

Live collection does not use a fixed subprocess timeout
because authentication may require human interaction.

The existing simulated direct mode retains its timeout
and captured stdout behavior.

### Development Issues and Resolutions

#### Issue 1 - Hyper-V Access Permissions

**Problem**

The initial PowerShell Direct connection failed because
the management terminal did not have sufficient permissions
to access the configured Hyper-V guest.

**Investigation**

Hyper-V management commands were used to distinguish an
access permission problem from an incorrect virtual
machine name.

**Resolution**

The management terminal was opened with the required
administrative permissions.

**Verification**

PowerShell Direct successfully connected to the Windows
target and returned firewall and volume information.

**Status:** Resolved.

#### Issue 2 - Windows Firewall Profile Data Type

**Problem**

The initial Windows collector expected firewall profile
Enabled properties to be native Boolean values.

The actual PowerShell objects returned a GpoBoolean
enumeration instead.

**Investigation**

The returned property types were inspected directly
on the Windows target.

**Resolution**

The collector was updated to explicitly interpret the
expected True and False string representations.

Unexpected values are rejected rather than being
silently converted into Boolean values.

**Verification**

The collector successfully generated JSON containing
native Boolean firewall values.

All three expected Windows firewall profiles were
validated before determining the overall firewall state.

**Status:** Resolved.

#### Issue 3 - PowerShell Exit Code Verification

**Problem**

Checking LASTEXITCODE in a separate terminal command
returned an unexpected value after a controlled failure.

**Investigation**

A separate PowerShell process was executed with an
explicit non-zero exit code.

The observed behavior was consistent with interference
from the interactive terminal environment, although
the exact cause was not independently established.

**Resolution**

Exit codes were captured immediately after process
execution within the same command line.

No terminal profile changes were required.

**Verification**

Controlled collector failures returned exit code 1,
while successful executions returned exit code 0.

**Status:** Verification procedure corrected.

#### Issue 4 - Linux Collector Responsibility and Terminal Input

**Problem**

The initial AI-assisted Linux collector implementation
placed too much collection logic inside embedded Python.

The implementation also introduced a potential conflict
between heredoc input and interactive SSH authentication.

**Investigation**

Manual code review identified the architectural deviation
and the potential terminal input problem before relying
on the implementation for live collection.

The potential input problem was not independently
reproduced in the initial implementation.

**Resolution**

The collector was refactored so that Bash handles SSH
execution and Linux command output processing.

Python was retained only for supporting validation and
JSON serialization.

Interactive SSH execution was connected to the terminal
through /dev/tty.

**Verification**

The revised collector successfully completed interactive
SSH and sudo authentication in Git Bash and through
the integrated Python workflow.

**Status:** Resolved.

#### Issue 5 - Python Executable Discovery in Git Bash

**Problem**

The Linux collector initially selected a python3 executable
that resolved to a Windows application execution alias
rather than a usable Python installation.

**Investigation**

Executable discovery and version commands were compared
inside Git Bash.

The python command resolved to the installed interpreter,
while python3 did not provide a usable interpreter.

**Resolution**

Python discovery was updated to verify that candidate
executables can successfully execute Python 3 code.

The collector falls back to another candidate when
the first executable is unusable.

**Verification**

The corrected collector proceeded through configuration
validation and successfully initiated SSH collection.

**Status:** Resolved.

#### Issue 6 - GNU df Output Header

**Problem**

The Linux collector failed to parse disk information
because the expected available-space column header
did not match the actual command output.

**Investigation**

The GNU df output was inspected directly on the
Linux target.

The actual header used Avail rather than Available.

**Resolution**

The parser was updated to accept both expected header
representations while retaining numeric validation.

**Verification**

The Linux collector successfully calculated disk
availability and generated valid JSON.

**Status:** Resolved.

#### Issue 7 - PowerShell Executable Selection

**Problem**

The initial Python live integration preferred the
legacy powershell executable when it was available.

This did not match the intended PowerShell 7
execution environment.

**Investigation**

Manual review of the subprocess implementation
identified the executable selection inconsistency.

No runtime failure was required to identify the issue.

**Resolution**

Live Windows collection was updated to explicitly
discover and execute pwsh.

**Verification**

The corrected implementation passed syntax validation
and successfully executed the integrated live workflow.

**Status:** Resolved.

#### Issue 8 - Automated Test Argument Assertion

**Problem**

An initial automated test failed because it expected
the collector script path at an incorrect subprocess
argument position.

**Investigation**

The Bash and PowerShell subprocess argument structures
were compared with the test assertions.

The failure was located in the test implementation,
not the production collector code.

**Resolution**

The test assertion was corrected to match the actual
command structure.

**Verification**

The corrected test suite passed without requiring
changes to production behavior.

**Status:** Resolved.

#### Issue 9 - Unexpected Subprocess Execution During Testing

**Problem**

The initial automated tests mocked expected subprocess
calls but did not include a shared safeguard against
unexpected subprocess execution.

**Investigation**

Manual test review identified the possibility that a
future test could accidentally invoke a real collector.

**Resolution**

A test-level subprocess guard was introduced to reject
unexpected process creation.

Explicit subprocess mocks remain available for testing
collector behavior.

**Verification**

The automated suite passed with the guard enabled.

Tests use synthetic data and temporary directories
rather than private runtime files.

**Status:** Resolved.

#### Issue 10 - Redirected Output Paths

**Problem**

Security review identified that the initial output
directory restrictions did not fully account for
symbolic links, junctions, and other reparse points.

A redirected directory could potentially cause live
data to be written outside the intended project location.

No actual data disclosure was observed.

**Investigation**

Output path handling was reviewed across the Python
orchestrator and both standalone live collectors.

The review identified differences between lexical path
validation and filesystem-aware path validation.

**Resolution**

Output path validation was strengthened to reject
detected redirected paths and enforce containment
within the intended project directories.

The Python engine validates all live output destinations
before removing previous live files.

The live collectors validate their output destinations
before initiating remote collection.

**Verification**

Automated tests verified redirected path rejection
in the Python engine.

Standalone collector tests confirmed that attempts
to write outside the local directory were rejected
with exit code 1 before remote authentication.

The integrated live workflow was successfully
executed again after the changes.

**Remaining limitation**

The safeguards do not provide complete protection
against concurrent filesystem manipulation or hard links.

Standalone collector testing did not cover every
possible redirected path scenario.

**Status:** Resolved within the documented scope.

#### Issue 11 - Subprocess Error Reporting

**Problem**

The initial error message could describe inherited
stderr streams as having no stderr output.

This was misleading because stderr had not been
captured by the Python process.

**Resolution**

Error reporting was updated to distinguish:

- Captured stderr containing an error message.
- Captured stderr containing no message.
- Uncaptured stderr when subprocess streams are inherited.

The subprocess exit code remains included in the
reported execution error.

**Verification**

Focused automated tests verified the expected
error reporting behavior.

**Status:** Resolved.

#### Issue 12 - Case-Sensitive Hostname Comparison

**Problem**

The original duplicate hostname validation could
treat differently capitalized versions of the same
hostname as separate systems.

**Resolution**

Hostname comparison now uses Python casefold()
for case-insensitive duplicate detection.

Original hostname spelling is preserved in the
collected data and generated findings.

**Verification**

Automated tests verified duplicate detection and
preservation of the original hostname representation.

**Status:** Resolved.

#### Issue 13 - Architecture Diagram Readability

**Problem**

The initial live architecture diagram contained
visual issues involving connector routing, drawing
order, and potentially overlapping labels.

**Resolution**

The diagram was refined to distinguish process
execution, remote communication, configuration input,
and collected data flow.

Remote communication arrows were repositioned in the
SVG drawing order to remain visible.

Redundant numeric labels overlapping the process
arrows were removed.

The local processing section was explicitly identified
as operating on the same management host.

**Verification**

SVG XML validation and browser-based visual review
were performed.

The final diagram preserves the existing project
visual identity and contains no actual system data.

See [Live Collection Architecture](assets/live-collection-architecture.svg).

**Status:** Resolved.

### Automated Testing

The automated test suite is implemented in
[tests/test_main.py](tests/test_main.py).

Python's standard unittest and unittest.mock libraries
are used without additional dependencies.

The suite was developed incrementally and expanded
as additional validation and security requirements
were identified.

| Development Milestone | Passing Tests |
|---|---:|
| Initial automated test suite | 28 |
| Test safeguards and validation improvements | 29 |
| Output path security improvements | 34 |
| Final error handling and hostname improvements | 37 |

Run the complete test suite:

```powershell
python -B -m unittest discover -s tests -v
```

Final independently executed test result:

```text
Ran 37 tests

OK
Exit code: 0
```

| Metric | Result |
|---|---:|
| Total tests | 37 |
| Passed | 37 |
| Failures | 0 |
| Errors | 0 |
| Skipped | 0 |

All executed tests passed.

Source code coverage was not measured.

### Final Functional Verification

Following the security review and corrective changes,
the existing and new execution modes were verified.

| Verification | Result |
|---|---|
| Automated test suite | PASS |
| Windows standalone live collection | PASS |
| Linux standalone live collection | PASS |
| Windows output directory restriction | PASS |
| Linux output directory restriction | PASS |
| File-based integration regression | PASS |
| Direct integration regression | PASS |
| Integrated live collection | PASS |
| Live report consistency | PASS |
| Private runtime file exclusion | PASS |

Both simulated execution modes retained their
original results:

- Four analyzed systems.
- Four security findings.
- Two HIGH findings.
- Two WARNING findings.

The live workflow successfully collected and analyzed
security data from two real systems.

The generated findings were compared with the
collected firewall and disk availability values.

Actual hostnames, network addresses, measurements,
credentials, and live report contents are intentionally
excluded from this documentation.

### Security Review

The final implementation was reviewed for:

- Unintended remote configuration changes.
- Authentication handling.
- Private runtime data exposure.
- Output path containment.
- Stale data reuse.
- Unexpected system counts.
- Incorrect operating system sources.
- Duplicate hostname handling.
- Subprocess failures.
- Accidental remote execution during automated testing.

The review resulted in targeted corrective changes
rather than unnecessary architectural expansion.

No automatic remediation was introduced.

Git exclusion checks confirmed that private configuration,
collected JSON files, and generated reports were ignored
and were not tracked at the time of verification.

A separate publication review is required before
staging and publishing repository changes.

### Known Limitations

- Live collection is on-demand and interactive.
- One Linux target and one Windows target are supported
  per live execution.
- Linux collection depends on UFW and GNU df.
- Windows collection depends on PowerShell Direct.
- Live subprocesses do not enforce a fixed timeout.
- Simulated timeout handling was not independently
  verified through an actual timeout.
- SSH host key verification remains an operator responsibility.
- Concurrent live executions are not supported.
- Output path protection does not eliminate filesystem
  race conditions or hard link risks.
- Report generation is not atomic.
- Failed live executions may leave partial collection files.
- Early validation or cleanup failures may leave
  previous outputs in place.
- Automated tests mock remote execution.
- Automated test results do not represent measured
  source code coverage.

A successful process exit code must be verified before
treating a generated report as a current assessment.

### Development Assistance and Manual Verification

GitHub Copilot assisted with script implementation,
test development, and SVG architecture documentation.

Generated implementations were manually reviewed,
and identified issues were corrected before final
functional verification.

Automated test results were independently verified
through the local development terminal.

Actual remote connectivity and collection behavior
were verified separately from mocked automated tests.

AI-assisted implementation was treated as a development
aid rather than a substitute for technical review,
testing, or understanding.

### Version 1.1.0 Summary

Version 1.1.0 introduces a functional live collection
workflow while preserving the original simulated
integration modes.

The implementation demonstrates practical integration
between Bash, PowerShell, and Python, supported by
remote authentication, structured data validation,
security analysis, automated testing, and documented
development decisions.

### Planned Version 1.2.0

The next planned development stage will focus on:

- Local security state snapshots.
- Comparison of successful collection results.
- Detection of security state changes over time.
- Security drift reporting.

Historical snapshots and drift detection are not
implemented in version 1.1.0.
