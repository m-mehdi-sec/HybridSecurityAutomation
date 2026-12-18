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

---

## Version 1.2.0 - Security Snapshots & Drift Detection

### Development Objective

Version 1.2.0 extends HybridSecurityAutomation with historical
security state storage and comparison.

The objective is to identify changes between successful live
collection runs without requiring new remote connections
during historical analysis.

The existing simulated and live collection workflows,
authentication requirements, JSON data contract, and
security rules were preserved.

The main objectives were:

- Store validated live security states as local JSON snapshots.
- Introduce versioned snapshot metadata and UTC timestamps.
- Prevent accidental overwriting of historical snapshots.
- Support automatic and manual historical comparison.
- Identify system changes and security finding transitions.
- Generate a separate security drift report.
- Preserve backward compatibility.
- Verify functionality through automated and live testing.

### Implementation Phases

| Phase | Scope | Status |
|---|---|---|
| 1 | Preparation and baseline verification | Completed |
| 2 | Snapshot architecture and design | Completed |
| 3 | Snapshot collection and storage | Completed |
| 4 | Drift detection and reporting | Completed |
| 5 | Testing and security review | Completed |
| 6 | Documentation and release preparation | Completed |

### Architecture Decisions

#### Separation of Python Responsibilities

The existing Python analysis engine remains responsible
for orchestration, collection, validation, security rule
evaluation, and command-line argument handling.

Two additional Python modules were introduced:

| Module | Responsibility |
|---|---|
| [main.py](scripts/main.py) | Orchestration, historical loading, validation, and report publication |
| [snapshots.py](scripts/snapshots.py) | Snapshot creation, metadata validation, and persistence |
| [drift.py](scripts/drift.py) | System comparison, finding classification, and drift report formatting |

The existing Bash and PowerShell collectors were preserved.

No additional Python dependencies were introduced.

See [Drift Detection Architecture](assets/drift-detection-architecture.svg).

#### Snapshot Data Contract

Snapshots store validated raw system data rather than
previously calculated security findings.

Each snapshot contains:

| Field | Purpose |
|---|---|
| schema_version | Snapshot format version |
| snapshot_id | UTC-based historical identifier |
| captured_at | UTC capture completion timestamp |
| source | Collection source |
| systems | Validated Linux and Windows system data |

The initial snapshot schema version is integer 1.

Snapshot identifiers and timestamps are generated from
the same UTC datetime with microsecond precision.

Historical findings are recalculated using the existing
security rules during comparison.

This avoids maintaining a separate implementation of
the security analysis rules.

#### Snapshot Creation and Storage

Snapshot creation is enabled through:

```powershell
python scripts/main.py --live --snapshot
```

The live collection workflow completes collection,
validation, analysis, and standard security report writing
before creating a snapshot.

Snapshots are created directly from validated system data,
not from the generated security report.

The storage destination is:

```text
local/snapshots/<snapshot_id>.json
```

Snapshot identifiers are validated before constructing
filesystem paths.

Snapshot publication uses a temporary file followed by
an atomic no-overwrite operation using os.link().

An existing snapshot is not replaced if an identifier
collision occurs.

This approach requires filesystem support for hard links.

#### Historical Snapshot Loading

Historical snapshot loading verifies:

- Snapshot identifier format.
- Expected filename and storage location.
- Snapshot schema version.
- UTC timestamp format and identifier consistency.
- Live collection source.
- Expected system count and operating systems.
- Required system fields and valid data types.
- Case-insensitive hostname uniqueness.
- Detected redirected paths and non-regular files.

Snapshot discovery lists candidate identifiers and
timestamps without fully validating their contents.

Full validation is performed when snapshots are loaded
for comparison.

#### Automatic and Manual Comparison

Automatic comparison selects the two latest available
snapshot identifiers.

Manual comparison requires both a baseline identifier
and a current identifier.

The baseline must be chronologically older than the
current snapshot.

Invalid selected snapshots cause the operation to fail
rather than silently falling back to older snapshots.

Historical comparison operates locally and does not
invoke the live collectors.

#### System Identity and Finding Classification

Systems are identified using their case-insensitive
hostname and operating system.

System classifications:

| Classification | Meaning |
|---|---|
| MATCHED | System exists in both snapshots |
| NEW | System exists only in the current snapshot |
| MISSING | System exists only in the baseline snapshot |

Security finding classifications:

| Classification | Meaning |
|---|---|
| NEW | Finding appears in the current snapshot |
| RESOLVED | Finding no longer exists on a matched system |
| PERSISTENT | Finding exists in both snapshots |
| UNVERIFIED | Previous finding belongs to a missing system |

Findings are matched using system identity and rule ID.

Missing systems are not interpreted as resolved
security findings.

Raw changes to firewall status and free disk space
are also reported for matched systems.

#### Drift Report Publication

The historical comparison report is stored at:

```text
output/live/drift_report.txt
```

The report contains:

1. Snapshot Information
2. Executive Summary
3. System Status
4. Security Findings
5. Raw Security Changes
6. Analysis Limitations

Report publication uses a temporary file followed by
atomic replacement through os.replace().

Unlike historical snapshots, the drift report represents
the latest successfully published comparison and may
replace an existing drift report.

A comparison failure before publication does not replace
the previous report.

The standard security report retains its existing
non-atomic writing behavior.

### Development Issues and Resolutions

#### Issue 1 - Historical Snapshot Overwrite Protection

**Problem**

Historical snapshot files must not be overwritten when
an identifier collision occurs.

A separate existence check followed by ordinary file
writing would not provide atomic no-overwrite behavior.

**Resolution**

Snapshot persistence uses a temporary file and os.link()
to publish the completed JSON document without replacing
an existing destination.

**Verification**

A controlled identifier collision was tested.

The original snapshot remained byte-for-byte unchanged,
and no additional valid snapshot was published.

**Status:** Resolved within the documented filesystem scope.

#### Issue 2 - Historical Data Validation

**Problem**

Historical JSON files cannot be assumed to remain valid
after their initial creation.

Malformed or inconsistent historical data could produce
misleading comparison results.

**Resolution**

Snapshot loading validates metadata, filename consistency,
system counts, operating systems, required fields,
data types, and duplicate hostnames before comparison.

**Verification**

Automated and functional tests verified rejection of
invalid identifiers, malformed JSON, incompatible metadata,
missing files, and invalid system data.

**Status:** Resolved.

#### Issue 3 - Missing Systems and Finding Interpretation

**Problem**

A finding that disappears because its associated system
is missing must not be interpreted as a resolved issue.

**Resolution**

The comparison engine distinguishes missing systems
from matched systems and classifies previous findings
on missing systems as UNVERIFIED.

**Verification**

Synthetic comparison tests verified all system and
finding classifications.

**Status:** Resolved.

#### Issue 4 - Automated Test Assertion Errors

**Problem**

During comparison test development, some assertions
incorrectly expected None instead of Boolean False
when checking whether finding details were present.

Additional test assertions required correction to match
the actual drift report destination.

**Resolution**

The affected assertions were corrected to match the
implemented comparison contract and report location.

**Verification**

The corrected tests passed without requiring changes
to the intended production behavior.

**Status:** Resolved.

#### Issue 5 - Drift Report Replacement Safety

**Problem**

A failed report-writing operation must not unnecessarily
destroy the previous successfully published drift report.

**Resolution**

The drift report is written to a temporary file in the
destination directory and published using atomic replacement.

Existing output path validation was reused.

**Verification**

Controlled publication failures confirmed that the
previous report remained unchanged.

Tests also verified destination restrictions, temporary
file cleanup, and preservation of unrelated reports.

**Status:** Resolved within the documented filesystem scope.

#### Issue 6 - Windows Symbolic Link Test Representation

**Problem**

A symbolic link test failed because Windows returned
an extended filesystem path representation when
reading the link target.

The failure occurred in the test assertion rather than
the production path validation.

**Resolution**

The test was updated to compare the original link
representation and verify the actual target identity.

**Verification**

The symbolic link remained unchanged, its external
target was not modified, and the unsafe report
destination was rejected.

**Status:** Resolved.

#### Issue 7 - Snapshot Temporary File Cleanup Reporting

**Problem**

A final source code review identified that temporary
snapshot-file cleanup failures could be silently
suppressed after an original publication failure.

**Resolution**

Cleanup failures now attempt to produce a warning
or attach an exception note while preserving the
original operation failure.

A cleanup failure after successful snapshot publication
is reported separately.

**Verification**

Focused automated tests verified original exception
preservation, cleanup warning behavior, and failures
during warning reporting.

**Status:** Resolved.

#### Issue 8 - Partial Live Workflow Success Reporting

**Problem**

The standard live security report is written before
snapshot creation.

A subsequent snapshot failure could therefore return
a non-zero exit code even though the security report
had already been updated.

**Resolution**

The application explicitly reports when the live
security report was updated before a subsequent error.

The non-zero exit code is preserved.

**Verification**

Automated tests verified the message for snapshot
publication and post-publication cleanup failures.

The message is not produced when standard report
writing itself fails.

**Status:** Resolved.

#### Issue 9 - Drift Architecture Diagram Readability

**Problem**

The initial architecture diagram used a connector
between the standard security report and snapshot
creation that could imply an incorrect data dependency.

Several storage and comparison connectors also
required visual refinement.

During correction, a PowerShell variable previously
declared as an XML document was incorrectly reused
for string replacement.

This temporarily produced an invalid SVG file.

**Resolution**

The original SVG was recovered from the XML document
retained in the PowerShell session.

Separate string and XML variables were used for
subsequent corrections.

The diagram was updated to show independent data
flow from the Python engine to report writing and
snapshot creation, with numbered execution order.

The storage and historical comparison connectors
were changed to straight vertical arrows.

**Verification**

XML validation and browser-based visual verification
were completed successfully.

**Status:** Resolved.

### Automated Testing

The existing automated test suite was extended using
Python's standard unittest and unittest.mock libraries.

| Test File | Scope |
|---|---|
| [test_main.py](tests/test_main.py) | Orchestration, validation, CLI, historical loading, and report publication |
| [test_snapshots.py](tests/test_snapshots.py) | Snapshot creation, metadata validation, persistence, and cleanup |
| [test_drift.py](tests/test_drift.py) | System comparison, finding transitions, raw changes, and report formatting |

#### Test Development Milestones

| Development Milestone | Passing Tests |
|---|---:|
| Version 1.1.0 baseline | 37 |
| Snapshot generation integration | 48 |
| Snapshot storage and validation | 79 |
| Drift comparison engine | 94 |
| Historical snapshot loading | 108 |
| Snapshot discovery and CLI workflows | 136 |
| Drift report formatting | 143 |
| Drift report publication | 156 |
| Additional filesystem verification | 157 |
| Final corrective changes | 159 |

Run the complete test suite:

```powershell
python -B -m unittest discover -s tests -v
```

Final independently executed test result:

```text
Ran 159 tests

OK
Exit code: 0
```

| Metric | Result |
|---|---:|
| Total tests | 159 |
| Passed | 159 |
| Failures | 0 |
| Errors | 0 |
| Skipped | 0 |
| Additional tests since v1.1.0 | 122 |
| Pass rate | 100% |

The automated tests use synthetic data, temporary
directories, and mocked remote collector execution.

Actual remote connectivity was verified separately.

Source code coverage was not measured.

### Final Functional Verification

| Verification | Result |
|---|---|
| Automated test suite | 159/159 PASS |
| File-based integration regression | PASS |
| Direct integration regression | PASS |
| Live snapshot collection | PASS |
| Snapshot metadata and system validation | PASS |
| Snapshot overwrite protection | PASS |
| Snapshot discovery | PASS |
| Automatic historical comparison | PASS |
| Manual historical comparison | PASS |
| Offline comparison without collector execution | PASS |
| Synthetic system and finding transitions | PASS |
| Drift report publication | PASS |
| Automatic and manual report consistency | PASS |
| Required source code corrections | PASS |
| Architecture diagram verification | PASS |

Both simulated collection modes retained their
original results of four analyzed systems and
four security findings.

#### Live Snapshot Verification

Two live snapshots were successfully collected from
Ubuntu Server and Windows 11.

Both collection runs completed with exit code 0.

Each snapshot contained two validated system objects.

The actual historical comparison produced:

| Classification | Count |
|---|---:|
| MATCHED systems | 2 |
| NEW systems | 0 |
| MISSING systems | 0 |
| NEW findings | 0 |
| RESOLVED findings | 0 |
| PERSISTENT findings | 1 |
| UNVERIFIED findings | 0 |
| Raw field changes | 0 |

Automatic and manual comparison generated identical
report content, verified through matching SHA-256 hashes.

No target security settings were intentionally weakened
to produce additional live finding transitions.

Other comparison scenarios were verified using
synthetic test data.

Actual hostnames, network addresses, snapshot identifiers,
collected measurements, credentials, and live report
contents are intentionally excluded from this documentation.

### Security Review

The final implementation was reviewed for:

- Historical data validation.
- Snapshot identifier and path validation.
- Snapshot overwrite protection.
- Detected symbolic links, junctions, and reparse points.
- Temporary file handling.
- Preservation of previous drift reports.
- Accurate classification of missing systems.
- Preservation of original execution errors.
- Partial workflow success reporting.
- Unintended remote collector execution.
- Private runtime data handling.

The review resulted in targeted corrections rather
than additional functionality.

Snapshot storage and generated reports remain under
the Git-ignored local and output directories.

A separate pre-publication review is required to verify
repository contents, Git tracking, relevant history,
and staged changes before publication.

### Known Limitations

- Collection is on-demand rather than continuous.
- Live collection supports one Linux and one Windows system.
- Linux firewall evaluation reflects UFW status.
- Windows collection depends on PowerShell Direct.
- Live authentication remains interactive.
- Snapshots represent individual collection runs rather
  than simultaneous atomic captures of both systems.
- Security changes between collection runs may be missed.
- Historical findings are recalculated using current rules.
- Hostname and operating system identity cannot reliably
  distinguish system renaming from system replacement.
- Snapshot storage does not provide encryption or
  cryptographic authenticity verification.
- Automatic snapshot retention management is not implemented.
- Snapshot publication requires filesystem hard-link support.
- Atomic publication does not guarantee crash durability.
- Filesystem safeguards do not eliminate race conditions
  or malicious hard-link manipulation.
- Standard security report writing remains non-atomic.
- Concurrent live execution is not supported.
- Failed operations may leave temporary or partial runtime files.
- Git exclusion does not provide filesystem access control.
- Automated test results do not represent measured
  source code coverage.

A successful process exit code must be verified before
treating a generated report as a current assessment.

### Development Assistance and Manual Verification

GitHub Copilot assisted with script implementation
and automated test development.

Generated implementations were reviewed and tested
through the local development environment.

Identified issues were corrected before final
functional verification.

Automated test execution, actual live collection,
historical comparison, and architecture verification
were performed separately.

### Version 1.2.0 Summary

Version 1.2.0 completes the planned functional scope
of HybridSecurityAutomation.

The implementation combines Bash and PowerShell
security data collection with Python orchestration,
rule-based analysis, local security snapshots, and
historical drift detection.

The original collection workflows remain functional.

The project demonstrates practical hybrid security
automation, structured validation, historical security
analysis, automated testing, and documented security
limitations.

All planned functional development and technical
verification have been completed.
