#!/usr/bin/env bash

set -euo pipefail

OUTPUT_FILE=""
OUTPUT_FILE_SET=0
while (($#)); do
    case "$1" in
        --output-file)
            if (($# < 2)) || [[ -z "$2" ]] || ((OUTPUT_FILE_SET)); then
                printf 'Error: --output-file requires one path and may be specified only once.\n' >&2
                exit 1
            fi
            OUTPUT_FILE=$2
            OUTPUT_FILE_SET=1
            shift 2
            ;;
        --output-file=*)
            if [[ -z "${1#*=}" ]] || ((OUTPUT_FILE_SET)); then
                printf 'Error: --output-file requires one path and may be specified only once.\n' >&2
                exit 1
            fi
            OUTPUT_FILE=${1#*=}
            OUTPUT_FILE_SET=1
            shift
            ;;
        *)
            printf 'Error: Unknown argument: %s\n' "$1" >&2
            exit 1
            ;;
    esac
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

PYTHON_BIN=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
        "$candidate" -c 'import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)' >/dev/null 2>&1; then
        PYTHON_BIN=$candidate
        break
    fi
done

if [[ -z "$PYTHON_BIN" ]]; then
    printf 'Error: No working Python 3 interpreter was found on PATH.\n' >&2
    exit 1
fi

PREFLIGHT_RESULT="$("$PYTHON_BIN" - "$PROJECT_ROOT" "$OUTPUT_FILE" <<'PYTHON'
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys


class PreflightError(Exception):
    pass


REPARSE_POINT_ATTRIBUTE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def fail(message):
    raise PreflightError(message)


def is_redirected(path):
    try:
        file_stat = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(file_stat.st_mode) or bool(
        getattr(file_stat, "st_file_attributes", 0) & REPARSE_POINT_ATTRIBUTE
    )


def is_within(path, parent):
    try:
        common_path = os.path.commonpath(
            [os.path.normcase(str(path)), os.path.normcase(str(parent))]
        )
    except ValueError:
        return False
    return common_path == os.path.normcase(str(parent))


def main():
    project_root = Path(sys.argv[1]).resolve()
    output_argument = sys.argv[2]
    output_path = None

    if output_argument:
        if any(char in output_argument for char in "\t\r\n"):
            fail("The output path contains unsupported control characters.")
        if ".." in Path(output_argument).parts:
            fail("Parent-directory components are not allowed in the output path.")

        local_directory = project_root / "local"
        if is_redirected(local_directory):
            fail("The local output directory must not be a symbolic link or junction.")
        if not local_directory.is_dir():
            fail("The project's local directory does not exist.")
        canonical_local = local_directory.resolve(strict=True)
        if not is_within(canonical_local, project_root):
            fail("The local output directory resolves outside the project.")

        candidate = Path(output_argument)
        if not candidate.is_absolute():
            candidate = project_root / candidate
        candidate = Path(os.path.abspath(candidate))
        if not is_within(candidate, local_directory) or candidate == local_directory:
            fail("The output file must be inside the project's local directory.")

        relative_path = Path(os.path.relpath(candidate, local_directory))
        current_path = local_directory
        for index, component in enumerate(relative_path.parts):
            current_path = current_path / component
            if is_redirected(current_path):
                fail("Symbolic links and junctions are not allowed in the output path.")
            try:
                component_stat = current_path.lstat()
            except FileNotFoundError:
                continue
            if index < len(relative_path.parts) - 1 and not stat.S_ISDIR(
                component_stat.st_mode
            ):
                fail("The output file's parent path is not a directory.")
            if index == len(relative_path.parts) - 1 and stat.S_ISDIR(
                component_stat.st_mode
            ):
                fail("The output path must name a file.")

        candidate = candidate.resolve(strict=False)
        if not is_within(candidate, canonical_local):
            fail("The output file resolves outside the project's local directory.")
        if not candidate.parent.is_dir():
            fail("The output file's parent directory must already exist.")
        output_path = candidate

    config_path = project_root / "local" / "live_config.json"
    try:
        config = json.loads(config_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError):
        fail("Could not read local/live_config.json.")
    except json.JSONDecodeError:
        fail("local/live_config.json is not valid JSON.")

    linux_config = config.get("linux") if isinstance(config, dict) else None
    host = linux_config.get("host") if isinstance(linux_config, dict) else None
    username = linux_config.get("username") if isinstance(linux_config, dict) else None
    if not isinstance(host, str) or not host or not isinstance(username, str) or not username:
        fail("linux.host and linux.username must be non-empty strings.")

    username_pattern = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\$?")
    if not username_pattern.fullmatch(username):
        fail("The configured Linux username contains unsupported characters.")

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253:
            fail("The configured Linux host is invalid.")
        labels = host[:-1].split(".") if host.endswith(".") else host.split(".")
        label_pattern = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
        if not labels or any(not label_pattern.fullmatch(label) for label in labels):
            fail("The configured Linux host is invalid.")
        ssh_host = host
    else:
        ssh_host = f"[{host}]" if address.version == 6 else host

    output_value = str(output_path) if output_path is not None else ""
    print(f"{ssh_host}\t{username}\t{output_value}")


try:
    main()
except PreflightError as error:
    print(f"Error: {error}", file=sys.stderr)
    sys.exit(1)
except Exception:
    print("Error: Could not validate the live collection configuration.", file=sys.stderr)
    sys.exit(1)
PYTHON
)"

IFS=$'\t' read -r SSH_HOST SSH_USERNAME OUTPUT_PATH <<< "$PREFLIGHT_RESULT"
SSH_TARGET="${SSH_USERNAME}@${SSH_HOST}"

if [[ ! -r /dev/tty ]]; then
    printf 'Error: An interactive terminal is required for SSH authentication.\n' >&2
    exit 1
fi

REMOTE_COMMAND='
set -eu
LC_ALL=C
export LC_ALL

hostname=$(hostname)
case "$hostname" in
    ""|*[!A-Za-z0-9._-]*) exit 1 ;;
esac

ufw_output=$(sudo -p "
__HSA_SUDO_PROMPT__
" ufw status)
status_lines=$(printf "%s\n" "$ufw_output" | grep "^Status:" || true)
case "$status_lines" in
    "Status: active") firewall=true ;;
    "Status: inactive") firewall=false ;;
    *) exit 1 ;;
esac

disk_output=$(df -B1 --output=size,avail /)
set -- $disk_output
if [ "$#" -ne 4 ] || [ "$1" != "1B-blocks" ]; then
    exit 1
fi
case "$2" in
    Avail|Available) ;;
    *) exit 1 ;;
esac
total_bytes=$3
available_bytes=$4
case "$total_bytes:$available_bytes" in
    *[!0-9:]*|:*) exit 1 ;;
esac

printf "__HSA_RESULT__%s\t%s\t%s\t%s\n" \
    "$hostname" "$firewall" "$total_bytes" "$available_bytes"
'

if ! REMOTE_RESULT="$(
    ssh -tt \
        -o BatchMode=no \
        -o StrictHostKeyChecking=ask \
        "$SSH_TARGET" "$REMOTE_COMMAND" </dev/tty |
        awk '
            {
                sub(/\r$/, "")
                if ($0 == "__HSA_SUDO_PROMPT__") {
                    printf "[sudo] password: " > "/dev/stderr"
                    fflush("/dev/stderr")
                    next
                }
                if (index($0, "__HSA_RESULT__") == 1) {
                    if (result_count != 0) {
                        invalid = 1
                        next
                    }
                    result_count = 1
                    print substr($0, length("__HSA_RESULT__") + 1)
                    fflush()
                }
            }
            END {
                if (result_count != 1 || invalid) {
                    exit 1
                }
            }
        '
)"; then
    printf 'Error: SSH or remote collection failed.\n' >&2
    exit 1
fi

"$PYTHON_BIN" - "$REMOTE_RESULT" "$OUTPUT_PATH" <<'PYTHON'
import json
import math
from pathlib import Path
import re
import sys


def fail(message):
    print(f"Error: {message}", file=sys.stderr)
    sys.exit(1)


fields = sys.argv[1].split("\t")
if len(fields) != 4:
    fail("The remote system returned an incomplete result.")

hostname, firewall_value, total_text, available_text = fields
if (
    not hostname
    or len(hostname) > 253
    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", hostname)
):
    fail("The remote hostname was missing or invalid.")

if firewall_value == "true":
    firewall_enabled = True
elif firewall_value == "false":
    firewall_enabled = False
else:
    fail("The remote UFW status was missing or unexpected.")

if not re.fullmatch(r"[0-9]+", total_text) or not re.fullmatch(r"[0-9]+", available_text):
    fail("The root filesystem capacity values were missing or invalid.")
total_bytes = int(total_text)
available_bytes = int(available_text)
if total_bytes <= 0 or available_bytes < 0 or available_bytes > total_bytes:
    fail("The root filesystem capacity values were outside the valid range.")

disk_free_percent = round(available_bytes / total_bytes * 100, 2)
if not math.isfinite(disk_free_percent) or not 0 <= disk_free_percent <= 100:
    fail("The root filesystem free percentage was outside the valid range.")

payload = json.dumps(
    [{
        "hostname": hostname,
        "os": "Linux",
        "firewall_enabled": firewall_enabled,
        "disk_free_percent": disk_free_percent,
    }],
    ensure_ascii=False,
) + "\n"

output_path = sys.argv[2]
if output_path:
    try:
        Path(output_path).write_text(payload, encoding="utf-8")
    except OSError:
        fail("Could not write the JSON output file.")
else:
    sys.stdout.write(payload)
PYTHON
