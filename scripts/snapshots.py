"""Create versioned snapshots of live system data."""

import json
import os
import re
import sys
import tempfile
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path


SNAPSHOT_SCHEMA_VERSION = 1


def create_snapshot(systems: list[dict[str, object]]) -> dict[str, object]:
    """Create a snapshot from previously validated live systems.

    The caller is responsible for validation; this function does not
    independently establish that the supplied data came from live systems.
    """
    captured_at = datetime.now(timezone.utc)
    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "snapshot_id": captured_at.strftime("%Y%m%dT%H%M%S%fZ"),
        "captured_at": captured_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "source": "live",
        "systems": deepcopy(systems),
    }


def validate_snapshot_id(snapshot_id: object) -> None:
    """Validate the exact UTC timestamp format and calendar values of an ID."""
    if not isinstance(snapshot_id, str) or not re.fullmatch(
        r"[0-9]{8}T[0-9]{12}Z", snapshot_id
    ):
        raise ValueError("Snapshot ID must use YYYYMMDDTHHMMSSffffffZ format.")
    try:
        datetime.strptime(snapshot_id, "%Y%m%dT%H%M%S%fZ")
    except ValueError as error:
        raise ValueError("Snapshot ID contains an invalid date or time.") from error


def validate_snapshot(snapshot: object) -> None:
    """Validate the snapshot envelope and its two system identities.

    The orchestrator must also validate each system's full fields with
    its existing validate_system() function.
    """
    if not isinstance(snapshot, dict):
        raise ValueError("Snapshot must be a dictionary.")

    required_fields = (
        "schema_version",
        "snapshot_id",
        "captured_at",
        "source",
        "systems",
    )
    missing_fields = [field for field in required_fields if field not in snapshot]
    if missing_fields:
        raise ValueError(
            f"Snapshot is missing required fields: {', '.join(missing_fields)}"
        )

    schema_version = snapshot["schema_version"]
    if type(schema_version) is not int or schema_version != SNAPSHOT_SCHEMA_VERSION:
        raise ValueError("Snapshot schema_version must be the integer 1.")

    snapshot_id = snapshot["snapshot_id"]
    validate_snapshot_id(snapshot_id)

    captured_at = snapshot["captured_at"]
    if not isinstance(captured_at, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z",
        captured_at,
    ):
        raise ValueError(
            "Snapshot captured_at must use YYYY-MM-DDTHH:MM:SS.ffffffZ format."
        )
    try:
        captured_time = datetime.strptime(captured_at, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError as error:
        raise ValueError(
            "Snapshot captured_at contains an invalid date or time."
        ) from error

    snapshot_time = datetime.strptime(snapshot_id, "%Y%m%dT%H%M%S%fZ")
    if snapshot_time != captured_time:
        raise ValueError("Snapshot ID and captured_at must represent the same time.")

    if not isinstance(snapshot["source"], str) or snapshot["source"] != "live":
        raise ValueError('Snapshot source must be "live".')

    systems = snapshot["systems"]
    if not isinstance(systems, list) or len(systems) != 2:
        raise ValueError("Snapshot systems must contain exactly two system objects.")

    operating_systems = []
    hostnames = set()
    for system in systems:
        if not isinstance(system, dict):
            raise ValueError("Each snapshot system must be a dictionary.")

        operating_system = system.get("os")
        if not isinstance(operating_system, str) or operating_system not in (
            "Linux",
            "Windows",
        ):
            raise ValueError("Each snapshot system OS must be Linux or Windows.")
        operating_systems.append(operating_system)

        hostname = system.get("hostname")
        if not isinstance(hostname, str) or not hostname.strip():
            raise ValueError(
                "Each snapshot system hostname must be a non-empty string."
            )
        hostname_key = hostname.casefold()
        if hostname_key in hostnames:
            raise ValueError("Snapshot system hostnames must be unique.")
        hostnames.add(hostname_key)

    if (
        operating_systems.count("Linux") != 1
        or operating_systems.count("Windows") != 1
    ):
        raise ValueError(
            "Snapshot must contain exactly one Linux and one Windows system."
        )


def save_snapshot(snapshot: dict[str, object], destination: Path) -> Path:
    """Atomically publish a snapshot without replacing an existing file.

    The caller must validate the destination path before calling. This function
    validates the snapshot envelope, but the orchestrator must also validate
    each system's full fields with validate_system().
    Hard-link publication requires filesystem support; atomic publication does
    not guarantee crash durability or protect against concurrent filesystem
    manipulation.
    """
    validate_snapshot(snapshot)
    snapshot_id = snapshot["snapshot_id"]

    if destination.name != f"{snapshot_id}.json":
        raise ValueError("Destination filename must match the snapshot ID.")
    if not destination.parent.is_dir():
        raise FileNotFoundError(
            f"Snapshot destination directory does not exist: {destination.parent}"
        )

    temporary_path = None
    published = False
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix=f".{snapshot_id}.",
            suffix=".tmp",
            dir=destination.parent,
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            json.dump(snapshot, temporary_file, indent=2, allow_nan=False)
            temporary_file.write("\n")
            temporary_file.flush()

        os.link(temporary_path, destination)
        published = True
    finally:
        if temporary_path is not None:
            active_exception = sys.exc_info()[1]
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
            except OSError as error:
                if published:
                    raise OSError(
                        f"Snapshot was published successfully at {destination}, "
                        f"but temporary-file cleanup failed: {error}"
                    ) from error
                if active_exception is None:
                    raise
                cleanup_message = (
                    "Temporary snapshot-file cleanup also failed after the "
                    "original operation failed; a temporary file may remain."
                )
                try:
                    sys.stderr.write(f"Warning: {cleanup_message}\n")
                except Exception:
                    try:
                        add_note = getattr(active_exception, "add_note", None)
                        if add_note is not None:
                            add_note(cleanup_message)
                    except Exception:
                        # Preserve the original operation failure.
                        pass

    return destination
