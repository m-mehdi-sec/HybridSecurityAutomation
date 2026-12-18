import json
import io
import re
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from scripts import main as app
from scripts import snapshots


SNAPSHOT_ID = "20251218T120000123456Z"
CAPTURED_AT = "2025-12-18T12:00:00.123456Z"


def make_system(hostname, os_name):
    return {
        "hostname": hostname,
        "os": os_name,
        "firewall_enabled": True,
        "disk_free_percent": 50,
    }


def make_snapshot():
    return {
        "schema_version": snapshots.SNAPSHOT_SCHEMA_VERSION,
        "snapshot_id": SNAPSHOT_ID,
        "captured_at": CAPTURED_AT,
        "source": "live",
        "systems": [
            make_system("synthetic-linux", "Linux"),
            make_system("synthetic-windows", "Windows"),
        ],
    }


class SnapshotGenerationAndValidationTests(unittest.TestCase):
    def test_create_snapshot_has_valid_envelope_and_matching_utc_timestamps(self):
        snapshot = snapshots.create_snapshot(
            [
                make_system("synthetic-linux", "Linux"),
                make_system("synthetic-windows", "Windows"),
            ]
        )

        self.assertEqual(
            snapshot["schema_version"],
            snapshots.SNAPSHOT_SCHEMA_VERSION,
        )
        self.assertEqual(snapshot["source"], "live")
        self.assertIsNotNone(
            re.fullmatch(r"[0-9]{8}T[0-9]{12}Z", snapshot["snapshot_id"])
        )
        self.assertIsNotNone(
            re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T"
                r"[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z",
                snapshot["captured_at"],
            )
        )
        snapshot_time = datetime.strptime(
            snapshot["snapshot_id"],
            "%Y%m%dT%H%M%S%fZ",
        )
        captured_time = datetime.strptime(
            snapshot["captured_at"],
            "%Y-%m-%dT%H:%M:%S.%fZ",
        )
        self.assertEqual(snapshot_time, captured_time)
        snapshots.validate_snapshot(snapshot)

    def test_create_snapshot_is_deeply_isolated_from_original_systems(self):
        systems = [
            {
                **make_system("synthetic-linux", "Linux"),
                "labels": ["initial"],
            },
            make_system("synthetic-windows", "Windows"),
        ]

        snapshot = snapshots.create_snapshot(systems)
        systems[0]["labels"].append("changed")
        systems[0]["hostname"] = "changed-host"
        systems.append(make_system("synthetic-extra", "Linux"))

        self.assertEqual(snapshot["systems"][0]["hostname"], "synthetic-linux")
        self.assertEqual(snapshot["systems"][0]["labels"], ["initial"])
        self.assertEqual(len(snapshot["systems"]), 2)

    def test_validate_snapshot_rejects_each_missing_required_field(self):
        for field in (
            "schema_version",
            "snapshot_id",
            "captured_at",
            "source",
            "systems",
        ):
            with self.subTest(field=field):
                snapshot = make_snapshot()
                del snapshot[field]

                with self.assertRaisesRegex(ValueError, "missing required fields"):
                    snapshots.validate_snapshot(snapshot)

    def test_validate_snapshot_rejects_unsupported_schema_value_types(self):
        for schema_version in (True, False, 1.0, "1", 2):
            with self.subTest(schema_version=schema_version):
                snapshot = make_snapshot()
                snapshot["schema_version"] = schema_version

                with self.assertRaisesRegex(ValueError, "schema_version"):
                    snapshots.validate_snapshot(snapshot)

    def test_snapshot_id_validation_rejects_bad_formats_and_calendar_values(self):
        invalid_ids = (
            "2025-12-18T120000123456Z",
            "20251218T12000012345Z",
            "20250229T120000123456Z",
            "20251318T120000123456Z",
            "20251218T240000123456Z",
            "٢٠٢٥١٢١٨T١٢٠٠٠٠١٢٣٤٥٦Z",
        )
        for snapshot_id in invalid_ids:
            with self.subTest(snapshot_id=snapshot_id):
                with self.assertRaises(ValueError):
                    snapshots.validate_snapshot_id(snapshot_id)

                snapshot = make_snapshot()
                snapshot["snapshot_id"] = snapshot_id
                with self.assertRaises(ValueError):
                    snapshots.validate_snapshot(snapshot)

    def test_validate_snapshot_rejects_invalid_timestamp_formats_and_dates(self):
        invalid_timestamps = (
            "2025-12-18T12:00:00Z",
            "2025-02-29T12:00:00.123456Z",
            "2025-13-18T12:00:00.123456Z",
            "2025-12-18T24:00:00.123456Z",
            "2025-12-18T12:00:00.12345Z",
        )
        for captured_at in invalid_timestamps:
            with self.subTest(captured_at=captured_at):
                snapshot = make_snapshot()
                snapshot["captured_at"] = captured_at

                with self.assertRaises(ValueError):
                    snapshots.validate_snapshot(snapshot)

    def test_validate_snapshot_rejects_snapshot_id_timestamp_mismatch(self):
        snapshot = make_snapshot()
        snapshot["captured_at"] = "2025-12-18T12:00:01.123456Z"

        with self.assertRaisesRegex(ValueError, "same time"):
            snapshots.validate_snapshot(snapshot)

    def test_validate_snapshot_rejects_sources_other_than_live(self):
        for source in ("simulated", "", None):
            with self.subTest(source=source):
                snapshot = make_snapshot()
                snapshot["source"] = source

                with self.assertRaisesRegex(ValueError, "source"):
                    snapshots.validate_snapshot(snapshot)

    def test_validate_snapshot_rejects_invalid_system_counts(self):
        valid_systems = make_snapshot()["systems"]
        invalid_values = (
            [],
            [valid_systems[0]],
            valid_systems + [make_system("synthetic-extra", "Linux")],
            None,
        )
        for systems in invalid_values:
            with self.subTest(systems=systems):
                snapshot = make_snapshot()
                snapshot["systems"] = systems

                with self.assertRaisesRegex(ValueError, "exactly two"):
                    snapshots.validate_snapshot(snapshot)

    def test_validate_snapshot_rejects_invalid_or_duplicate_operating_systems(self):
        invalid_system_sets = (
            [
                make_system("synthetic-linux", "Linux"),
                make_system("synthetic-other", "Darwin"),
            ],
            [
                make_system("synthetic-linux", "linux"),
                make_system("synthetic-windows", "Windows"),
            ],
            [
                make_system("synthetic-linux-1", "Linux"),
                make_system("synthetic-linux-2", "Linux"),
            ],
            [
                make_system("synthetic-windows-1", "Windows"),
                make_system("synthetic-windows-2", "Windows"),
            ],
        )
        for systems in invalid_system_sets:
            with self.subTest(systems=systems):
                snapshot = make_snapshot()
                snapshot["systems"] = systems

                with self.assertRaises(ValueError):
                    snapshots.validate_snapshot(snapshot)

    def test_validate_snapshot_rejects_missing_or_empty_hostnames(self):
        invalid_hostnames = ("", " \t ", None)
        for hostname in invalid_hostnames:
            with self.subTest(hostname=hostname):
                snapshot = make_snapshot()
                snapshot["systems"][0]["hostname"] = hostname

                with self.assertRaisesRegex(ValueError, "hostname"):
                    snapshots.validate_snapshot(snapshot)

        snapshot = make_snapshot()
        del snapshot["systems"][0]["hostname"]
        with self.assertRaisesRegex(ValueError, "hostname"):
            snapshots.validate_snapshot(snapshot)

    def test_validate_snapshot_rejects_case_insensitive_duplicate_hostnames(self):
        snapshot = make_snapshot()
        snapshot["systems"][1]["hostname"] = "SYNTHETIC-LINUX"

        with self.assertRaisesRegex(ValueError, "unique"):
            snapshots.validate_snapshot(snapshot)

    def test_snapshot_envelope_validation_leaves_full_system_fields_to_orchestrator(self):
        snapshot = make_snapshot()
        snapshot["systems"] = [
            {"hostname": "synthetic-linux", "os": "Linux"},
            {"hostname": "synthetic-windows", "os": "Windows"},
        ]

        snapshots.validate_snapshot(snapshot)
        with self.assertRaisesRegex(ValueError, "missing required fields"):
            app.validate_system(snapshot["systems"][0])


class SnapshotPersistenceTests(unittest.TestCase):
    def test_save_snapshot_publishes_json_and_cleans_temporary_file(self):
        snapshot = make_snapshot()
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            destination = directory / f"{SNAPSHOT_ID}.json"

            result = snapshots.save_snapshot(snapshot, destination)

            self.assertEqual(result, destination)
            self.assertEqual(
                json.loads(destination.read_text(encoding="utf-8")),
                snapshot,
            )
            self.assertEqual(list(directory.glob("*.tmp")), [])

    def test_save_snapshot_requires_filename_to_match_snapshot_id(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            for filename in ("other.json", f"{SNAPSHOT_ID}.txt"):
                with self.subTest(filename=filename):
                    with self.assertRaisesRegex(ValueError, "filename"):
                        snapshots.save_snapshot(
                            make_snapshot(),
                            directory / filename,
                        )
            self.assertEqual(list(directory.glob("*.tmp")), [])

    def test_save_snapshot_requires_existing_destination_directory(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            destination = (
                Path(temporary_directory)
                / "missing"
                / f"{SNAPSHOT_ID}.json"
            )

            with self.assertRaises(FileNotFoundError):
                snapshots.save_snapshot(make_snapshot(), destination)

    def test_invalid_snapshot_is_rejected_before_temporary_file_creation(self):
        snapshot = make_snapshot()
        snapshot["source"] = "simulated"

        with tempfile.TemporaryDirectory() as temporary_directory:
            destination = Path(temporary_directory) / f"{SNAPSHOT_ID}.json"
            with patch.object(snapshots.tempfile, "NamedTemporaryFile") as create_temp:
                with self.assertRaises(ValueError):
                    snapshots.save_snapshot(snapshot, destination)

            create_temp.assert_not_called()
            self.assertFalse(destination.exists())
            self.assertEqual(list(destination.parent.glob("*.tmp")), [])

    def test_existing_destination_collision_preserves_original_content(self):
        original_content = b"existing snapshot must remain untouched\n"
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            destination = directory / f"{SNAPSHOT_ID}.json"
            destination.write_bytes(original_content)

            with self.assertRaises(FileExistsError):
                snapshots.save_snapshot(make_snapshot(), destination)

            self.assertEqual(destination.read_bytes(), original_content)
            self.assertEqual(list(directory.glob("*.tmp")), [])

    def test_serialization_failure_does_not_publish_and_cleans_temporary_file(self):
        snapshot = make_snapshot()
        snapshot["systems"][0]["non_json_value"] = object()

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            destination = directory / f"{SNAPSHOT_ID}.json"

            with self.assertRaises(TypeError):
                snapshots.save_snapshot(snapshot, destination)

            self.assertFalse(destination.exists())
            self.assertEqual(list(directory.glob("*.tmp")), [])

    def test_hard_link_failure_does_not_publish_and_cleans_temporary_file(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            destination = directory / f"{SNAPSHOT_ID}.json"

            with patch.object(
                snapshots.os,
                "link",
                side_effect=OSError("synthetic hard-link failure"),
            ):
                with self.assertRaisesRegex(OSError, "synthetic hard-link failure"):
                    snapshots.save_snapshot(make_snapshot(), destination)

            self.assertFalse(destination.exists())
            self.assertEqual(list(directory.glob("*.tmp")), [])

    def test_cleanup_failure_after_publication_reports_partial_success(self):
        original_unlink = Path.unlink

        def fail_temporary_cleanup(path, *args, **kwargs):
            if path.suffix == ".tmp":
                raise PermissionError("synthetic cleanup failure")
            return original_unlink(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            destination = directory / f"{SNAPSHOT_ID}.json"

            try:
                with patch.object(Path, "unlink", new=fail_temporary_cleanup):
                    with self.assertRaisesRegex(
                        OSError,
                        "published successfully.*cleanup failed",
                    ):
                        snapshots.save_snapshot(make_snapshot(), destination)
            finally:
                for temporary_path in directory.glob("*.tmp"):
                    original_unlink(temporary_path)

            self.assertEqual(
                json.loads(destination.read_text(encoding="utf-8")),
                make_snapshot(),
            )

    def test_publication_and_cleanup_failures_report_cleanup_without_masking_original(self):
        original_unlink = Path.unlink

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            destination = directory / f"{SNAPSHOT_ID}.json"
            temporary_paths = []
            stderr = io.StringIO()

            def fail_temporary_cleanup(path, *args, **kwargs):
                if path.suffix == ".tmp":
                    temporary_paths.append(path)
                    raise PermissionError("synthetic cleanup failure")
                return original_unlink(path, *args, **kwargs)

            try:
                with (
                    patch.object(
                        snapshots.os,
                        "link",
                        side_effect=OSError("synthetic publication failure"),
                    ),
                    patch.object(
                        Path,
                        "unlink",
                        new=fail_temporary_cleanup,
                    ),
                    redirect_stderr(stderr),
                ):
                    with self.assertRaises(OSError) as raised:
                        snapshots.save_snapshot(make_snapshot(), destination)

                self.assertIs(type(raised.exception), OSError)
                self.assertEqual(
                    str(raised.exception),
                    "synthetic publication failure",
                )
                self.assertIn(
                    "Temporary snapshot-file cleanup also failed",
                    stderr.getvalue(),
                )
                self.assertNotIn(
                    "synthetic-linux",
                    stderr.getvalue(),
                )
                self.assertFalse(destination.exists())
                self.assertEqual(len(temporary_paths), 1)
                self.assertTrue(temporary_paths[0].is_file())
            finally:
                for temporary_path in temporary_paths:
                    original_unlink(temporary_path)

            self.assertEqual(list(directory.glob("*.tmp")), [])

    def test_cleanup_warning_reporting_failures_preserve_original_exception(self):
        class FailingStderr:
            def write(self, message):
                raise RuntimeError("synthetic stderr failure")

        class FailingNoteError(OSError):
            attempted_note = ""

            def add_note(self, note):
                self.attempted_note = note
                raise RuntimeError("synthetic exception-note failure")

        publication_message = "synthetic publication failure"
        cleanup_warning = (
            "Temporary snapshot-file cleanup also failed after the "
            "original operation failed; a temporary file may remain."
        )
        cases = (
            ("missing stderr", None, OSError),
            ("failing stderr", FailingStderr(), OSError),
            ("failing exception note", FailingStderr(), FailingNoteError),
        )

        for case, stderr, error_type in cases:
            with self.subTest(case=case):
                publication_error = error_type(publication_message)
                with tempfile.TemporaryDirectory() as temporary_directory:
                    directory = Path(temporary_directory)
                    destination = directory / f"{SNAPSHOT_ID}.json"

                    try:
                        with (
                            patch.object(
                                snapshots.os,
                                "link",
                                side_effect=publication_error,
                            ),
                            patch.object(
                                Path,
                                "unlink",
                                side_effect=PermissionError(
                                    "synthetic cleanup failure"
                                ),
                            ),
                            redirect_stderr(stderr),
                        ):
                            with self.assertRaises(OSError) as raised:
                                snapshots.save_snapshot(make_snapshot(), destination)

                        self.assertIs(raised.exception, publication_error)
                        self.assertIs(type(raised.exception), error_type)
                        self.assertEqual(str(raised.exception), publication_message)
                        if isinstance(publication_error, FailingNoteError):
                            self.assertEqual(
                                publication_error.attempted_note, cleanup_warning
                            )
                        elif hasattr(publication_error, "add_note"):
                            self.assertIn(cleanup_warning, publication_error.__notes__)

                        self.assertFalse(destination.exists())
                        self.assertEqual(len(list(directory.glob("*.tmp"))), 1)
                    finally:
                        for temporary_path in directory.glob("*.tmp"):
                            temporary_path.unlink()

                    self.assertEqual(list(directory.glob("*.tmp")), [])
