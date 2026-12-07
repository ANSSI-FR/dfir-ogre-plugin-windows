import os
from datetime import timezone
from unittest import TestCase

from dfir_ogre_common import (
    BatchEntry,
    Metadata,
    OutputConfiguration,
    RunConfiguration,
    RunReport,
)

from dfir_ogre_plugin_windows import system_timezone

from . import BASE_TEMP_FOLDER


DATA_FOLDER = os.path.join("tests", "data")


class TestSystemTimezoneFallback(TestCase):
    def resolver(self):
        self.assertTrue(
            hasattr(system_timezone, "resolve_system_timezone_or_utc"),
            "shared timezone fallback policy is not implemented",
        )
        return getattr(system_timezone, "resolve_system_timezone_or_utc")

    def test_missing_system_reports_warns_and_returns_utc(self):
        report = RunReport()

        with self.assertLogs(system_timezone.__name__, level="WARNING") as logs:
            timezone_info = self.resolver()([], "vss-1", report)

        self.assertIs(timezone_info, timezone.utc)
        self.assertEqual(report.num_errors, 1)
        self.assertEqual(
            report.last_error,
            "No SYSTEM hive found for VSS snapshot 'vss-1'",
        )
        self.assertEqual(len(logs.output), 1)
        self.assertIn("interpreting local timestamps as UTC", logs.output[0])

    def test_valid_system_returns_source_timezone_without_warning(self):
        run_config = RunConfiguration(
            [
                OutputConfiguration(
                    "unused",
                    BASE_TEMP_FOLDER,
                    with_timeline=False,
                )
            ]
        )
        metadata = Metadata("test")
        metadata.vss = "vss-1"
        metadata.original_filename = r"C:\Windows\System32\config\SYSTEM"
        entry = BatchEntry(
            os.path.join(DATA_FOLDER, "hive", "SYSTEM.dat"),
            run_config,
            metadata,
        )
        report = RunReport()

        with self.assertNoLogs(system_timezone.__name__, level="WARNING"):
            timezone_info = self.resolver()([entry], "vss-1", report)

        self.assertEqual(str(timezone_info), "Europe/Paris")
        self.assertEqual(report.num_errors, 0)
        self.assertIsNone(report.last_error)

    def test_legacy_batch_uses_a_system_hive_from_the_same_capture(self):
        run_config = RunConfiguration([])
        metadata = Metadata("matched")
        artifact = BatchEntry("artifact.lnk", run_config, metadata)
        path = os.path.join(DATA_FOLDER, "hive", "SYSTEM.dat")
        unrelated = BatchEntry(path, run_config, Metadata("unrelated"))
        matched = BatchEntry(path, run_config, metadata)

        report = RunReport()
        with self.assertLogs(system_timezone.__name__, level="WARNING"):
            ((_, zone),) = system_timezone.batch_entry_timezones(
                [artifact], [unrelated], None, report
            )
        self.assertIs(zone, timezone.utc)
        self.assertEqual(report.num_errors, 1)

        report = RunReport()
        ((_, zone),) = system_timezone.batch_entry_timezones(
            [artifact], [unrelated, matched], None, report
        )
        self.assertEqual(str(zone), "Europe/Paris")
        self.assertIsNone(report.last_error)


class TestSourceTimezone(TestCase):
    def test_reads_iana_name_from_system_hive(self):
        path = os.path.join(DATA_FOLDER, "hive", "SYSTEM.dat")
        self.assertEqual(system_timezone.read_source_timezone(path), "Europe/Paris")

    def test_effective_timezone_precedence(self):
        metadata = Metadata("test")
        metadata.source_timezone = "Europe/Paris"
        alias = "setupapi_timezone"
        for params, expected in (
            ({}, "Europe/Paris"),
            ({alias: "America/New_York"}, "America/New_York"),
            (
                {alias: "America/New_York", "source_timezone_override": "Asia/Tokyo"},
                "Asia/Tokyo",
            ),
        ):
            with self.subTest(params=params):
                report = RunReport()
                zone = system_timezone.effective_source_timezone(
                    metadata,
                    RunConfiguration([], params=params),
                    report,
                    legacy_parameter=alias,
                )
                self.assertEqual(zone.key, expected)
                self.assertIsNone(report.last_error)

    def test_invalid_override_does_not_fall_back_to_metadata(self):
        metadata = Metadata("test")
        metadata.source_timezone = "Europe/Paris"
        report = RunReport()
        zone = system_timezone.effective_source_timezone(
            metadata,
            RunConfiguration([], params={"source_timezone_override": "Invalid/Zone"}),
            report,
        )
        self.assertIsNone(zone)
        self.assertIn("Invalid/Zone", report.last_error)
