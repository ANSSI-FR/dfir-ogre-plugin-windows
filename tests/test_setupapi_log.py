import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration
from dfir_ogre_plugin_windows.setupapi import SetupApiLog

from . import CONF_FOLDER, DATA_FOLDER


_FIXTURE = Path(DATA_FOLDER) / "setupapi-installation.dev.log"


class TestSetupApiLog(TestCase):
    def parse_log(self, payload, params=None):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "extracted.data"
            source.write_bytes(payload)
            metadata = Metadata("test")
            metadata.original_filename = r"C:\Windows\INF\setupapi.dev.20240102.log"
            parser = SetupApiLog()
            self.assertEqual(parser.description().get_command(), "SetupApiLog")
            report = parser.parse(
                str(source),
                str(Path(CONF_FOLDER) / "setupapi_log.xml"),
                RunConfiguration(
                    [
                        OutputConfiguration("raw", temporary, include_empty=False),
                        OutputConfiguration("timeline", temporary, with_timeline=True),
                    ],
                    params=params or {},
                ),
                metadata,
            )
            self.assertIsNone(report.last_error)
            self.assertEqual(report.num_errors, 0)
            return tuple(
                [
                    json.loads(row)
                    for row in path.read_text(encoding="utf-8").splitlines()
                ]
                for path in (
                    folder / "raw.setupapi_installation.jsonl",
                    folder / "timeline.setupapi_installation.jsonl",
                )
            )

    def test_setupapi_keeps_failed_and_unfinished_install_sections(self):
        (failed, unfinished), timeline = self.parse_log(_FIXTURE.read_bytes())
        self.assertEqual(failed["operation"], "Device Install (Hardware initiated)")
        self.assertEqual(failed["device_instance_id"], r"USB\VID_1234&PID_5678\Sample")
        self.assertEqual(failed["inf_file"], r"C:\Windows\INF\example.inf")
        self.assertEqual(failed["driver"], "Example USB Storage Device")
        self.assertEqual(failed["start_time_raw"], "2024/01/02 12:00:00.001")
        self.assertEqual(failed["end_time_raw"], "2024/01/02 12:00:01.100")
        self.assertEqual(failed["exit_code"], "0xe0000203")
        self.assertEqual(failed["exit_status"], "FAILURE(0xe0000203)")
        self.assertTrue(failed["section_complete"])
        self.assertEqual(failed["line_start"], 3)
        self.assertEqual(
            failed["ogre_md"]["original_filename"],
            r"C:\Windows\INF\setupapi.dev.20240102.log",
        )
        self.assertNotIn("start_time", failed)
        self.assertNotIn("end_time", failed)
        self.assertEqual(timeline, [])
        self.assertEqual(unfinished["line_start"], 24)
        self.assertEqual(unfinished["start_time_raw"], "2024/10/27 02:30:00.000")
        self.assertFalse(unfinished["section_complete"])
        self.assertNotIn("inf_file", unfinished)
        self.assertNotIn("end_time_raw", unfinished)
        self.assertNotIn("exit_code", unfinished)

    def test_converts_unambiguous_times_only_with_explicit_source_timezone(self):
        text = (
            _FIXTURE.read_text(encoding="ascii")
            .replace("12:00:00.001", "12:00:00.1")
            .replace("12:00:01.100", "12:00:01.1234")
            .replace("\n", "\r\n")
        )
        (failed, unfinished), timeline = self.parse_log(
            text.encode("utf-16"), params={"setupapi_timezone": "Europe/Paris"}
        )
        self.assertEqual(failed["start_time"], "2024-01-02T11:00:00.100000+00:00")
        self.assertEqual(failed["end_time"], "2024-01-02T11:00:01.123400+00:00")
        self.assertNotIn("start_time", unfinished)
        self.assertEqual(len(timeline), 2)

    def test_out_of_range_utc_conversion_does_not_skip_sections(self):
        payload = _FIXTURE.read_bytes().replace(
            b"2024/01/02 12:00:00.001", b"0001/01/01 00:00:00.001"
        )
        (failed, unfinished), timeline = self.parse_log(
            payload, params={"setupapi_timezone": "Etc/GMT-2"}
        )
        self.assertEqual(failed["start_time_raw"], "0001/01/01 00:00:00.001")
        self.assertNotIn("start_time", failed)
        self.assertEqual(unfinished["line_start"], 24)
        self.assertEqual(len(timeline), 2)

    def test_reads_package_and_device_target_evidence(self):
        (package, device, hardware_only), _ = self.parse_log(
            (
                ">>>  [Setup Import Driver Package - C:\\Some Folder\\example.inf]\n"
                ">>>  Section start 2024/01/02 12:00:00.001\n"
                "<<<  [Exit status: SUCCESS (REBOOT_REQUIRED)]\n"
                ">>>  [Device Install (UpdateDriverForPlugAndPlayDevices) - PCI\\VEN_1234&DEV_5678]\n"
                "     dvi:           Selected:\n"
                "     dvi:                Description - [Contrôleur PCI]\n"
                "     dvi:                InfFile     - [C:\\Windows\\INF\\example.inf]\n"
                "     dvi:      {Select Best Driver - exit(0x00000000)}\n"
                "     dvi:      {Plug and Play Service: Device Install for PCI\\VEN_1234&DEV_5678\\1&0001}\n"
                "<<<  [Exit status: SUCCESS]\n"
                ">>>  [Device Install (UpdateDriverForPlugAndPlayDevices) - PCI\\VEN_1234&DEV_5678]\n"
                ">>>  Section start 2024/01/02 12:00:02.001\n"
            ).encode("cp1252")
        )
        self.assertEqual(package["operation"], "Setup Import Driver Package")
        self.assertEqual(package["inf_file"], r"C:\Some Folder\example.inf")
        self.assertEqual(package["exit_status"], "SUCCESS (REBOOT_REQUIRED)")
        self.assertTrue(package["section_complete"])
        self.assertNotIn("exit_code", package)
        self.assertNotIn("device_instance_id", package)
        self.assertEqual(device["device_instance_id"], r"PCI\VEN_1234&DEV_5678\1&0001")
        self.assertEqual(device["driver"], "Contrôleur PCI")
        self.assertEqual(device["inf_file"], r"C:\Windows\INF\example.inf")
        self.assertNotIn("device_instance_id", hardware_only)

    def test_preserves_device_ids_from_explicit_targets_and_unambiguous_body_entries(
        self,
    ):
        (uninstall, install, ambiguous), _ = self.parse_log(
            rb">>>  [Device Uninstall (Device Manager) - ROOT\BIOMETRIC\0000]"
            b"\n<<<  [Exit status: SUCCESS]\n"
            rb">>>  [Device Install (UpdateDriverForPlugAndPlayDevices) - SWD\EXAMPLE]"
            b"\n"
            rb"     dvi:      {Plug and Play Service: Device Install for SWD\EXAMPLE\{DEVICE-GUID}}"
            b"\n"
            rb"     ndv:      {Installing device - swd\example\{device-guid}} 12:00:00.001"
            b"\n<<<  [Exit status: SUCCESS]\n"
            rb">>>  [Device Install (UpdateDriverForPlugAndPlayDevices) - SWD\EXAMPLE]"
            b"\n"
            rb"     dvi:      {Install Device - SWD\EXAMPLE\0001} 12:00:01.001"
            b"\n"
            rb"     dvi:      {Install Device - SWD\EXAMPLE\0002} 12:00:02.001"
            b"\n<<<  [Exit status: SUCCESS]\n"
        )
        self.assertEqual(uninstall["device_instance_id"], r"ROOT\BIOMETRIC\0000")
        self.assertEqual(install["device_instance_id"], r"SWD\EXAMPLE\{DEVICE-GUID}")
        self.assertNotIn("device_instance_id", ambiguous)
