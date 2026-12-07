import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration
from dfir_ogre_plugin_windows.setupapi import SetupApiLog

from . import CONF_FOLDER, DATA_FOLDER


_FIXTURE = Path(DATA_FOLDER) / "setupapi-installation.dev.log"


class TestSetupApiLog(TestCase):
    def parse_log(
        self,
        payload,
        params=None,
        original_filename=r"C:\Windows\INF\setupapi.dev.20240102.log",
        source_timezone=None,
        system_hive=None,
    ):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "extracted.data"
            source.write_bytes(payload)
            metadata = Metadata("test")
            metadata.original_filename = original_filename
            if source_timezone is not None:
                metadata.source_timezone = source_timezone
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
                system_hive=system_hive,
                system_hive_source="collected/SYSTEM" if system_hive else None,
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

    def test_setupapi_uses_source_timezone_and_allows_explicit_override(self):
        payload = _FIXTURE.read_bytes()
        for params, timestamp in (
            (None, "2024-01-02T11:00:00.001000+00:00"),
            (
                {
                    "setupapi_timezone": "America/New_York",
                    "source_timezone_override": "Etc/GMT-2",
                },
                "2024-01-02T10:00:00.001000+00:00",
            ),
        ):
            with self.subTest(params=params):
                (record, _), timeline = self.parse_log(
                    payload, params, source_timezone="Europe/Paris"
                )
                self.assertEqual(record["start_time_raw"], "2024/01/02 12:00:00.001")
                self.assertEqual(record["start_time"], timestamp)
                self.assertIn(timestamp, [event["timestamp"] for event in timeline])

    def test_historical_sections_keep_local_times_and_report_explicit_outcomes(self):
        source = (
            "[SetupAPI Log]\r\n"
            "OS Version = 5.1.2600 Service Pack 3\r\n"
            "[2008/02/03 14:15:16 120.7 Driver Install]\r\n"
            '#I063 Selected driver installs from section [Device] in "C:\\WINDOWS\\INF\\example.inf".\r\n'
            '#I123 Doing full install of "USB\\VID_1234&PID_5678\\Sample".\r\n'
            '@ 14:15:17.125 #I121 Device install of "usb\\vid_1234&pid_5678\\sample" finished successfully.\r\n'
            "[2008/02/03 14:15:18 120.8]\r\n"
            '#-124 Doing copy-only install of "ROOT\\EXAMPLE\\0000".\r\n'
            '#E122 Device install of "ROOT\\EXAMPLE\\0000" failed. Error 0xe0000203.\r\n'
            "[2008/02/03 14:15:19 120.9 Driver Install]\r\n"
            '#I123 Doing full install of "ROOT\\EXAMPLE\\0001".'
        ).encode("cp1252")
        original_filename = r"\WINDOWS\setupapi.log"
        records, timeline = self.parse_log(source, original_filename=original_filename)
        first, failed, unfinished = records
        self.assertEqual(timeline, [])
        self.assertEqual([row["line_start"] for row in records], [3, 7, 10])
        self.assertEqual(first["operation"], "Driver Install")
        self.assertEqual(first["inf_file"], r"C:\WINDOWS\INF\example.inf")
        self.assertEqual(first["device_instance_id"], r"USB\VID_1234&PID_5678\Sample")
        self.assertEqual(first["start_time_raw"], "2008/02/03 14:15:16")
        self.assertEqual(first["end_time_raw"], "14:15:17.125")
        self.assertNotIn("start_time", first)
        self.assertTrue(first["section_complete"])
        self.assertEqual(first["ogre_md"]["original_filename"], original_filename)
        self.assertEqual(failed["operation"], "Device Install")
        self.assertEqual(failed["exit_code"], "0xe0000203")
        self.assertIn("failed", failed["exit_status"])
        self.assertTrue(failed["section_complete"])
        self.assertFalse(unfinished["section_complete"])
        self.assertNotIn("exit_status", unfinished)

        records, timeline = self.parse_log(
            source, {"setupapi_timezone": "Europe/Paris"}, original_filename
        )
        self.assertEqual(records[0]["start_time"], "2008-02-03T13:15:16.000000+00:00")
        self.assertNotIn("end_time", records[0])
        self.assertEqual(len(timeline), 3)

    def test_historical_installations_do_not_assign_ambiguous_device_evidence(self):
        records, _ = self.parse_log(
            (
                "[2008/02/03 14:15:16 120.7 Driver Install]\n"
                '#I123 Doing full install of "ROOT\\EXAMPLE\\0000".\n'
                '#I123 Doing full install of "ROOT\\EXAMPLE\\0001".\n'
                '#I121 Device install of "ROOT\\EXAMPLE\\0001" finished successfully.\n'
            ).encode(),
            original_filename=None,
        )
        (record,) = records
        self.assertNotIn("device_instance_id", record)
        self.assertNotIn("exit_status", record)
        self.assertFalse(record["section_complete"])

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

    def test_storage_classification_enriches_existing_sections(self):
        direct = r"USBSTOR\Disk&Ven_Example\SERIAL"
        wrapped = r"SWD\WPDBUSENUM\_??_USBSTOR#Disk&Ven_Example#SERIAL#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"
        bus = r"USB\VID_8564&PID_1000\23NPMBDVM3GMSLXI"
        other = r"USB\VID_1111&PID_2222\Other"
        devices = [direct, wrapped, bus, other]
        log = "".join(
            f">>> [Device Install (Hardware initiated) - {device}]\n"
            for device in devices
        )
        for hive in (None, str(Path(DATA_FOLDER) / "hive/SYSTEM_WITH_STORAGE.dat")):
            with self.subTest(hive=hive):
                rows, _ = self.parse_log(log.encode(), system_hive=hive)
                self.assertEqual([r["device_instance_id"] for r in rows], devices)
                self.assertTrue(all(r["reason"] == "Hardware initiated" for r in rows))
                self.assertEqual(
                    [r["storage_device_instance_id"] for r in rows[:2]],
                    [direct.lower()] * 2,
                )
                if hive:
                    self.assertEqual(rows[2]["storage_device_instance_id"], bus.lower())
                    self.assertEqual(rows[2]["usb_system_hive"], "collected/SYSTEM")
                    self.assertEqual(
                        rows[2]["usb_registry_paths"],
                        [rf"HKLM\SYSTEM\ControlSet001\Enum\{bus}"],
                    )
                else:
                    self.assertNotIn("storage_device_instance_id", rows[2])
                self.assertNotIn("storage_device_instance_id", rows[3])
