import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import BatchEntry, Metadata, OutputConfiguration, RunConfiguration

import dfir_ogre_plugin_windows as plugins


HIVES = Path("tests/data/hive")
PLUGIN_FILE = "configuration/registry/mass_storage_evidence.xml"
DEVICE_ID = (
    "usbstor\\disk&ven_jetflash&prod_transcend_16gb&rev_1100\\23npmbdvm3gmslxi&0"
)
VOLUME_GUID = "{3717f690-d736-11e6-8a98-dbd3096dd357}"


class TestMassStorageEvidence(TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)

    def entry(
        self,
        file,
        original_path,
        name,
        snapshot=None,
        params=None,
        source_timezone=None,
    ):
        metadata = Metadata("workstation")
        metadata.original_filename = original_path
        metadata.vss = snapshot
        if source_timezone is not None:
            metadata.source_timezone = source_timezone
        run_config = RunConfiguration(
            [OutputConfiguration(name, str(self.folder), include_empty=False)],
            params=params,
        )
        return BatchEntry(str(file), run_config, metadata)

    def parse(self, *entries):
        self.assertTrue(
            hasattr(plugins, "RegMassStorageEvidence"),
            "MassStorage evidence parser must be discoverable",
        )
        return plugins.RegMassStorageEvidence().parse(list(entries), PLUGIN_FILE)

    def records(self, name, data_type):
        path = self.folder / f"{name}.{data_type}.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()]

    def test_readyboost_preserves_volume_serial_and_raw_attributes(self):
        entry = self.entry(
            HIVES / "SOFTWARE.dat", r"C:\Windows\System32\config\SOFTWARE", "software"
        )
        unavailable_system = self.entry(
            self.folder / "unavailable.dat",
            r"C:\Windows\System32\config\SYSTEM",
            "system",
        )
        self.assertIsNone(self.parse(entry, unavailable_system).last_error)
        records = self.records("software", "mass_storage_readyboost")
        self.assertEqual(len(records), 2)
        record = next(row for row in records if row["volume_label"] == "NP")
        self.assertEqual(record["device_instance_id"], DEVICE_ID)
        self.assertEqual(record["volume_serial"], 844673594)
        self.assertEqual(record["attributes"], [3, 3493553987, 3177339939])
        self.assertEqual(record["last_modified"], "2017-01-11T14:30:20.138849+00:00")

    def test_mountpoint_matches_same_snapshot_and_survives_without_match(self):
        source = (HIVES / "NTUSER.dat").read_bytes()
        user_hive = self.folder / "profile.dat"
        old_guid = "{3f652f7e-3e61-4021-8354-b96c9dded8a3}"
        user_hive.write_bytes(
            source.replace(
                old_guid.encode("ascii"), VOLUME_GUID.encode("ascii")
            ).replace(old_guid.encode("utf-16le"), VOLUME_GUID.encode("utf-16le"))
        )
        entries = [
            self.entry(
                HIVES / "SYSTEM_WITH_STORAGE.dat",
                r"C:\Windows\System32\config\SYSTEM",
                "system",
                "live",
            ),
            self.entry(user_hive, r"C:\Users\Alice\NTUSER.DAT", "alice", "live"),
            self.entry(user_hive, r"C:\Users\Alice\NTUSER.DAT", "old", "old"),
        ]
        self.assertIsNone(self.parse(*entries).last_error)
        (record,) = self.records("alice", "mass_storage_mount_point")
        self.assertEqual(record["volume_guid"], VOLUME_GUID)
        self.assertEqual(record["device_instance_id"], DEVICE_ID)
        self.assertEqual(record["profile_path"], r"C:\Users\Alice")
        self.assertEqual(
            record["mounted_devices_system_hive"], r"C:\Windows\System32\config\SYSTEM"
        )
        self.assertEqual(record["last_modified"], "2022-09-23T16:23:17.489590+00:00")
        (older,) = self.records("old", "mass_storage_mount_point")
        self.assertNotIn("device_instance_id", older)
        self.assertEqual(older["volume_guid"], VOLUME_GUID)

    def test_setupapi_keeps_failed_install_and_unfinished_usb_storage_section(self):
        log = self.folder / "collected.log"
        content = (
            f">>>  [Device Install (Hardware initiated) - {DEVICE_ID.upper()}]\r\n"
            ">>>  Section start 2024/01/02 12:00:00.001\r\n"
            "<<<  Section end 2024/01/02 12:00:01.100\r\n"
            "<<<  [Exit status: FAILURE(0xe0000203)]\r\n"
            ">>>  [Device Install - USB\\VID_0123&PID_4567\\Other]\r\n"
            ">>>  Section start 2024/01/02 12:00:10.000\r\n"
            f">>>  [Device Install - {DEVICE_ID}]\r\n"
            ">>>  Section start 2024/01/02 12:00:20.000\r\n"
        )
        log.write_text(content, encoding="utf-16")
        entry = self.entry(log, r"C:\Windows\INF\setupapi.dev.log", "setup")
        self.assertIsNone(self.parse(entry).last_error)
        first, second = self.records("setup", "mass_storage_setupapi")
        self.assertEqual(first["device_instance_id"], DEVICE_ID)
        self.assertEqual(first["section_start_local"], "2024-01-02T12:00:00.001000")
        self.assertEqual(first["exit_status"], "FAILURE(0xe0000203)")
        self.assertEqual(first["source_line"], 1)
        self.assertTrue(first["section_complete"])
        self.assertNotIn("section_start_utc", first)
        self.assertEqual(second["source_line"], 7)
        self.assertFalse(second["section_complete"])

    def test_setupapi_converts_only_unambiguous_local_times_with_configured_timezone(
        self,
    ):
        log = self.folder / "setupapi.dev.log"
        log.write_text(
            f">>>  [Device Install - {DEVICE_ID}]\n"
            ">>>  Section start 2024/01/02 12:00:00.001\n"
            "<<<  [Exit status: SUCCESS]\n"
            f">>>  [Device Install - {DEVICE_ID}]\n"
            ">>>  Section start 2024/10/27 02:30:00.000\n"
            "<<<  [Exit status: SUCCESS]\n"
        )
        entry = self.entry(
            log, None, "setup", params={"setupapi_timezone": "Europe/Paris"}
        )
        self.assertIsNone(self.parse(entry).last_error)
        first, second = self.records("setup", "mass_storage_setupapi")
        self.assertEqual(first["section_start_utc"], "2024-01-02T11:00:00.001000+00:00")
        self.assertEqual(second["section_start_local"], "2024-10-27T02:30:00")
        self.assertNotIn("section_start_utc", second)

    def test_setupapi_uses_each_log_metadata_timezone(self):
        log = self.folder / "setupapi.dev.log"
        log.write_text(
            f">>>  [Device Install - {DEVICE_ID}]\n"
            ">>>  Section start 2024/01/02 12:00:00.001\n"
            "<<<  [Exit status: SUCCESS]\n"
        )
        entries = [
            self.entry(log, None, "paris", source_timezone="Europe/Paris"),
            self.entry(log, None, "new_york", source_timezone="America/New_York"),
        ]
        self.assertIsNone(self.parse(*entries).last_error)
        (paris,) = self.records("paris", "mass_storage_setupapi")
        (new_york,) = self.records("new_york", "mass_storage_setupapi")
        self.assertEqual(paris["section_start_utc"], "2024-01-02T11:00:00.001000+00:00")
        self.assertEqual(
            new_york["section_start_utc"], "2024-01-02T17:00:00.001000+00:00"
        )
        self.assertEqual(paris["section_start_local"], new_york["section_start_local"])

    def test_setupapi_usb_bus_instance_uses_system_evidence_from_same_snapshot(self):
        usb_id = r"USB\VID_8564&PID_1000\23NPMBDVM3GMSLXI"
        log = self.folder / "setupapi.dev.log"
        log.write_text(f">>>  [Device Install - {usb_id}]\n")
        raw_system = r"C:\Windows\System32\config\SYSTEM"
        system = self.entry(
            HIVES / "SYSTEM_WITH_STORAGE.dat", raw_system, "system", "live"
        )
        same = self.entry(log, None, "same", "live")
        other = self.entry(log, None, "other", "snapshot")

        self.assertIsNone(self.parse(system, same, other).last_error)
        (record,) = self.records("same", "mass_storage_setupapi")
        self.assertEqual(record["device_instance_id"], usb_id.lower())
        self.assertEqual(record["usb_system_hive"], raw_system)
        self.assertEqual(
            record["usb_registry_paths"], [rf"HKLM\SYSTEM\ControlSet001\Enum\{usb_id}"]
        )
        self.assertEqual(self.records("other", "mass_storage_setupapi"), [])
