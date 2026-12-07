import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from dfir_ogre_common import BatchEntry, Metadata, OutputConfiguration, RunConfiguration

import dfir_ogre_plugin_windows as plugins
from dfir_ogre_plugin_windows.registry import mass_storage_evidence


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
        archive_filename=None,
    ):
        metadata = Metadata("workstation")
        metadata.original_filename = original_path
        metadata.archive_filename = archive_filename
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
                archive_filename="selected/SYSTEM",
            ),
            self.entry(
                user_hive,
                r"D:\Users\Alice\NTUSER.DAT",
                "alice",
                "live",
                archive_filename="selected/NTUSER.DAT",
            ),
            self.entry(
                user_hive,
                r"C:\Users\Alice\NTUSER.DAT",
                "old",
                "old",
                archive_filename="selected/NTUSER.DAT",
            ),
            self.entry(
                user_hive,
                r"D:\Users\Alice\NTUSER.DAT",
                "other",
                "live",
                archive_filename="other/NTUSER.DAT",
            ),
        ]
        entries[0].volume_id = "1a"
        for entry in entries[1:]:
            entry.volume_id = "2b"
        self.assertIsNone(self.parse(*entries).last_error)
        (record,) = self.records("alice", "mass_storage_mount_point")
        self.assertEqual(record["volume_guid"], VOLUME_GUID)
        self.assertEqual(record["device_instance_id"], DEVICE_ID)
        self.assertEqual(record["profile_path"], r"D:\Users\Alice")
        self.assertEqual(
            record["mounted_devices_system_hive"], r"C:\Windows\System32\config\SYSTEM"
        )
        self.assertEqual(record["last_modified"], "2022-09-23T16:23:17.489590+00:00")
        (older,) = self.records("old", "mass_storage_mount_point")
        self.assertNotIn("device_instance_id", older)
        self.assertEqual(older["volume_guid"], VOLUME_GUID)
        (other,) = self.records("other", "mass_storage_mount_point")
        self.assertNotIn("device_instance_id", other)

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
        snapshot = "27ffcb51-fea0-4b2f-a8ae-36f38ca834b8"
        system = self.entry(
            HIVES / "SYSTEM_WITH_STORAGE.dat", raw_system, "system", snapshot
        )
        same = self.entry(log, None, "same", snapshot)
        other = self.entry(log, None, "other", "43198ab0-1421-44db-a9ac-0b9520656d8b")

        self.assertIsNone(self.parse(system, same, other).last_error)
        (record,) = self.records("same", "mass_storage_setupapi")
        self.assertEqual(record["device_instance_id"], usb_id.lower())
        self.assertEqual(record["usb_system_hive"], raw_system)
        self.assertEqual(
            record["usb_registry_paths"], [rf"HKLM\SYSTEM\ControlSet001\Enum\{usb_id}"]
        )
        self.assertEqual(self.records("other", "mass_storage_setupapi"), [])

    def test_setupapi_requires_a_unique_compatible_system_volume(self):
        usb_id = r"USB\VID_8564&PID_1000\23NPMBDVM3GMSLXI"
        log = self.folder / "setupapi.dev.log"
        log.write_text(
            f">>>  [Device Install - {usb_id}]\n>>>  [Device Install - {DEVICE_ID}]\n"
        )
        live = "00000000-0000-0000-0000-000000000000"
        source = r"C:\Windows\System32\config\SYSTEM"
        system = self.entry(HIVES / "SYSTEM_WITH_STORAGE.dat", source, "system", live)
        system.volume_id = "0x1a"
        for name, drive, volume, expected in (
            ("same", "c:", "001A", True),
            ("other_volume", "C:", "2b", False),
            ("other_drive", "D:", "1a", False),
            ("unknown", "", None, False),
        ):
            with self.subTest(name=name):
                entry = self.entry(
                    log, drive + r"\Windows\INF\setupapi.dev.log", name, live
                )
                entry.volume_id = volume
                self.assertIsNone(self.parse(system, entry).last_error)
                rows = self.records(name, "mass_storage_setupapi")
                self.assertEqual(
                    [row["device_instance_id"] for row in rows],
                    [usb_id.lower(), DEVICE_ID] if expected else [DEVICE_ID],
                )
                if expected:
                    self.assertEqual(rows[0]["usb_system_hive"], source)

        other = self.entry(
            self.folder / "unavailable",
            r"D:\Windows\System32\config\SYSTEM",
            "other",
            live,
        )
        other.volume_id = "2b"
        entry = self.entry(log, r"C:\Windows\INF\setupapi.dev.log", "multiple", live)
        self.assertIsNone(self.parse(other, system, entry).last_error)
        matched, direct = self.records("multiple", "mass_storage_setupapi")
        self.assertEqual(matched["usb_system_hive"], source)
        self.assertEqual(direct["device_instance_id"], DEVICE_ID)

        ambiguous = self.entry(
            log, r"C:\Windows\INF\setupapi.dev.log", "ambiguous", live
        )
        duplicate = self.entry(self.folder / "unavailable", source, "duplicate", live)
        self.assertIsNone(self.parse(system, duplicate, ambiguous).last_error)
        (direct,) = self.records("ambiguous", "mass_storage_setupapi")
        self.assertEqual(direct["device_instance_id"], DEVICE_ID)

    def test_setupapi_conflicting_getthis_member_keeps_only_direct_records(self):
        usb_id = r"USB\VID_8564&PID_1000\23NPMBDVM3GMSLXI"
        live = "00000000-0000-0000-0000-000000000000"
        log = self.folder / f"2b_1_2_3_setupapi.dev.log_{{{live}}}.data"
        log.write_text(
            f">>>  [Device Install - {usb_id}]\n>>>  [Device Install - {DEVICE_ID}]\n"
        )
        source = r"C:\Windows\System32\config\SYSTEM"
        hive = self.entry(HIVES / "SYSTEM_WITH_STORAGE.dat", source, "system", live)
        entry = self.entry(log, r"C:\Windows\INF\setupapi.dev.log", "conflict", live)
        hive.volume_id = entry.volume_id = "1a"
        self.assertIsNone(self.parse(hive, entry).last_error)
        (direct,) = self.records("conflict", "mass_storage_setupapi")
        self.assertEqual(direct["device_instance_id"], DEVICE_ID)

    def test_setupapi_direct_calls_reject_other_indexes_and_backup_hives(self):
        usb_id = r"USB\VID_8564&PID_1000\23NPMBDVM3GMSLXI"
        log = self.folder / "setupapi.dev.log"
        log.write_text(f">>>  [Device Install - {usb_id}]\n")
        live = "00000000-0000-0000-0000-000000000000"
        for directory, original in (
            ("other", r"C:\Windows\System32\config\SYSTEM"),
            ("selected", r"C:\backup\SYSTEM"),
        ):
            with self.subTest(directory=directory):
                entry = self.entry(
                    log,
                    r"C:\Windows\INF\setupapi.dev.log",
                    directory,
                    live,
                    archive_filename="selected/setupapi.dev.log",
                )
                hive = self.entry(
                    HIVES / "SYSTEM_WITH_STORAGE.dat",
                    original,
                    "system",
                    live,
                    archive_filename=f"{directory}/SYSTEM",
                )
                hive.volume_id = entry.volume_id = "1a"
                self.assertIsNone(self.parse(hive, entry).last_error)
                self.assertEqual(self.records(directory, "mass_storage_setupapi"), [])

    def test_many_setupapi_logs_reuse_one_prepared_hive_read(self):
        usb_id = r"USB\VID_8564&PID_1000\23NPMBDVM3GMSLXI"
        content = f">>>  [Device Install - {usb_id}]\n"
        path = str(HIVES / "SYSTEM_WITH_STORAGE.dat")
        source = r"C:\Windows\System32\config\SYSTEM"
        entries = []
        for index in range(50):
            name = f"setupapi.dev.{index}.log"
            log = self.folder / name
            log.write_text(content)
            entry = self.entry(log, rf"C:\Windows\INF\{name}", "accepted")
            entry.system_hive_prepared = True
            entry.system_hive = path
            entry.system_hive_source = source
            entries.append(entry)

        unrelated_log = self.folder / "setupapi.dev.log"
        unrelated_log.write_text(content)
        rejected = self.entry(
            unrelated_log, r"C:\Windows\INF\setupapi.dev.log", "rejected"
        )
        rejected.system_hive_prepared = True
        mapped_system = self.entry(path, source, "system")
        with (
            patch.object(
                mass_storage_evidence,
                "read_system_evidence",
                wraps=mass_storage_evidence.read_system_evidence,
            ) as read_evidence,
            patch.object(
                mass_storage_evidence,
                "_canonical_system",
                wraps=mass_storage_evidence._canonical_system,
            ) as direct_donor_check,
        ):
            report = self.parse(mapped_system, rejected, *entries)

        self.assertIsNone(report.last_error)
        read_evidence.assert_called_once()
        direct_donor_check.assert_not_called()
        rows = self.records("accepted", "mass_storage_setupapi")
        self.assertEqual(len(rows), 50)
        self.assertTrue(all(row["usb_system_hive"] == source for row in rows))
        self.assertEqual(self.records("rejected", "mass_storage_setupapi"), [])

    def test_loose_setupapi_log_matches_its_windows_installation(self):
        usb_id = r"USB\VID_8564&PID_1000\23NPMBDVM3GMSLXI"
        entries = [
            self.entry(
                HIVES / "SYSTEM_WITH_STORAGE.dat",
                None,
                "system",
                archive_filename="first/Windows/System32/config/SYSTEM",
            )
        ]
        log = self.folder / "setupapi.dev.log"
        log.write_text(f">>>  [Device Install - {usb_id}]\n")
        for output, image in (
            ("first", "first"),
            ("second", "second"),
            ("backup", "first/Users/Alice/backup"),
        ):
            entries.append(
                self.entry(
                    log,
                    None,
                    output,
                    archive_filename=f"{image}/Windows/INF/setupapi.dev.log",
                )
            )
        self.assertIsNone(self.parse(*entries).last_error)
        (matched,) = self.records("first", "mass_storage_setupapi")
        self.assertEqual(matched["device_instance_id"], usb_id.lower())
        self.assertEqual(self.records("second", "mass_storage_setupapi"), [])
        self.assertEqual(self.records("backup", "mass_storage_setupapi"), [])
