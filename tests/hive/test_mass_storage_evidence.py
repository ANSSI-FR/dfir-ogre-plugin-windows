import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration

from dfir_ogre_plugin_windows import RegMassStorageSystem


HIVES = Path("tests/data/hive")
PLUGIN_FILE = "configuration/registry/mass_storage_system.xml"
DEVICE_ID = (
    "usbstor\\disk&ven_jetflash&prod_transcend_16gb&rev_1100\\23npmbdvm3gmslxi&0"
)
VOLUME_GUID = "{3717f690-d736-11e6-8a98-dbd3096dd357}"


class TestMassStorageEvidence(TestCase):
    def test_registry_observations_share_inventory_output(self):
        with TemporaryDirectory() as work:
            folder = Path(work)
            config = RunConfiguration(
                [OutputConfiguration("mass_storage", work, include_empty=False)]
            )
            profile = folder / "alice.dat"
            source = (HIVES / "NTUSER.dat").read_bytes()
            old_guid = "{3f652f7e-3e61-4021-8354-b96c9dded8a3}"
            for encoding in ("ascii", "utf-16le"):
                source = source.replace(
                    old_guid.encode(encoding), VOLUME_GUID.encode(encoding)
                )
            profile.write_bytes(source)

            hive = HIVES / "SYSTEM_WITH_STORAGE.dat"
            system = r"C:\Windows\System32\config\SYSTEM"
            for path, original, donor in (
                (hive, system, None),
                (HIVES / "SOFTWARE.dat", r"C:\Windows\System32\config\SOFTWARE", None),
                (profile, r"D:\Users\Alice\NTUSER.DAT", str(hive)),
                (profile, r"D:\Users\Bob\NTUSER.MAN", None),
            ):
                metadata = Metadata("workstation")
                metadata.original_filename = original
                report = RegMassStorageSystem().parse(
                    str(path),
                    PLUGIN_FILE,
                    config,
                    metadata,
                    system_hive=donor,
                    system_hive_source=system if donor else None,
                )
                self.assertIsNone(report.last_error)
            (output,) = folder.glob("*.jsonl")
            self.assertEqual(output.name, "mass_storage.mass_storage.jsonl")
            rows = [json.loads(line) for line in output.read_text().splitlines()]

        self.assertEqual(
            {row["record_kind"] for row in rows},
            {"system_device", "readyboost", "mount_point"},
        )
        self.assertTrue(all(isinstance(row["registry_path"], list) for row in rows))
        ready = [row for row in rows if row["record_kind"] == "readyboost"]
        self.assertEqual(len(ready), 2)
        record = next(row for row in ready if row["volume_label"] == "NP")
        self.assertEqual(record["device_instance_id"], DEVICE_ID)
        self.assertEqual(record["volume_sn"], "844673594")
        self.assertEqual(record["attributes"], [3, 3493553987, 3177339939])
        self.assertEqual(
            record["emdmgmt_last_modified"], "2017-01-11T14:30:20.138849+00:00"
        )
        alice, bob = [row for row in rows if row["record_kind"] == "mount_point"]
        self.assertEqual(alice["profile_path"], r"D:\Users\Alice")
        self.assertEqual(alice["device_instance_id"], DEVICE_ID)
        self.assertEqual(alice["mounted_devices_system_hive"], system)
        self.assertEqual(
            alice["mount_point_last_modified"], "2022-09-23T16:23:17.489590+00:00"
        )
        self.assertEqual(bob["profile_path"], r"D:\Users\Bob")
        self.assertNotIn("device_instance_id", bob)
        self.assertEqual(bob["volume_guid"], VOLUME_GUID)
