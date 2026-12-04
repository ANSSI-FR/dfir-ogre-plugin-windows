from unittest import TestCase

from dfir_ogre_common import BatchEntry, Metadata, RunConfiguration


_LIVE = "00000000-0000-0000-0000-000000000000"
_SNAPSHOT = "ad540165-003b-42f3-908e-a730fb88ef42"
_DIRECTORY = r"C:\Windows\System32\wbem\Repository"


def _entry(name, *, volume="a123", snapshot=_LIVE, original=True, archive="Host.7z"):
    metadata = Metadata("host")
    metadata.archive = archive
    metadata.subarchive = "GetThis_Default.7z"
    metadata.archive_filename = (
        f"WMI_Filters/{volume}_100000000001c_1000000000e05_3_{name}_{{{snapshot}}}.data"
    )
    if original:
        metadata.original_filename = _DIRECTORY + "\\" + name
        metadata.vss = snapshot.upper()
    return BatchEntry(
        f"/tmp/{archive}/{metadata.archive_filename}", RunConfiguration([]), metadata
    )


class TestWindowsStore(TestCase):
    def test_only_same_volume_snapshot_and_collection_share_companions(self):
        from dfir_ogre_plugin_windows.windows_store import (
            group_windows_stores,
            store_entry_basename,
        )

        primary = _entry("OBJECTS.DATA")
        companion = _entry("INDEX.BTR")
        entries = [
            primary,
            companion,
            _entry("INDEX.BTR", volume="a456"),
            _entry("INDEX.BTR", snapshot=_SNAPSHOT),
            _entry("INDEX.BTR", archive="Another.7z"),
        ]
        groups = list(group_windows_stores(entries).values())
        self.assertEqual(len(groups), 4)
        (together,) = [group for group in groups if len(group) == 2]
        self.assertEqual(
            [store_entry_basename(entry) for entry in together],
            ["objects.data", "index.btr"],
        )

    def test_legacy_orc_names_fallback_for_snapshot_and_basename(self):
        from dfir_ogre_plugin_windows.windows_store import (
            group_windows_stores,
            store_entry_basename,
        )

        primary = _entry("OBJECTS.DATA", snapshot=_SNAPSHOT, original=False)
        companion = _entry("MAPPING2.MAP", snapshot=_SNAPSHOT, original=False)
        other = _entry("INDEX.BTR", original=False)
        groups = list(group_windows_stores([primary, companion, other]).values())
        self.assertEqual([len(group) for group in groups], [2, 1])
        self.assertEqual(store_entry_basename(companion), "mapping2.map")
