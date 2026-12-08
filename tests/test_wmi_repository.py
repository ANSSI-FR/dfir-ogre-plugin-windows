import json
from io import BytesIO
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from dfir_ogre_common import BatchEntry, Metadata, OutputConfiguration, RunConfiguration

from . import CONF_FOLDER


class TestWmiRepository(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name)
        self.config = RunConfiguration(
            [OutputConfiguration("raw", temporary.name, include_empty=False)]
        )

    def entry(self, basename, content, snapshot=None):
        file = self.path / f"{snapshot}-{basename}"
        file.write_bytes(content)
        metadata = Metadata("test")
        metadata.original_filename = rf"C:\Windows\System32\wbem\Repository\{basename}"
        metadata.vss = snapshot
        return BatchEntry(str(file), self.config, metadata)

    def mapping(self, sequence, index_sequence=None):
        if index_sequence is None:
            index_sequence = sequence
        return b"".join(
            pack("<14I", 0xABCD, number, 4, 3, 1, 1, 0, 0, 0, 0, 4, 3, 0, 0xDCBA)
            for number in (sequence, index_sequence)
        )

    def repository(self, snapshot, sequence=3):
        return [
            self.entry("objects.data", b"\0" * 8192, snapshot),
            self.entry("index.btr", b"\0" * 8192, snapshot),
            self.entry("mapping1.map", self.mapping(sequence - 1), snapshot),
            self.entry("mapping2.map", self.mapping(sequence), snapshot),
        ]

    def parse(self, entries):
        from dfir_ogre_plugin_windows.wmi_repository import WmiRepository

        return WmiRepository().parse(
            entries, str(Path(CONF_FOLDER) / "wmi_repository.xml")
        )

    def rows(self, data_type):
        file = self.path / f"raw.{data_type}.jsonl"
        return [json.loads(line) for line in file.read_text().splitlines()]

    def test_wmi_references_and_versions_match_reference(self):
        filter_reference = '__EventFilter.Name="Diagnostic"'
        consumer_reference = 'LogFileEventConsumer.Name="Archived"'

        def instance(keys, **properties):
            return SimpleNamespace(
                key=keys,
                properties={
                    name: SimpleNamespace(value=value, is_initialized=True)
                    for name, value in properties.items()
                },
            )

        def class_(name, parent, *instances):
            return SimpleNamespace(
                name=name, super_class_name=parent, instances=instances
            )

        def read_cim(index, objects, mappings):
            from dissect.cim.c_cim import c_cim

            header = c_cim.mapping_header(mappings[0])
            name = "Diagnostic" if header.version == 3 else "Earlier"
            namespace = SimpleNamespace(
                name=r"root\custom\diagnostics",
                namespaces=[],
                classes=[
                    class_(
                        "__EventFilter",
                        "__IndicationRelated",
                        instance({"Name": name}, Name=name, QueryLanguage="WQL"),
                    ),
                    class_("__EventConsumer", "__IndicationRelated"),
                    class_(
                        "LogFileEventConsumer",
                        "__EventConsumer",
                        instance({"Name": "Current"}, Name="Current"),
                    ),
                    class_(
                        "__FilterToConsumerBinding",
                        "__IndicationRelated",
                        instance(
                            {
                                "Filter": filter_reference,
                                "Consumer": consumer_reference,
                            },
                            Filter=filter_reference,
                            Consumer=consumer_reference,
                        ),
                    ),
                ],
            )
            intermediate = SimpleNamespace(
                name=r"root\custom", classes=[], namespaces=[namespace]
            )
            return SimpleNamespace(
                root=SimpleNamespace(name="root", classes=[], namespaces=[intermediate])
            )

        entries = self.repository("current") + self.repository("previous", 5)
        # A retired mapping with only its header must not hide current records.
        entries.append(self.entry("mapping3.map", self.mapping(1)[:24], "current"))
        with patch(
            "dfir_ogre_plugin_windows.wmi_repository._IndexedCIM", side_effect=read_cim
        ):
            report = self.parse(entries)

        self.assertEqual(report.num_errors, 0, report.last_error)
        self.assertEqual(
            {file.name for file in self.path.glob("raw.*.jsonl")},
            {"raw.wmi_repository_object.jsonl"},
        )
        rows = self.rows("wmi_repository_object")
        self.assertCountEqual(
            [row["object_kind"] for row in rows],
            ["event_filter", "event_consumer", "filter_consumer_binding"] * 2,
        )
        filters = [row for row in rows if row["object_kind"] == "event_filter"]
        self.assertEqual(len(filters), 2)
        self.assertEqual(
            {row["ogre_md"]["vss"]: row["properties"]["name"] for row in filters},
            {"current": "Diagnostic", "previous": "Earlier"},
        )
        self.assertEqual(
            filters[0]["object_path"],
            r'root\custom\diagnostics:__EventFilter.Name="Diagnostic"',
        )
        self.assertEqual(filters[0]["format_version"], "2.2")
        self.assertEqual(filters[0]["allocation_state"], "active")
        consumer = next(row for row in rows if row["object_kind"] == "event_consumer")
        self.assertEqual(consumer["class_name"], "LogFileEventConsumer")
        self.assertEqual(
            consumer["object_path"],
            r'root\custom\diagnostics:LogFileEventConsumer.Name="Current"',
        )
        binding = next(
            row for row in rows if row["object_kind"] == "filter_consumer_binding"
        )
        self.assertEqual(binding["namespace"], r"root\custom\diagnostics")
        self.assertEqual(
            binding["object_path"],
            r"root\custom\diagnostics:__FilterToConsumerBinding."
            r'Filter="__EventFilter.Name=\"Diagnostic\"",'
            r'Consumer="LogFileEventConsumer.Name=\"Archived\""',
        )
        self.assertEqual(binding["filter_reference"], filter_reference)
        self.assertEqual(binding["consumer_reference"], consumer_reference)

    def test_string_arrays_resolve_offsets_in_their_own_data_region(self):
        from dissect.cim.c_cim import ARRAY_STATES, CIM_TYPES
        from dissect.cim.classes import ClassInstanceProperty, DataRegion

        def region(first, second):
            payload = pack("<III", 2, 12, 16) + b"\0" + first + b"\0\0" + second + b"\0"
            return DataRegion(BytesIO(pack("<I", len(payload)) + payload))

        array = SimpleNamespace(type=CIM_TYPES.STRING, array_state=ARRAY_STATES.ARRAY)
        default = region(b"Cc", b"From")
        inherited = SimpleNamespace(is_inherited=True)
        defined = SimpleNamespace(is_inherited=False)
        base = SimpleNamespace(
            property_default_values=SimpleNamespace(state=[defined]),
            class_definition=SimpleNamespace(property_data=default),
        )
        leaf = SimpleNamespace(
            property_default_values=SimpleNamespace(state=[inherited])
        )
        leaf.derivation = [base, leaf]
        instance = SimpleNamespace(data=region(b"To", b"Reply-To"), class_=leaf)
        prop = SimpleNamespace(type=array, index=0)
        properties = {}
        for name, data, uses_default in (
            ("Headers", instance.data, False),
            ("Defaults", default, True),
        ):
            state = SimpleNamespace(is_initialized=True, use_default_value=uses_default)
            properties[name] = ClassInstanceProperty(
                instance, prop, data.get_value(0, array), state
            )
        consumer = SimpleNamespace(
            name="SMTPEventConsumer",
            super_class_name="__EventConsumer",
            instances=[SimpleNamespace(key={}, properties=properties)],
        )
        namespace = SimpleNamespace(name="root", namespaces=[], classes=[consumer])
        with patch(
            "dfir_ogre_plugin_windows.wmi_repository._IndexedCIM",
            return_value=SimpleNamespace(root=namespace),
        ):
            report = self.parse(self.repository("current"))
        self.assertEqual(report.num_errors, 0, report.last_error)
        (row,) = self.rows("wmi_repository_object")
        self.assertEqual(row["properties"]["headers"], ["To", "Reply-To"])
        self.assertEqual(row["properties"]["defaults"], ["Cc", "From"])

    def test_short_page_files_require_all_mapped_pages_to_exist(self):
        def table(page):
            header = pack("<6I", 0xABCD, 4, 4, 3, 2, 2)
            entries = pack("<I20xI20x", page, 0xFFFFFFFF)
            return header + entries + pack("<2I", 0, 0xDCBA)

        for objects_page, index_page, missing in (
            (0, 0, None),
            (1, 0, "OBJECTS.DATA"),
            (0, 1, "INDEX.BTR"),
        ):
            with self.subTest(objects_page=objects_page, index_page=index_page):
                entries = self.repository("short")
                entries.append(
                    self.entry(
                        "mapping3.map", table(objects_page) + table(index_page), "short"
                    )
                )
                root = SimpleNamespace(name="root", classes=[], namespaces=[])
                with patch(
                    "dfir_ogre_plugin_windows.wmi_repository._IndexedCIM",
                    return_value=SimpleNamespace(root=root),
                ) as reader:
                    report = self.parse(entries)
                if missing:
                    self.assertIn(
                        f"{missing} is missing mapped page 1", report.last_error
                    )
                    reader.assert_not_called()
                else:
                    self.assertEqual(report.num_errors, 0, report.last_error)
                    reader.assert_called_once()

    def test_wmi_missing_index_or_mixed_mapping_fails_explicitly(self):
        missing_index = self.repository("missing")
        mixed = self.repository("mixed")
        mixed.append(self.entry("mapping3.map", self.mapping(10, 9), "mixed"))
        tied = self.repository("tied")
        tied.append(self.entry("mapping3.map", self.mapping(3), "tied"))
        duplicate = self.repository("duplicate")
        duplicate.append(self.entry("INDEX.BTR", b"\0" * 8192, "duplicate"))
        for entries, error in (
            ([missing_index[0], *missing_index[2:]], "missing INDEX.BTR"),
            (mixed, "mapping sequence"),
            (tied, "ambiguous mapping"),
            (duplicate, "duplicate INDEX.BTR"),
        ):
            with self.subTest(error=error):
                report = self.parse(entries)
                self.assertEqual(report.num_errors, 1)
                self.assertIn(error, report.last_error)

    def test_wmi_reports_xp_mapping_format_as_unsupported(self):
        entries = self.repository(None)[:2]
        xp_mapping = pack("<7I", 0xABCD, 7, 1, 1, 0, 0, 0xDCBA)
        entries.append(self.entry("mapping1.map", xp_mapping))
        report = self.parse(entries)
        self.assertEqual(report.num_errors, 1)
        self.assertIn("unsupported_format", report.last_error)
        self.assertIn("2.1", report.last_error)
