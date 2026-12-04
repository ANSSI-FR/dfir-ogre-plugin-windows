import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import TestCase

import dfir_ogre_plugin_windows  # noqa: F401
from dfir_ogre_common import OgreBatchedPlugin, OgrePlugin, PluginDescription

from . import CONF_FOLDER


class ConfigurationTest(TestCase):
    def test_sqlite_wal_capability_preserves_existing_constructor_behavior(self):
        basic = PluginDescription("Example", "Reads artifacts")
        registry = PluginDescription(
            "RegistryExample", "Reads hives", accepts_recovered_registry=True
        )
        sqlite = PluginDescription(
            "SQLiteExample", "Reads databases", accepts_sqlite_wal=True
        )

        self.assertFalse(basic.accepts_sqlite_wal)
        self.assertFalse(registry.accepts_sqlite_wal)
        self.assertTrue(registry.accepts_recovered_registry)
        self.assertTrue(sqlite.accepts_sqlite_wal)
        self.assertFalse(sqlite.accepts_recovered_registry)
        self.assertEqual(sqlite.get_command(), "SQLiteExample")

    def test_sqlite_consumers_declare_wal_support(self):
        descriptions = (
            parser().description()
            for base in (OgrePlugin, OgreBatchedPlugin)
            for parser in base.__subclasses__()
        )
        supports_wal = {
            desc.get_command(): getattr(desc, "accepts_sqlite_wal", False)
            for desc in descriptions
        }
        for command in ("ActivityCache", "SQLite", "WindowsSearchIndex"):
            with self.subTest(command=command):
                self.assertIs(supports_wal[command], True)
        self.assertIs(supports_wal["HiveKey"], False)

    def test_registered_plugins_declare_recovered_registry_support(self):
        descriptions = (
            parser().description()
            for base in (OgrePlugin, OgreBatchedPlugin)
            for parser in base.__subclasses__()
        )
        supports_replay = {
            desc.get_command(): getattr(desc, "accepts_recovered_registry", False)
            for desc in descriptions
        }
        for command in (
            "HiveKey",
            "RegMassStorageEvidence",
            "RegScheduledTask",
            "RegShellBag",
            "LnkBatched",
        ):
            with self.subTest(command=command):
                self.assertIs(supports_replay[command], True)

        for command in ("Lnk", "Regexp"):
            with self.subTest(command=command):
                self.assertIs(supports_replay[command], False)

    def test_configured_parsers_use_registered_execution_mode(self):
        registered = {
            parser().description().get_command(): False
            for parser in OgrePlugin.__subclasses__()
        }
        registered.update(
            {
                parser().description().get_command(): True
                for parser in OgreBatchedPlugin.__subclasses__()
            }
        )

        errors = []
        for plugin_file in sorted(Path(CONF_FOLDER).rglob("*.xml")):
            attributes = ET.parse(plugin_file).getroot().attrib
            parser = attributes.get("parser")
            if parser not in registered:
                errors.append(f"{plugin_file}: unknown parser {parser}")
            elif ("batch" in attributes) != registered[parser]:
                errors.append(f"{plugin_file}: incorrect batch mode for {parser}")

        self.assertEqual([], errors)

    def test_all_artifact_mappings_define_short_description(self):
        errors = []

        for plugin_file in sorted(Path(CONF_FOLDER).rglob("*.xml")):
            root = ET.parse(plugin_file).getroot()
            for mapping in root.findall("mapping"):
                data_type = mapping.attrib.get("data_type", "<unknown>")
                location = f"{plugin_file}: {data_type}"
                short_descriptions = mapping.findall("short_description")

                if len(short_descriptions) != 1:
                    errors.append(
                        f"{location}: expected exactly one short_description, "
                        f"found {len(short_descriptions)}"
                    )
                    continue

                value = short_descriptions[0].text
                if value is None or not value.strip():
                    errors.append(f"{location}: short_description is empty")
                    continue
                if value != value.strip():
                    errors.append(
                        f"{location}: short_description has surrounding whitespace"
                    )
                if "\n" in value or "\r" in value:
                    errors.append(f"{location}: short_description is not one line")
                if len(value) > 120:
                    errors.append(
                        f"{location}: short_description has {len(value)} characters"
                    )

        self.assertEqual([], errors)

    def test_all_artifact_mappings_define_bounded_description(self):
        errors = []

        for plugin_file in sorted(Path(CONF_FOLDER).rglob("*.xml")):
            root = ET.parse(plugin_file).getroot()
            for mapping in root.findall("mapping"):
                data_type = mapping.attrib.get("data_type", "<unknown>")
                location = f"{plugin_file}: {data_type}"
                descriptions = mapping.findall("description")

                if len(descriptions) != 1:
                    errors.append(
                        f"{location}: expected exactly one description, "
                        f"found {len(descriptions)}"
                    )
                    continue

                normalized = " ".join((descriptions[0].text or "").split())
                if not normalized:
                    errors.append(f"{location}: description is empty")
                elif len(normalized) > 600:
                    errors.append(
                        f"{location}: description has {len(normalized)} characters"
                    )

        self.assertEqual([], errors)

    def test_all_artifact_mappings_define_a_timeline(self):
        descriptors_without_timestamps = {
            Path(CONF_FOLDER, "merge_file.xml"),
            Path(CONF_FOLDER, "psreadline.xml"),
            Path(CONF_FOLDER, "ual.xml"),
            Path(CONF_FOLDER, "wmi_repository.xml"),
        }
        missing = []
        for plugin_file in sorted(Path(CONF_FOLDER).rglob("*.xml")):
            if plugin_file in descriptors_without_timestamps:
                continue
            root = ET.parse(plugin_file).getroot()
            for mapping in root.findall("mapping"):
                if mapping.find("timeline") is None:
                    data_type = mapping.attrib.get("data_type", "<unknown>")
                    missing.append(f"{plugin_file}: {data_type}")

        self.assertEqual([], missing)

    def test_timeline_output_names_reference_declared_fields(self):
        unresolved = []
        for plugin_file in sorted(Path(CONF_FOLDER).rglob("*.xml")):
            root = ET.parse(plugin_file).getroot()
            for mapping in root.findall("mapping"):
                fields_element = mapping.find("fields")
                timeline = mapping.find("timeline")
                if fields_element is None or timeline is None:
                    continue

                fields, objects, dynamic_objects = collect_output_paths(fields_element)
                declared = fields | objects
                for output_name in timeline.findall(".//output_name"):
                    reference = output_name.attrib.get("value")
                    if not reference:
                        continue
                    if reference in declared:
                        continue
                    if any(
                        reference.startswith(f"{dynamic_object}.")
                        for dynamic_object in dynamic_objects
                    ):
                        continue
                    unresolved.append(f"{plugin_file}: {reference}")

        self.assertEqual([], unresolved)

    def test_common_security_descriptor_mappings_use_plural_ace_arrays(self):
        required_fields = {
            "ace_type",
            "account_sid",
            "ace_size",
            "object_type_guid",
            "inherited_object_type_guid",
            "raw_hex",
        }
        required_array_fields = {"ace_flags", "rights"}
        errors = []
        mapping_count = 0

        for plugin_file in sorted(Path(CONF_FOLDER).rglob("*.xml")):
            root = ET.parse(plugin_file).getroot()
            for singular_name in ("sacl_ace", "dacl_ace"):
                if root.findall(f".//object[@input='{singular_name}']"):
                    errors.append(f"{plugin_file}: contains {singular_name}")

            descriptors = list(root.findall(".//object[@input='key_security']"))
            if plugin_file == Path(CONF_FOLDER, "hive.xml"):
                descriptors.extend(
                    root.findall(".//object[@input='security_descriptor']")
                )

            for descriptor in descriptors:
                mapping_count += 1
                descriptor_name = descriptor.attrib["input"]
                for acl_name in ("sacl_aces", "dacl_aces"):
                    ace_mappings = descriptor.findall(
                        f"./array/object[@input='{acl_name}']"
                    )
                    if len(ace_mappings) != 1:
                        errors.append(
                            f"{plugin_file}: {descriptor_name}.{acl_name} "
                            f"has {len(ace_mappings)} mappings"
                        )
                        continue

                    ace_mapping = ace_mappings[0]
                    direct_fields = {
                        field.attrib["input"]
                        for field in ace_mapping.findall("./field")
                    }
                    array_fields = {
                        field.attrib["input"]
                        for field in ace_mapping.findall("./array/field")
                    }
                    missing_fields = required_fields - direct_fields
                    missing_array_fields = required_array_fields - array_fields
                    if missing_fields:
                        errors.append(
                            f"{plugin_file}: {descriptor_name}.{acl_name} missing "
                            f"fields {sorted(missing_fields)}"
                        )
                    if missing_array_fields:
                        errors.append(
                            f"{plugin_file}: {descriptor_name}.{acl_name} missing "
                            f"array fields {sorted(missing_array_fields)}"
                        )

        self.assertEqual(29, mapping_count)
        self.assertEqual([], errors)


def collect_output_paths(element, prefix=""):
    fields = set()
    objects = set()
    dynamic_objects = set()

    for child in list(element):
        if child.tag == "array":
            child_fields, child_objects, child_dynamic = collect_output_paths(
                child, prefix
            )
            fields.update(child_fields)
            objects.update(child_objects)
            dynamic_objects.update(child_dynamic)
            continue

        name = child.attrib.get("output") or child.attrib.get("input")
        if not name:
            continue

        path = f"{prefix}.{name}" if prefix else name
        if child.tag in {"field", "multi_input"}:
            if child.attrib.get("parser") == "Extension":
                child_fields, child_objects, child_dynamic = collect_output_paths(
                    child, prefix
                )
                fields.update(child_fields)
                objects.update(child_objects)
                dynamic_objects.update(child_dynamic)
            else:
                fields.add(path)
        elif child.tag == "object":
            objects.add(path)
            if list(child):
                child_fields, child_objects, child_dynamic = collect_output_paths(
                    child, path
                )
                fields.update(child_fields)
                objects.update(child_objects)
                dynamic_objects.update(child_dynamic)
            if not list(child) or child.attrib.get("dynamic") == "true":
                dynamic_objects.add(path)

    return fields, objects, dynamic_objects
