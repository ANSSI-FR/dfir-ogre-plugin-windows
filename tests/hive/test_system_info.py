import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import BatchEntry, Metadata, OutputConfiguration, RunConfiguration

from dfir_ogre_plugin_windows import RegSystemInfo

from . import CONF_FOLDER, TEMP_FOLDER

DATA_FOLDER = os.path.join("tests", "data")
os.makedirs(TEMP_FOLDER, exist_ok=True)


class TestRegSystemInfo(TestCase):
    def test_independent_hives_do_not_form_a_system_record(self):
        plugin_file = os.path.join(CONF_FOLDER, "reg_system_info.xml")
        with TemporaryDirectory() as output_dir:
            run_config = RunConfiguration(
                [OutputConfiguration("system", output_dir, with_timeline=False)],
            )
            entries = []
            for name, archive, volume in (
                ("SYSTEM", "first.7z", "1a"),
                ("SOFTWARE", "second.7z", "2b"),
            ):
                metadata = Metadata("test")
                metadata.archive = archive
                metadata.original_filename = rf"C:\Windows\System32\config\{name}"
                entry = BatchEntry(
                    os.path.join(DATA_FOLDER, "hive", f"{name}_W10"), run_config, metadata
                )
                entry.volume_id = volume
                entries.append(entry)

            report = RegSystemInfo().parse(entries, plugin_file)

            self.assertIsNone(report.last_error)
            self.assertEqual(report.output_reports, [])

    # python -m unittest tests.hive.test_system_info.TestRegSystemInfo.test_system_info -v
    def test_system_info(self):
        plugin_file = os.path.join(CONF_FOLDER, "reg_system_info.xml")

        metadata = Metadata("test")
        metadata.vss ="test_vss"
        software_file = os.path.join(DATA_FOLDER, "hive", "SOFTWARE_W10")
        system_file = os.path.join(DATA_FOLDER, "hive", "SYSTEM_W10")

        base_output_name = "reg_system_info"

        output_file = os.path.join(
            TEMP_FOLDER, base_output_name + ".reg_systeminfo.jsonl"
        )
        if os.path.exists(output_file):
            os.remove(output_file)

        output_config = OutputConfiguration(
          base_output_name,
          TEMP_FOLDER,
          with_timeline=False,
                    include_empty=True,
        )

        run_config = RunConfiguration([output_config])

        entries = []
        entries.append(BatchEntry(software_file,run_config,metadata))
        entries.append(BatchEntry(system_file,run_config,metadata))

        parser = RegSystemInfo()
        self.assertEqual("RegSystemInfo", parser.description().command)  # type: ignore

        report = parser.parse(entries, plugin_file)
        self.assertEqual(None, report.last_error)

        expected_lines = 1
        lines = report.output_reports[0].file_reports[0].num_lines
        self.assertEqual(lines, expected_lines)

        filename = report.output_reports[0].file_reports[0].file_name
        self.assertEqual(filename, output_file)

        with open(output_file) as fp:
            i = 0
            for line in fp:
                jsoned = json.loads(line)

                self.assertEqual(
                    jsoned["product_name"],
                    "Windows 10 Enterprise",
                )
                self.assertEqual(jsoned["os_version"], "10.0")
                self.assertEqual(jsoned["build_number"], "18362")
                self.assertEqual(jsoned["install_date"], "2019-07-18T15:33:26.000000+00:00")
                self.assertEqual(jsoned["install_date_local"], "2019-07-18 17:33:26+02:00")
                self.assertEqual(jsoned["architecture"], "AMD64")
                self.assertEqual(len(jsoned["interfaces"]), 13)


                i += 1
            self.assertEqual(i, expected_lines)

    def test_timezone_context_controls_only_local_install_date(self):
        plugin_file = os.path.join(CONF_FOLDER, "reg_system_info.xml")
        for override, expected_local in (
            (None, None),
            ("Asia/Tokyo", "2019-07-19 00:33:26+09:00"),
        ):
            with self.subTest(override=override), TemporaryDirectory() as output_dir:
                params = {"source_timezone_prepared": "true"}
                if override is not None:
                    params["source_timezone_override"] = override
                run_config = RunConfiguration(
                    [OutputConfiguration("system", output_dir, with_timeline=False)],
                    params=params,
                )
                metadata = Metadata("test")
                entries = [
                    BatchEntry(os.path.join(DATA_FOLDER, "hive", hive), run_config, metadata)
                    for hive in ("SYSTEM_W10", "SOFTWARE_W10")
                ]

                report = RegSystemInfo().parse(entries, plugin_file)

                self.assertIsNone(report.last_error)
                path = Path(output_dir) / "system.reg_systeminfo.jsonl"
                row = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(row["install_date"], "2019-07-18T15:33:26.000000+00:00")
                self.assertEqual(row.get("install_date_local"), expected_local)
                self.assertEqual(row["timezone_windows"], "Romance Standard Time")
                self.assertEqual(row["timezone_iana"], "Europe/Paris")
