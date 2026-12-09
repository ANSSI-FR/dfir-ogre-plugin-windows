import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import BatchEntry, Metadata, OutputConfiguration, RunConfiguration

from dfir_ogre_plugin_windows import ScheduledTaskFile, ScheduledTaskFileBatched

from . import CONF_FOLDER


TASK_NAMESPACE = "http://schemas.microsoft.com/windows/2004/02/mit/task"


class TestScheduledTaskFile(TestCase):
    def _parse(
        self, payload, original_filename=r"C:\Windows\System32\Tasks\Examples\Example"
    ):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "Example"
            source.write_bytes(payload)
            metadata = Metadata("task-host")
            metadata.original_filename = original_filename
            report = ScheduledTaskFile().parse(
                str(source),
                str(Path(CONF_FOLDER) / "scheduled_task_file.xml"),
                RunConfiguration(
                    [
                        OutputConfiguration("records", temporary, include_empty=False),
                        OutputConfiguration("timeline", temporary, with_timeline=True),
                    ]
                ),
                metadata,
            )

            def rows(name):
                output = folder / f"{name}.scheduled_task_file.jsonl"
                if not output.exists():
                    return []
                return [
                    json.loads(line)
                    for line in output.read_text(encoding="utf-8").splitlines()
                ]

            return report, rows("records"), rows("timeline")

    def test_batch_continues_after_malformed_xml_and_job(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            config = RunConfiguration([OutputConfiguration("records", temporary)])
            entries = []
            for name, payload in (
                ("First", f'<Task xmlns="{TASK_NAMESPACE}"/>'.encode()),
                ("Broken", b"<Task>"),
                ("Broken.job", b"\x01"),
                ("Last", f'<Task xmlns="{TASK_NAMESPACE}"/>'.encode()),
            ):
                source = folder / name
                source.write_bytes(payload)
                metadata = Metadata("task-host")
                metadata.original_filename = rf"C:\Windows\Tasks\{name}"
                if name == "Broken":
                    metadata.vss = "{23B47844-56D5-48BE-8379-396C8CB4533D}"
                entries.append(BatchEntry(str(source), config, metadata))

            with self.assertLogs(level="ERROR") as errors:
                report = ScheduledTaskFileBatched().parse(
                    entries, str(Path(CONF_FOLDER) / "scheduled_task_file.xml")
                )
            self.assertIn(entries[1].metadata.original_filename, errors.output[0])
            self.assertIn("{23B47844-56D5-48BE-8379-396C8CB4533D}", errors.output[0])
            self.assertIn(entries[2].metadata.original_filename, errors.output[1])

            self.assertEqual(report.num_errors, 2)
            self.assertIn(entries[2].metadata.original_filename, report.last_error)
            output = folder / "records.scheduled_task_file.jsonl"
            rows = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual(
                [row["ogre_md"]["original_filename"] for row in rows],
                [
                    entries[0].metadata.original_filename,
                    entries[3].metadata.original_filename,
                ],
            )

    def test_xml_task_keeps_all_actions_and_triggers(self):
        clsid = "{28D74502-A6A5-4654-A923-2513D8D80491}"
        source = rf'''<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="{TASK_NAMESPACE}" version="1.4">
  <RegistrationInfo>
    <Date>2024-12-30T14:00:00+02:00</Date>
    <URI>\Examples\Example</URI>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger id="first">
      <StartBoundary>2025-01-01T10:00:00Z</StartBoundary>
      <Repetition><Interval>PT5M</Interval><Duration>PT1H</Duration></Repetition>
    </TimeTrigger>
    <LogonTrigger id="second"><UserId>S-1-5-18</UserId></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings><Enabled>0</Enabled><Hidden>true</Hidden></Settings>
  <Actions Context="author">
    <Exec id="launch">
      <Command>C:\Tools\My Program.exe</Command>
      <Arguments>  --input "C:\My File.txt"  </Arguments>
      <WorkingDirectory>C:\Tools</WorkingDirectory>
    </Exec>
    <ComHandler id="handle"><ClassId>{clsid}</ClassId><Data>example</Data></ComHandler>
  </Actions>
</Task>'''.encode("utf-16")

        report, records, timeline = self._parse(source)

        self.assertIsNone(report.last_error)
        (task,) = records
        self.assertEqual(task["task_uri"], r"\Examples\Example")
        self.assertEqual(task["format"], "xml")
        self.assertEqual(
            task["principal"]["attributes"], [{"name": "id", "value": "author"}]
        )
        self.assertEqual(task["principal"]["user_id"], "S-1-5-18")
        self.assertEqual(task["principal"]["run_level"], "HighestAvailable")
        self.assertIs(task["enabled"], False)
        self.assertIs(task["hidden"], True)
        self.assertEqual(
            [action["type"] for action in task["actions"]], ["Exec", "ComHandler"]
        )
        launch, handler = task["actions"]
        self.assertEqual(launch["attributes"], [{"name": "id", "value": "launch"}])
        self.assertEqual(launch["command"], r"C:\Tools\My Program.exe")
        self.assertEqual(launch["arguments"], r'  --input "C:\My File.txt"  ')
        self.assertEqual(launch["working_directory"], r"C:\Tools")
        self.assertEqual(handler["class_id"], clsid)
        self.assertEqual(handler["fields"][1], {"name": "Data", "text": "example"})
        first, second = task["triggers"]
        self.assertEqual(
            (first["type"], second["type"]), ("TimeTrigger", "LogonTrigger")
        )
        self.assertEqual(first["attributes"], [{"name": "id", "value": "first"}])
        self.assertEqual(
            first["fields"][1],
            {
                "name": "Repetition",
                "fields": [
                    {"name": "Interval", "text": "PT5M"},
                    {"name": "Duration", "text": "PT1H"},
                ],
            },
        )
        self.assertEqual(second["fields"], [{"name": "UserId", "text": "S-1-5-18"}])
        self.assertEqual(task["registration_date_raw"], "2024-12-30T14:00:00+02:00")
        (event,) = timeline
        self.assertEqual(event["timestamp_meaning"], "task registration")
        self.assertEqual(event["timestamp"], "2024-12-30T12:00:00.000000+00:00")
        self.assertEqual(task["registration_date"], event["timestamp"])

    def test_invalid_or_unqualified_registration_date_stays_raw(self):
        for date in (
            "2024-12-30T14:00:00",
            "2024-12-30",
            "unparseable",
            "2024-W01-1T14:00:00Z",
            "2024-12-30T14:00+02:00",
            "2024-12-30T14:00:00+15:30",
        ):
            with self.subTest(date=date):
                report, records, timeline = self._parse(
                    f'''
<Task xmlns="{TASK_NAMESPACE}">
  <RegistrationInfo><Date>{date}</Date></RegistrationInfo>
  <Triggers><TimeTrigger><StartBoundary>2025-01-01T10:00:00Z</StartBoundary></TimeTrigger></Triggers>
  <Actions><Exec><Command>example.exe</Command></Exec></Actions>
</Task>'''.encode()
                )
                self.assertIsNone(report.last_error)
                (task,) = records
                self.assertEqual(task["registration_date_raw"], date)
                self.assertNotIn("registration_date", task)
                self.assertEqual(timeline, [])

    def test_unknown_action_and_trigger_keep_ordered_source_fields(self):
        report, records, _ = self._parse(
            f'''
<t:Task xmlns:t="{TASK_NAMESPACE}" xmlns:x="urn:example">
  <t:Triggers><t:FutureTrigger id="second" /></t:Triggers>
  <t:Actions><t:FutureAction x:Mode="test">
    <t:Item id="first">one</t:Item><x:Item>two</x:Item><t:Item>three</t:Item>
  </t:FutureAction></t:Actions>
</t:Task>'''.encode()
        )

        self.assertIsNone(report.last_error)
        (task,) = records
        self.assertEqual(
            task["actions"],
            [
                {
                    "type": "FutureAction",
                    "attributes": [{"name": "{urn:example}Mode", "value": "test"}],
                    "fields": [
                        {
                            "name": "Item",
                            "attributes": [{"name": "id", "value": "first"}],
                            "text": "one",
                        },
                        {"name": "{urn:example}Item", "text": "two"},
                        {"name": "Item", "text": "three"},
                    ],
                }
            ],
        )
        self.assertEqual(
            task["triggers"],
            [
                {
                    "type": "FutureTrigger",
                    "attributes": [{"name": "id", "value": "second"}],
                    "fields": [],
                }
            ],
        )

    def test_modern_tasks_can_have_a_job_suffix(self):
        for original_filename in (
            r"C:\WINDOWS\SYSTEM32\TASKS\Examples\Example.JOB",
            "Example.JOB",
        ):
            with self.subTest(original_filename=original_filename):
                report, records, _ = self._parse(
                    f'<Task xmlns="{TASK_NAMESPACE}"><Actions /></Task>'.encode(
                        "utf-16"
                    ),
                    original_filename=original_filename,
                )
                self.assertIsNone(report.last_error)
                (task,) = records
                self.assertEqual(task["format"], "xml")

    def test_truncated_job_uses_original_filename_to_select_its_format(self):
        report, records, _ = self._parse(
            b"\x01\x05\x01\x00", original_filename=r"C:\Windows\Tasks\Example.JOB"
        )

        self.assertIn("truncated .job header", report.last_error)
        self.assertEqual(records, [])

    def test_rejects_unrelated_or_malformed_xml(self):
        for payload in (
            f'<Other xmlns="{TASK_NAMESPACE}" />',
            '<Task xmlns="urn:unrelated" />',
            "<Task />",
            f'<Task xmlns="{TASK_NAMESPACE}"><Actions>',
        ):
            with self.subTest(payload=payload):
                report, records, timeline = self._parse(payload.encode())
                self.assertIn("XML", report.last_error)
                self.assertEqual(records, [])
                self.assertEqual(timeline, [])

    def test_rejects_document_type_declarations_in_utf16(self):
        report, records, _ = self._parse(
            f'''<?xml version="1.0" encoding="UTF-16"?>
<!DOCTYPE Task>
<Task xmlns="{TASK_NAMESPACE}"><Actions><Exec><Command>example.exe</Command></Exec></Actions></Task>'''.encode(
                "utf-16"
            )
        )

        self.assertIn("DOCTYPE", report.last_error)
        self.assertEqual(records, [])

    def test_rejects_excessively_deep_xml(self):
        deep_task = f'<Task xmlns="{TASK_NAMESPACE}"><Actions>' + "<Item>" * 100
        deep_task += "</Item>" * 100 + "</Actions></Task>"
        report, records, _ = self._parse(deep_task.encode())

        self.assertIn("depth", report.last_error)
        self.assertEqual(records, [])
