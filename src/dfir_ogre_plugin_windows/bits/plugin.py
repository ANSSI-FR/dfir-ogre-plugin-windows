"""Publish jobs and file transfers from offline BITS queue stores."""

import logging
from collections.abc import Callable
from pathlib import PureWindowsPath

from dfir_ogre_common import (
    Metadata,
    OgrePlugin,
    Output,
    PluginConfiguration,
    PluginDescription,
    Record,
    RunConfiguration,
    RunReport,
    Value,
)

from .ese import ESE_SIGNATURE, iter_ese_jobs, read_ese_state
from .legacy import iter_legacy_jobs
from .model import BitsFile
from ..common import record_from_fields

logger = logging.getLogger(__name__)


def _file_record(
    file: BitsFile, source: dict, job_id: str | None = None, index: int | None = None
) -> Record:
    record = record_from_fields(
        {
            **source,
            "job_id": job_id,
            "file_index": index,
            "file_id": file.file_id,
            "remote_name": file.remote_name,
            "local_name": file.local_name,
            "temp_name": file.temp_name,
        }
    )
    if file.bytes_total is not None:
        record.add("bytes_total", Value.UInt(file.bytes_total))
    if file.bytes_transferred is not None:
        record.add("bytes_transferred", Value.UInt(file.bytes_transferred))
    return record


class BitsQueue(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription("BitsQueue", "Read offline BITS job and file records")

    def parse(
        self,
        input_file: str,
        plugin_file: str,
        run_config: RunConfiguration,
        metadata: Metadata,
    ) -> RunReport:
        config = PluginConfiguration.load(plugin_file)
        report = RunReport()
        source = metadata.archive_filename or metadata.original_filename or input_file

        def on_error(message: str) -> None:
            report.add_error(f"{source}: {message}")

        with (
            Output(run_config, config, metadata, "bits_job") as job_output,
            Output(run_config, config, metadata, "bits_file") as file_output,
        ):
            try:
                self._read_store(
                    input_file, metadata, on_error, job_output, file_output
                )
            except Exception as error:
                on_error(str(error))
            report.add_output_report(job_output.get_report())
            report.add_output_report(file_output.get_report())
        return report

    @staticmethod
    def _read_store(
        input_file: str,
        metadata: Metadata,
        on_error: Callable[[str], None],
        job_output: Output,
        file_output: Output,
    ) -> None:
        with open(input_file, "rb") as stream:
            header = stream.read(8)
        original = metadata.original_filename or input_file
        is_ese = (
            header[4:8] == ESE_SIGNATURE
            or PureWindowsPath(original).name.casefold() == "qmgr.db"
        )
        if is_ese:
            state = read_ese_state(input_file)
            source = {"store_format": "ese", "store_state": state}
            logger.info("BITS ESE store %s reports %s", original, state)
            jobs = iter_ese_jobs(
                input_file,
                state,
                on_error,
                on_orphan_file=lambda entry: file_output.write(
                    _file_record(entry, {**source, "evidence_state": "active"})
                ),
            )
        else:
            source = {"store_format": "legacy"}
            jobs = iter_legacy_jobs(input_file, on_error)

        for job in jobs:
            origin = {**source, "evidence_state": job.evidence_state}
            job_output.write(
                record_from_fields(
                    {
                        **origin,
                        "job_id": job.job_id,
                        "direction": job.direction,
                        "status": job.status,
                        "name": job.name,
                        "description": job.description,
                        "owner_sid": job.owner_sid,
                        "notify_program": job.notify_program,
                        "notify_arguments": job.notify_arguments,
                        "created_at": job.created_at,
                        "modified_at": job.modified_at,
                        "transfer_completed_at": job.transfer_completed_at,
                    }
                )
            )
            for index, file in enumerate(job.files):
                file_output.write(_file_record(file, origin, job.job_id, index))
