"""Windows artifact parsers registered for the DFIR-OGRE application."""

from typing import List

from dfir_ogre_common import OgreBatchedPlugin, OgrePlugin, PluginDescription

from .activity_cache import ActivityCache as ActivityCache
from .anydesk import AnyDeskLog as AnyDeskLog
from .autoruns import Autoruns as Autoruns
from .bits import BitsQueue as BitsQueue
from .browsers import (
    ChromeExtension as ChromeExtension,
    ChromeSession as ChromeSession,
    FirefoxExtension as FirefoxExtension,
    FirefoxSession as FirefoxSession,
    IeWebCache as IeWebCache,
    RegAntifishingFile as RegAntifishingFile,
)
from .defender import (
    DefenderDetectionHistory as DefenderDetectionHistory,
    DefenderMPLog as DefenderMPLog,
)
from .event_logs import (
    WinEvt as WinEvt,
    Evtx as Evtx,
)
from .formats import (
    Csv as Csv,
    HiveKeys as HiveKeys,
    Json as Json,
    Jsonl as Jsonl,
    RegExp as RegExp,
    SQLite as SQLite,
    XML as XML,
)
from .java_idx import JavaIdx as JavaIdx
from .list_dll import ListDll as ListDll
from .lnk import Lnk as Lnk
from .lnk import LnkBatched as LnkBatched
from .merge import MergeLine as MergeLine
from .mft import MFT as MFT
from .orc import (
    FastFind as FastFind,
    GetThis as GetThis,
    I30Info as I30Info,
    NTFSInfo as NTFSInfo,
    OrcProcesses1 as OrcProcesses1,
    USNInfo as USNInfo,
)
from .prefetch import Prefetch as Prefetch
from .psreadline import PSReadLineHistory as PSReadLineHistory
from .recycle_bin import RecycleBin as RecycleBin
from .registry.acmru import RegAcMru as RegAcMru
from .registry.amcache_driver import RegAmCacheDriver as RegAmCacheDriver
from .registry.amcache_files import RegAmCacheFile as RegAmCacheFile
from .registry.amcache_program import RegAmCacheProgram as RegAmCacheProgram
from .registry.app_compat_cache import RegAppCompatCache as RegAppCompatCache
from .registry.autoruns_hive import RegAutorunsSystem as RegAutorunsSystem
from .registry.autoruns_hive import RegAutorunsSoftware as RegAutorunsSoftware
from .registry.autoruns_hive import RegAutorunsUser as RegAutorunsUser
from .registry.bamdam import RegBamDam as RegBamDam
from .registry.certificates import RegSystemCertificates as RegSystemCertificates
from .registry.certificates import RegUserCertificates as RegUserCertificates
from .registry.clsid import RegClsIdIUser as RegClsIdIUser
from .registry.clsid import RegClsIdSoftware as RegClsIdSoftware
from .registry.explorer_search_history import (
    RegExplorerSearchHistory as RegExplorerSearchHistory,
)
from .registry.mass_storage import RegMassStorageSystem as RegMassStorageSystem
from .registry.mui_cache import RegMuiCache as RegMuiCache
from .registry.network_configuration import RegNetworkConfig as RegNetworkConfig
from .registry.pending_file_rename import RegPendingRename as RegPendingRename
from .registry.recent_app import RegRecentApp as RegRecentApp
from .registry.recent_docs import RegRecentDocs as RegRecentDocs
from .registry.run_mru import RegRunMru as RegRunMru
from .registry.services import RegServicesControlSet as RegServicesControlSet
from .registry.shellbag import RegShellBag as RegShellBag
from .registry.shim_database import RegShimDb as RegShimDb
from .registry.snapshot_exclude import RegSnapExclude as RegSnapExclude
from .registry.subject_interface_package import RegSIPP as RegSIPP
from .registry.system_info import RegSystemInfo as RegSystemInfo
from .registry.user_assist import RegUserAssist as RegUserAssist
from .registry.user_profile import RegUserProfile as RegUserProfile
from .scheduled_tasks import (
    ScheduledTaskFile as ScheduledTaskFile,
    ScheduledTaskFileBatched as ScheduledTaskFileBatched,
    RegScheduledTask as RegScheduledTask,
)
from .setupapi import SetupApiLog as SetupApiLog
from .srum import Srum as Srum
from .system_info import SystemInfo as SystemInfo
from .tcp_connection import TCPConn as TCPConn
from .teamviewer import TeamViewerLog as TeamViewerLog
from .ual import UserAccessLogging as UserAccessLogging
from .w3c_logs import IisW3CLog as IisW3CLog
from .w3c_logs import WindowsFirewallLog as WindowsFirewallLog
from .wer import Wer as Wer
from .wer import WerBatched as WerBatched
from .windows_search import WindowsSearchIndex as WindowsSearchIndex
from .wmi_repository import WmiRepository as WmiRepository


def list_parsers() -> List[PluginDescription]:
    parser_dict = {}
    descriptions = []
    for base in (OgrePlugin, OgreBatchedPlugin):
        for parser in base.__subclasses__():
            module_name = parser.__module__
            parser_descr = parser().description()
            entry_module = parser_dict.get(parser_descr.get_command())
            if entry_module:
                raise KeyError(
                    f"Parser: '{parser_descr.get_command()}' for class: {parser.__class__} module: {module_name} is already defined in module: {entry_module}"
                )
            else:
                parser_dict[parser_descr.get_command()] = module_name
                descriptions.append(parser_descr)

    return descriptions
