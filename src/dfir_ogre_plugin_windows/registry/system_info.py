import logging
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import PureWindowsPath
from typing import Any, List, Set
from dfir_ogre_common import (
    OgreBatchedPlugin,
    BatchEntry,
    Output,
    PluginConfiguration,
    PluginDescription,
    Record,
    Registry,
    RunReport,
    Value,
)

from dfir_ogre_plugin_windows.common import filetime_to_utc, value
from dfir_ogre_plugin_windows.system_timezone import (
    effective_source_timezone,
    needs_legacy_source_timezone,
    windows_timezone_name,
    windows_timezone_to_iana,
)
from dfir_ogre_plugin_windows.windows_store import (
    source_capture_key,
    source_volume_snapshot,
    store_entry_basename,
)

logger = logging.getLogger(__name__)
@dataclass
class Registries:
    system: Registry
    software: Registry
    batch_entry: BatchEntry

class RegSystemInfo(OgreBatchedPlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "RegSystemInfo",
            "Get system info from the SYSTEM and SOFTWARE hives",
            accepts_recovered_registry=True,
            accepts_source_timezone=True,
        )

    def parse(
        self,
        input_files: List[BatchEntry],
        plugin_file: str,
    ) -> RunReport:
        plugin_config = PluginConfiguration.load(plugin_file)
        report = RunReport()
        for registries in build_registries_by_vss(input_files, report):
            with Output(registries.batch_entry.run_config, plugin_config, registries.batch_entry.metadata) as output:
                try:
                    self.build_system_info(registries,output,report )
                except Exception as e:
                    report.add_error(f"{e}")

            report.add_output_report(output.get_report())

        return report

    def build_system_info(self, reg: Registries, output: Output,report: RunReport):
        record = Record()

        controlset = get_data(reg.system, "\\HKLM\\SYSTEM\\Select","Current" )
        current_control_set = "ControlSet000"
        if controlset:
            current_control_set = 'ControlSet'+str(controlset).zfill(3)
            record.add("control_set", value(current_control_set))

        product_name = get_data(reg.software,'\\HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', "ProductName")
        record.add("product_name", value(product_name))

        shutdown_time_data = get_data(reg.system,'\\HKLM\\SYSTEM\\'+current_control_set+'\\Control\\Windows', "ShutdownTime")
        if shutdown_time_data:
            shutdown_time = filetime_to_utc(int.from_bytes(shutdown_time_data, byteorder='little'))
            record.add("shutdown_date", value(shutdown_time))

        computer_name = get_data(reg.system,'\\HKLM\\SYSTEM\\'+current_control_set+'\\Control\\ComputerName\\ComputerName', "ComputerName")
        if not computer_name:
            computer_name =     computer_name = get_data(reg.system,'\\HKLM\\SYSTEM\\'+current_control_set+'\\Control\\ComputerName\\ActiveComputerName', "ComputerName")

        record.add("computer_name", value(computer_name))

        timezone_name = windows_timezone_name(reg.system, current_control_set)
        record.add("timezone_windows", value(timezone_name))

        hive_zone = windows_timezone_to_iana(timezone_name)
        record.add("timezone_iana", value(hive_zone.key if hive_zone else None))

        install_epoch = get_data(
            reg.software, "\\HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallDate"
        )
        if install_epoch:
            install_date = datetime.fromtimestamp(float(install_epoch), tz=timezone.utc)
            record.add("install_date", value(install_date))

            metadata = reg.batch_entry.metadata
            run_config = reg.batch_entry.run_config
            zone = effective_source_timezone(metadata, run_config, report)
            if zone is None and needs_legacy_source_timezone(metadata, run_config):
                zone = hive_zone
            if zone is not None:
                # The local rendering is for display, so it remains a string.
                record.add("install_date_local", value(str(install_date.astimezone(zone))))


        build_number = get_data(reg.software,'\\HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'CurrentBuildNumber')
        record.add("build_number", value(build_number))
        os_version = get_data(reg.software,'\\HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'CurrentVersion')
        # Windows 8.1 and 10 both have 6.3 as CurrentVersion, we need the build number to tell them apart
        # First build of Windows 10 is 9841
        if build_number and os_version == '6.3' and int(build_number) >= 9841:
            major_version_number = get_data(reg.software,'\\HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'CurrentMajorVersionNumber')
            minor_version_number = get_data(reg.software,'\\HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'CurrentMinorVersionNumber')
            os_version = '{0}.{1}'.format(major_version_number,minor_version_number)

        record.add("os_version", value(os_version))
        architecture = get_data(reg.system,'\\HKLM\\SYSTEM\\'+current_control_set+'\\Control\\Session Manager\\Environment', 'PROCESSOR_ARCHITECTURE')
        record.add("architecture", value(architecture))

        domain = get_data(reg.software,'\\HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\History', 'MachineDomain')
        if not domain :
            # Fallback to ugly hack (DC dns name: can it be different than AD domain name ?)
            domain = get_data(reg.software,'\\HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\History', 'DCName')
            domain = '.'.join(domain.split('.')[1:]) if domain else None
        if not domain:
            domain = get_data(reg.system,'\\HKLM\\SYSTEM\\'+current_control_set+'\\Services\\Tcpip\\Parameters', "Domain")
        record.add("domain", value(domain))

        system_root = get_data(reg.software,'\\HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'SystemRoot')
        record.add("system_root", value(system_root))

        #windows update
        wu_last_check = get_data(reg.software,'\\HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Detect','LastSuccessTime' )
        if wu_last_check:
            wu_last_check_date = datetime.strptime(wu_last_check,'%Y-%m-%d %H:%M:%S' ).replace(tzinfo=timezone.utc)
            record.add("wu_last_check", value(wu_last_check_date))

        wu_last_download = get_data(reg.software,'\\HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Download','LastSuccessTime' )
        if wu_last_download:
            wu_last_download = datetime.strptime(wu_last_download,'%Y-%m-%d %H:%M:%S' ).replace(tzinfo=timezone.utc)
            record.add("wu_last_download", value(wu_last_download))


        wu_last_install = get_data(reg.software,'\\HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Install','LastSuccessTime' )
        if wu_last_install:
            wu_last_install = datetime.strptime(wu_last_install,'%Y-%m-%d %H:%M:%S' ).replace(tzinfo=timezone.utc)
            record.add("wu_last_install", value(wu_last_install))

        # Check if EMET is installed
        emet_keys, errors = reg.software.glob_keys(r'\HKLM\SOFTWARE\Microsoft\EMET')
        report.add_errors(errors)
        if emet_keys:
            record.add("has_emet", value(True))
        elif not errors:
            record.add("has_emet", value(False))

        # Check if Application Whitelisting is enabled
        app_locker_keys, errors = reg.software.glob_keys(
            r'\HKLM\SOFTWARE\Policies\Microsoft\Windows\SrpV2'
        )
        report.add_errors(errors)
        if app_locker_keys:
            policy = "AppLocker"
        else:
            policy = None
            srp_keys, errors = reg.software.glob_keys(
                r'\HKLM\SOFTWARE\Policies\Microsoft\Windows\safer\codeidentifiers'
            )
            report.add_errors(errors)
            for key in srp_keys:
                children, errors = key.sub_keys()
                report.add_errors(errors)
                if children:
                    policy = "SRP"
                    break
        record.add("app_whitelisting", value(policy))
        #interfaces
        guids:Set[str]=set()
        interfaces_old, errors = reg.system.glob_keys('\\HKLM\\SYSTEM\\'+current_control_set+'\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}')
        report.add_errors(errors)
        for interface_old in interfaces_old:
            children, errors = interface_old.sub_keys()
            report.add_errors(errors)
            for i in children:
                if i.name not in ['Descriptions']:
                    guids.add(i.name.lower())

        # group membership
        add_group_membership(reg.software, record, report)
        #starting with W7
        interfaces_old, errors = reg.system.glob_keys('\\HKLM\\SYSTEM\\'+current_control_set+'\\Control\\NetworkSetup2\\Interfaces')
        report.add_errors(errors)
        for interface_old in interfaces_old:
            children, errors = interface_old.sub_keys()
            report.add_errors(errors)
            for i in children:
                guids.add(i.name.lower())

        interfaces: List[Value] = []
        for guid in guids:
            interface = Record()
            interface.add("guid", value(guid))

            name = get_data(reg.system,'\\HKLM\\SYSTEM\\'+current_control_set+'\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\'+guid.upper()+'\\Connection', "Name")

            net_keys, errors = reg.system.glob_keys('\\HKLM\\SYSTEM\\'+current_control_set+'\\Control\\NetworkSetup2\\Interfaces\\'+guid.upper()+'\\Kernel')
            report.add_errors(errors)
            if net_keys:
                net_key = net_keys.pop()
                if not name:
                    name = net_key.value_data("IfAlias")
                mac = net_key.value_data("PermanentAddress")
                interface.add("mac", value(mac))
                descr = net_key.value_data("IfDescr")
                interface.add("description", value(descr))

            interface.add("name", value(name))

            ipv4_keys, errors = reg.system.glob_keys('\\HKLM\\SYSTEM\\'+current_control_set+'\\Services\\Tcpip\\Parameters\\Interfaces\\'+guid)
            report.add_errors(errors)
            if ipv4_keys:
                tcpip_key = ipv4_keys.pop()
                interface.add("ipv4", value(tcpip_key.value_data("IPAddress")))
                interface.add("dhcp_enabled", value(tcpip_key.value_data("EnableDHCP")))
                interface.add("dhcp_ipv4", value(tcpip_key.value_data("DhcpIPAddress")))
                interface.add("dhcp_ipv4_server", value(tcpip_key.value_data("DhcpServer")))

            ipv6_keys, errors = reg.system.glob_keys('\\HKLM\\SYSTEM\\'+current_control_set+'\\Services\\Tcpip6\\Parameters\\Interfaces\\'+guid)
            report.add_errors(errors)
            if ipv6_keys:
                tcpip_key = ipv6_keys.pop()
                interface.add("ipv6", value(tcpip_key.value_data("IPAddress")))
                interface.add("dhcp_enabled", value(tcpip_key.value_data("EnableDHCP")))
                interface.add("dhcp_ipv6", value(tcpip_key.value_data("DhcpIPAddress")))
                interface.add("dhcp_ipv6_server", value(tcpip_key.value_data("DhcpServer")))

            interfaces.append(Value.Object(interface))
        record.add("interfaces", Value.Array(interfaces))
        output.write(record)

def add_group_membership(reg: Registry, record: Record, report: RunReport):
    re_sid = re.compile(r'^S-1-5-21-(?:\d+-){3}(?P<rid>\d+)$')
    groups = dict(
        is_dc=False,
        is_pki=False,
        is_ias=False,
    )
     # Get computer group membership (does not look for the primaryGroupId, so might be wrong)
    groups_list, errors = reg.glob_keys(
        r'\HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\GroupMembership'
    )
    report.add_errors(errors)
    if errors and not groups_list:
        return
    if groups_list:
        group = groups_list.pop()
        for reg_value in group.values():
            if reg_value.name().startswith('Group'):
                match = re_sid.match(reg_value.data())
                if match:
                    rid = match.group('rid')
                    if rid == '516':
                        groups['is_dc'] = True
                    elif rid == '517':
                        groups['is_pki'] = True
                    elif rid == '553':
                        groups['is_ias'] = True

    record.add('is_dc', value(groups['is_dc']))
    record.add('is_pki', value(groups['is_pki']))
    record.add('is_ias', value(groups['is_ias']))



def print_key(reg: Registry, key: str):
    keys, errors = reg.glob_keys(key)
    for error in errors:
        logger.warning("%s", error)
    for reg_key in keys:

        print(reg_key.to_record().to_string())


def get_data(reg: Registry,path:str, name:str) -> Any | None:
    keys, errors = reg.glob_keys(path)
    for error in errors:
        logger.warning("%s", error)
    if len(keys) > 0:
        reg_key = keys.pop()
        value = reg_key.value(name)
        if value:
            return value.data()


def build_registries_by_vss(
    input_files: list[BatchEntry], report: RunReport
) -> list[Registries]:
    groups = defaultdict(list)
    for entry in input_files:
        name = store_entry_basename(entry)
        match = re.fullmatch(r"(system|software)(?:\.dat|_.+)?", name)
        if match is None:
            continue

        metadata = entry.metadata
        source = metadata.original_filename or metadata.archive_filename or entry.file
        parent = str(PureWindowsPath(source).parent)
        if metadata.original_filename:
            parent = parent.casefold()
        try:
            volume, snapshot = source_volume_snapshot(entry)
        except ValueError as error:
            report.add_error(f"{source}: {error}")
            continue

        key = source_capture_key(entry), parent, volume, snapshot
        groups[key].append((match[1], entry))

    registries = []
    for group in groups.values():
        if len(group) != 2 or group[0][0] == group[1][0]:
            continue
        pair = dict(group)
        try:
            system = Registry.load(pair["system"].file, r"\HKLM\SYSTEM")
            software = Registry.load(pair["software"].file, r"\HKLM\SOFTWARE")
        except Exception as error:
            report.add_error(str(error))
            continue
        registries.append(Registries(system, software, group[0][1]))
    return registries
