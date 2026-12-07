"""Helpers shared by check modules. Everything here is pure."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from ..parsers.common import UnitState

# CIS Benchmark areas, referenced by section name only. Control numbers differ
# between benchmarks and versions, so this tool does not cite them.
CIS_SSH = "CIS: Access, Authentication and Authorization > SSH Server Configuration"
CIS_PAM = "CIS: Access, Authentication and Authorization > PAM and password settings"
CIS_ACCOUNTS = "CIS: User Accounts and Environment"
CIS_SUDO = "CIS: Access, Authentication and Authorization > sudo"
CIS_FILE_PERMS = "CIS: System Maintenance > System File Permissions"
CIS_USER_GROUP = "CIS: System Maintenance > User and Group Settings"
CIS_NETWORK = "CIS: Network Configuration > Network Parameters"
CIS_FIREWALL = "CIS: Network Configuration > Firewall Configuration"
CIS_PROCESS = "CIS: Initial Setup > Additional Process Hardening"
CIS_UPDATES = "CIS: Initial Setup > Software Updates"
CIS_TIME = "CIS: Services > Time Synchronization"
CIS_AUDIT = "CIS: Logging and Auditing > System Accounting with auditd"
CIS_SERVICES = "CIS: Services > Special Purpose Services / Service Clients"

MAX_EVIDENCE = 20


def truncate(lines: list[str], limit: int = MAX_EVIDENCE) -> list[str]:
    if len(lines) <= limit:
        return lines
    return [*lines[:limit], f"... and {len(lines) - limit} more"]


def active_units(units: Mapping[str, UnitState] | None, names: Iterable[str]) -> list[str]:
    if not units:
        return []
    return [n for n in names if n in units and units[n].active in ("active", "activating")]


def enabled_units(unit_files: Mapping[str, str] | None, names: Iterable[str]) -> list[str]:
    if not unit_files:
        return []
    return [n for n in names if unit_files.get(n) in ("enabled", "enabled-runtime", "static")]


def running_processes(processes: Iterable[str] | None, names: Iterable[str]) -> list[str]:
    if not processes:
        return []
    procs = set(processes)
    # /proc/<pid>/comm is truncated to 15 characters.
    return [n for n in names if n[:15] in procs]
