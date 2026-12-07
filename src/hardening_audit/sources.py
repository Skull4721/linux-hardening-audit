"""Named data sources: each turns a HostReader into a plain value for the checks.

A source returns ``None`` when the thing does not exist on this host (no sshd,
no systemd, not a dpkg system), returns ``NEEDS_ROOT`` when it exists but cannot
be read without privileges, and raises for anything unexpected.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .host import FileStat, HostReader
from .models import NEEDS_ROOT
from .parsers.common import (
    UnitState,
    parse_dpkg_status,
    parse_os_release,
    parse_rpm_qa,
    parse_systemctl_unit_files,
    parse_systemctl_units,
)
from .parsers.sshd import SshdConfig, parse_sshd_config

SourceFunc = Callable[[HostReader], Any]
SOURCES: dict[str, SourceFunc] = {}

CRITICAL_FILES = (
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/ssh/sshd_config",
)

#: System directories scanned for world-writable entries. /tmp-style dirs are
#: intentionally excluded: they are expected to be world-writable with sticky bit.
WORLD_WRITABLE_SCAN_DIRS = (
    "/etc",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/lib/systemd",
    "/boot",
)

SYSCTL_KEYS = (
    "net.ipv4.ip_forward",
    "net.ipv6.conf.all.forwarding",
    "net.ipv4.conf.all.accept_redirects",
    "net.ipv4.conf.default.accept_redirects",
    "net.ipv6.conf.all.accept_redirects",
    "net.ipv6.conf.default.accept_redirects",
    "net.ipv4.conf.all.secure_redirects",
    "net.ipv4.conf.default.secure_redirects",
    "net.ipv4.conf.all.send_redirects",
    "net.ipv4.conf.default.send_redirects",
    "net.ipv4.conf.all.accept_source_route",
    "net.ipv4.conf.default.accept_source_route",
    "net.ipv6.conf.all.accept_source_route",
    "net.ipv6.conf.default.accept_source_route",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.conf.all.rp_filter",
    "net.ipv4.conf.default.rp_filter",
    "kernel.randomize_va_space",
    "fs.suid_dumpable",
)


def source(name: str) -> Callable[[SourceFunc], SourceFunc]:
    def deco(func: SourceFunc) -> SourceFunc:
        SOURCES[name] = func
        return func

    return deco


def _read_or_needs_root(reader: HostReader, path: str) -> Any:
    try:
        return reader.read_text(path)
    except PermissionError:
        return NEEDS_ROOT


def _many_or_needs_root(reader: HostReader, patterns: tuple[str, ...]) -> Any:
    try:
        return reader.read_many(patterns)
    except PermissionError:
        return NEEDS_ROOT


@source("sshd")
def sshd_source(reader: HostReader) -> SshdConfig | Any | None:
    def loader(path: str) -> str | None:
        return reader.read_text(path)

    try:
        return parse_sshd_config("/etc/ssh/sshd_config", loader, reader.glob)
    except PermissionError:
        return NEEDS_ROOT


@source("passwd")
def passwd_source(reader: HostReader) -> Any:
    return _read_or_needs_root(reader, "/etc/passwd")


@source("shadow")
def shadow_source(reader: HostReader) -> Any:
    return _read_or_needs_root(reader, "/etc/shadow")


@source("login_defs")
def login_defs_source(reader: HostReader) -> Any:
    return _read_or_needs_root(reader, "/etc/login.defs")


@source("useradd_defaults")
def useradd_defaults_source(reader: HostReader) -> Any:
    return _read_or_needs_root(reader, "/etc/default/useradd")


@source("sudoers")
def sudoers_source(reader: HostReader) -> Any:
    if not reader.exists("/etc/sudoers"):
        return None
    if reader.is_dir("/etc/sudoers.d") and not reader.dir_readable("/etc/sudoers.d"):
        return NEEDS_ROOT
    return _many_or_needs_root(reader, ("/etc/sudoers", "/etc/sudoers.d/*"))


@source("file_stats")
def file_stats_source(reader: HostReader) -> dict[str, FileStat | None]:
    return {path: reader.stat(path) for path in CRITICAL_FILES}


@source("ssh_host_keys")
def ssh_host_keys_source(reader: HostReader) -> list[FileStat] | None:
    if not reader.is_dir("/etc/ssh"):
        return None
    out = []
    for path in reader.glob("/etc/ssh/ssh_host_*_key"):
        st = reader.stat(path)
        if st is not None:
            out.append(st)
    return out


@dataclass(frozen=True)
class WorldWritableScan:
    entries: tuple[FileStat, ...]
    unreadable_dirs: tuple[str, ...]
    scanned: int


@source("world_writable")
def world_writable_source(reader: HostReader) -> WorldWritableScan:
    entries: list[FileStat] = []
    unreadable: list[str] = []
    scanned = 0
    for top in WORLD_WRITABLE_SCAN_DIRS:
        if not reader.is_dir(top) or reader.stat(top) is None:
            continue
        top_stat = reader.stat(top)
        if top_stat is not None and top_stat.is_symlink:
            continue  # /bin -> usr/bin on merged-/usr systems
        found, bad, n = reader.walk_world_writable(top)
        entries.extend(found)
        unreadable.extend(bad)
        scanned += n
    return WorldWritableScan(tuple(entries), tuple(unreadable), scanned)


@source("units")
def units_source(reader: HostReader) -> dict[str, UnitState] | None:
    res = reader.run(["systemctl", "list-units", "--all", "--no-legend", "--plain", "--no-pager"])
    if res is None or res.returncode != 0:
        return None
    return parse_systemctl_units(res.stdout)


@source("unit_files")
def unit_files_source(reader: HostReader) -> dict[str, str] | None:
    res = reader.run(["systemctl", "list-unit-files", "--no-legend", "--no-pager"])
    if res is None or res.returncode != 0:
        return None
    return parse_systemctl_unit_files(res.stdout)


@source("processes")
def processes_source(reader: HostReader) -> set[str] | None:
    """Process names from /proc/<pid>/comm (readable without root)."""
    proc = reader.host_path("/proc")
    if not os.path.isdir(proc):
        return None
    names: set[str] = set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return None
    for pid in pids:
        try:
            with open(os.path.join(proc, pid, "comm"), encoding="utf-8") as fh:
                names.add(fh.read().strip())
        except OSError:
            continue
    return names or None


@source("packages")
def packages_source(reader: HostReader) -> set[str] | None:
    status = _read_or_needs_root(reader, "/var/lib/dpkg/status")
    if isinstance(status, str):
        return parse_dpkg_status(status)
    res = reader.run(["rpm", "-qa", "--qf", "%{NAME}\\n"])
    if res is not None and res.returncode == 0:
        return parse_rpm_qa(res.stdout)
    return None


@source("os_release")
def os_release_source(reader: HostReader) -> dict[str, str]:
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        text = _read_or_needs_root(reader, path)
        if isinstance(text, str):
            return parse_os_release(text)
    return {}


@source("ufw_conf")
def ufw_conf_source(reader: HostReader) -> Any:
    return _read_or_needs_root(reader, "/etc/ufw/ufw.conf")


@source("nft_ruleset")
def nft_ruleset_source(reader: HostReader) -> Any:
    if not reader.live:
        return None
    if not reader.is_root:
        return NEEDS_ROOT
    res = reader.run(["nft", "list", "ruleset"])
    if res is None:
        return None
    if res.returncode != 0:
        return NEEDS_ROOT if "Operation not permitted" in res.stderr else None
    return res.stdout


@source("apt_config")
def apt_config_source(reader: HostReader) -> Any:
    if not reader.is_dir("/etc/apt"):
        return None
    return _many_or_needs_root(reader, ("/etc/apt/apt.conf", "/etc/apt/apt.conf.d/*"))


@source("dnf_automatic_conf")
def dnf_automatic_conf_source(reader: HostReader) -> Any:
    return _read_or_needs_root(reader, "/etc/dnf/automatic.conf")


@source("sysctl")
def sysctl_source(reader: HostReader) -> dict[str, str | None] | None:
    """Runtime values from /proc/sys. None when not available (offline image)."""
    if not reader.is_dir("/proc/sys"):
        return None
    values: dict[str, str | None] = {}
    for key in SYSCTL_KEYS:
        try:
            text = reader.read_text("/proc/sys/" + key.replace(".", "/"))
        except PermissionError:
            text = None
        values[key] = text.strip() if text is not None else None
    return values


@source("audit_rules")
def audit_rules_source(reader: HostReader) -> Any:
    if not reader.is_dir("/etc/audit"):
        return None
    if not reader.dir_readable("/etc/audit"):
        return NEEDS_ROOT
    if reader.is_dir("/etc/audit/rules.d") and not reader.dir_readable("/etc/audit/rules.d"):
        return NEEDS_ROOT
    return _many_or_needs_root(reader, ("/etc/audit/audit.rules", "/etc/audit/rules.d/*.rules"))


@source("pwquality")
def pwquality_source(reader: HostReader) -> Any:
    return _many_or_needs_root(
        reader, ("/etc/security/pwquality.conf", "/etc/security/pwquality.conf.d/*.conf")
    )


@source("pam_password")
def pam_password_source(reader: HostReader) -> Any:
    return _many_or_needs_root(
        reader,
        ("/etc/pam.d/common-password", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth"),
    )


@source("limits")
def limits_source(reader: HostReader) -> Any:
    return _many_or_needs_root(reader, ("/etc/security/limits.conf", "/etc/security/limits.d/*.conf"))
