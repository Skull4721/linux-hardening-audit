"""File permission checks for account databases and world-writable files."""

from __future__ import annotations

import stat

from ..host import FileStat
from ..models import Outcome, Severity, failed, not_applicable, passed
from ..registry import check
from ..sources import WorldWritableScan
from ._util import CIS_FILE_PERMS, truncate


def _perm_check(
    file_stats: dict[str, FileStat | None],
    path: str,
    forbidden_bits: int,
    allowed_groups: tuple[str, ...],
    expected: str,
) -> Outcome:
    st = file_stats.get(path)
    if st is None:
        return not_applicable(f"{path} does not exist.")
    evidence = f"{path} is {st.octal} {st.owner}:{st.group}"
    problems = []
    if st.mode & forbidden_bits:
        problems.append("mode too permissive")
    if st.uid != 0:
        problems.append("not owned by root")
    if st.group not in allowed_groups and st.gid != 0:
        problems.append(f"group is not one of {', '.join(allowed_groups)}")
    if problems:
        return failed(f"{evidence} ({'; '.join(problems)}; expected {expected})")
    return passed(evidence)


@check(
    id="FILE-01",
    title="/etc/passwd permissions are 0644 or stricter",
    category="File permissions",
    severity=Severity.HIGH,
    cis_area=CIS_FILE_PERMS,
    remediation="chown root:root /etc/passwd && chmod 644 /etc/passwd",
    ansible_tag="permissions",
)
def passwd_permissions(file_stats: dict[str, FileStat | None]) -> Outcome:
    return _perm_check(file_stats, "/etc/passwd", 0o7133, ("root",), "0644 root:root")


@check(
    id="FILE-02",
    title="/etc/shadow permissions are 0640 or stricter",
    category="File permissions",
    severity=Severity.HIGH,
    cis_area=CIS_FILE_PERMS,
    remediation="chown root:shadow /etc/shadow && chmod 640 /etc/shadow "
    "(RHEL family: root:root 0000 is the distribution default).",
    ansible_tag="permissions",
)
def shadow_permissions(file_stats: dict[str, FileStat | None]) -> Outcome:
    return _perm_check(file_stats, "/etc/shadow", 0o7137, ("root", "shadow"), "0640 root:shadow")


@check(
    id="FILE-03",
    title="/etc/group permissions are 0644 or stricter",
    category="File permissions",
    severity=Severity.MEDIUM,
    cis_area=CIS_FILE_PERMS,
    remediation="chown root:root /etc/group && chmod 644 /etc/group",
    ansible_tag="permissions",
)
def group_permissions(file_stats: dict[str, FileStat | None]) -> Outcome:
    return _perm_check(file_stats, "/etc/group", 0o7133, ("root",), "0644 root:root")


@check(
    id="FILE-04",
    title="/etc/gshadow permissions are 0640 or stricter",
    category="File permissions",
    severity=Severity.MEDIUM,
    cis_area=CIS_FILE_PERMS,
    remediation="chown root:shadow /etc/gshadow && chmod 640 /etc/gshadow",
    ansible_tag="permissions",
)
def gshadow_permissions(file_stats: dict[str, FileStat | None]) -> Outcome:
    return _perm_check(file_stats, "/etc/gshadow", 0o7137, ("root", "shadow"), "0640 root:shadow")


@check(
    id="FILE-05",
    title="No world-writable files in system directories",
    category="File permissions",
    severity=Severity.HIGH,
    cis_area=CIS_FILE_PERMS,
    remediation="Remove the world-write bit with 'chmod o-w <path>'. For directories that "
    "must be shared, set the sticky bit ('chmod +t <dir>') instead.",
)
def world_writable(world_writable: WorldWritableScan) -> Outcome:
    problems = []
    for entry in world_writable.entries:
        if entry.is_dir and entry.mode & stat.S_ISVTX:
            continue  # sticky world-writable dirs (like /tmp) are acceptable
        kind = "directory without sticky bit" if entry.is_dir else "file"
        problems.append(f"{entry.path} ({entry.octal}, {kind})")
    evidence_tail = [f"Scanned {world_writable.scanned} entries."]
    if world_writable.unreadable_dirs:
        evidence_tail.append(
            f"{len(world_writable.unreadable_dirs)} director(ies) could not be read; "
            "run as root for full coverage."
        )
    if problems:
        return failed(*truncate(problems), *evidence_tail)
    return passed(*evidence_tail)
