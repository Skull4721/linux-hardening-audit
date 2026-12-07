"""Small pure parsers for common Linux config and command output formats."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class PasswdEntry:
    name: str
    password: str
    uid: int
    gid: int
    home: str
    shell: str
    line: int


@dataclass(frozen=True)
class ShadowEntry:
    name: str
    password: str
    last_change: int | None
    max_days: int | None
    inactive: int | None
    line: int


def _int_or_none(value: str) -> int | None:
    value = value.strip()
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def iter_data_lines(text: str):
    """Yield (lineno, stripped line) for non-blank, non-comment lines."""
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            yield lineno, stripped


def parse_passwd(text: str) -> list[PasswdEntry]:
    entries = []
    for lineno, line in iter_data_lines(text):
        parts = line.split(":")
        if len(parts) < 7:
            continue
        uid = _int_or_none(parts[2])
        gid = _int_or_none(parts[3])
        if uid is None or gid is None:
            continue
        entries.append(PasswdEntry(parts[0], parts[1], uid, gid, parts[5], parts[6], lineno))
    return entries


def parse_shadow(text: str) -> list[ShadowEntry]:
    entries = []
    for lineno, line in iter_data_lines(text):
        parts = line.split(":")
        if len(parts) < 2:
            continue
        parts += [""] * (9 - len(parts))
        entries.append(
            ShadowEntry(
                name=parts[0],
                password=parts[1],
                last_change=_int_or_none(parts[2]),
                max_days=_int_or_none(parts[4]),
                inactive=_int_or_none(parts[6]),
                line=lineno,
            )
        )
    return entries


def parse_key_value(text: str, sep: str | None = None) -> dict[str, str]:
    """Parse ``KEY value`` / ``KEY=value`` / ``key = value`` style files.

    Keys are lower-cased. The *last* assignment wins, which matches how shell-ish
    config files (login.defs, pwquality.conf, /etc/default/*) are read.
    """
    out: dict[str, str] = {}
    for _, line in iter_data_lines(text):
        if sep is None:
            m = re.match(r"^([A-Za-z0-9_.:-]+)\s*(?:=|\s)\s*(.*)$", line)
            if not m:
                continue
            key, value = m.group(1), m.group(2)
        else:
            if sep not in line:
                continue
            key, value = line.split(sep, 1)
        out[key.strip().lower()] = value.strip().strip('"').strip("'")
    return out


@dataclass(frozen=True)
class UnitState:
    name: str
    load: str
    active: str
    sub: str


def parse_systemctl_units(text: str) -> dict[str, UnitState]:
    """Parse ``systemctl list-units --all --no-legend --plain`` output."""
    units: dict[str, UnitState] = {}
    for line in text.splitlines():
        parts = line.split()
        if parts and parts[0] in ("●", "*", "×"):
            parts = parts[1:]  # failed/attention markers in front of the unit name
        if len(parts) < 4:
            continue
        name = parts[0]
        units[name] = UnitState(name=name, load=parts[1], active=parts[2], sub=parts[3])
    return units


def parse_systemctl_unit_files(text: str) -> dict[str, str]:
    """Parse ``systemctl list-unit-files --no-legend`` output into name -> state."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            out[parts[0]] = parts[1]
    return out


def parse_dpkg_status(text: str) -> set[str]:
    """Return package names with ``Status: install ok installed`` from /var/lib/dpkg/status."""
    installed: set[str] = set()
    for stanza in re.split(r"\n\s*\n", text):
        name = status = None
        for line in stanza.splitlines():
            if line.startswith("Package:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("Status:"):
                status = line.split(":", 1)[1].strip()
        if name and status and status.endswith(" installed") and "not-installed" not in status:
            installed.add(name)
    return installed


def parse_rpm_qa(text: str) -> set[str]:
    """Parse ``rpm -qa --qf '%{NAME}\\n'`` output."""
    return {line.strip() for line in text.splitlines() if line.strip()}


def parse_os_release(text: str) -> dict[str, str]:
    out = parse_key_value(text, sep="=")
    return {k.upper(): v for k, v in out.items()}
