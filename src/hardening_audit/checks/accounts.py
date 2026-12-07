"""Account and privilege checks: passwd, shadow, useradd defaults, sudoers."""

from __future__ import annotations

import re
from typing import Any

from ..models import NEEDS_ROOT, Outcome, Severity, failed, needs_root, not_applicable, passed
from ..parsers.common import iter_data_lines, parse_key_value, parse_passwd, parse_shadow
from ..registry import check
from ._util import CIS_ACCOUNTS, CIS_SUDO, CIS_USER_GROUP, truncate

INACTIVE_MAX_DAYS = 30


@check(
    id="ACC-01",
    title="root is the only account with UID 0",
    category="Accounts",
    severity=Severity.CRITICAL,
    cis_area=CIS_USER_GROUP,
    remediation="Give every non-root UID 0 account a unique UID (usermod -u) or remove it "
    "(userdel). Investigate how it was created: this is a common backdoor.",
)
def uid_zero_accounts(passwd: str | None) -> Outcome:
    if passwd is None:
        return not_applicable("/etc/passwd not found.")
    entries = parse_passwd(passwd)
    extra = [e for e in entries if e.uid == 0 and e.name != "root"]
    if extra:
        return failed(*(f"{e.name} has UID 0 (/etc/passwd line {e.line})" for e in extra))
    return passed(f"Only root has UID 0 among {len(entries)} accounts.")


def _is_real_hash(pw: str) -> bool:
    return bool(pw) and not pw.startswith(("!", "*"))


@check(
    id="ACC-02",
    title="No account has an empty password",
    category="Accounts",
    severity=Severity.CRITICAL,
    cis_area=CIS_USER_GROUP,
    remediation="Lock each listed account with 'passwd -l <user>' or set a password. "
    "In /etc/passwd the second field should be 'x' (password kept in /etc/shadow).",
    partial_ok=True,
    ansible_tag="accounts",
)
def empty_passwords(passwd: Any, shadow: Any) -> Outcome:
    problems: list[str] = []
    if isinstance(passwd, str):
        for e in parse_passwd(passwd):
            if e.password == "":
                problems.append(f"{e.name} has an empty password field in /etc/passwd")
    if isinstance(shadow, str):
        for s in parse_shadow(shadow):
            if s.password == "":
                problems.append(f"{s.name} has an empty password in /etc/shadow")
    if problems:
        return failed(*truncate(problems))
    if shadow is NEEDS_ROOT:
        return needs_root("/etc/passwd has no empty password fields; /etc/shadow needs root.")
    if shadow is None:
        return not_applicable("/etc/shadow not found.")
    return passed("No empty password fields in /etc/passwd or /etc/shadow.")


@check(
    id="ACC-03",
    title=f"Unused accounts are locked after {INACTIVE_MAX_DAYS} days of password inactivity",
    category="Accounts",
    severity=Severity.LOW,
    cis_area=CIS_ACCOUNTS,
    remediation=f"Run 'useradd -D -f {INACTIVE_MAX_DAYS}' for new accounts and "
    f"'chage --inactive {INACTIVE_MAX_DAYS} <user>' for each existing account with a password.",
    partial_ok=True,
    ansible_tag="accounts",
)
def inactive_lock(useradd_defaults: Any, shadow: Any) -> Outcome:
    problems: list[str] = []
    default_ok = False
    if useradd_defaults is NEEDS_ROOT:
        return needs_root("/etc/default/useradd is not readable.")
    defaults = parse_key_value(useradd_defaults or "", sep="=")
    raw = defaults.get("inactive", "-1")
    try:
        default_ok = 0 <= int(raw) <= INACTIVE_MAX_DAYS
    except ValueError:
        default_ok = False
    if default_ok:
        evidence = [f"useradd default INACTIVE={raw}"]
    else:
        problems.append(f"useradd default INACTIVE={raw} (disabled or above {INACTIVE_MAX_DAYS})")
        evidence = []
    if shadow is NEEDS_ROOT:
        if problems:
            return failed(*problems, "Per-account settings in /etc/shadow need root to verify.")
        return needs_root(*evidence, "Per-account settings in /etc/shadow need root.")
    if isinstance(shadow, str):
        for s in parse_shadow(shadow):
            if not _is_real_hash(s.password):
                continue  # locked or no password: inactivity lock is irrelevant
            if s.inactive is None or s.inactive < 0 or s.inactive > INACTIVE_MAX_DAYS:
                shown = "not set" if s.inactive is None else str(s.inactive)
                problems.append(f"{s.name}: password inactivity lock {shown}")
    if problems:
        return failed(*truncate(problems))
    return passed(*evidence, "Every account with a password has an inactivity lock.")


_NOPASSWD_RE = re.compile(r"\bNOPASSWD\s*:")
_NOAUTH_RE = re.compile(r"^Defaults\b.*!\s*authenticate\b")


@check(
    id="ACC-04",
    title="sudo always requires a password (no NOPASSWD)",
    category="Accounts",
    severity=Severity.MEDIUM,
    cis_area=CIS_SUDO,
    remediation="Remove NOPASSWD tags and '!authenticate' defaults with 'visudo' / "
    "'visudo -f /etc/sudoers.d/<file>'. If automation needs passwordless sudo, limit it "
    "to specific commands and document the exception.",
)
def sudo_nopasswd(sudoers: dict[str, str] | None) -> Outcome:
    if sudoers is None:
        return not_applicable("sudo is not installed (/etc/sudoers not found).")
    problems = []
    for path, text in sorted(sudoers.items()):
        for lineno, line in iter_data_lines(text):
            if _NOPASSWD_RE.search(line) or _NOAUTH_RE.search(line):
                problems.append(f"{path}:{lineno}: {line}")
    if problems:
        return failed(*truncate(problems))
    return passed(f"No NOPASSWD entries in {len(sudoers)} sudoers file(s).")
