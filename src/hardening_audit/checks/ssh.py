"""OpenSSH server checks. Inputs are parsed sshd_config objects and file stats."""

from __future__ import annotations

from collections.abc import Callable

from ..host import FileStat
from ..models import Outcome, Severity, failed, not_applicable, passed
from ..parsers.sshd import SshdConfig
from ..registry import check
from ._util import CIS_SSH

NO_SSHD = "sshd_config not found: the OpenSSH server is not installed."

# OpenSSH defaults for keywords that are not set (OpenSSH 7.0+).
DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "permitemptypasswords": "no",
    "maxauthtries": "6",
    "x11forwarding": "no",
}

WEAK_CIPHER_MARKERS = ("cbc", "arcfour", "3des", "blowfish", "cast128", "rijndael")
WEAK_MAC_MARKERS = ("hmac-md5", "hmac-ripemd160", "-96", "umac-64")
WEAK_KEX = {
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
}


def _effective(cfg: SshdConfig, keyword: str) -> tuple[str, str]:
    """Return (value, origin) for a keyword, falling back to the OpenSSH default."""
    d = cfg.get(keyword)
    if d is not None:
        return d.value, d.source
    return DEFAULTS[keyword], "OpenSSH default (not set)"


def _keyword_check(
    cfg: SshdConfig | None,
    keyword: str,
    display: str,
    is_good: Callable[[str], bool],
) -> Outcome:
    if cfg is None:
        return not_applicable(NO_SSHD)
    value, origin = _effective(cfg, keyword)
    evidence = [f"{display} {value} ({origin})"]
    bad = not is_good(value)
    for block, d in cfg.match_overrides(keyword):
        if not is_good(d.value):
            bad = True
            evidence.append(f"Match {block.criteria} ({block.source}) sets {display} {d.value}")
    return failed(*evidence) if bad else passed(*evidence)


@check(
    id="SSH-01",
    title="SSH root login is disabled",
    category="SSH",
    severity=Severity.HIGH,
    cis_area=CIS_SSH,
    remediation="Set 'PermitRootLogin no' in sshd_config (and in any Match block), "
    "then run 'sshd -t' and reload sshd. Log in as a named user and use sudo.",
    ansible_tag="ssh",
)
def ssh_permit_root_login(sshd: SshdConfig | None) -> Outcome:
    return _keyword_check(sshd, "permitrootlogin", "PermitRootLogin", lambda v: v.lower() == "no")


@check(
    id="SSH-02",
    title="SSH password authentication is disabled",
    category="SSH",
    severity=Severity.HIGH,
    cis_area=CIS_SSH,
    remediation="Set 'PasswordAuthentication no' after confirming every admin has a working "
    "SSH key. Remove 'PasswordAuthentication yes' from Match blocks.",
    ansible_tag="ssh",
)
def ssh_password_authentication(sshd: SshdConfig | None) -> Outcome:
    return _keyword_check(
        sshd, "passwordauthentication", "PasswordAuthentication", lambda v: v.lower() == "no"
    )


@check(
    id="SSH-03",
    title="SSH does not allow empty passwords",
    category="SSH",
    severity=Severity.CRITICAL,
    cis_area=CIS_SSH,
    remediation="Set 'PermitEmptyPasswords no' in sshd_config.",
    ansible_tag="ssh",
)
def ssh_permit_empty_passwords(sshd: SshdConfig | None) -> Outcome:
    return _keyword_check(sshd, "permitemptypasswords", "PermitEmptyPasswords", lambda v: v.lower() == "no")


def _max_auth_ok(value: str) -> bool:
    try:
        return 0 < int(value) <= 4
    except ValueError:
        return False


@check(
    id="SSH-04",
    title="SSH MaxAuthTries is 4 or less",
    category="SSH",
    severity=Severity.MEDIUM,
    cis_area=CIS_SSH,
    remediation="Set 'MaxAuthTries 4' (or lower) in sshd_config.",
    ansible_tag="ssh",
)
def ssh_max_auth_tries(sshd: SshdConfig | None) -> Outcome:
    return _keyword_check(sshd, "maxauthtries", "MaxAuthTries", _max_auth_ok)


@check(
    id="SSH-05",
    title="SSH X11 forwarding is disabled",
    category="SSH",
    severity=Severity.LOW,
    cis_area=CIS_SSH,
    remediation="Set 'X11Forwarding no' in sshd_config unless a user needs remote GUI apps.",
    ansible_tag="ssh",
)
def ssh_x11_forwarding(sshd: SshdConfig | None) -> Outcome:
    return _keyword_check(sshd, "x11forwarding", "X11Forwarding", lambda v: v.lower() == "no")


def _enabled_algorithms(value: str) -> list[str]:
    """Algorithms a Ciphers/MACs/KexAlgorithms value turns on.

    ``-list`` removes algorithms from the default set, so nothing it names is
    enabled. ``+list`` and ``^list`` add to the defaults.
    """
    value = value.strip()
    if value.startswith("-"):
        return []
    if value[:1] in "+^":
        value = value[1:]
    return [a.strip().lower() for a in value.split(",") if a.strip()]


@check(
    id="SSH-06",
    title="SSH uses protocol 2 and no weak ciphers, MACs or key exchange",
    category="SSH",
    severity=Severity.MEDIUM,
    cis_area=CIS_SSH,
    remediation="Remove 'Protocol 1' and any CBC/arcfour/3DES ciphers, MD5/RIPEMD/96-bit/"
    "UMAC-64 MACs and SHA-1 Diffie-Hellman key exchange from sshd_config. "
    "Leaving Ciphers/MACs/KexAlgorithms unset uses the OpenSSH defaults.",
    ansible_tag="ssh",
)
def ssh_crypto(sshd: SshdConfig | None) -> Outcome:
    if sshd is None:
        return not_applicable(NO_SSHD)
    problems: list[str] = []
    notes: list[str] = []
    proto = sshd.get("protocol")
    if proto is not None and "1" in [p.strip() for p in proto.value.split(",")]:
        problems.append(f"Protocol {proto.value} ({proto.source}) enables SSH protocol 1")
    for keyword, is_weak in (
        ("ciphers", lambda a: any(m in a for m in WEAK_CIPHER_MARKERS)),
        ("macs", lambda a: any(m in a for m in WEAK_MAC_MARKERS)),
        ("kexalgorithms", lambda a: a in WEAK_KEX),
    ):
        d = sshd.get(keyword)
        if d is None:
            notes.append(f"{keyword}: OpenSSH default")
            continue
        weak = [a for a in _enabled_algorithms(d.value) if is_weak(a)]
        if weak:
            problems.append(f"{keyword} enables weak algorithms {', '.join(weak)} ({d.source})")
        else:
            notes.append(f"{keyword}: {d.value} ({d.source})")
    if problems:
        return failed(*problems)
    return passed(*notes)


@check(
    id="SSH-07",
    title="sshd_config is owned by root and not readable by others",
    category="SSH",
    severity=Severity.LOW,
    cis_area=CIS_SSH,
    remediation="chown root:root /etc/ssh/sshd_config && chmod 600 /etc/ssh/sshd_config",
    ansible_tag="ssh",
)
def ssh_config_permissions(file_stats: dict[str, FileStat | None]) -> Outcome:
    st = file_stats.get("/etc/ssh/sshd_config")
    if st is None:
        return not_applicable(NO_SSHD)
    evidence = f"/etc/ssh/sshd_config is {st.octal} {st.owner}:{st.group}"
    if st.uid == 0 and st.gid == 0 and st.mode & 0o077 == 0:
        return passed(evidence)
    return failed(evidence + " (expected 0600 root:root)")


def _host_key_ok(st: FileStat) -> bool:
    if st.uid != 0:
        return False
    if st.mode & 0o177 == 0:
        return True
    # RHEL-family hosts use 0640 root:ssh_keys.
    return st.mode & 0o137 == 0 and st.group == "ssh_keys"


@check(
    id="SSH-08",
    title="SSH host private keys are protected",
    category="SSH",
    severity=Severity.HIGH,
    cis_area=CIS_SSH,
    remediation="chown root:root /etc/ssh/ssh_host_*_key && chmod 600 /etc/ssh/ssh_host_*_key "
    "(RHEL family: root:ssh_keys 0640 is also acceptable).",
    ansible_tag="ssh",
)
def ssh_host_key_permissions(ssh_host_keys: list[FileStat] | None) -> Outcome:
    if ssh_host_keys is None:
        return not_applicable("/etc/ssh does not exist.")
    if not ssh_host_keys:
        return not_applicable("No SSH host private keys found in /etc/ssh.")
    bad = [k for k in ssh_host_keys if not k.is_symlink and not _host_key_ok(k)]
    if bad:
        return failed(*(f"{k.path} is {k.octal} {k.owner}:{k.group}" for k in bad))
    return passed(*(f"{k.path} is {k.octal} {k.owner}:{k.group}" for k in ssh_host_keys))
