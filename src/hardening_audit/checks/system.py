"""System service checks: firewall, updates, time sync, auditd, password policy,
legacy network services."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from ..models import NEEDS_ROOT, Outcome, Severity, failed, needs_root, not_applicable, passed
from ..parsers.common import UnitState, iter_data_lines, parse_key_value
from ..registry import check
from ._util import (
    CIS_AUDIT,
    CIS_FIREWALL,
    CIS_PAM,
    CIS_SERVICES,
    CIS_TIME,
    CIS_UPDATES,
    active_units,
    enabled_units,
    running_processes,
)

Units = Mapping[str, UnitState] | None

# --------------------------------------------------------------------------- firewall


def nft_has_filtering_input(ruleset: str) -> bool:
    """True if an nftables chain hooked on input drops by policy or has drop/reject rules."""
    for chain in re.split(r"\bchain\s+", ruleset)[1:]:
        body = chain.split("}", 1)[0]
        if "hook input" not in body:
            continue
        if re.search(r"policy\s+drop", body) or re.search(r"\b(drop|reject)\b", body.split(";", 1)[-1]):
            return True
    return False


@check(
    id="NET-01",
    title="A host firewall is active",
    category="Network",
    severity=Severity.HIGH,
    cis_area=CIS_FIREWALL,
    remediation="Enable one firewall. Ubuntu/Debian: 'ufw allow OpenSSH && ufw default deny "
    "incoming && ufw enable'. RHEL family: 'systemctl enable --now firewalld'. Always allow "
    "SSH before enabling a firewall on a remote host.",
    partial_ok=True,
    ansible_tag="firewall",
)
def firewall_active(ufw_conf: Any, units: Units, processes: set[str] | None, nft_ruleset: Any) -> Outcome:
    evidence: list[str] = []
    if isinstance(ufw_conf, str):
        enabled = parse_key_value(ufw_conf, sep="=").get("enabled", "no").lower() == "yes"
        if enabled:
            if units is None or active_units(units, ["ufw.service"]):
                return passed("ufw is enabled (/etc/ufw/ufw.conf ENABLED=yes)")
            evidence.append("ufw.conf has ENABLED=yes but ufw.service is not active")
        else:
            evidence.append("ufw is installed but disabled (ENABLED=no)")
    fw_units = active_units(units, ["firewalld.service"])
    fw_procs = running_processes(processes, ["firewalld"])
    if fw_units or fw_procs:
        return passed("firewalld is running")
    if isinstance(nft_ruleset, str):
        if nft_has_filtering_input(nft_ruleset):
            return passed("nftables has an input chain that drops or rejects traffic")
        evidence.append("nftables ruleset has no filtering input chain")
    if nft_ruleset is NEEDS_ROOT:
        return needs_root(*evidence, "No ufw or firewalld found; reading the nftables ruleset needs root.")
    if not evidence:
        evidence.append("No ufw, firewalld or filtering nftables ruleset found")
    return failed(*evidence)


# --------------------------------------------------------------------------- updates

_APT_UU_RE = re.compile(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"\s*;')


def apt_unattended_setting(apt_config: Mapping[str, str]) -> tuple[str | None, str | None]:
    """Return (value, path) of the last APT::Periodic::Unattended-Upgrade setting.

    apt reads apt.conf.d in lexical order and later files override earlier ones.
    """
    value = where = None
    for path in sorted(apt_config):
        for m in _APT_UU_RE.finditer(apt_config[path]):
            value, where = m.group(1), path
    return value, where


@check(
    id="SYS-01",
    title="Automatic security updates are configured",
    category="System",
    severity=Severity.HIGH,
    cis_area=CIS_UPDATES,
    remediation="Debian/Ubuntu: 'apt install unattended-upgrades' and set "
    'APT::Periodic::Unattended-Upgrade "1"; in /etc/apt/apt.conf.d/20auto-upgrades. '
    "RHEL family: install dnf-automatic, set apply_updates = yes and enable "
    "dnf-automatic.timer.",
    partial_ok=True,
    ansible_tag="updates",
)
def automatic_updates(
    apt_config: Any,
    packages: set[str] | None,
    dnf_automatic_conf: Any,
    unit_files: dict[str, str] | None,
) -> Outcome:
    if apt_config is NEEDS_ROOT:
        return needs_root("/etc/apt/apt.conf.d is not readable.")
    if isinstance(apt_config, dict):
        problems, evidence = [], []
        if packages is not None:
            if "unattended-upgrades" in packages:
                evidence.append("unattended-upgrades package installed")
            else:
                problems.append("unattended-upgrades package is not installed")
        value, where = apt_unattended_setting(apt_config)
        if value is None:
            problems.append("APT::Periodic::Unattended-Upgrade is not set")
        elif value == "0":
            problems.append(f'APT::Periodic::Unattended-Upgrade "0" in {where}')
        else:
            evidence.append(f'APT::Periodic::Unattended-Upgrade "{value}" in {where}')
        return failed(*problems, *evidence) if problems else passed(*evidence)
    if dnf_automatic_conf is NEEDS_ROOT:
        return needs_root("/etc/dnf/automatic.conf is not readable.")
    if isinstance(dnf_automatic_conf, str):
        conf = parse_key_value(dnf_automatic_conf, sep="=")
        problems, evidence = [], []
        if conf.get("apply_updates", "no").lower() in ("yes", "true", "1"):
            evidence.append("dnf-automatic apply_updates = yes")
        else:
            problems.append("dnf-automatic apply_updates is not 'yes'")
        timers = ["dnf-automatic.timer", "dnf-automatic-install.timer"]
        if unit_files is not None:
            if enabled_units(unit_files, timers):
                evidence.append("dnf-automatic timer enabled")
            else:
                problems.append("no dnf-automatic timer is enabled")
        return failed(*problems, *evidence) if problems else passed(*evidence)
    if packages is not None and "dnf" in packages:
        return failed("dnf-automatic is not installed")
    return not_applicable("No apt or dnf configuration found; package manager not supported.")


# --------------------------------------------------------------------------- time sync

TIME_UNITS = [
    "chrony.service",
    "chronyd.service",
    "systemd-timesyncd.service",
    "ntp.service",
    "ntpd.service",
    "ntpsec.service",
]
TIME_PROCS = ["chronyd", "systemd-timesyncd", "ntpd"]


@check(
    id="SYS-02",
    title="Time synchronization is running",
    category="System",
    severity=Severity.MEDIUM,
    cis_area=CIS_TIME,
    remediation="Enable one time daemon: 'systemctl enable --now systemd-timesyncd' or install "
    "chrony. Accurate time is needed for logs, TLS and Kerberos.",
    ansible_tag="timesync",
)
def time_sync(units: Units, processes: set[str] | None) -> Outcome:
    running = active_units(units, TIME_UNITS) or running_processes(processes, TIME_PROCS)
    if running:
        return passed(f"Running: {', '.join(running)}")
    if units is None and processes is None:
        return not_applicable("Cannot see services or processes (offline image).")
    return failed("No chrony, systemd-timesyncd or ntpd is running")


# --------------------------------------------------------------------------- auditd


@check(
    id="LOG-01",
    title="auditd is installed and running",
    category="Logging",
    severity=Severity.MEDIUM,
    cis_area=CIS_AUDIT,
    remediation="Debian/Ubuntu: 'apt install auditd audispd-plugins'. RHEL: 'dnf install audit'. "
    "Then 'systemctl enable --now auditd'.",
    ansible_tag="auditd",
)
def auditd_running(packages: set[str] | None, units: Units, processes: set[str] | None) -> Outcome:
    installed = None if packages is None else bool({"auditd", "audit"} & packages)
    running = active_units(units, ["auditd.service"]) or running_processes(processes, ["auditd"])
    if running:
        return passed("auditd is running")
    if installed is False:
        return failed("auditd package is not installed")
    if units is None and processes is None:
        return not_applicable("Cannot see services or processes (offline image).")
    return failed("auditd is installed but not running" if installed else "auditd is not running")


AUDIT_KEY_PATHS = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers")


@check(
    id="LOG-02",
    title="Audit rules are configured",
    category="Logging",
    severity=Severity.MEDIUM,
    cis_area=CIS_AUDIT,
    remediation="Add watch rules in /etc/audit/rules.d/60-hardening.rules, for example "
    "'-w /etc/passwd -p wa -k identity' and '-w /etc/sudoers -p wa -k scope', then run "
    "'augenrules --load'.",
    ansible_tag="auditd",
)
def audit_rules(audit_rules: dict[str, str] | None) -> Outcome:
    if audit_rules is None:
        return failed("/etc/audit does not exist (auditd not installed)")
    rules = []
    for _path, text in sorted(audit_rules.items()):
        for _, line in iter_data_lines(text):
            if line.startswith(("-w ", "-a ")):
                rules.append(line)
    if not rules:
        return failed(f"No -w or -a rules in {len(audit_rules)} rules file(s)")
    watched = [p for p in AUDIT_KEY_PATHS if any(f"-w {p} " in r + " " or f"path={p}" in r for r in rules)]
    missing = [p for p in AUDIT_KEY_PATHS if p not in watched]
    evidence = [f"{len(rules)} audit rule(s) defined"]
    if missing:
        evidence.append(f"Not watched: {', '.join(missing)}")
    return passed(*evidence)


# --------------------------------------------------------------------------- pwquality

PWQUALITY_MIN_LEN = 14


def pam_uses_pwquality(pam_password: Mapping[str, str]) -> tuple[bool, dict[str, str]]:
    """Return (enabled, module_args) for pam_pwquality in the PAM password stack."""
    for _path, text in sorted(pam_password.items()):
        for _, line in iter_data_lines(text):
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "password" and "pam_pwquality.so" in line:
                args = {}
                for token in parts[3:]:
                    if "=" in token:
                        k, v = token.split("=", 1)
                        args[k.lower()] = v
                return True, args
    return False, {}


@check(
    id="AUTH-01",
    title=f"Password quality policy requires at least {PWQUALITY_MIN_LEN} characters",
    category="Accounts",
    severity=Severity.MEDIUM,
    cis_area=CIS_PAM,
    remediation=f"Install libpam-pwquality (Debian/Ubuntu) and set 'minlen = {PWQUALITY_MIN_LEN}' "
    "in /etc/security/pwquality.conf.d/60-hardening.conf. Make sure pam_pwquality.so is in "
    "the PAM password stack (pam-auth-update on Ubuntu, authselect on RHEL).",
    ansible_tag="pwquality",
)
def password_quality(pwquality: dict[str, str], pam_password: dict[str, str]) -> Outcome:
    merged: dict[str, str] = {}
    for path in sorted(pwquality, key=lambda p: (".conf.d/" in p, p)):
        merged.update(parse_key_value(pwquality[path], sep="="))
    enabled, args = pam_uses_pwquality(pam_password)
    merged.update(args)  # module arguments override the config file
    problems, evidence = [], []
    if enabled:
        evidence.append("pam_pwquality.so is in the PAM password stack")
    else:
        problems.append("pam_pwquality.so is not in the PAM password stack")
    raw = merged.get("minlen")
    try:
        minlen = int(raw) if raw is not None else None
    except ValueError:
        minlen = None
    if minlen is None:
        problems.append("minlen not set (library default is 8)")
    elif minlen < PWQUALITY_MIN_LEN:
        problems.append(f"minlen = {minlen} (expected >= {PWQUALITY_MIN_LEN})")
    else:
        evidence.append(f"minlen = {minlen}")
    return failed(*problems, *evidence) if problems else passed(*evidence)


# --------------------------------------------------------------------------- legacy services


def legacy_service(
    label: str,
    units: Units,
    unit_files: dict[str, str] | None,
    processes: set[str] | None,
    packages: set[str] | None,
    unit_names: list[str],
    proc_names: list[str],
    pkg_names: list[str],
) -> Outcome:
    problems = []
    for u in active_units(units, unit_names):
        problems.append(f"{u} is active")
    for u in enabled_units(unit_files, unit_names):
        if u.endswith(".socket") and f"{u} is active" not in problems:
            problems.append(f"{u} is enabled")
    for p in running_processes(processes, proc_names):
        problems.append(f"process {p} is running")
    if packages is not None:
        for pkg in sorted(set(pkg_names) & packages):
            problems.append(f"package {pkg} is installed")
    if problems:
        return failed(*problems)
    if packages is None and units is None and processes is None:
        return not_applicable("Cannot see packages, services or processes.")
    return passed(f"No {label} package, service or process found")


@check(
    id="SVC-01",
    title="Telnet server is not installed or running",
    category="Services",
    severity=Severity.HIGH,
    cis_area=CIS_SERVICES,
    remediation="Remove it: 'apt purge telnetd inetutils-telnetd' or 'dnf remove telnet-server'. "
    "Use SSH instead; telnet sends passwords in clear text.",
    ansible_tag="services",
)
def telnet_server(
    units: Units, unit_files: dict[str, str] | None, processes: set[str] | None, packages: set[str] | None
) -> Outcome:
    return legacy_service(
        "telnet server",
        units,
        unit_files,
        processes,
        packages,
        ["telnet.socket", "telnetd.service", "inetutils-telnetd.service"],
        ["in.telnetd", "telnetd"],
        ["telnetd", "telnetd-ssl", "inetutils-telnetd", "telnet-server"],
    )


@check(
    id="SVC-02",
    title="rsh/rlogin/rexec servers are not installed or running",
    category="Services",
    severity=Severity.HIGH,
    cis_area=CIS_SERVICES,
    remediation="Remove them: 'apt purge rsh-server rsh-redone-server' or 'dnf remove rsh-server'.",
    ansible_tag="services",
)
def rsh_server(
    units: Units, unit_files: dict[str, str] | None, processes: set[str] | None, packages: set[str] | None
) -> Outcome:
    return legacy_service(
        "rsh server",
        units,
        unit_files,
        processes,
        packages,
        ["rsh.socket", "rlogin.socket", "rexec.socket"],
        ["in.rshd", "in.rlogind", "in.rexecd", "rshd", "rlogind", "rexecd"],
        ["rsh-server", "rsh-redone-server"],
    )


@check(
    id="SVC-03",
    title="FTP server is not installed or running",
    category="Services",
    severity=Severity.MEDIUM,
    cis_area=CIS_SERVICES,
    remediation="Remove vsftpd/proftpd/pure-ftpd unless the host is an FTP server by design. "
    "Prefer SFTP, which comes with OpenSSH.",
    ansible_tag="services",
)
def ftp_server(
    units: Units, unit_files: dict[str, str] | None, processes: set[str] | None, packages: set[str] | None
) -> Outcome:
    return legacy_service(
        "FTP server",
        units,
        unit_files,
        processes,
        packages,
        ["vsftpd.service", "proftpd.service", "pure-ftpd.service"],
        ["vsftpd", "proftpd", "pure-ftpd"],
        ["vsftpd", "proftpd-basic", "proftpd-core", "proftpd", "pure-ftpd"],
    )
