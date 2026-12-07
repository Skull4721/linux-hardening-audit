"""Kernel parameter (sysctl) and core dump checks. Inputs are runtime values."""

from __future__ import annotations

from typing import Any

from ..models import NEEDS_ROOT, Outcome, Severity, failed, needs_root, not_applicable, passed
from ..parsers.common import iter_data_lines
from ..registry import check
from ._util import CIS_NETWORK, CIS_PROCESS

NO_SYSCTL = "Runtime kernel parameters are not available (offline image or no /proc)."


def evaluate_sysctl(sysctl: dict[str, str | None] | None, expected: dict[str, set[str]]) -> Outcome:
    """Compare runtime sysctl values with the allowed set for each key.

    Keys the kernel does not expose (for example IPv6 keys with IPv6 disabled)
    are reported but do not fail the check.
    """
    if sysctl is None:
        return not_applicable(NO_SYSCTL)
    good, bad, missing = [], [], []
    for key, allowed in expected.items():
        value = sysctl.get(key)
        if value is None:
            missing.append(f"{key} not present on this kernel")
        elif value in allowed:
            good.append(f"{key} = {value}")
        else:
            bad.append(f"{key} = {value} (expected {' or '.join(sorted(allowed))})")
    if bad:
        return failed(*bad, *good, *missing)
    if not good:
        return not_applicable(*missing)
    return passed(*good, *missing)


def _sysctl_remediation(settings: dict[str, str]) -> str:
    lines = "; ".join(f"{k} = {v}" for k, v in settings.items())
    return (
        f"Add to /etc/sysctl.d/60-hardening.conf: {lines}. Apply with 'sysctl --system'. "
        "Hosts that route traffic (Docker, Kubernetes, VPN gateways) need forwarding on: "
        "document that as an exception."
    )


FORWARDING = {"net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "0"}
REDIRECTS = {
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv6.conf.all.accept_redirects": "0",
    "net.ipv6.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.secure_redirects": "0",
    "net.ipv4.conf.default.secure_redirects": "0",
}
SEND_REDIRECTS = {
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.default.send_redirects": "0",
}
SOURCE_ROUTE = {
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.default.accept_source_route": "0",
    "net.ipv6.conf.all.accept_source_route": "0",
    "net.ipv6.conf.default.accept_source_route": "0",
}
SYNCOOKIES = {"net.ipv4.tcp_syncookies": "1"}
RP_FILTER = {"net.ipv4.conf.all.rp_filter": "1", "net.ipv4.conf.default.rp_filter": "1"}
ASLR = {"kernel.randomize_va_space": "2"}


def _exact(settings: dict[str, str]) -> dict[str, set[str]]:
    return {k: {v} for k, v in settings.items()}


@check(
    id="KRN-01",
    title="IP forwarding is disabled",
    category="Kernel / network",
    severity=Severity.MEDIUM,
    cis_area=CIS_NETWORK,
    remediation=_sysctl_remediation(FORWARDING),
    ansible_tag="sysctl",
)
def ip_forwarding(sysctl: dict[str, str | None] | None) -> Outcome:
    return evaluate_sysctl(sysctl, _exact(FORWARDING))


@check(
    id="KRN-02",
    title="ICMP redirects are not accepted",
    category="Kernel / network",
    severity=Severity.MEDIUM,
    cis_area=CIS_NETWORK,
    remediation=_sysctl_remediation(REDIRECTS),
    ansible_tag="sysctl",
)
def accept_redirects(sysctl: dict[str, str | None] | None) -> Outcome:
    return evaluate_sysctl(sysctl, _exact(REDIRECTS))


@check(
    id="KRN-03",
    title="ICMP redirects are not sent",
    category="Kernel / network",
    severity=Severity.LOW,
    cis_area=CIS_NETWORK,
    remediation=_sysctl_remediation(SEND_REDIRECTS),
    ansible_tag="sysctl",
)
def send_redirects(sysctl: dict[str, str | None] | None) -> Outcome:
    return evaluate_sysctl(sysctl, _exact(SEND_REDIRECTS))


@check(
    id="KRN-04",
    title="Source-routed packets are not accepted",
    category="Kernel / network",
    severity=Severity.MEDIUM,
    cis_area=CIS_NETWORK,
    remediation=_sysctl_remediation(SOURCE_ROUTE),
    ansible_tag="sysctl",
)
def source_route(sysctl: dict[str, str | None] | None) -> Outcome:
    return evaluate_sysctl(sysctl, _exact(SOURCE_ROUTE))


@check(
    id="KRN-05",
    title="TCP SYN cookies are enabled",
    category="Kernel / network",
    severity=Severity.MEDIUM,
    cis_area=CIS_NETWORK,
    remediation=_sysctl_remediation(SYNCOOKIES),
    ansible_tag="sysctl",
)
def syncookies(sysctl: dict[str, str | None] | None) -> Outcome:
    return evaluate_sysctl(sysctl, _exact(SYNCOOKIES))


@check(
    id="KRN-06",
    title="Reverse path filtering is enabled",
    category="Kernel / network",
    severity=Severity.MEDIUM,
    cis_area=CIS_NETWORK,
    remediation=_sysctl_remediation(RP_FILTER),
    ansible_tag="sysctl",
)
def rp_filter(sysctl: dict[str, str | None] | None) -> Outcome:
    return evaluate_sysctl(sysctl, _exact(RP_FILTER))


@check(
    id="KRN-07",
    title="Address space layout randomization (ASLR) is fully enabled",
    category="Kernel / network",
    severity=Severity.MEDIUM,
    cis_area=CIS_PROCESS,
    remediation=_sysctl_remediation(ASLR),
    ansible_tag="sysctl",
)
def aslr(sysctl: dict[str, str | None] | None) -> Outcome:
    return evaluate_sysctl(sysctl, _exact(ASLR))


def hard_core_limit_zero(limits: dict[str, str]) -> tuple[bool, str]:
    """True if some file sets '* hard core 0'. Later files override earlier ones."""
    found: tuple[bool, str] = (False, "no '* hard core 0' entry in limits.conf or limits.d")
    for path, text in sorted(limits.items(), key=lambda kv: (kv[0] != "/etc/security/limits.conf", kv[0])):
        for lineno, line in iter_data_lines(text):
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "*" and parts[1] in ("hard", "-") and parts[2] == "core":
                found = (parts[3] == "0", f"{path}:{lineno}: {line}")
    return found


@check(
    id="KRN-08",
    title="Core dumps are restricted",
    category="Kernel / network",
    severity=Severity.MEDIUM,
    cis_area=CIS_PROCESS,
    remediation="Add '* hard core 0' to /etc/security/limits.d/60-hardening.conf and set "
    "'fs.suid_dumpable = 0' in /etc/sysctl.d/60-hardening.conf.",
    partial_ok=True,
    ansible_tag="coredumps",
)
def core_dumps(limits: Any, sysctl: dict[str, str | None] | None) -> Outcome:
    if limits is NEEDS_ROOT:
        return needs_root("/etc/security/limits.d is not readable.")
    ok_limits, limit_evidence = hard_core_limit_zero(limits or {})
    problems, evidence = [], []
    (evidence if ok_limits else problems).append(limit_evidence)
    if sysctl is None:
        evidence.append("fs.suid_dumpable: runtime value not available")
    else:
        value = sysctl.get("fs.suid_dumpable")
        if value == "0":
            evidence.append("fs.suid_dumpable = 0")
        else:
            problems.append(f"fs.suid_dumpable = {value} (expected 0)")
    if problems:
        return failed(*problems, *evidence)
    return passed(*evidence)
