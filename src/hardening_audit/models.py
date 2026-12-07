"""Core data types shared by checks, the runner and the reporters."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Status(StrEnum):
    PASS = "pass"  # noqa: S105 - not a password
    FAIL = "fail"
    NOT_APPLICABLE = "not_applicable"
    NEEDS_ROOT = "needs_root"
    ERROR = "error"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHTS[self]

    @property
    def rank(self) -> int:
        """Sort key: critical first."""
        return list(Severity).index(self)


SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 5,
    Severity.MEDIUM: 3,
    Severity.LOW: 1,
}


class _Sentinel:
    """Marker values that a source can return instead of data."""

    def __init__(self, name: str) -> None:
        self._name = name

    def __repr__(self) -> str:
        return self._name

    def __bool__(self) -> bool:
        return False


#: A source could not be read because it requires root (EACCES/EPERM).
NEEDS_ROOT: Any = _Sentinel("NEEDS_ROOT")


@dataclass(frozen=True)
class Outcome:
    """What a check function returns: a status plus human-readable evidence."""

    status: Status
    evidence: tuple[str, ...] = ()


def passed(*evidence: str) -> Outcome:
    return Outcome(Status.PASS, tuple(evidence))


def failed(*evidence: str) -> Outcome:
    return Outcome(Status.FAIL, tuple(evidence))


def not_applicable(*evidence: str) -> Outcome:
    return Outcome(Status.NOT_APPLICABLE, tuple(evidence))


def needs_root(*evidence: str) -> Outcome:
    return Outcome(Status.NEEDS_ROOT, tuple(evidence) or ("Reading this data requires root.",))


@dataclass(frozen=True)
class Check:
    """Static metadata for one control plus the pure function that evaluates it.

    ``sources`` names the host data the function needs. The runner gathers each
    source once and passes it to ``func`` as a keyword argument of the same name.
    If any source comes back as ``NEEDS_ROOT`` the runner reports ``needs_root``
    without calling ``func`` unless ``partial_ok`` is set, in which case the
    function decides (for example, a firewall check can pass on ufw evidence
    even when the nftables ruleset is unreadable).
    """

    id: str
    title: str
    category: str
    severity: Severity
    cis_area: str
    remediation: str
    sources: tuple[str, ...]
    func: Callable[..., Outcome]
    partial_ok: bool = False
    ansible_tag: str | None = None


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    title: str
    category: str
    severity: Severity
    cis_area: str
    status: Status
    evidence: tuple[str, ...]
    remediation: str
    ansible_tag: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.check_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity.value,
            "cis_area": self.cis_area,
            "status": self.status.value,
            "evidence": list(self.evidence),
            "remediation": self.remediation,
            "ansible_tag": self.ansible_tag,
        }


@dataclass
class HostInfo:
    hostname: str = "unknown"
    os_name: str = "unknown"
    kernel: str = "unknown"
    running_as_root: bool = False
    container: str | None = None
    audit_root: str = "/"

    def to_dict(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "os_name": self.os_name,
            "kernel": self.kernel,
            "running_as_root": self.running_as_root,
            "container": self.container,
            "audit_root": self.audit_root,
        }


@dataclass
class Report:
    host: HostInfo
    results: list[CheckResult]
    generated_at: str
    tool_version: str
    score: float | None = None
    grade: str = "N/A"
    counts: dict[str, int] = field(default_factory=dict)
