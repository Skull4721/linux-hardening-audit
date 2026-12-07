"""Gathers sources, runs checks, and computes the score."""

from __future__ import annotations

import os
import platform
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from . import __version__
from .host import HostReader
from .models import (
    NEEDS_ROOT,
    Check,
    CheckResult,
    HostInfo,
    Outcome,
    Report,
    Severity,
    Status,
)
from .registry import all_checks
from .sources import SOURCES


class SourceCache:
    """Gathers each source at most once per run."""

    def __init__(self, reader: HostReader) -> None:
        self.reader = reader
        self._values: dict[str, Any] = {}
        self._errors: dict[str, str] = {}

    def get(self, name: str) -> Any:
        if name in self._errors:
            raise RuntimeError(self._errors[name])
        if name not in self._values:
            try:
                self._values[name] = SOURCES[name](self.reader)
            except PermissionError:
                self._values[name] = NEEDS_ROOT
            except Exception as exc:
                self._errors[name] = f"source '{name}' failed: {exc.__class__.__name__}: {exc}"
                raise RuntimeError(self._errors[name]) from exc
        return self._values[name]


def evaluate(check: Check, values: dict[str, Any]) -> Outcome:
    """Run one check against already-gathered values, applying the needs-root rule."""
    if not check.partial_ok:
        locked = [name for name, value in values.items() if value is NEEDS_ROOT]
        if locked:
            return Outcome(
                Status.NEEDS_ROOT,
                (f"Needs root to read: {', '.join(locked)}. Re-run with sudo.",),
            )
    return check.func(**values)


def run_checks(
    reader: HostReader,
    checks: Iterable[Check] | None = None,
) -> list[CheckResult]:
    cache = SourceCache(reader)
    results: list[CheckResult] = []
    for chk in checks if checks is not None else all_checks():
        try:
            values = {name: cache.get(name) for name in chk.sources}
            outcome = evaluate(chk, values)
        except Exception as exc:  # noqa: BLE001 - report and continue
            outcome = Outcome(Status.ERROR, (str(exc),))
        results.append(
            CheckResult(
                check_id=chk.id,
                title=chk.title,
                category=chk.category,
                severity=chk.severity,
                cis_area=chk.cis_area,
                status=outcome.status,
                evidence=outcome.evidence,
                remediation=chk.remediation,
                ansible_tag=chk.ansible_tag,
            )
        )
    return results


def select_checks(checks: list[Check], only: Iterable[str] = (), skip: Iterable[str] = ()) -> list[Check]:
    """Filter by check id or category (case-insensitive prefixes like 'SSH' or 'KRN-0')."""
    only_l = [o.lower() for o in only]
    skip_l = [s.lower() for s in skip]

    def matches(chk: Check, needles: list[str]) -> bool:
        return any(chk.id.lower().startswith(n) or chk.category.lower() == n for n in needles)

    out = [c for c in checks if not only_l or matches(c, only_l)]
    return [c for c in out if not matches(c, skip_l)]


def compute_score(results: Iterable[CheckResult]) -> tuple[float | None, str, dict[str, int]]:
    """Severity-weighted pass rate over the checks that could be assessed.

    Not-applicable, needs-root and error results are left out of the score and
    reported separately, so a non-root run is not punished for what it cannot see.
    """
    counts = {s.value: 0 for s in Status}
    earned = possible = 0
    for r in results:
        counts[r.status.value] += 1
        if r.status in (Status.PASS, Status.FAIL):
            possible += r.severity.weight
            if r.status is Status.PASS:
                earned += r.severity.weight
    if possible == 0:
        return None, "N/A", counts
    score = round(100 * earned / possible, 1)
    return score, grade_for(score), counts


def grade_for(score: float) -> str:
    for threshold, grade in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= threshold:
            return grade
    return "F"


def detect_container(reader: HostReader) -> str | None:
    """Best-effort container detection. Returns a short reason or None."""
    if not reader.live:
        return None
    if reader.exists("/.dockerenv"):
        return "docker (/.dockerenv present)"
    if reader.exists("/run/.containerenv"):
        return "podman (/run/.containerenv present)"
    try:
        cgroup = reader.read_text("/proc/1/cgroup") or ""
    except PermissionError:
        cgroup = ""
    for marker in ("docker", "kubepods", "containerd", "lxc", "libpod"):
        if marker in cgroup:
            return f"{marker} (from /proc/1/cgroup)"
    try:
        init = (reader.read_text("/proc/1/comm") or "").strip()
    except PermissionError:
        init = ""
    if init and init not in ("systemd", "init", "upstart", "runit", "openrc-init", "s6-svscan"):
        return f"likely container (PID 1 is '{init}', not an init system)"
    return None


def host_info(reader: HostReader) -> HostInfo:
    from .sources import os_release_source

    osr = os_release_source(reader)
    try:
        hostname = (reader.read_text("/etc/hostname") or "").strip()
    except PermissionError:
        hostname = ""
    if reader.live:
        hostname = hostname or platform.node()
    return HostInfo(
        hostname=hostname or "unknown",
        os_name=osr.get("PRETTY_NAME", "unknown"),
        kernel=platform.release() if reader.live else "n/a (offline image)",
        running_as_root=reader.is_root,
        container=detect_container(reader),
        audit_root=reader.root,
    )


def build_report(reader: HostReader, checks: list[Check] | None = None) -> Report:
    results = run_checks(reader, checks)
    score, grade, counts = compute_score(results)
    return Report(
        host=host_info(reader),
        results=results,
        generated_at=datetime.now(UTC).replace(microsecond=0).isoformat(),
        tool_version=__version__,
        score=score,
        grade=grade,
        counts=counts,
    )


def sort_results(results: Iterable[CheckResult]) -> list[CheckResult]:
    order = {Status.FAIL: 0, Status.ERROR: 1, Status.NEEDS_ROOT: 2, Status.PASS: 3, Status.NOT_APPLICABLE: 4}
    return sorted(results, key=lambda r: (order[r.status], r.severity.rank, r.check_id))


def failed_by_severity(results: Iterable[CheckResult]) -> dict[Severity, list[CheckResult]]:
    out: dict[Severity, list[CheckResult]] = {s: [] for s in Severity}
    for r in results:
        if r.status is Status.FAIL:
            out[r.severity].append(r)
    return out


def default_reader(root: str = "/") -> HostReader:
    return HostReader(root=root, is_root=(os.geteuid() == 0))
