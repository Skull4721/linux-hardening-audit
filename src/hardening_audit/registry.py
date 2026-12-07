"""Check registry and the ``@check`` decorator."""

from __future__ import annotations

import inspect
from collections.abc import Callable

from .models import Check, Outcome, Severity

REGISTRY: dict[str, Check] = {}


def check(
    *,
    id: str,  # noqa: A002 - mirrors the report field name
    title: str,
    category: str,
    severity: Severity,
    cis_area: str,
    remediation: str,
    partial_ok: bool = False,
    ansible_tag: str | None = None,
) -> Callable[[Callable[..., Outcome]], Callable[..., Outcome]]:
    """Register a pure check function. Its parameter names are the sources it needs."""

    def deco(func: Callable[..., Outcome]) -> Callable[..., Outcome]:
        if id in REGISTRY:
            raise ValueError(f"duplicate check id {id}")
        sources = tuple(inspect.signature(func).parameters)
        REGISTRY[id] = Check(
            id=id,
            title=title,
            category=category,
            severity=severity,
            cis_area=cis_area,
            remediation=remediation,
            sources=sources,
            func=func,
            partial_ok=partial_ok,
            ansible_tag=ansible_tag,
        )
        return func

    return deco


def all_checks() -> list[Check]:
    # Importing the package registers every check module exactly once.
    from . import checks  # noqa: F401

    return list(REGISTRY.values())
