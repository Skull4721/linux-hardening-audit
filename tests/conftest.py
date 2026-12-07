from __future__ import annotations

import glob
import os
from pathlib import Path

import pytest

from hardening_audit.host import FileStat
from hardening_audit.parsers.sshd import SshdConfig, parse_sshd_config

FIXTURES = Path(__file__).parent / "fixtures"


def fixture_text(rel: str) -> str:
    return (FIXTURES / rel).read_text(encoding="utf-8")


def load_sshd_fixture(name: str) -> SshdConfig:
    """Parse tests/fixtures/sshd/<name>/sshd_config as if it lived in /etc/ssh."""
    base = FIXTURES / "sshd" / name

    def to_real(path: str) -> str:
        return str(base / os.path.relpath(path, "/etc/ssh"))

    def loader(path: str) -> str | None:
        real = to_real(path)
        return Path(real).read_text(encoding="utf-8") if os.path.isfile(real) else None

    def globber(pattern: str) -> list[str]:
        return ["/etc/ssh/" + os.path.relpath(p, base) for p in glob.glob(to_real(pattern))]

    cfg = parse_sshd_config("/etc/ssh/sshd_config", loader, globber)
    assert cfg is not None
    return cfg


def sshd_from_text(text: str, extra: dict[str, str] | None = None) -> SshdConfig:
    files = {"/etc/ssh/sshd_config": text, **(extra or {})}

    def globber(pattern: str) -> list[str]:
        import fnmatch

        return [p for p in files if fnmatch.fnmatch(p, pattern)]

    cfg = parse_sshd_config("/etc/ssh/sshd_config", files.get, globber)
    assert cfg is not None
    return cfg


def fstat(
    path: str,
    mode: int,
    uid: int = 0,
    gid: int = 0,
    owner: str = "root",
    group: str = "root",
    is_dir: bool = False,
) -> FileStat:
    return FileStat(path=path, mode=mode, uid=uid, gid=gid, owner=owner, group=group, is_dir=is_dir)


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES
