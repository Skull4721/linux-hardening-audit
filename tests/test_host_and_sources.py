import os
from pathlib import Path

import pytest

from hardening_audit import sources
from hardening_audit.host import CommandResult, HostReader, subprocess_runner
from hardening_audit.models import NEEDS_ROOT


def write(root: Path, path: str, text: str, mode: int = 0o644) -> None:
    target = root / path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    os.chmod(target, mode)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    write(tmp_path, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n")
    write(tmp_path, "/etc/group", "root:x:0:\nshadow:x:42:\n")
    write(tmp_path, "/etc/ssh/sshd_config", "Include sshd_config.d/*.conf\nX11Forwarding yes\n")
    write(tmp_path, "/etc/ssh/sshd_config.d/a.conf", "X11Forwarding no\n")
    write(tmp_path, "/etc/ssh/ssh_host_rsa_key", "k", 0o600)
    write(tmp_path, "/etc/ssh/ssh_host_rsa_key.pub", "k", 0o644)
    write(tmp_path, "/etc/cron.d/job", "x", 0o666)
    os.symlink("/etc/passwd", tmp_path / "etc" / "link")
    write(tmp_path, "/proc/sys/net/ipv4/ip_forward", "0\n")
    write(tmp_path, "/proc/7/comm", "chronyd\n")
    (tmp_path / "proc" / "self").mkdir()
    return tmp_path


def test_offline_reader_basics(tree: Path):
    r = HostReader(root=str(tree), is_root=False)
    assert not r.live
    assert r.read_text("/etc/passwd").startswith("root")
    assert r.read_text("/etc/missing") is None
    assert r.glob("/etc/ssh/*.conf") == []
    assert r.glob("/etc/ssh/sshd_config.d/*.conf") == ["/etc/ssh/sshd_config.d/a.conf"]
    assert r.run(["true"]) is None  # never run commands against an offline root
    st = r.stat("/etc/ssh/ssh_host_rsa_key")
    assert st.octal == "0600" and st.path == "/etc/ssh/ssh_host_rsa_key"
    assert r.stat("/nope") is None
    assert r.user_name(123456) == "123456"
    assert r.display_path(str(tree)) == "/"


def test_sources_against_tree(tree: Path):
    r = HostReader(root=str(tree), is_root=False)
    cfg = sources.sshd_source(r)
    assert cfg.value("X11Forwarding") == "no"
    keys = sources.ssh_host_keys_source(r)
    assert [k.path for k in keys] == ["/etc/ssh/ssh_host_rsa_key"]
    scan = sources.world_writable_source(r)
    assert [e.path for e in scan.entries] == ["/etc/cron.d/job"]  # symlink skipped
    sysctl = sources.sysctl_source(r)
    assert sysctl["net.ipv4.ip_forward"] == "0" and sysctl["kernel.randomize_va_space"] is None
    assert sources.processes_source(r) == {"chronyd"}
    assert sources.units_source(r) is None
    assert sources.nft_ruleset_source(r) is None
    assert sources.packages_source(r) is None
    assert sources.sudoers_source(r) is None
    assert sources.apt_config_source(r) is None
    assert sources.audit_rules_source(r) is None
    assert sources.os_release_source(r) == {}
    assert sources.file_stats_source(r)["/etc/shadow"] is None


def test_permission_errors_become_needs_root(tree: Path, monkeypatch):
    r = HostReader(root=str(tree), is_root=False)
    write(tree, "/etc/sudoers", "root ALL=(ALL) ALL\n", 0o440)

    def deny(self, path):
        raise PermissionError(path)

    monkeypatch.setattr(HostReader, "read_text", deny)
    assert sources.shadow_source(r) is NEEDS_ROOT
    assert sources.sshd_source(r) is NEEDS_ROOT
    assert sources.sudoers_source(r) is NEEDS_ROOT
    assert sources.pwquality_source(r) is NEEDS_ROOT


def test_unreadable_dirs_need_root(tree: Path, monkeypatch):
    write(tree, "/etc/sudoers", "x")
    (tree / "etc/sudoers.d").mkdir()
    (tree / "etc/audit/rules.d").mkdir(parents=True)
    r = HostReader(root=str(tree), is_root=False)
    monkeypatch.setattr(HostReader, "dir_readable", lambda self, p: False)
    assert sources.sudoers_source(r) is NEEDS_ROOT
    assert sources.audit_rules_source(r) is NEEDS_ROOT


def test_live_command_sources_with_fake_runner():
    calls = []

    def runner(argv):
        calls.append(list(argv))
        if argv[0] == "systemctl" and argv[1] == "list-units":
            return CommandResult(0, "chrony.service loaded active running chrony\n", "")
        if argv[0] == "systemctl":
            return CommandResult(1, "", "System has not been booted with systemd")
        if argv[0] == "nft":
            return CommandResult(1, "", "Operation not permitted")
        return None

    r = HostReader(root="/", runner=runner, is_root=True)
    assert "chrony.service" in sources.units_source(r)
    assert sources.unit_files_source(r) is None
    assert sources.nft_ruleset_source(r) is NEEDS_ROOT
    assert HostReader(root="/", runner=runner, is_root=False).run(["nft"]) is not None
    assert sources.nft_ruleset_source(HostReader(root="/", runner=runner, is_root=False)) is NEEDS_ROOT


def test_subprocess_runner():
    assert subprocess_runner(["definitely-not-a-real-binary-xyz"]) is None
    res = subprocess_runner(["python3", "-c", "print('hi')"])
    assert res.returncode == 0 and res.stdout.strip() == "hi"
