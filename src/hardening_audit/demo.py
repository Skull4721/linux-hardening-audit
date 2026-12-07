"""Builds a sample host filesystem so reviewers can try the tool safely.

``hardening-audit demo --profile weak`` writes a small fake root filesystem to a
temporary directory (etc/, proc/sys/, var/lib/dpkg/status ...) and audits it with
``--root`` semantics. Nothing on the real machine is read or changed. The same
builder is used by the integration tests.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import replace
from pathlib import Path

from .host import FileStat, HostReader
from .models import Report
from .runner import build_report

SHADOW_GID = 42

_SYSCTL_WEAK = {
    "net.ipv4.ip_forward": "1",
    "net.ipv6.conf.all.forwarding": "0",
    "net.ipv4.conf.all.accept_redirects": "1",
    "net.ipv4.conf.default.accept_redirects": "1",
    "net.ipv6.conf.all.accept_redirects": "1",
    "net.ipv6.conf.default.accept_redirects": "1",
    "net.ipv4.conf.all.secure_redirects": "1",
    "net.ipv4.conf.default.secure_redirects": "1",
    "net.ipv4.conf.all.send_redirects": "1",
    "net.ipv4.conf.default.send_redirects": "1",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.default.accept_source_route": "1",
    "net.ipv6.conf.all.accept_source_route": "0",
    "net.ipv6.conf.default.accept_source_route": "0",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.conf.all.rp_filter": "0",
    "net.ipv4.conf.default.rp_filter": "2",
    "kernel.randomize_va_space": "2",
    "fs.suid_dumpable": "2",
}

_SYSCTL_HARDENED = {
    **{k: "0" for k in _SYSCTL_WEAK},
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.conf.default.rp_filter": "1",
    "kernel.randomize_va_space": "2",
}

_PASSWD_BASE = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sshd:x:110:65534::/run/sshd:/usr/sbin/nologin
alice:x:1000:1000:Alice Admin:/home/alice:/bin/bash
deploy:x:1001:1001:Deploy bot:/home/deploy:/bin/bash
"""

_GROUP = """root:x:0:
shadow:x:42:
sudo:x:27:alice
alice:x:1000:
deploy:x:1001:
"""

_DPKG_ENTRY = "Package: {name}\nStatus: install ok installed\nVersion: 1.0\n"


def _dpkg(names: list[str]) -> str:
    return "\n".join(_DPKG_ENTRY.format(name=n) for n in names)


def _profile_files(profile: str) -> dict[str, tuple[str, int]]:
    """Map in-host path -> (content, mode)."""
    weak = profile == "weak"
    hash_ = "$y$j9T$demo$notarealhashnotarealhashnotarealhash"
    files: dict[str, tuple[str, int]] = {
        "/etc/hostname": (f"demo-{profile}\n", 0o644),
        "/etc/os-release": ('PRETTY_NAME="Ubuntu 24.04 LTS (demo)"\nID=ubuntu\n', 0o644),
        "/etc/group": (_GROUP, 0o644),
        "/etc/gshadow": ("root:*::\nshadow:*::\n", 0o640),
        "/etc/login.defs": ("PASS_MAX_DAYS 99999\n", 0o644),
        "/etc/sudoers": ("Defaults env_reset\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", 0o440),
        "/etc/ssh/ssh_host_rsa_key.pub": ("ssh-rsa AAAA demo\n", 0o644),
        "/etc/pam.d/common-password": (
            "password requisite pam_pwquality.so retry=3\n"
            "password [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n",
            0o644,
        ),
        "/proc/1/comm": ("systemd\n", 0o444),
    }
    if weak:
        files |= {
            "/etc/passwd": (
                _PASSWD_BASE + "toor:x:0:0::/root:/bin/bash\nguest::1002:1002::/home/guest:/bin/sh\n",
                0o666,
            ),
            "/etc/shadow": (
                f"root:{hash_}:19700:0:99999:7:::\nalice:{hash_}:19700:0:99999:7:::\n"
                f"deploy:!:19700::::::\nguest::19700:0:99999:7:::\n",
                0o644,
            ),
            "/etc/ssh/sshd_config": (
                "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nX11Forwarding yes\n"
                "Ciphers +aes128-cbc\n\nMatch User deploy\n    PasswordAuthentication yes\n",
                0o644,
            ),
            "/etc/ssh/sshd_config.d/50-cloud-init.conf": ("PasswordAuthentication yes\n", 0o644),
            "/etc/ssh/ssh_host_ed25519_key": ("demo private key\n", 0o644),
            "/etc/sudoers.d/90-deploy": ("deploy ALL=(ALL) NOPASSWD: ALL\n", 0o440),
            "/etc/default/useradd": ("SHELL=/bin/sh\n", 0o644),
            "/etc/cron.d/backup": ("0 2 * * * root /usr/local/bin/backup.sh\n", 0o666),
            "/usr/local/bin/backup.sh": ("#!/bin/sh\n", 0o777),
            "/etc/ufw/ufw.conf": ("ENABLED=no\nLOGLEVEL=low\n", 0o644),
            "/etc/apt/apt.conf.d/20auto-upgrades": (
                'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "0";\n',
                0o644,
            ),
            "/etc/security/pwquality.conf": ("# minlen = 8\n", 0o644),
            "/etc/security/limits.conf": ("#*               soft    core            0\n", 0o644),
            "/var/lib/dpkg/status": (
                _dpkg(["openssh-server", "vsftpd", "telnetd", "libpam-pwquality"]),
                0o644,
            ),
            "/proc/310/comm": ("vsftpd\n", 0o444),
            "/proc/311/comm": ("sshd\n", 0o444),
        }
        sysctl = _SYSCTL_WEAK
    else:
        files |= {
            "/etc/passwd": (_PASSWD_BASE, 0o644),
            "/etc/shadow": (
                f"root:!:19700:0:99999:7:::\nalice:{hash_}:19700:0:365:7:30::\ndeploy:!:19700::::::\n",
                0o640,
            ),
            "/etc/ssh/sshd_config": (
                "Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\n",
                0o600,
            ),
            "/etc/ssh/sshd_config.d/00-hardening.conf": (
                "PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\n"
                "MaxAuthTries 4\nX11Forwarding no\n",
                0o600,
            ),
            "/etc/ssh/ssh_host_ed25519_key": ("demo private key\n", 0o600),
            "/etc/default/useradd": ("SHELL=/bin/bash\nINACTIVE=30\n", 0o644),
            "/etc/ufw/ufw.conf": ("ENABLED=yes\nLOGLEVEL=low\n", 0o644),
            "/etc/apt/apt.conf.d/20auto-upgrades": (
                'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n',
                0o644,
            ),
            "/etc/security/pwquality.conf.d/60-hardening.conf": ("minlen = 14\n", 0o644),
            "/etc/security/limits.d/60-hardening.conf": ("* hard core 0\n", 0o644),
            "/etc/audit/rules.d/60-hardening.rules": (
                "-w /etc/passwd -p wa -k identity\n-w /etc/shadow -p wa -k identity\n"
                "-w /etc/group -p wa -k identity\n-w /etc/sudoers -p wa -k scope\n",
                0o640,
            ),
            "/var/lib/dpkg/status": (
                _dpkg(
                    ["openssh-server", "unattended-upgrades", "auditd", "chrony", "libpam-pwquality", "ufw"]
                ),
                0o644,
            ),
            "/proc/220/comm": ("chronyd\n", 0o444),
            "/proc/230/comm": ("auditd\n", 0o444),
        }
        sysctl = _SYSCTL_HARDENED
    for key, value in sysctl.items():
        files["/proc/sys/" + key.replace(".", "/")] = (value + "\n", 0o644)
    return files


def build_host(root: Path, profile: str = "weak") -> Path:
    """Write the sample host tree under ``root``. Returns ``root``."""
    if profile not in ("weak", "hardened"):
        raise ValueError(f"unknown profile {profile!r}")
    for path, (content, mode) in _profile_files(profile).items():
        target = root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        os.chmod(target, mode)
    for d in ("etc", "usr/local/bin", "etc/cron.d"):
        (root / d).mkdir(parents=True, exist_ok=True)
    return root


class DemoReader(HostReader):
    """HostReader for a demo tree: reports files as owned by root (like a real host).

    The tree is written by an unprivileged user, so real ownership would be that
    user. Mapping it to root (and /etc/shadow, /etc/gshadow to group shadow) lets
    the permission checks evaluate the mode bits the profile intends.
    """

    def _to_filestat(self, path: str, st: os.stat_result) -> FileStat:
        base = super()._to_filestat(path, st)
        gid = SHADOW_GID if path in ("/etc/shadow", "/etc/gshadow") else 0
        return replace(base, uid=0, gid=gid, owner="root", group=self.group_name(gid))


def run_demo(profile: str = "weak") -> Report:
    with tempfile.TemporaryDirectory(prefix=f"hardening-demo-{profile}-") as tmp:
        root = build_host(Path(tmp), profile)
        report = build_report(DemoReader(root=str(root), is_root=True))
    report.host.audit_root = f"(generated demo host: {profile})"
    return report
