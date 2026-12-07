import pytest

from hardening_audit.checks import kernel, system
from hardening_audit.models import NEEDS_ROOT, Status
from hardening_audit.parsers.common import parse_systemctl_unit_files, parse_systemctl_units

from conftest import fixture_text

UNITS = parse_systemctl_units(fixture_text("system/systemctl-list-units.txt"))
UNIT_FILES = parse_systemctl_unit_files(fixture_text("system/systemctl-list-unit-files.txt"))


def good_sysctl():
    vals = {
        k: "0" for k in kernel.FORWARDING | kernel.REDIRECTS | kernel.SEND_REDIRECTS | kernel.SOURCE_ROUTE
    }
    vals |= kernel.SYNCOOKIES | kernel.RP_FILTER | kernel.ASLR | {"fs.suid_dumpable": "0"}
    return vals


SYSCTL_CHECKS = [
    kernel.ip_forwarding,
    kernel.accept_redirects,
    kernel.send_redirects,
    kernel.source_route,
    kernel.syncookies,
    kernel.rp_filter,
    kernel.aslr,
]


@pytest.mark.parametrize("func", SYSCTL_CHECKS)
def test_sysctl_checks_pass_on_hardened_values(func):
    assert func(good_sysctl()).status is Status.PASS


@pytest.mark.parametrize("func", SYSCTL_CHECKS)
def test_sysctl_checks_not_applicable_offline(func):
    assert func(None).status is Status.NOT_APPLICABLE


@pytest.mark.parametrize(
    ("func", "key", "value"),
    [
        (kernel.ip_forwarding, "net.ipv4.ip_forward", "1"),
        (kernel.accept_redirects, "net.ipv6.conf.default.accept_redirects", "1"),
        (kernel.send_redirects, "net.ipv4.conf.all.send_redirects", "1"),
        (kernel.source_route, "net.ipv4.conf.default.accept_source_route", "1"),
        (kernel.syncookies, "net.ipv4.tcp_syncookies", "0"),
        (kernel.rp_filter, "net.ipv4.conf.all.rp_filter", "2"),
        (kernel.aslr, "kernel.randomize_va_space", "1"),
    ],
)
def test_sysctl_checks_fail_on_bad_value(func, key, value):
    vals = good_sysctl() | {key: value}
    res = func(vals)
    assert res.status is Status.FAIL
    assert res.evidence[0].startswith(f"{key} = {value}")


def test_missing_ipv6_keys_do_not_fail():
    vals = good_sysctl() | {"net.ipv6.conf.all.forwarding": None}
    res = kernel.ip_forwarding(vals)
    assert res.status is Status.PASS
    assert "not present" in res.evidence[-1]
    assert kernel.evaluate_sysctl({}, {"a.b": {"0"}}).status is Status.NOT_APPLICABLE


def test_core_dumps():
    ok_limits = {"/etc/security/limits.d/60-hardening.conf": "*  hard  core  0\n"}
    assert kernel.core_dumps(ok_limits, good_sysctl()).status is Status.PASS
    res = kernel.core_dumps({}, good_sysctl() | {"fs.suid_dumpable": "2"})
    assert res.status is Status.FAIL and len(res.evidence) == 3 - 1
    # limits.d overrides limits.conf
    override = {
        "/etc/security/limits.conf": "* hard core 0\n",
        "/etc/security/limits.d/99-dev.conf": "* hard core unlimited\n",
    }
    assert kernel.core_dumps(override, good_sysctl()).status is Status.FAIL
    offline = kernel.core_dumps(ok_limits, None)
    assert offline.status is Status.PASS and "not available" in offline.evidence[-1]
    assert kernel.core_dumps(NEEDS_ROOT, None).status is Status.NEEDS_ROOT


# ----------------------------------------------------------------------- firewall


def test_firewall_ufw():
    assert system.firewall_active("ENABLED=yes\n", UNITS, None, None).status is Status.PASS
    assert system.firewall_active("ENABLED=yes\n", None, None, None).status is Status.PASS
    inactive = system.firewall_active("ENABLED=yes\n", {}, None, None)
    assert inactive.status is Status.FAIL and "not active" in inactive.evidence[0]
    assert system.firewall_active("ENABLED=no\n", None, None, None).status is Status.FAIL


def test_firewall_firewalld_and_nft():
    assert system.firewall_active(None, None, {"firewalld"}, None).status is Status.PASS
    drop = fixture_text("system/nft-input-drop.txt")
    reject = fixture_text("system/nft-input-reject-rule.txt")
    docker = fixture_text("system/nft-docker-only.txt")
    assert system.firewall_active(None, None, None, drop).status is Status.PASS
    assert system.firewall_active(None, None, None, reject).status is Status.PASS
    res = system.firewall_active(None, None, None, docker)
    assert res.status is Status.FAIL and "no filtering input chain" in res.evidence[0]
    assert system.firewall_active(None, None, None, None).status is Status.FAIL
    assert system.firewall_active(None, None, None, NEEDS_ROOT).status is Status.NEEDS_ROOT


# ----------------------------------------------------------------------- updates


def test_apt_unattended_upgrades():
    cfg = {"/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "1";\n'}
    assert system.automatic_updates(cfg, {"unattended-upgrades"}, None, None).status is Status.PASS
    res = system.automatic_updates(cfg, set(), None, None)
    assert res.status is Status.FAIL and "not installed" in res.evidence[0]
    # A later file turns it off again
    cfg2 = cfg | {"/etc/apt/apt.conf.d/99-off": 'APT::Periodic::Unattended-Upgrade "0";\n'}
    res = system.automatic_updates(cfg2, {"unattended-upgrades"}, None, None)
    assert res.status is Status.FAIL and "99-off" in res.evidence[0]
    assert system.automatic_updates({}, None, None, None).status is Status.FAIL
    assert system.automatic_updates(NEEDS_ROOT, None, None, None).status is Status.NEEDS_ROOT


def test_dnf_automatic():
    conf = "[commands]\napply_updates = yes\n"
    assert system.automatic_updates(None, {"dnf"}, conf, UNIT_FILES).status is Status.PASS
    assert system.automatic_updates(None, {"dnf"}, conf, {}).status is Status.FAIL
    assert system.automatic_updates(None, {"dnf"}, "apply_updates = no", None).status is Status.FAIL
    assert system.automatic_updates(None, {"dnf"}, None, None).status is Status.FAIL
    assert system.automatic_updates(None, {"dnf"}, NEEDS_ROOT, None).status is Status.NEEDS_ROOT
    assert system.automatic_updates(None, None, None, None).status is Status.NOT_APPLICABLE


# ----------------------------------------------------------------------- time / audit


def test_time_sync():
    assert system.time_sync(UNITS, None).status is Status.PASS
    assert system.time_sync(None, {"systemd-timesyn"}).status is Status.PASS  # comm is truncated
    assert system.time_sync({}, {"bash"}).status is Status.FAIL
    assert system.time_sync(None, None).status is Status.NOT_APPLICABLE


def test_auditd_running():
    assert system.auditd_running({"auditd"}, UNITS, None).status is Status.PASS
    assert system.auditd_running(set(), {}, set()).status is Status.FAIL
    res = system.auditd_running({"audit"}, {}, {"bash"})
    assert res.evidence == ("auditd is installed but not running",)
    assert system.auditd_running(None, None, None).status is Status.NOT_APPLICABLE
    assert system.auditd_running(None, {}, set()).evidence == ("auditd is not running",)


def test_audit_rules():
    rules = {
        "/etc/audit/rules.d/60.rules": "-D\n-w /etc/passwd -p wa -k identity\n"
        "-a always,exit -F arch=b64 -S execve -F path=/etc/sudoers -k x\n"
    }
    res = system.audit_rules(rules)
    assert res.status is Status.PASS
    assert res.evidence[1] == "Not watched: /etc/shadow, /etc/group"
    assert system.audit_rules({"/etc/audit/audit.rules": "-D\n-b 8192\n"}).status is Status.FAIL
    assert system.audit_rules(None).status is Status.FAIL


# ----------------------------------------------------------------------- pwquality


PAM = {"/etc/pam.d/common-password": "password requisite pam_pwquality.so retry=3\n"}


def test_password_quality():
    conf = {"/etc/security/pwquality.conf": "minlen = 14\n"}
    assert system.password_quality(conf, PAM).status is Status.PASS
    res = system.password_quality(conf, {})
    assert res.status is Status.FAIL and "not in the PAM" in res.evidence[0]
    dropin = conf | {"/etc/security/pwquality.conf.d/10.conf": "minlen = 8\n"}
    assert system.password_quality(dropin, PAM).status is Status.FAIL
    pam_arg = {"/etc/pam.d/common-password": "password requisite pam_pwquality.so minlen=16\n"}
    assert system.password_quality({}, pam_arg).status is Status.PASS
    assert "minlen not set" in system.password_quality({}, PAM).evidence[0]
    assert system.password_quality({"x": "minlen = abc"}, PAM).status is Status.FAIL


# ----------------------------------------------------------------------- legacy services


def test_legacy_services_with_fixture_units_and_packages():
    from hardening_audit.parsers.common import parse_dpkg_status

    pkgs = parse_dpkg_status(fixture_text("system/dpkg-status"))
    telnet = system.telnet_server(UNITS, UNIT_FILES, set(), pkgs)
    assert telnet.status is Status.FAIL
    assert telnet.evidence == ("telnet.socket is active",)  # telnetd only has config-files left
    ftp = system.ftp_server(UNITS, UNIT_FILES, set(), pkgs)
    assert ftp.evidence == ("package vsftpd is installed",)  # unit inactive
    assert system.rsh_server(UNITS, UNIT_FILES, set(), pkgs).status is Status.PASS


def test_legacy_service_enabled_socket_and_process():
    res = system.rsh_server({}, {"rsh.socket": "enabled"}, {"in.rshd"}, None)
    assert res.evidence == ("rsh.socket is enabled", "process in.rshd is running")
    assert system.ftp_server(None, None, None, None).status is Status.NOT_APPLICABLE
