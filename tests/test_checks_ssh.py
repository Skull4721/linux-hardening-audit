import pytest

from hardening_audit.checks import ssh
from hardening_audit.models import Status

from conftest import fstat, load_sshd_fixture, sshd_from_text

ALL_SSHD_CHECKS = [
    ssh.ssh_permit_root_login,
    ssh.ssh_password_authentication,
    ssh.ssh_permit_empty_passwords,
    ssh.ssh_max_auth_tries,
    ssh.ssh_x11_forwarding,
    ssh.ssh_crypto,
]


@pytest.mark.parametrize("func", ALL_SSHD_CHECKS)
def test_not_applicable_without_sshd(func):
    assert func(None).status is Status.NOT_APPLICABLE


def test_defaults_when_unset():
    cfg = sshd_from_text("UsePAM yes\n")
    root = ssh.ssh_permit_root_login(cfg)
    assert root.status is Status.FAIL
    assert "prohibit-password (OpenSSH default (not set))" in root.evidence[0]
    assert ssh.ssh_password_authentication(cfg).status is Status.FAIL
    assert ssh.ssh_permit_empty_passwords(cfg).status is Status.PASS
    assert ssh.ssh_max_auth_tries(cfg).status is Status.FAIL  # default 6
    assert ssh.ssh_x11_forwarding(cfg).status is Status.PASS
    assert ssh.ssh_crypto(cfg).status is Status.PASS


def test_hardened_ubuntu_fixture_passes():
    cfg = load_sshd_fixture("ubuntu")
    for func in ALL_SSHD_CHECKS:
        assert func(cfg).status is Status.PASS, func.__name__


def test_match_blocks_weaken_global_settings():
    cfg = load_sshd_fixture("match")
    root = ssh.ssh_permit_root_login(cfg)
    assert root.status is Status.FAIL
    assert any("Match Address 10.0.0.0/8" in e for e in root.evidence)
    pw = ssh.ssh_password_authentication(cfg)
    assert pw.status is Status.FAIL and "Match User backup" in pw.evidence[1]
    assert ssh.ssh_permit_empty_passwords(cfg).status is Status.FAIL
    assert ssh.ssh_max_auth_tries(cfg).status is Status.FAIL
    x11 = ssh.ssh_x11_forwarding(cfg)
    assert x11.status is Status.FAIL and "Match all" in x11.evidence[1]


@pytest.mark.parametrize(
    ("value", "ok"), [("1", True), ("4", True), ("5", False), ("0", False), ("abc", False)]
)
def test_max_auth_tries_bounds(value, ok):
    res = ssh.ssh_max_auth_tries(sshd_from_text(f"MaxAuthTries {value}\n"))
    assert (res.status is Status.PASS) is ok


@pytest.mark.parametrize(
    ("config", "weak"),
    [
        ("Protocol 2,1\n", "protocol 1"),
        ("Ciphers aes256-ctr,aes128-cbc\n", "aes128-cbc"),
        ("Ciphers +3des-cbc\n", "3des-cbc"),
        ("Ciphers ^arcfour256\n", "arcfour256"),
        ("MACs hmac-sha2-256,hmac-md5\n", "hmac-md5"),
        ("MACs umac-64@openssh.com\n", "umac-64@openssh.com"),
        ("KexAlgorithms curve25519-sha256,diffie-hellman-group1-sha1\n", "diffie-hellman-group1-sha1"),
    ],
)
def test_weak_crypto_detected(config, weak):
    res = ssh.ssh_crypto(sshd_from_text(config))
    assert res.status is Status.FAIL
    assert weak in " ".join(res.evidence)


def test_removal_lists_and_strong_lists_pass():
    cfg = sshd_from_text(
        "Protocol 2\nCiphers -aes128-cbc,3des-cbc\nMACs hmac-sha2-512-etm@openssh.com\n"
        "KexAlgorithms sntrup761x25519-sha512@openssh.com\n"
    )
    res = ssh.ssh_crypto(cfg)
    assert res.status is Status.PASS
    assert any("macs: hmac-sha2-512" in e for e in res.evidence)


def test_sshd_config_permissions():
    path = "/etc/ssh/sshd_config"
    assert ssh.ssh_config_permissions({path: fstat(path, 0o600)}).status is Status.PASS
    assert ssh.ssh_config_permissions({path: fstat(path, 0o644)}).status is Status.FAIL
    assert ssh.ssh_config_permissions({path: fstat(path, 0o600, uid=1000)}).status is Status.FAIL
    assert ssh.ssh_config_permissions({path: None}).status is Status.NOT_APPLICABLE


def test_host_key_permissions():
    k = "/etc/ssh/ssh_host_ed25519_key"
    assert ssh.ssh_host_key_permissions([fstat(k, 0o600)]).status is Status.PASS
    rhel = fstat(k, 0o640, gid=994, group="ssh_keys")
    assert ssh.ssh_host_key_permissions([rhel]).status is Status.PASS
    res = ssh.ssh_host_key_permissions([fstat(k, 0o600), fstat(k + "2", 0o640)])
    assert res.status is Status.FAIL and len(res.evidence) == 1
    assert ssh.ssh_host_key_permissions([fstat(k, 0o600, uid=1000)]).status is Status.FAIL
    assert ssh.ssh_host_key_permissions([]).status is Status.NOT_APPLICABLE
    assert ssh.ssh_host_key_permissions(None).status is Status.NOT_APPLICABLE
