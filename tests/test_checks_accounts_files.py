from hardening_audit.checks import accounts, files
from hardening_audit.models import NEEDS_ROOT, Status
from hardening_audit.sources import WorldWritableScan

from conftest import fixture_text, fstat

PASSWD = fixture_text("accounts/passwd")
SHADOW = fixture_text("accounts/shadow")
CLEAN_PASSWD = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"


def test_uid_zero():
    res = accounts.uid_zero_accounts(PASSWD)
    assert res.status is Status.FAIL
    assert res.evidence == ("toor has UID 0 (/etc/passwd line 6)",)
    assert accounts.uid_zero_accounts(CLEAN_PASSWD).status is Status.PASS
    assert accounts.uid_zero_accounts(None).status is Status.NOT_APPLICABLE


def test_empty_passwords_from_both_files():
    res = accounts.empty_passwords(PASSWD, SHADOW)
    assert res.status is Status.FAIL
    assert len(res.evidence) == 2


def test_empty_passwords_without_root_still_fails_on_passwd():
    assert accounts.empty_passwords(PASSWD, NEEDS_ROOT).status is Status.FAIL
    res = accounts.empty_passwords(CLEAN_PASSWD, NEEDS_ROOT)
    assert res.status is Status.NEEDS_ROOT


def test_empty_passwords_clean_and_missing_shadow():
    shadow = "root:!:19700::::::\nalice:$6$x$y:19700::::::\n"
    assert accounts.empty_passwords(CLEAN_PASSWD, shadow).status is Status.PASS
    assert accounts.empty_passwords(CLEAN_PASSWD, None).status is Status.NOT_APPLICABLE


def test_inactive_lock():
    res = accounts.inactive_lock("INACTIVE=30\n", SHADOW)
    # alice has 30 (ok), bob unset, carol 90; root/daemon locked; guest empty (ignored here)
    assert res.status is Status.FAIL
    assert res.evidence == ("bob: password inactivity lock not set", "carol: password inactivity lock 90")
    good_shadow = "alice:$6$x$y:19700:0:99999:7:14::\nroot:*:1::::::\n"
    assert accounts.inactive_lock("INACTIVE=14\n", good_shadow).status is Status.PASS


def test_inactive_lock_default_and_root_handling():
    assert accounts.inactive_lock(None, "").status is Status.FAIL  # default -1
    assert accounts.inactive_lock("INACTIVE=abc", "").status is Status.FAIL
    assert accounts.inactive_lock("INACTIVE=-1", NEEDS_ROOT).status is Status.FAIL
    assert accounts.inactive_lock("INACTIVE=30", NEEDS_ROOT).status is Status.NEEDS_ROOT
    assert accounts.inactive_lock(NEEDS_ROOT, "").status is Status.NEEDS_ROOT


def test_sudo_nopasswd():
    base = fixture_text("accounts/sudoers")
    assert accounts.sudo_nopasswd({"/etc/sudoers": base}).status is Status.PASS
    res = accounts.sudo_nopasswd(
        {"/etc/sudoers": base, "/etc/sudoers.d/ci": fixture_text("accounts/sudoers.d-ci")}
    )
    assert res.status is Status.FAIL
    assert res.evidence[0].startswith("/etc/sudoers.d/ci:1: ci-runner")
    noauth = accounts.sudo_nopasswd({"/etc/sudoers": "Defaults:deploy !authenticate\n"})
    assert noauth.status is Status.FAIL
    assert accounts.sudo_nopasswd(None).status is Status.NOT_APPLICABLE


def test_account_file_permissions():
    ok = {
        "/etc/passwd": fstat("/etc/passwd", 0o644),
        "/etc/shadow": fstat("/etc/shadow", 0o640, gid=42, group="shadow"),
        "/etc/group": fstat("/etc/group", 0o644),
        "/etc/gshadow": fstat("/etc/gshadow", 0o000),
    }
    for func in (
        files.passwd_permissions,
        files.shadow_permissions,
        files.group_permissions,
        files.gshadow_permissions,
    ):
        assert func(ok).status is Status.PASS, func.__name__
    bad = {
        "/etc/passwd": fstat("/etc/passwd", 0o664),
        "/etc/shadow": fstat("/etc/shadow", 0o644),
        "/etc/group": fstat("/etc/group", 0o644, uid=1000, owner="alice"),
        "/etc/gshadow": fstat("/etc/gshadow", 0o640, gid=1000, group="alice"),
    }
    for func in (
        files.passwd_permissions,
        files.shadow_permissions,
        files.group_permissions,
        files.gshadow_permissions,
    ):
        assert func(bad).status is Status.FAIL, func.__name__
    assert "not owned by root" in files.group_permissions(bad).evidence[0]
    assert "group is not one of" in files.gshadow_permissions(bad).evidence[0]
    assert files.gshadow_permissions({}).status is Status.NOT_APPLICABLE


def test_setuid_bit_on_passwd_fails():
    assert files.passwd_permissions({"/etc/passwd": fstat("/etc/passwd", 0o4644)}).status is Status.FAIL


def test_world_writable():
    sticky = fstat("/etc/shared", 0o1777, is_dir=True)
    scan = WorldWritableScan((sticky,), (), 100)
    assert files.world_writable(scan).status is Status.PASS
    scan = WorldWritableScan(
        (sticky, fstat("/etc/cron.d/job", 0o666), fstat("/usr/local/bin/x", 0o777, is_dir=True)),
        ("/etc/private",),
        100,
    )
    res = files.world_writable(scan)
    assert res.status is Status.FAIL
    assert res.evidence[0] == "/etc/cron.d/job (0666, file)"
    assert "directory without sticky bit" in res.evidence[1]
    assert "could not be read" in res.evidence[-1]
