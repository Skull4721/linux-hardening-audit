from hardening_audit.parsers import common

from conftest import fixture_text


def test_parse_passwd_skips_comments_and_broken_lines():
    entries = common.parse_passwd(fixture_text("accounts/passwd") + "bad:x:notanumber:0::/:/bin/sh\n")
    assert [e.name for e in entries] == ["root", "daemon", "alice", "toor", "guest"]
    assert entries[-1].password == ""


def test_parse_shadow_handles_short_and_empty_fields():
    entries = common.parse_shadow("root:!\nalice:$6$x:19700:0:99999:7:30::\nx\n")
    assert entries[0].last_change is None and entries[0].inactive is None
    assert entries[1].inactive == 30 and entries[1].max_days == 99999
    assert len(entries) == 2


def test_parse_key_value_styles():
    kv = common.parse_key_value("# c\nPASS_MAX_DAYS\t90\nminlen = 12\nminlen=14\nKEY\n")
    assert kv == {"pass_max_days": "90", "minlen": "14"}
    assert common.parse_key_value('A="b"\nnoequals\n', sep="=") == {"a": "b"}


def test_parse_systemctl_units_and_files():
    units = common.parse_systemctl_units("● bad.service loaded failed failed Bad\nshort line\n")
    assert units["bad.service"].active == "failed"
    assert "short" not in units
    files = common.parse_systemctl_unit_files(fixture_text("system/systemctl-list-unit-files.txt"))
    assert files["rsh.socket"] == "disabled"


def test_parse_dpkg_status_only_installed():
    assert common.parse_dpkg_status(fixture_text("system/dpkg-status")) == {"openssh-server", "vsftpd"}


def test_parse_rpm_and_os_release():
    assert common.parse_rpm_qa("audit\n\nchrony\n") == {"audit", "chrony"}
    osr = common.parse_os_release('NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n')
    assert osr["PRETTY_NAME"] == "Ubuntu 24.04 LTS"
