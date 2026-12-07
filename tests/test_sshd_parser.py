from hardening_audit.parsers.sshd import MAX_INCLUDE_DEPTH, parse_sshd_config

from conftest import load_sshd_fixture, sshd_from_text


def test_ubuntu_include_first_value_wins_in_lexical_order():
    cfg = load_sshd_fixture("ubuntu")
    # 00-hardening.conf sorts before 50-cloud-init.conf, and both come before the
    # main file's own settings because the Include line is at the top.
    assert cfg.value("PasswordAuthentication") == "no"
    assert cfg.get("passwordauthentication").source.endswith("00-hardening.conf:3")
    assert cfg.value("X11Forwarding") == "no"
    assert cfg.value("UsePAM") == "yes"
    assert cfg.files_read == [
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d/00-hardening.conf",
        "/etc/ssh/sshd_config.d/50-cloud-init.conf",
    ]


def test_match_blocks_and_relative_include_inside_match():
    cfg = load_sshd_fixture("match")
    assert cfg.value("PermitRootLogin") == "no"  # Keyword=value syntax
    criteria = [m.criteria for m in cfg.matches]
    assert criteria == ["Address 10.0.0.0/8", "all", "User backup"]
    lan = cfg.matches[0]
    assert lan.get("PermitRootLogin").value == "prohibit-password"
    # Include inside a Match block: included settings belong to that block.
    assert lan.get("PermitEmptyPasswords").value == "yes"
    assert cfg.get("PermitEmptyPasswords") is None
    overrides = cfg.match_overrides("PasswordAuthentication")
    assert [(b.criteria, d.value) for b, d in overrides] == [("User backup", "yes")]


def test_missing_main_file_returns_none():
    assert parse_sshd_config("/etc/ssh/sshd_config", lambda p: None, lambda p: []) is None


def test_quotes_comments_case_and_unparseable_lines():
    cfg = sshd_from_text('# comment\nBANNER "/etc/issue net"\n   \n???\nmaxauthtries 2\nMaxAuthTries 9\n')
    assert cfg.value("Banner") == "/etc/issue net"
    assert cfg.value("MaxAuthTries") == "2"  # first wins
    assert cfg.value("Port", "22") == "22"
    assert len(cfg.warnings) == 1 and ":4:" in cfg.warnings[0]


def test_missing_include_targets_are_ignored():
    cfg = sshd_from_text("Include /etc/ssh/nothing/*.conf\nInclude missing.conf\nX11Forwarding no\n")
    assert cfg.value("X11Forwarding") == "no"
    assert cfg.files_read == ["/etc/ssh/sshd_config"]


def test_include_loop_is_capped():
    cfg = sshd_from_text("Include /etc/ssh/sshd_config\nPort 22\n")
    assert any("depth limit" in w for w in cfg.warnings)
    assert len(cfg.files_read) == MAX_INCLUDE_DEPTH + 1


def test_match_in_included_file_does_not_leak_into_parent():
    cfg = sshd_from_text(
        "Include /etc/ssh/a.conf\nPasswordAuthentication no\n",
        {"/etc/ssh/a.conf": "Match User x\nX11Forwarding yes\n"},
    )
    assert cfg.value("PasswordAuthentication") == "no"
    assert cfg.matches[0].get("X11Forwarding").value == "yes"
    assert cfg.matches[0].get("PasswordAuthentication") is None
