import json
from pathlib import Path

import pytest

from hardening_audit import cli, runner
from hardening_audit.demo import DemoReader, build_host, run_demo
from hardening_audit.models import (
    NEEDS_ROOT,
    Check,
    CheckResult,
    HostInfo,
    Report,
    Severity,
    Status,
    passed,
)
from hardening_audit.registry import REGISTRY, all_checks, check
from hardening_audit.report import compare, to_console, to_html, to_json


def make_check(func, partial_ok=False, sources=("shadow",)):
    return Check("T-1", "t", "Test", Severity.LOW, "area", "fix", sources, func, partial_ok)


def test_registry_has_at_least_20_unique_checks():
    checks = all_checks()
    assert len(checks) >= 20
    assert len({c.id for c in checks}) == len(checks)
    for c in checks:
        assert c.remediation and c.cis_area.startswith("CIS: ")
        assert "." not in c.cis_area.split(">")[0], "no invented control numbers"


def test_duplicate_check_id_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        check(id="SSH-01", title="x", category="x", severity=Severity.LOW, cis_area="x", remediation="x")(
            passed
        )
    assert REGISTRY["SSH-01"].title.startswith("SSH root")


def test_evaluate_needs_root_rule():
    chk = make_check(lambda shadow: passed())
    assert runner.evaluate(chk, {"shadow": NEEDS_ROOT}).status is Status.NEEDS_ROOT
    partial = make_check(lambda shadow: passed("ok"), partial_ok=True)
    assert runner.evaluate(partial, {"shadow": NEEDS_ROOT}).status is Status.PASS


def test_source_errors_become_error_results(monkeypatch, tmp_path):
    def boom(reader):
        raise ValueError("bad data")

    monkeypatch.setitem(runner.SOURCES, "shadow", boom)
    chk = make_check(lambda shadow: passed())
    reader = DemoReader(root=str(tmp_path), is_root=True)
    res = runner.run_checks(reader, [chk, chk])
    assert [r.status for r in res] == [Status.ERROR, Status.ERROR]
    assert "bad data" in res[0].evidence[0]


def _result(i, status, sev=Severity.HIGH):
    return CheckResult(f"C-{i}", "t", "cat", sev, "area", status, (), "fix")


def test_compute_score_weights_and_exclusions():
    results = [
        _result(1, Status.PASS, Severity.CRITICAL),  # 10
        _result(2, Status.FAIL, Severity.LOW),  # 1
        _result(3, Status.NEEDS_ROOT),
        _result(4, Status.NOT_APPLICABLE),
    ]
    score, grade, counts = runner.compute_score(results)
    assert score == round(1000 / 11, 1) and grade == "A"
    assert counts["needs_root"] == 1 and counts["not_applicable"] == 1
    assert runner.compute_score([_result(1, Status.NEEDS_ROOT)])[:2] == (None, "N/A")
    assert [runner.grade_for(s) for s in (95, 85, 75, 65, 10)] == list("ABCDF")


def test_select_checks():
    checks = all_checks()
    ssh_only = runner.select_checks(checks, only=["ssh"])
    assert ssh_only and all(c.id.startswith("SSH") for c in ssh_only)
    by_cat = runner.select_checks(checks, only=["services"])
    assert {c.id for c in by_cat} == {"SVC-01", "SVC-02", "SVC-03"}
    assert "KRN-01" not in {c.id for c in runner.select_checks(checks, skip=["KRN-01"])}


def test_detect_container(tmp_path, monkeypatch):
    def reader_with(files):
        r = DemoReader(root="/", is_root=False)
        monkeypatch.setattr(r, "exists", lambda p: p in files and files[p] is True)
        monkeypatch.setattr(r, "read_text", lambda p: files.get(p) if isinstance(files.get(p), str) else None)
        return r

    assert "docker" in runner.detect_container(reader_with({"/.dockerenv": True}))
    assert "podman" in runner.detect_container(reader_with({"/run/.containerenv": True}))
    assert "kubepods" in runner.detect_container(reader_with({"/proc/1/cgroup": "0::/kubepods/x"}))
    assert "PID 1" in runner.detect_container(reader_with({"/proc/1/comm": "bash\n"}))
    assert runner.detect_container(reader_with({"/proc/1/comm": "systemd\n"})) is None
    assert runner.detect_container(DemoReader(root=str(tmp_path))) is None  # offline root


# ----------------------------------------------------------------------- demo / integration


def test_weak_and_hardened_demo_profiles():
    weak = run_demo("weak")
    hard = run_demo("hardened")
    assert hard.score == 100.0 and hard.counts["fail"] == 0
    assert weak.score < 40 and weak.grade == "F"
    weak_failed = {r.check_id for r in weak.results if r.status is Status.FAIL}
    assert {"ACC-01", "ACC-02", "SSH-01", "SSH-02", "FILE-05", "NET-01", "SVC-01", "SVC-03"} <= weak_failed
    assert not any(r.status is Status.ERROR for r in weak.results + hard.results)
    with pytest.raises(ValueError):
        build_host(Path("/tmp/unused"), "medium")


# ----------------------------------------------------------------------- reports


def _report(container=None, needs_root=0):
    results = [
        _result(1, Status.FAIL, Severity.CRITICAL),
        _result(2, Status.PASS),
        CheckResult("C-3", "<script>x</script>", "c", Severity.LOW, "a", Status.FAIL, ("e<1>",), "f", "ssh"),
    ] + [_result(10 + i, Status.NEEDS_ROOT) for i in range(needs_root)]
    score, grade, counts = runner.compute_score(results)
    host = HostInfo(hostname="h1", os_name="Ubuntu", container=container)
    return Report(host, results, "2026-01-01T00:00:00+00:00", "1.0.0", score, grade, counts)


def test_console_and_json():
    rep = _report(container="docker", needs_root=1)
    text = to_console(rep, color=True, verbose=True)
    assert "Container detected" in text and "\033[31m" in text and "Re-run with sudo" in text
    plain = to_console(rep)
    assert "[ FAIL] C-1" in plain and "\033" not in plain
    data = json.loads(to_json(rep))
    assert data["score"] == rep.score and data["results"][2]["ansible_tag"] == "ssh"


def test_html_escapes_and_shows_banners():
    html = to_html(_report(container="docker <x>", needs_root=2))
    assert "<script>x</script>" not in html and "&lt;script&gt;" in html
    assert "docker &lt;x&gt;" in html and "2 check(s) need root" in html
    assert "tag <code>ssh</code>" in html
    assert html.startswith("<!DOCTYPE html>")
    empty = Report(HostInfo(), [], "t", "1", None, "N/A", {})
    assert ">n/a<" in to_html(empty)


def test_compare():
    before = {
        "score": 50,
        "results": [
            {"id": "A", "status": "fail"},
            {"id": "B", "status": "pass"},
            {"id": "C", "status": "fail"},
        ],
    }
    after = {
        "score": 70,
        "results": [
            {"id": "A", "status": "pass"},
            {"id": "B", "status": "fail"},
            {"id": "C", "status": "fail"},
        ],
    }
    diff = compare(before, after)
    assert diff == {
        "score_before": 50,
        "score_after": 70,
        "delta": 20,
        "fixed": ["A"],
        "regressed": ["B"],
        "still_failing": ["C"],
    }
    assert compare({}, {})["delta"] is None


# ----------------------------------------------------------------------- CLI


def test_cli_list(capsys):
    assert cli.main(["list"]) == 0
    out = capsys.readouterr().out
    assert "SSH-01" in out and "[ansible: ssh]" in out


def test_cli_demo_writes_reports(tmp_path, capsys):
    j, h = tmp_path / "out" / "r.json", tmp_path / "r.html"
    assert cli.main(["demo", "--profile", "weak", "--json", str(j), "--html", str(h), "--no-color"]) == 0
    assert json.loads(j.read_text())["grade"] == "F"
    assert "<html" in h.read_text()
    assert "HTML report written" in capsys.readouterr().out
    assert cli.main(["demo", "--profile", "weak", "--fail-under", "90"]) == 1
    capsys.readouterr()
    assert cli.main(["demo", "--profile", "hardened", "--format", "json", "--fail-under", "90"]) == 0
    assert json.loads(capsys.readouterr().out)["score"] == 100.0


def test_cli_scan_offline_root(tmp_path, capsys):
    build_host(tmp_path, "hardened")
    assert cli.main(["scan", "--root", str(tmp_path), "--only", "SSH", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert {r["id"][:3] for r in data["results"]} == {"SSH"}
    assert data["host"]["audit_root"] == str(tmp_path)
    assert cli.main(["scan", "--root", str(tmp_path / "nope")]) == 2
    assert cli.main(["scan", "--root", str(tmp_path), "--only", "XYZ"]) == 2


def test_cli_compare(tmp_path, capsys):
    b, a = tmp_path / "b.json", tmp_path / "a.json"
    b.write_text(json.dumps({"score": 40, "results": [{"id": "X", "status": "pass"}]}))
    a.write_text(json.dumps({"score": 60, "results": [{"id": "X", "status": "fail"}]}))
    assert cli.main(["compare", str(b), str(a), "--require-improvement"]) == 0
    assert cli.main(["compare", str(b), str(a), "--fail-on-regression"]) == 1
    assert cli.main(["compare", str(a), str(b), "--require-improvement"]) == 1
    assert "Score: 40 -> 60" in capsys.readouterr().out


def test_live_scan_of_the_machine_running_the_tests(capsys):
    """Smoke test: scanning the real host must never crash or produce ERROR results."""
    assert cli.main(["scan", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["results"]) == len(all_checks())
    assert data["counts"]["error"] == 0, [r for r in data["results"] if r["status"] == "error"]


def test_truncate_evidence():
    from hardening_audit.checks._util import truncate

    assert truncate(["a"] * 3, limit=2) == ["a", "a", "... and 1 more"]
