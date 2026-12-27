from __future__ import annotations

import json
from pathlib import Path

import vibeguard.cli as cli


def _sample_result(*, passed: bool = False):
    return {
        "root": "demo",
        "scanned_files": 2,
        "score": 85 if passed else 60,
        "grade": "B" if passed else "D",
        "threshold": "high",
        "passed": passed,
        "summary": "demo summary",
        "findings": []
        if passed
        else [
            {
                "code": "VG005",
                "severity": "high",
                "title": "Hardcoded credential/password/token assignment",
                "file": "app.py",
                "line": 7,
                "evidence": 'password = "admin123"',
                "recommendation": "Move credentials to env.",
            }
        ],
    }


def test_cli_scan_exit_1_when_findings_meet_threshold(monkeypatch, capsys) -> None:
    monkeypatch.setattr(cli, "_run_scan", lambda path, max_files=5000: _sample_result(passed=False))
    code = cli.main(["scan", "demo", "--format", "json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert code == 1
    assert payload["passed"] is False
    assert payload["threshold"] == "high"
    assert payload["findings"][0]["code"] == "VG005"


def test_cli_scan_exit_0_when_clean(monkeypatch, capsys) -> None:
    monkeypatch.setattr(cli, "_run_scan", lambda path, max_files=5000: _sample_result(passed=True))
    code = cli.main(["scan", "demo"])
    out = capsys.readouterr().out
    assert code == 0
    assert "Passed:    yes" in out


def test_cli_writes_output_file(monkeypatch, tmp_path: Path, capsys) -> None:
    monkeypatch.setattr(cli, "_run_scan", lambda path, max_files=5000: _sample_result(passed=False))
    out_file = tmp_path / "report.json"
    code = cli.main(["scan", "demo", "--format", "json", "-o", str(out_file)])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["grade"] == "D"
    assert payload["findings"][0]["severity"] == "high"


def test_cli_fail_on_validation_error(monkeypatch, capsys) -> None:
    monkeypatch.setattr(cli, "_run_scan", lambda path, max_files=5000: _sample_result(passed=False))
    code = cli.main(["scan", "demo", "--fail-on", "urgent"])
    err = capsys.readouterr().err
    assert code == 2
    assert "unknown severity" in err


def test_cli_max_files_validation(monkeypatch, capsys) -> None:
    monkeypatch.setattr(cli, "_run_scan", lambda path, max_files=5000: _sample_result(passed=True))
    code = cli.main(["scan", "demo", "--max-files", "0"])
    err = capsys.readouterr().err
    assert code == 2
    assert "--max-files" in err


def test_cli_missing_path_returns_usage_error(monkeypatch, capsys) -> None:
    def boom(path: str, max_files: int = 5000):
        raise FileNotFoundError(path)

    monkeypatch.setattr(cli, "_run_scan", boom)
    code = cli.main(["scan", "nope"])
    err = capsys.readouterr().err
    assert code == 2
    assert "path not found" in err.lower()


def test_cli_no_command_shows_help(capsys) -> None:
    code = cli.main([])
    out = capsys.readouterr().out
    assert code == 2
    assert "vibeguard" in out.lower()
    assert "scan" in out


def test_cli_version(capsys) -> None:
    code = cli.main(["--version"])
    out = capsys.readouterr().out
    assert code == 0
    assert "vibeguard" in out.lower()
