from __future__ import annotations

import os
from pathlib import Path

from vibeguard.models import Finding, ScanResult
from vibeguard.rules import RULES, WEIGHTS, grade_for_score, severity_rank
from vibeguard.scanner import scan_path


def write(p: Path, content: str) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


def test_scan_detects_secret_in_env_file(tmp_path: Path) -> None:
    write(tmp_path / ".env", "OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwx1234567890\n")
    result = scan_path(tmp_path)

    assert isinstance(result, ScanResult)
    vg001 = [f for f in result.findings if f.rule_id == "VG001"]
    assert vg001, "expected VG001 finding for leaked secret"
    assert any(f.severity in {"high", "critical"} for f in vg001)
    # evidence must be redacted (should not contain full secret)
    assert all("sk-abcdefghijklmnopqrstuvwx1234567890" not in f.evidence for f in vg001)
    assert result.files_scanned >= 1


def test_scan_ignores_placeholder_values(tmp_path: Path) -> None:
    write(
        tmp_path / ".env",
        "API_KEY=your_api_key_here\nPASSWORD=changeme\nTOKEN=example_token_value\n",
    )
    result = scan_path(tmp_path)
    vg001 = [f for f in result.findings if f.rule_id == "VG001"]
    assert vg001 == []


def test_vg002_env_present_but_not_gitignored(tmp_path: Path) -> None:
    write(tmp_path / ".env", "SOME_VALUE=hello\n")
    # no .gitignore
    result = scan_path(tmp_path)
    vg002 = [f for f in result.findings if f.rule_id == "VG002"]
    assert len(vg002) == 1
    assert vg002[0].file == ".env"
    assert vg002[0].severity == "high"


def test_vg002_env_ignored_is_not_flagged(tmp_path: Path) -> None:
    write(tmp_path / ".env", "SOME_VALUE=hello\n")
    write(tmp_path / ".gitignore", "node_modules/\n.env*\n")
    result = scan_path(tmp_path)
    vg002 = [f for f in result.findings if f.rule_id == "VG002"]
    assert vg002 == []


def test_detects_debug_cors_eval_and_hardcoded_password(tmp_path: Path) -> None:
    write(
        tmp_path / "settings.py",
        """
DEBUG = True
ALLOWED_HOSTS = ["*"]
CORS_ALLOW_ALL_ORIGINS = True
DB_PASSWORD = "supersecret123"
""".lstrip(),
    )
    write(
        tmp_path / "app.js",
        """
const origin = "*";
function run(userInput) {
  return eval(userInput);
}
""".lstrip(),
    )

    result = scan_path(tmp_path)
    rule_ids = {f.rule_id for f in result.findings}
    assert "VG003" in rule_ids
    assert "VG004" in rule_ids
    assert "VG005" in rule_ids
    assert "VG006" in rule_ids


def test_detects_sql_injection_pattern(tmp_path: Path) -> None:
    write(
        tmp_path / "db.py",
        """
def get_user(user_id):
    query = "SELECT * FROM users WHERE id = " + user_id
    return db.execute(query)
""".lstrip(),
    )
    result = scan_path(tmp_path)
    vg007 = [f for f in result.findings if f.rule_id == "VG007"]
    assert vg007
    assert vg007[0].severity in {"high", "medium"}


def test_detects_weak_jwt_config(tmp_path: Path) -> None:
    write(
        tmp_path / "auth.py",
        """
import jwt

def decode_token(token):
    return jwt.decode(token, "secret", algorithms=["HS256"], options={"verify_signature": False})
""".lstrip(),
    )
    result = scan_path(tmp_path)
    vg008 = [f for f in result.findings if f.rule_id == "VG008"]
    assert vg008


def test_detects_public_frontend_secret_and_weak_hash(tmp_path: Path) -> None:
    write(
        tmp_path / "web.ts",
        """
export const config = {
  NEXT_PUBLIC_STRIPE_SECRET_KEY: "live_secret_abcdef1234567890",
};

import crypto from "crypto";
export function hashPassword(password: string) {
  return crypto.createHash("md5").update(password).digest("hex");
}
""".lstrip(),
    )
    result = scan_path(tmp_path)
    rule_ids = {f.rule_id for f in result.findings}
    assert "VG010" in rule_ids
    assert "VG011" in rule_ids
    # redaction check for public secret
    vg010 = [f for f in result.findings if f.rule_id == "VG010"]
    assert all("live_secret_abcdef1234567890" not in f.evidence for f in vg010)


def test_detects_open_redirect_heuristic(tmp_path: Path) -> None:
    write(
        tmp_path / "routes.py",
        """
from flask import request, redirect

def go():
    target = request.args.get("next")
    return redirect(target)
""".lstrip(),
    )
    result = scan_path(tmp_path)
    vg012 = [f for f in result.findings if f.rule_id == "VG012"]
    assert vg012


def test_scanner_skips_vendor_dirs_and_binary_files(tmp_path: Path) -> None:
    write(tmp_path / "app.py", "print('ok')\n")
    # should be skipped
    write(tmp_path / "node_modules" / "lib.js", "eval('x')\n")
    write(tmp_path / ".venv" / "bad.py", "exec('x')\n")
    # binary file should be ignored
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01\x02\x03\x04" * 50)

    result = scan_path(tmp_path)
    scanned_paths = [f.file for f in result.findings]
    assert not any("node_modules" in p for p in scanned_paths)
    assert not any(".venv" in p for p in scanned_paths)
    # only app.py was a scannable text file
    assert result.files_scanned == 1


def test_score_grade_and_threshold(tmp_path: Path) -> None:
    write(
        tmp_path / "app.py",
        """
password = "supersecret123"
eval(user_input)
""".lstrip(),
    )
    result = scan_path(tmp_path, fail_on="high")
    assert result.score <= 100
    assert result.grade == grade_for_score(result.score)
    assert result.threshold == "high"
    assert result.passed is False  # has high findings


def test_scan_path_nonexistent_returns_empty_result(tmp_path: Path) -> None:
    missing = tmp_path / "nope"
    result = scan_path(missing)
    assert result.files_scanned == 0
    assert result.findings == []
    assert result.score == 100
    assert result.passed is True


def test_rules_metadata_and_weights() -> None:
    for rule_id in [f"VG{n:03d}" for n in range(1, 13)]:
        assert rule_id in RULES
        assert "severity" in RULES[rule_id]
        assert "title" in RULES[rule_id]
        assert "recommendation" in RULES[rule_id]

    assert WEIGHTS["critical"] == 25
    assert WEIGHTS["high"] == 15
    assert WEIGHTS["medium"] == 8
    assert WEIGHTS["low"] == 3
    assert WEIGHTS["info"] == 1
    assert severity_rank("critical") > severity_rank("high") > severity_rank("medium")
    assert grade_for_score(95) == "A"
    assert grade_for_score(85) == "B"
    assert grade_for_score(75) == "C"
    assert grade_for_score(65) == "D"
    assert grade_for_score(10) == "F"
