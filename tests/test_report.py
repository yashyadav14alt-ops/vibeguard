from __future__ import annotations

import json

from vibeguard.report import (
    normalize_severity,
    render_console,
    render_html,
    render_json,
    render_markdown,
    render_report,
    render_sarif,
    severity_at_or_above,
)


def _sample_result() -> dict:
    return {
        "root": "examples/vuln_app",
        "scanned_files": 3,
        "score": 62,
        "grade": "D",
        "threshold": "high",
        "passed": False,
        "summary": "Scanned 3 file(s). Found 2 finding(s). Score 62/100 (D). FAIL (threshold: high).",
        "findings": [
            {
                "code": "VG005",
                "severity": "high",
                "title": "Hardcoded credential/password/token assignment",
                "file": "examples/vuln_app/app.py",
                "line": 12,
                "evidence": 'password = "admin123"',
                "recommendation": "Move credentials to environment variables or a secret manager and rotate any exposed values.",
            },
            {
                "code": "VG003",
                "severity": "medium",
                "title": "Debug mode / dev secrets in config",
                "file": "examples/vuln_app/app.py",
                "line": 3,
                "evidence": "DEBUG = True",
                "recommendation": "Disable debug mode in production and move development-only secrets to local, uncommitted configuration.",
            },
        ],
    }


def test_normalize_severity_and_threshold() -> None:
    assert normalize_severity(" HIGH ") == "high"
    assert severity_at_or_above("critical", "high") is True
    assert severity_at_or_above("medium", "high") is False


def test_render_json_structure() -> None:
    payload = json.loads(render_json(_sample_result()))
    assert payload["tool"] == "vibeguard"
    assert payload["score"] == 62
    assert payload["grade"] == "D"
    assert payload["passed"] is False
    assert payload["counts"]["high"] == 1
    assert payload["counts"]["medium"] == 1
    assert payload["findings"][0]["code"] == "VG005"
    assert payload["findings"][0]["file"].endswith("app.py")


def test_render_console_contains_summary_and_findings() -> None:
    text = render_console(_sample_result())
    assert "VibeGuard Report" in text
    assert "Score:     62/100" in text
    assert "VG005 HIGH" in text
    assert "Location:" in text
    assert "Evidence:" in text
    assert "Fix:" in text
    # ASCII-safe
    text.encode("ascii")


def test_render_markdown_and_html_escape() -> None:
    result = _sample_result()
    result["findings"][0]["evidence"] = "<script>alert(1)</script>"
    md = render_markdown(result)
    html_out = render_html(result)
    assert "# VibeGuard Report" in md
    assert "```text" in md
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "No code was executed" in html_out


def test_render_sarif_schema_and_results() -> None:
    sarif = json.loads(render_sarif(_sample_result()))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "VibeGuard"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert "VG001" in rule_ids
    assert "VG012" in rule_ids
    results = run["results"]
    assert len(results) == 2
    assert results[0]["ruleId"] == "VG005"
    assert results[0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 12


def test_render_report_dispatch_and_unknown_format() -> None:
    result = _sample_result()
    assert "VibeGuard Report" in render_report(result, "console")
    assert render_report(result, "json").startswith("{")
    assert render_report(result, "md").startswith("# VibeGuard Report")
    try:
        render_report(result, "xml")
    except ValueError as exc:
        assert "unknown format" in str(exc)
    else:
        raise AssertionError("expected ValueError for unknown format")
