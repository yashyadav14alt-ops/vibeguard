"""Report rendering for VibeGuard.

Formats: console, json, markdown, html, sarif.
All renderers are deterministic and safe for untrusted scanned content.
"""

from __future__ import annotations

import html
import json
from typing import Any

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
# Higher rank = more severe.
SEVERITY_RANK = {name: (len(SEVERITY_ORDER) - 1 - index) for index, name in enumerate(SEVERITY_ORDER)}
SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}
DEFAULT_THRESHOLD = "high"

_RULE_META: list[dict[str, str]] = [
    {
        "id": "VG001",
        "name": "LeakedSecret",
        "short": "Secret/key leaked in source or committed env file",
        "full": "Detects likely secrets, API keys, or private keys committed in source or env files.",
        "defaultSeverity": "high",
        "help": "Remove the secret from source control, rotate it, and load secrets from a secret manager or runtime environment.",
    },
    {
        "id": "VG002",
        "name": "EnvNotIgnored",
        "short": ".env file present but not gitignored",
        "full": "Detects a .env file in the project when .gitignore does not ignore it.",
        "defaultSeverity": "high",
        "help": "Add .env patterns to .gitignore and keep a sanitized .env.example instead of committing secrets.",
    },
    {
        "id": "VG003",
        "name": "DebugOrDevConfig",
        "short": "Debug mode / dev secrets in config",
        "full": "Detects debug/development settings that are risky when deployed.",
        "defaultSeverity": "medium",
        "help": "Disable debug mode in production and move development-only secrets to local, uncommitted configuration.",
    },
    {
        "id": "VG004",
        "name": "PermissiveCors",
        "short": "CORS wildcard / overly permissive CORS",
        "full": "Detects wildcard or overly permissive CORS configuration.",
        "defaultSeverity": "medium",
        "help": "Restrict allowed origins to known trusted domains and avoid wildcard credentials-compatible CORS.",
    },
    {
        "id": "VG005",
        "name": "HardcodedCredential",
        "short": "Hardcoded credential/password/token assignment",
        "full": "Detects hardcoded passwords, tokens, or credentials assigned in code.",
        "defaultSeverity": "high",
        "help": "Move credentials to environment variables or a secret manager and rotate any exposed values.",
    },
    {
        "id": "VG006",
        "name": "DangerousExecution",
        "short": "Dangerous execution sink",
        "full": "Detects risky execution sinks such as eval/exec/os.system/subprocess with shell=True.",
        "defaultSeverity": "high",
        "help": "Avoid dynamic code execution and use safe APIs with argument lists and strict input validation.",
    },
    {
        "id": "VG007",
        "name": "PossibleSqlInjection",
        "short": "Possible SQL injection",
        "full": "Detects SQL queries built by string concatenation or interpolation heuristically.",
        "defaultSeverity": "high",
        "help": "Use parameterized queries / prepared statements and never concatenate untrusted input into SQL.",
    },
    {
        "id": "VG008",
        "name": "WeakJwtOrAuth",
        "short": "Weak JWT/auth config",
        "full": "Detects weak JWT/auth settings such as alg none, disabled verification, or hardcoded JWT secrets.",
        "defaultSeverity": "high",
        "help": "Use strong algorithms, enforce verification, and load JWT secrets from secure configuration.",
    },
    {
        "id": "VG009",
        "name": "InsecureCookie",
        "short": "Insecure cookie/session defaults",
        "full": "Detects obvious insecure cookie/session settings such as missing Secure/HttpOnly flags.",
        "defaultSeverity": "medium",
        "help": "Set Secure, HttpOnly, and appropriate SameSite attributes for sensitive cookies.",
    },
    {
        "id": "VG010",
        "name": "FrontendSecretLeak",
        "short": "Frontend public env leaks secret",
        "full": "Detects frontend-public env names (NEXT_PUBLIC_/VITE_) that appear to contain secrets.",
        "defaultSeverity": "high",
        "help": "Only expose non-sensitive public values to frontend env vars; keep secrets server-side.",
    },
    {
        "id": "VG011",
        "name": "WeakPasswordHash",
        "short": "Weak password hashing",
        "full": "Detects weak hash algorithms such as md5/sha1 used for password hashing.",
        "defaultSeverity": "medium",
        "help": "Use a password hashing function designed for passwords (bcrypt, scrypt, Argon2).",
    },
    {
        "id": "VG012",
        "name": "OpenRedirect",
        "short": "Open redirect / unsafe redirect from user input",
        "full": "Detects heuristic open-redirect patterns where user input flows into redirects.",
        "defaultSeverity": "medium",
        "help": "Validate redirect targets against an allowlist or only permit local paths.",
    },
]

_RULE_BY_ID = {r["id"]: r for r in _RULE_META}


def normalize_severity(value: str) -> str:
    sev = str(value).strip().lower()
    if sev not in SEVERITY_RANK:
        allowed = ", ".join(SEVERITY_ORDER)
        raise ValueError(f"unknown severity {value!r}; expected one of: {allowed}")
    return sev


def severity_rank(severity: str) -> int:
    return SEVERITY_RANK[normalize_severity(severity)]


def severity_at_or_above(severity: str, threshold: str) -> bool:
    return severity_rank(severity) >= severity_rank(threshold)


def summarize_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for finding in findings:
        sev = normalize_severity(str(finding.get("severity", "info")))
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _normalize_text(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    value = value.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\n":
            out.append(ch)
        elif 32 <= code <= 126:
            out.append(ch)
        elif code < 32 or code == 127:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch.encode("unicode_escape").decode("ascii"))
    return "".join(out)


def _normalize_inline(value: Any) -> str:
    return _normalize_text(value).replace("\n", " ").strip()


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return str(value)


def _safe_relpath(value: Any) -> str:
    text = _normalize_inline(value)
    if not text:
        return ""
    text = text.replace("\\", "/")
    # Avoid leaking absolute paths in reports when possible.
    if len(text) >= 3 and text[1:3] == ":/":
        # keep basename-ish tail if absolute windows path
        parts = [p for p in text.split("/") if p and not p.endswith(":")]
        return "/".join(parts[-3:]) if parts else text
    if text.startswith("/"):
        parts = [p for p in text.split("/") if p]
        return "/".join(parts[-3:]) if parts else text
    return text


def _finding_dict(finding: Any) -> dict[str, Any]:
    line = _get(finding, "line", 0)
    try:
        line = int(line or 0)
    except Exception:
        line = 0
    sev = _normalize_inline(_get(finding, "severity", "info")) or "info"
    try:
        sev = normalize_severity(sev)
    except ValueError:
        sev = "info"
    return {
        "code": _normalize_inline(_get(finding, "code", "")),
        "severity": sev,
        "title": _normalize_text(_get(finding, "title", "")),
        "file": _safe_relpath(_get(finding, "file", _get(finding, "path", ""))),
        "line": line,
        "evidence": _normalize_text(_get(finding, "evidence", "")),
        "recommendation": _normalize_text(_get(finding, "recommendation", "")),
    }


def _result_dict(result: Any) -> dict[str, Any]:
    findings_raw = _get(result, "findings", []) or []
    findings = [_finding_dict(f) for f in findings_raw]
    # Deterministic sort: severity desc, code, file, line, title.
    findings.sort(
        key=lambda f: (-SEVERITY_RANK.get(f["severity"], -1), f["code"], f["file"], f["line"], f["title"])
    )

    counts = summarize_counts(findings)
    scanned = _get(result, "scanned_files", _get(result, "files_scanned", 0))
    try:
        scanned = int(scanned or 0)
    except Exception:
        scanned = 0

    score = _get(result, "score", 0)
    try:
        score = max(0, min(100, int(score)))
    except Exception:
        score = 0
    grade = _normalize_inline(_get(result, "grade", "")) or "F"
    threshold = _normalize_inline(_get(result, "threshold", DEFAULT_THRESHOLD)) or DEFAULT_THRESHOLD
    try:
        threshold = normalize_severity(threshold)
    except ValueError:
        threshold = DEFAULT_THRESHOLD
    passed = bool(_get(result, "passed", False))
    root = _normalize_text(_get(result, "root", _get(result, "target", _get(result, "path", ""))))
    summary = _normalize_text(_get(result, "summary", ""))
    if not summary:
        total = len(findings)
        summary = (
            f"Scanned {scanned} file(s). Found {total} finding(s). "
            f"Score {score}/100 ({grade}). {'PASS' if passed else 'FAIL'} (threshold: {threshold})."
        )

    return {
        "tool": "vibeguard",
        "version": _normalize_inline(_get(result, "version", "")),
        "root": root,
        "scanned_files": scanned,
        "score": score,
        "grade": grade,
        "threshold": threshold,
        "passed": passed,
        "counts": counts,
        "summary": summary,
        "findings": findings,
    }

def render_json(result: Any) -> str:
    return json.dumps(_result_dict(result), indent=2, sort_keys=False, ensure_ascii=True) + "\n"


def _console_rule(char: str = "=", width: int = 72) -> str:
    return char * width


def render_console(result: Any) -> str:
    data = _result_dict(result)
    lines: list[str] = []
    lines.append(_console_rule("="))
    lines.append("VibeGuard Report (static scan)")
    lines.append(_console_rule("="))
    if data["root"]:
        lines.append(f"Target:    {data['root']}")
    lines.append(f"Files:     {data['scanned_files']}")
    lines.append(f"Score:     {data['score']}/100")
    lines.append(f"Grade:     {data['grade']}")
    lines.append(f"Threshold: {data['threshold']}")
    lines.append(f"Passed:    {'yes' if data['passed'] else 'no'}")
    counts = data["counts"]
    count_str = ", ".join(f"{k}={counts.get(k, 0)}" for k in SEVERITY_ORDER)
    lines.append(f"Findings:  {len(data['findings'])} ({count_str})")
    if data["summary"]:
        lines.append(f"Summary:   {data['summary']}")
    lines.append("")

    if not data["findings"]:
        lines.append("No findings. Ship carefully anyway.")
    else:
        lines.append("Findings:")
        for idx, f in enumerate(data["findings"], start=1):
            lines.append(_console_rule("-", 72))
            loc = f["file"] or "<unknown>"
            if f["line"] > 0:
                loc = f"{loc}:{f['line']}"
            lines.append(f"[{idx}] {f['code']} {f['severity'].upper()} - {f['title']}")
            lines.append(f"Location:  {loc}")
            if f["evidence"]:
                lines.append("Evidence:")
                for line in f["evidence"].split("\n"):
                    lines.append(f"  {line}")
            if f["recommendation"]:
                lines.append("Fix:")
                for line in f["recommendation"].split("\n"):
                    lines.append(f"  {line}")
    lines.append(_console_rule("="))
    return "\n".join(lines) + "\n"


def render_markdown(result: Any) -> str:
    data = _result_dict(result)
    lines: list[str] = []
    lines.append("# VibeGuard Report")
    lines.append("")
    lines.append("> Static, local-only scan. No code was executed. No network calls were made.")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    if data["root"]:
        lines.append(f"- **Target:** `{data['root']}`")
    lines.append(f"- **Files scanned:** {data['scanned_files']}")
    lines.append(f"- **Score:** {data['score']}/100")
    lines.append(f"- **Grade:** {data['grade']}")
    lines.append(f"- **Threshold:** `{data['threshold']}`")
    lines.append(f"- **Passed:** {'yes' if data['passed'] else 'no'}")
    counts = data["counts"]
    count_str = ", ".join(f"{k}={counts.get(k, 0)}" for k in SEVERITY_ORDER)
    lines.append(f"- **Findings:** {len(data['findings'])} ({count_str})")
    if data["summary"]:
        lines.append(f"- **Summary:** {data['summary']}")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not data["findings"]:
        lines.append("No findings detected by the current rule set.")
        lines.append("")
    else:
        for idx, f in enumerate(data["findings"], start=1):
            loc = f["file"] or "<unknown>"
            if f["line"] > 0:
                loc = f"{loc}:{f['line']}"
            lines.append(f"### {idx}. {f['code']} {f['severity'].upper()} - {f['title']}")
            lines.append("")
            lines.append(f"- **Location:** `{loc}`")
            lines.append("")
            if f["evidence"]:
                lines.append("**Evidence**")
                lines.append("")
                lines.append("```text")
                lines.append(f["evidence"])
                lines.append("```")
                lines.append("")
            if f["recommendation"]:
                lines.append("**Recommendation**")
                lines.append("")
                lines.append(f["recommendation"])
                lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _html_text(value: Any) -> str:
    return html.escape(_normalize_text(value), quote=True)


def _html_pre(value: Any) -> str:
    return html.escape(_normalize_text(value), quote=True)


def _html_inline(value: Any) -> str:
    return html.escape(_normalize_inline(value), quote=True)


def render_html(result: Any) -> str:
    data = _result_dict(result)
    title = "VibeGuard Report"
    rows: list[str] = []
    for idx, f in enumerate(data["findings"], start=1):
        loc = f["file"] or "<unknown>"
        if f["line"] > 0:
            loc = f"{loc}:{f['line']}"
        evidence_html = (
            f"<pre>{_html_pre(f['evidence'])}</pre>" if f["evidence"] else "<p class=\"muted\">No evidence captured.</p>"
        )
        rec_html = (
            f"<pre>{_html_pre(f['recommendation'])}</pre>"
            if f["recommendation"]
            else "<p class=\"muted\">No recommendation.</p>"
        )
        rows.append(
            "<section class=\"finding\">"
            f"<h3>{idx}. <code>{_html_text(f['code'])}</code> "
            f"<span class=\"sev sev-{_html_text(f['severity'])}\">{_html_text(f['severity'].upper())}</span> "
            f"- {_html_text(f['title'])}</h3>"
            f"<p><strong>Location:</strong> <code>{_html_text(loc)}</code></p>"
            f"<h4>Evidence</h4>{evidence_html}"
            f"<h4>Recommendation</h4>{rec_html}"
            "</section>"
        )

    findings_html = "\n".join(rows) if rows else "<p>No findings detected by the current rule set.</p>"
    counts = data["counts"]
    counts_html = " ".join(
        f"<span class=\"count\"><strong>{_html_text(k)}:</strong> {int(counts.get(k, 0))}</span>"
        for k in SEVERITY_ORDER
    )
    passed_text = "yes" if data["passed"] else "no"
    root_html = (
        f"<div><strong>Target</strong></div><div><code>{_html_text(data['root'])}</code></div>"
        if data["root"]
        else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>
    :root {{ color-scheme: light dark; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; margin: 2rem; line-height: 1.5; max-width: 1100px; }}
    code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
    pre {{ white-space: pre-wrap; word-break: break-word; padding: 0.75rem; border: 1px solid #8884; border-radius: 6px; background: #8881; }}
    .meta {{ display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1rem; }}
    .finding {{ border: 1px solid #8884; border-radius: 8px; padding: 1rem; margin: 1rem 0; }}
    .sev {{ display: inline-block; padding: 0.1rem 0.45rem; border-radius: 4px; font-size: 0.85em; border: 1px solid #8886; }}
    .sev-critical, .sev-high {{ font-weight: 700; }}
    .muted {{ color: #666; }}
    .counts {{ display: flex; flex-wrap: wrap; gap: 0.75rem; margin: 0.5rem 0; }}
    .banner {{ padding: 0.75rem 1rem; border: 1px solid #8884; border-radius: 6px; background: #8881; }}
  </style>
</head>
<body>
  <h1>VibeGuard Report</h1>
  <p class="banner">Static, local-only scan. No code was executed. No network calls were made.</p>
  <h2>Summary</h2>
  <div class="meta">
    {root_html}
    <div><strong>Files scanned</strong></div><div>{data['scanned_files']}</div>
    <div><strong>Score</strong></div><div>{data['score']}/100</div>
    <div><strong>Grade</strong></div><div>{_html_text(data['grade'])}</div>
    <div><strong>Threshold</strong></div><div><code>{_html_text(data['threshold'])}</code></div>
    <div><strong>Passed</strong></div><div>{_html_text(passed_text)}</div>
  </div>
  <p><strong>Summary:</strong> {_html_text(data['summary'])}</p>
  <div class="counts">{counts_html}</div>
  <h2>Findings ({len(data['findings'])})</h2>
  {findings_html}
</body>
</html>
"""


def _sarif_level(severity: str) -> str:
    sev = normalize_severity(severity)
    if sev in ("critical", "high"):
        return "error"
    if sev == "medium":
        return "warning"
    return "note"


def _sarif_security_severity(severity: str) -> str:
    mapping = {"critical": "9.0", "high": "8.0", "medium": "5.0", "low": "2.0", "info": "0.0"}
    return mapping.get(normalize_severity(severity), "0.0")


def render_sarif(result: Any) -> str:
    data = _result_dict(result)
    rules = []
    for rule in _RULE_META:
        rules.append(
            {
                "id": rule["id"],
                "name": rule["name"],
                "shortDescription": {"text": rule["short"]},
                "fullDescription": {"text": rule["full"]},
                "help": {"text": rule["help"], "markdown": rule["help"]},
                "defaultConfiguration": {"level": _sarif_level(rule["defaultSeverity"])},
                "properties": {
                    "security-severity": _sarif_security_severity(rule["defaultSeverity"]),
                    "tags": ["security", "vibeguard", "static-analysis"],
                },
            }
        )

    results = []
    for f in data["findings"]:
        rule_id = f.get("code", "") or "VG000"
        rule_meta = _RULE_BY_ID.get(rule_id, {})
        message_text = f.get("title", "") or rule_id
        if f.get("evidence"):
            message_text = f"{message_text}\n\nEvidence:\n{f['evidence']}"
        loc = f.get("file", "") or "unknown"
        physical: dict[str, Any] = {
            "artifactLocation": {"uri": loc.replace("\\", "/")},
        }
        if int(f.get("line", 0) or 0) > 0:
            physical["region"] = {"startLine": int(f["line"])}
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(f.get("severity", "info")),
                "message": {"text": message_text},
                "locations": [{"physicalLocation": physical}],
                "properties": {
                    "code": f.get("code", ""),
                    "severity": f.get("severity", "info"),
                    "title": f.get("title", ""),
                    "file": f.get("file", ""),
                    "line": f.get("line", 0),
                    "evidence": f.get("evidence", ""),
                    "recommendation": f.get("recommendation", ""),
                },
            }
        )

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VibeGuard",
                        "informationUri": "https://github.com/vibeguard/vibeguard",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "score": data["score"],
                            "grade": data["grade"],
                            "threshold": data["threshold"],
                            "passed": data["passed"],
                        },
                    }
                ],
                "results": results,
                "properties": {
                    "root": data["root"],
                    "score": data["score"],
                    "grade": data["grade"],
                    "threshold": data["threshold"],
                    "passed": data["passed"],
                    "scanned_files": data["scanned_files"],
                    "summary": data["summary"],
                    "counts": data["counts"],
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2, sort_keys=False, ensure_ascii=True) + "\n"


def render_report(result: Any, fmt: str = "console") -> str:
    fmt_norm = str(fmt).strip().lower()
    if fmt_norm == "console":
        return render_console(result)
    if fmt_norm == "json":
        return render_json(result)
    if fmt_norm in ("markdown", "md"):
        return render_markdown(result)
    if fmt_norm == "html":
        return render_html(result)
    if fmt_norm == "sarif":
        return render_sarif(result)
    raise ValueError(f"unknown format {fmt!r}; expected console, json, markdown, html, or sarif")
