from __future__ import annotations
from typing import Any, Dict, List

SUGGESTIONS = {
    "VG001": "Move the secret to an environment variable/secret manager and rotate the exposed value.",
    "VG002": "Add `.env` patterns to `.gitignore` and remove committed env files from git history if needed.",
    "VG003": "Disable debug flags in production configs; gate by environment.",
    "VG004": "Replace wildcard CORS with an explicit allowlist of trusted origins.",
    "VG005": "Replace hardcoded credentials with env/secret-manager lookups.",
    "VG006": "Avoid eval/exec/shell=True; use safe APIs and argument lists.",
    "VG007": "Use parameterized queries / ORM bindings instead of string-built SQL.",
    "VG008": "Enforce JWT verification, strong algorithms, and non-hardcoded secrets.",
    "VG009": "Set cookies with Secure, HttpOnly, and SameSite as appropriate.",
    "VG010": "Never expose secrets via NEXT_PUBLIC_/VITE_ env vars; keep secrets server-side.",
    "VG011": "Use a password KDF (bcrypt/scrypt/argon2), not md5/sha1.",
    "VG012": "Validate redirect targets against an allowlist or allow only relative paths.",
}

def _get(obj: Any, key: str, default=None):
    if isinstance(obj, dict): return obj.get(key, default)
    return getattr(obj, key, default)

def render_autofix(result: Any) -> str:
    findings = _get(result, "findings", []) or []
    lines: List[str] = []
    lines.append("# VibeGuard Pro Autofix Suggestions")
    lines.append("")
    lines.append("Deterministic suggestions based on detected findings. Review before applying.")
    lines.append("")
    if not findings:
        lines.append("No findings. No fixes needed.")
        return "\n".join(lines) + "\n"
    for i, f in enumerate(findings, 1):
        if isinstance(f, dict):
            d = f
        else:
            d = getattr(f, "__dict__", {})
        rid = d.get("rule_id") or d.get("code") or "UNKNOWN"
        title = d.get("title") or "Finding"
        file = d.get("file") or ""
        line = d.get("line")
        loc = f"{file}:{line}" if file and line else file or "(unknown)"
        suggestion = SUGGESTIONS.get(str(rid), d.get("recommendation") or "Review and fix manually.")
        lines.append(f"## {i}. {rid} - {title}")
        lines.append(f"- Location: `{loc}`")
        lines.append(f"- Suggested fix: {suggestion}")
        if d.get("evidence"):
            lines.append(f"- Evidence: `{d.get('evidence')}`")
        lines.append("")
    return "\n".join(lines)
