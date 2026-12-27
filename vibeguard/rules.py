from __future__ import annotations

from typing import Any

# Severity weights (deducted from 100)
WEIGHTS: dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 1,
}

# Higher number = more severe
SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


RULES: dict[str, dict[str, Any]] = {
    "VG001": {
        "id": "VG001",
        "title": "Secret or API key leaked in source",
        "severity": "high",
        "description": "Detects common API keys, tokens, private keys, or passwords in source/config files.",
        "recommendation": "Remove the secret from source, rotate it, and load it from a secret manager or environment variable.",
    },
    "VG002": {
        "id": "VG002",
        "title": "Environment file present but not ignored by git",
        "severity": "high",
        "description": "A .env-style file exists but .gitignore is missing or does not ignore it.",
        "recommendation": "Add the env file pattern to .gitignore and ensure secrets are not committed.",
    },
    "VG003": {
        "id": "VG003",
        "title": "Debug mode enabled in config",
        "severity": "medium",
        "description": "Detects debug/development flags enabled in config-like files.",
        "recommendation": "Disable debug mode in production configuration and use environment-specific settings.",
    },
    "VG004": {
        "id": "VG004",
        "title": "Overly permissive CORS configuration",
        "severity": "medium",
        "description": "Detects wildcard CORS origins or allow-all CORS settings.",
        "recommendation": "Restrict CORS to trusted origins and avoid wildcard credentials-compatible configurations.",
    },
    "VG005": {
        "id": "VG005",
        "title": "Hardcoded credential assignment",
        "severity": "high",
        "description": "Detects literal password/secret/token/api key assignments in code.",
        "recommendation": "Move credentials to environment variables or a secret manager; do not hardcode literals.",
    },
    "VG006": {
        "id": "VG006",
        "title": "Dangerous execution sink",
        "severity": "high",
        "description": "Detects use of eval/exec/os.system/subprocess shell execution or child_process.exec.",
        "recommendation": "Avoid dynamic code/command execution. Use safe APIs, allowlists, and argument arrays without shells.",
    },
    "VG007": {
        "id": "VG007",
        "title": "Possible SQL injection via string-built query",
        "severity": "high",
        "description": "Detects SQL queries built via concatenation or f-strings with untrusted input patterns.",
        "recommendation": "Use parameterized queries/prepared statements instead of string-built SQL.",
    },
    "VG008": {
        "id": "VG008",
        "title": "Weak JWT or auth token configuration",
        "severity": "high",
        "description": "Detects JWT verification disabled, algorithm none, or hardcoded weak JWT secrets.",
        "recommendation": "Verify JWT signatures, disallow 'none' algorithm, and use strong secrets from secure storage.",
    },
    "VG009": {
        "id": "VG009",
        "title": "Insecure cookie/session default",
        "severity": "medium",
        "description": "Detects clear cases where cookies are set without Secure/HttpOnly/SameSite protections.",
        "recommendation": "Set Secure, HttpOnly, and an appropriate SameSite attribute on sensitive cookies.",
    },
    "VG010": {
        "id": "VG010",
        "title": "Public frontend env exposes secret-like value",
        "severity": "high",
        "description": "Detects NEXT_PUBLIC_/VITE_ variables with secret-like names assigned real-looking values.",
        "recommendation": "Never expose secrets in public frontend env vars. Move them to server-side-only configuration.",
    },
    "VG011": {
        "id": "VG011",
        "title": "Weak password hashing algorithm",
        "severity": "medium",
        "description": "Detects MD5/SHA1 used in password-related contexts.",
        "recommendation": "Use a password hashing algorithm like Argon2, bcrypt, scrypt, or PBKDF2 with appropriate parameters.",
    },
    "VG012": {
        "id": "VG012",
        "title": "Possible open redirect from user input",
        "severity": "medium",
        "description": "Detects redirects that appear to use user-controlled input without validation.",
        "recommendation": "Validate redirect targets against an allowlist or only permit relative paths.",
    },
}


def get_rule(rule_id: str) -> dict[str, Any]:
    return RULES.get(rule_id, {"id": rule_id, "title": rule_id, "severity": "info", "recommendation": ""})


def severity_rank(severity: str) -> int:
    return SEVERITY_RANK.get(severity.lower(), 0)


def weight_for_severity(severity: str) -> int:
    return WEIGHTS.get(severity.lower(), 1)


def grade_for_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def normalize_severity(value: str) -> str:
    v = value.lower().strip()
    return v if v in SEVERITY_RANK else "info"
