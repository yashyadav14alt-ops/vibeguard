from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterable

from .models import Finding, ScanResult
from .rules import RULES, SEVERITY_RANK, grade_for_score, severity_rank, weight_for_severity

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
    ".next",
    ".turbo",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".idea",
    ".vscode",
    "coverage",
}

# Only scan likely source/config/text files. This keeps noise and cost down.
TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".txt",
    ".md",
    ".html",
    ".htm",
    ".xml",
    ".vue",
    ".svelte",
    ".rb",
    ".php",
    ".go",
    ".java",
    ".cs",
    ".rs",
    ".sh",
    ".bat",
    ".ps1",
    ".sql",
    ".graphql",
    ".gql",
    ".dockerfile",
    ".properties",
    ".example",
    ".local",
    ".production",
    ".development",
    ".test",
}

SPECIAL_FILENAMES = {
    "dockerfile",
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".env.test",
    ".env.example",
    ".gitignore",
    "requirements.txt",
    "package.json",
    "settings.py",
    "config.py",
    "config.js",
    "next.config.js",
    "next.config.mjs",
    "vite.config.js",
    "vite.config.ts",
}

MAX_FILE_SIZE = 1_000_000  # 1 MB

PLACEHOLDER_RE = re.compile(
    r"^("
    r"xxx+|"
    r"changeme|change_me|replace_me|replaceme|"
    r"your[_\- ].*|"
    r"<.*>|"
    r"\$\{.*\}|"
    r"\$[A-Z0-9_]+|"
    r"%\([^)]+\)s|"
    r"example|sample|dummy|test|fake|placeholder|default|none|null|todo|tbd|password|secret|token|apikey|api_key"
    r")$",
    re.IGNORECASE,
)

# Values that are obviously not real secrets
PLACEHOLDER_CONTAINS = (
    "example",
    "sample",
    "dummy",
    "placeholder",
    "changeme",
    "replace",
    "your_",
    "your-",
    "your ",
    "<your",
    "xxxx",
    "fake",
    "test_",
    "TODO",
    "TBD",
    "INSERT_",
    "some_",
    "my_",
    "project_id",
)

ENV_LOOKUP_RE = re.compile(
    r"os\.(environ|getenv)\b|process\.env\b|env\(|ENV\[|getenv\(|config\(|settings\.",
    re.IGNORECASE,
)


def _is_placeholder(value: str) -> bool:
    v = value.strip().strip("\"'`")
    if not v:
        return True
    if PLACEHOLDER_RE.match(v):
        return True
    low = v.lower()
    if len(v) < 6:
        # short literals are usually not real secrets; avoids noise
        return True
    for token in PLACEHOLDER_CONTAINS:
        if token.lower() in low:
            return True
    # common templating forms
    if v.startswith("${") or v.startswith("$(") or v.startswith("{{") or v.startswith("{%"):
        return True
    # all same char / trivial
    if len(set(v)) <= 2:
        return True
    return False


def _is_real_secret_value(value: str) -> bool:
    v = value.strip().strip("\"'`")
    if _is_placeholder(v):
        return False
    # must have some entropy-ish content (letters+digits or long enough)
    if len(v) < 8:
        return False
    if re.fullmatch(r"[A-Za-z_]+", v):
        # plain words are unlikely to be secrets
        return False
    return True


def _redact(value: str, keep: int = 4) -> str:
    v = value.strip()
    if len(v) <= keep * 2:
        if len(v) <= 2:
            return "*" * len(v)
        return v[:1] + "*" * (len(v) - 2) + v[-1:]
    return v[:keep] + "..." + v[-keep:]


def _mask_evidence(line: str, secret: str | None = None) -> str:
    evidence = line.strip()
    if len(evidence) > 220:
        evidence = evidence[:220] + "..."
    if secret:
        secret = secret.strip().strip("\"'`")
        if secret and secret in evidence:
            evidence = evidence.replace(secret, _redact(secret))
    # also mask common inline assignments
    evidence = re.sub(
        r"(?i)(api[_-]?key|secret|token|password|passwd|pwd|private[_-]?key|client[_-]?secret|auth[_-]?token)\s*([:=])\s*([\"'`])([^\"'`\n]{4,})([\"'`])",
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{_redact(m.group(4))}{m.group(5)}",
        evidence,
    )
    # mask known token prefixes
    evidence = re.sub(r"\b(AKIA[0-9A-Z]{8})[0-9A-Z]{8}\b", lambda m: m.group(1) + "********", evidence)
    evidence = re.sub(r"\b(ghp_)[A-Za-z0-9]{20,}\b", lambda m: m.group(1) + "****REDACTED****", evidence)
    evidence = re.sub(r"\b(github_pat_)[A-Za-z0-9_]{20,}\b", lambda m: m.group(1) + "****REDACTED****", evidence)
    evidence = re.sub(r"\b(xox[baprs]-)[A-Za-z0-9-]{10,}\b", lambda m: m.group(1) + "****REDACTED****", evidence)
    evidence = re.sub(r"\b(sk_live_)[A-Za-z0-9]{10,}\b", lambda m: m.group(1) + "****REDACTED****", evidence)
    evidence = re.sub(r"\b(sk_test_)[A-Za-z0-9]{10,}\b", lambda m: m.group(1) + "****REDACTED****", evidence)
    evidence = re.sub(r"\b(sk-[A-Za-z0-9]{8})[A-Za-z0-9]{8,}\b", lambda m: m.group(1) + "****REDACTED****", evidence)
    evidence = re.sub(r"-----BEGIN ([A-Z ]*PRIVATE KEY)-----[\s\S]*?-----END \1-----", r"-----BEGIN \1-----...REDACTED...-----END \1-----", evidence)
    return evidence


def _relpath(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except Exception:
        return path.as_posix()


def _is_probably_binary(data: bytes) -> bool:
    if not data:
        return False
    if b"\x00" in data[:8192]:
        return True
    # high ratio of non-text bytes
    sample = data[:8192]
    textish = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13, 12))
    return textish / max(len(sample), 1) < 0.75


def _should_scan_file(path: Path) -> bool:
    name = path.name.lower()
    if name in SPECIAL_FILENAMES:
        return True
    # .env.* files
    if name.startswith(".env"):
        return True
    suffix = path.suffix.lower()
    if suffix in TEXT_EXTENSIONS:
        return True
    # extensionless Dockerfile/Makefile-like handled above; also allow common no-ext config
    if suffix == "" and name in {"dockerfile", "makefile", "procfile"}:
        return True
    return False


def _iter_files(root: Path, max_files: int) -> tuple[list[Path], int]:
    """Return (files_to_scan, files_scanned_count_candidate)."""
    selected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        # prune dirs in-place
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not d.startswith(".git")
        )
        filenames.sort()
        for fname in filenames:
            path = Path(dirpath) / fname
            if not _should_scan_file(path):
                continue
            try:
                if path.is_symlink():
                    continue
                size = path.stat().st_size
            except OSError:
                continue
            if size > MAX_FILE_SIZE:
                continue
            selected.append(path)
            if len(selected) >= max_files:
                return selected, len(selected)
    return selected, len(selected)


def _read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if _is_probably_binary(data):
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="ignore")


def _make_finding(rule_id: str, file: str, line: int, evidence: str, severity: str | None = None, title: str | None = None, recommendation: str | None = None, secret: str | None = None) -> Finding:
    rule = RULES.get(rule_id, {})
    return Finding(
        rule_id=rule_id,
        severity=severity or rule.get("severity", "medium"),
        title=title or rule.get("title", rule_id),
        file=file,
        line=line,
        evidence=_mask_evidence(evidence, secret=secret),
        recommendation=recommendation or rule.get("recommendation", ""),
    )


# -------------------------
# Rule detectors
# -------------------------

PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |)?PRIVATE KEY-----")
AWS_KEY_RE = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")
GITHUB_TOKEN_RE = re.compile(r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b")
SLACK_TOKEN_RE = re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")
STRIPE_KEY_RE = re.compile(r"\b(sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,})\b")
GOOGLE_API_RE = re.compile(r"\b(AIza[0-9A-Za-z\-_]{20,})\b")
OPENAI_KEY_RE = re.compile(r"\b(sk-[A-Za-z0-9]{20,})\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")

# generic secret assignment in env-like or code
GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|PRIVATE[_-]?KEY|CLIENT[_-]?SECRET|ACCESS[_-]?KEY|AUTH[_-]?TOKEN)[A-Z0-9_]*)\b\s*[:=]\s*[\"'`]?([^\"'`\n\r#]+)[\"'`]?"
)

# For .env lines like NAME=value
ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$")


def _is_env_like_file(path: Path) -> bool:
    name = path.name.lower()
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def detect_vg001(path: Path, root: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = _relpath(path, root)
    lines = text.splitlines()
    env_like = _is_env_like_file(path)

    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            # still allow private key markers
            if not PRIVATE_KEY_RE.search(line):
                continue

        # Private key blocks
        m = PRIVATE_KEY_RE.search(line)
        if m:
            findings.append(_make_finding(
                "VG001", rel, i, line,
                severity="critical",
                title="Private key material committed in source",
                secret="-----BEGIN",
            ))
            continue

        # Specific token formats
        for regex, label, sev in [
            (AWS_KEY_RE, "AWS access key", "critical"),
            (GITHUB_TOKEN_RE, "GitHub token", "critical"),
            (SLACK_TOKEN_RE, "Slack token", "critical"),
            (STRIPE_KEY_RE, "Stripe live secret key", "critical"),
            (OPENAI_KEY_RE, "API secret key", "critical"),
            (GOOGLE_API_RE, "Google API key", "high"),
        ]:
            m = regex.search(line)
            if m:
                secret = m.group(1)
                if _is_real_secret_value(secret):
                    findings.append(_make_finding(
                        "VG001", rel, i, line,
                        severity=sev,
                        title=f"{label} leaked in source",
                        secret=secret,
                    ))
                break
        else:
            # JWT-like hardcoded token (high signal only when assigned or in env-like files)
            m = JWT_RE.search(line)
            if m:
                token = m.group(0)
                if ("=" in line or ":" in line or env_like) and _is_real_secret_value(token):
                    findings.append(_make_finding(
                        "VG001", rel, i, line,
                        severity="high",
                        title="Hardcoded JWT/token leaked in source",
                        secret=token,
                    ))
                continue

            # Generic secret assignments. In env-like files, trust NAME=value strongly.
            if env_like:
                m = ENV_LINE_RE.match(line)
                if m:
                    name, raw_value = m.group(1), m.group(2).strip()
                    # strip quotes and inline comments
                    if raw_value and raw_value[0] in ('"', "'"):
                        q = raw_value[0]
                        end = raw_value.find(q, 1)
                        value = raw_value[1:end] if end != -1 else raw_value[1:]
                    else:
                        value = raw_value.split("#", 1)[0].strip()
                    if re.search(r"(?i)(api[_-]?key|secret|token|password|passwd|pwd|private[_-]?key|client[_-]?secret|access[_-]?key|auth[_-]?token)", name):
                        if _is_real_secret_value(value) and not ENV_LOOKUP_RE.search(value):
                            findings.append(_make_finding(
                                "VG001", rel, i, line,
                                severity="high",
                                title="Secret value committed in env file",
                                secret=value,
                            ))
                    continue

            # Generic assignment in code/config
            m = GENERIC_SECRET_ASSIGN_RE.search(line)
            if m:
                name, value = m.group(1), m.group(2).strip()
                # avoid matching env lookups and placeholders
                if ENV_LOOKUP_RE.search(line):
                    # allow only if the literal itself is assigned (e.g. default=) - skip to reduce noise
                    # but keep obvious `API_KEY = "abc..."` (no env lookup)
                    pass
                # If line contains an env lookup, ignore
                if ENV_LOOKUP_RE.search(line):
                    continue
                # ignore obvious non-secret config names
                if re.search(r"(?i)(public|example|sample|dummy|test)", name) and not re.search(r"(?i)(secret|password|private)", name):
                    continue
                # ignore values that look like code references
                if re.match(r"^[A-Za-z_][A-Za-z0-9_.\[\]\'\"]*$", value) and not any(c.isdigit() for c in value):
                    continue
                if _is_real_secret_value(value):
                    findings.append(_make_finding(
                        "VG001", rel, i, line,
                        severity="high",
                        title="Secret-like credential leaked in source",
                        secret=value,
                    ))

    return findings


def detect_vg002(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    env_files = []
    for name in [".env", ".env.local", ".env.production", ".env.development", ".env.test"]:
        p = root / name
        if p.exists() and p.is_file():
            env_files.append(p)
    # also catch other .env.* (but not .env.example)
    try:
        for p in root.iterdir():
            if p.is_file() and p.name.lower().startswith(".env") and p.name.lower() not in {".env.example", ".env.sample", ".env.template"}:
                if p not in env_files:
                    env_files.append(p)
    except OSError:
        pass

    if not env_files:
        return findings

    gitignore = root / ".gitignore"
    gitignore_text = ""
    if gitignore.exists() and gitignore.is_file():
        try:
            gitignore_text = gitignore.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            gitignore_text = ""

    def ignored_by_gitignore(name: str) -> bool:
        if not gitignore_text:
            return False
        # very small heuristic: look for exact name or .env* patterns
        for raw in gitignore_text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            # normalize
            pat = line.lstrip("/")
            if pat == name or pat == f"**/{name}":
                return True
            if pat in {".env", ".env*", ".env.*", "*.env", "**/.env", "**/.env*"}:
                # .env* does not cover .env.local? in gitignore it does match .env.local
                return True
            # simple wildcard handling
            if "*" in pat:
                # convert basic glob to regex
                rx = "^" + re.escape(pat).replace(r"\*", ".*") + "$"
                if re.match(rx, name):
                    return True
        return False

    for env_path in env_files:
        name = env_path.name
        if ignored_by_gitignore(name):
            continue
        # if gitignore ignores .env but file is .env.local, the .env pattern may not match depending; we checked
        # Also check common case: .env.local not covered by ".env" literal but is covered by ".env*"
        findings.append(_make_finding(
            "VG002",
            name,
            1,
            f"{name} exists but .gitignore is missing or does not ignore it",
            severity="high",
        ))
    return findings
 

def detect_vg003(path: Path, root: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = _relpath(path, root)
    name = path.name.lower()
    suffix = path.suffix.lower()
    config_like = (
        suffix in {".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".py", ".js", ".ts"}
        or name.startswith(".env")
        or "config" in name
        or "settings" in name
        or name in {"docker-compose.yml", "docker-compose.yaml"}
    )
    if not config_like:
        return findings

    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        # Python/Flask/Django debug
        m = re.search(r"\b(DEBUG|FLASK_DEBUG|DJANGO_DEBUG|APP_DEBUG)\b\s*[:=]\s*([\"']?)(true|1|yes|on)([\"']?)\b", stripped, re.IGNORECASE)
        if m:
            key = m.group(1).upper()
            val = m.group(3).lower()
            # avoid cases like "DEBUG=false" or comments handled; also avoid "DEBUG = os.getenv(...)"
            # ensure it's a literal true/1/yes/on
            findings.append(_make_finding(
                "VG003", rel, i, line,
                severity="high" if key in {"DEBUG", "DJANGO_DEBUG"} else "medium",
                title=f"Debug/development flag enabled ({key}={val})",
            ))
            continue

        # NODE_ENV not production (only explicit dev/test-ish values)
        m = re.search(r"\bNODE_ENV\b\s*[:=]\s*[\"']?(development|dev|local|test)[\"']?", stripped, re.IGNORECASE)
        if m:
            findings.append(_make_finding(
                "VG003", rel, i, line,
                severity="medium",
                title=f"NODE_ENV set to non-production value ({m.group(1)})",
            ))
            continue

        # Generic app env = development in env/yaml
        if suffix in {".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf"} or name.startswith(".env"):
            m = re.search(r"\b(APP_ENV|ENVIRONMENT|RAILS_ENV)\b\s*[:=]\s*[\"']?(development|dev|local)[\"']?", stripped, re.IGNORECASE)
            if m:
                findings.append(_make_finding(
                    "VG003", rel, i, line,
                    severity="medium",
                    title=f"Non-production environment setting ({m.group(1)}={m.group(2)})",
                ))
    return findings


def detect_vg004(path: Path, root: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = _relpath(path, root)
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        # Access-Control-Allow-Origin: *
        if re.search(r"Access-Control-Allow-Origin\s*['\"]?\s*[:=]\s*['\"]\*['\"]", stripped, re.IGNORECASE):
            findings.append(_make_finding("VG004", rel, i, line))
            continue
        if re.search(r"Access-Control-Allow-Origin\b.*\*", stripped, re.IGNORECASE) and ("*" in stripped):
            # more permissive match for header-setting code
            if re.search(r"['\"]\*['\"]", stripped):
                findings.append(_make_finding("VG004", rel, i, line))
                continue

        # cors origin '*'
        if re.search(r"\borigin\s*[:=]\s*['\"]\*['\"]", stripped, re.IGNORECASE):
            findings.append(_make_finding("VG004", rel, i, line))
            continue

        # allow_all_origins / CORS_ALLOW_ALL_ORIGINS = True
        if re.search(r"\b(CORS_ALLOW_ALL_ORIGINS|CORS_ORIGIN_ALLOW_ALL|ALLOW_ALL_ORIGINS)\b\s*[:=]\s*(true|1|yes)\b", stripped, re.IGNORECASE):
            findings.append(_make_finding("VG004", rel, i, line))
            continue

        # allow_origins=["*"] or origins: "*"
        if re.search(r"\ballow_origins\s*[:=]\s*\[?\s*['\"]\*['\"]\s*\]?", stripped, re.IGNORECASE):
            findings.append(_make_finding("VG004", rel, i, line))
            continue

        # flask-cors CORS(app, resources={r"/*": {"origins": "*"}}) or supports_credentials with wildcard
        if re.search(r"\bcors\s*\(.*['\"]\*['\"]", stripped, re.IGNORECASE) and "origin" in stripped.lower():
            findings.append(_make_finding("VG004", rel, i, line))
            continue

        # @cross_origin(origin='*')
        if re.search(r"@?cross_origin\s*\(.*origin\s*=\s*['\"]\*['\"]", stripped, re.IGNORECASE):
            findings.append(_make_finding("VG004", rel, i, line))
            continue

        # javascript cors middleware: app.use(cors()) with no options? too noisy; skip

    return findings


def detect_vg005(path: Path, root: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = _relpath(path, root)
    name = path.name.lower()
    env_like = _is_env_like_file(path)
    # Skip pure env files for VG005 because VG001 handles them; avoid duplicate noise.
    if env_like:
        return findings

    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        if ENV_LOOKUP_RE.search(stripped):
            continue

        # Assignment patterns: password = "literal", const apiKey = '...', TOKEN: "..."
        # Allow prefixes/suffixes like DB_PASSWORD, MY_API_KEY.
        m = re.search(
            r"(?i)\b[A-Za-z0-9_]*(password|passwd|pwd|secret|api[_-]?key|apikey|token|auth[_-]?token|client[_-]?secret|access[_-]?key|private[_-]?key)[A-Za-z0-9_]*\b\s*[:=]\s*([\"'`])([^\"'`\n]{4,})([\"'`])",
            stripped,
        )
        if not m:
            continue
        name_part = m.group(1)
        value = m.group(3)

        # ignore placeholders/examples
        if _is_placeholder(value):
            continue
        # ignore type annotations / comparisons / obvious non-literals
        if re.search(r"==|!=|===|!==", stripped[: m.start() + 1]):
            continue
        # ignore dict/key lookups like headers["Authorization"] = token (token is var, but we only match literals)
        # ignore common false positives
        if re.search(r"(?i)\b(format|pattern|schema|example|description|label|placeholder|help_text|message|regex)\b\s*[:=]", stripped):
            continue
        # ignore if value looks like a format string / template only
        if value.startswith("{") and value.endswith("}"):
            continue
        # avoid password = "" / password = "password" etc (placeholder handled)
        # avoid very generic 'token' in parser contexts
        if name_part.lower() == "token" and re.search(r"(?i)(csrf|xsrf|jwt_header|bearer|split|parse|auth_header)", stripped):
            continue

        if _is_real_secret_value(value):
            findings.append(_make_finding("VG005", rel, i, line, secret=value))

    return findings


def detect_vg006(path: Path, root: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = _relpath(path, root)
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue

        patterns = [
            (r"\beval\s*\(", "Use of eval() execution sink"),
            (r"\bexec\s*\(", "Use of exec() execution sink"),
            (r"\bos\.system\s*\(", "Use of os.system() command execution"),
            (r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\(.*\bshell\s*=\s*True\b", "subprocess call with shell=True"),
            (r"\bchild_process\.exec\s*\(", "Use of child_process.exec()"),
            (r"\bchild_process\.execSync\s*\(", "Use of child_process.execSync()"),
            (r"\bRuntime\.getRuntime\(\)\.exec\s*\(", "Use of Runtime.exec()"),
        ]
        for pat, title in patterns:
            if re.search(pat, stripped):
                # reduce false positive for eval in webpack/build tool mentions? unlikely in source
                # avoid re.exec / regex.exec false positive
                if "eval(" in pat and re.search(r"\b(re|regex|regexp)\.eval\b", stripped, re.IGNORECASE):
                    continue
                # avoid model.eval() in ML code
                if "eval(" in pat and re.search(r"\.\s*eval\s*\(\s*\)", stripped):
                    continue
                findings.append(_make_finding("VG006", rel, i, line, title=title))
                break
    return findings


SQL_KEYWORD_RE = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)


def detect_vg007(path: Path, root: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = _relpath(path, root)
    lines = text.splitlines()

    # also check multi-line simple cases by looking at individual lines first
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        if not SQL_KEYWORD_RE.search(stripped):
            # also catch f"..." where SELECT appears
            pass
        # must look like it contains SQL
        if not SQL_KEYWORD_RE.search(stripped):
            continue

        # concatenation / interpolation indicators
        has_concat = bool(re.search(r"(\+\s*[A-Za-z_\(]|\b[A-Za-z_][A-Za-z0-9_]*\s*\+\s*['\"])", stripped))
        has_fstring = bool(re.search(r"""\bf["'].*\{.*\}.*["']""", stripped))
        has_format = bool(re.search(r"\.format\s*\(", stripped) and ("{" in stripped or "}" in stripped))
        has_percent = bool(re.search(r"%\s*\(|%\s*[A-Za-z_]", stripped) and re.search(r"['\"].*%s.*['\"]", stripped))
        has_template = bool(re.search(r"`[^`]*\$\{[^}]+\}[^`]*`", stripped) and SQL_KEYWORD_RE.search(stripped))

        if not (has_concat or has_fstring or has_format or has_percent or has_template):
            continue

        # avoid parameterized query patterns
        if re.search(r"\b(execute|executemany|query)\s*\([^,]+,\s*(\(|\[|\{|[A-Za-z_])", stripped):
            # could still be bad, but likely parameterized; skip if it also has placeholders
            if re.search(r"(\?|%s|:[A-Za-z_][A-Za-z0-9_]*)", stripped):
                continue

        sev = "high"
        findings.append(_make_finding("VG007", rel, i, line, severity=sev))
    return findings


def detect_vg008(path: Path, root: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = _relpath(path, root)
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        # jwt.decode verify False
        if re.search(r"\bjwt\.decode\s*\(", stripped):
            if re.search(r"verify\s*=\s*False", stripped) or re.search(r"options\s*=\s*\{[^}]*['\"]verify_signature['\"]\s*:\s*False", stripped):
                findings.append(_make_finding("VG008", rel, i, line, title="JWT verification disabled (verify=False)"))
                continue
            # algorithms=["none"] / algorithm none
            if re.search(r"algorithms?\s*=\s*\[?\s*['\"]none['\"]", stripped, re.IGNORECASE):
                findings.append(_make_finding("VG008", rel, i, line, title="JWT allows 'none' algorithm"))
                continue

        # jsonwebtoken.verify(..., { algorithms: ['none'] }) or alg none
        if re.search(r"algorithm\s*[:=]\s*['\"]none['\"]", stripped, re.IGNORECASE):
            findings.append(_make_finding("VG008", rel, i, line, title="JWT/auth configured with algorithm 'none'"))
            continue

        # hardcoded jwt secret
        if re.search(r"\bjwt\.(sign|encode)\s*\(", stripped):
            # jwt.sign(payload, "hardcoded")
            m = re.search(r"\bjwt\.(?:sign|encode)\s*\([^,]+,\s*([\"'`])([^\"'`\n]{1,})([\"'`])", stripped)
            if m:
                secret = m.group(2)
                if not ENV_LOOKUP_RE.search(stripped) and not _is_placeholder(secret):
                    findings.append(_make_finding("VG008", rel, i, line, title="Hardcoded JWT signing secret", secret=secret))
                    continue
        # jsonwebtoken sign(payload, 'secret', ...)
        if re.search(r"\b(sign|verify)\s*\(", stripped) and re.search(r"jwt|jsonwebtoken", text[: max(0, text.find(stripped))][-200:] + stripped, re.IGNORECASE):
            m = re.search(r"\b(?:sign|verify)\s*\([^,]+,\s*([\"'`])([^\"'`\n]{1,})([\"'`])", stripped)
            if m and not ENV_LOOKUP_RE.search(stripped):
                secret = m.group(2)
                if not _is_placeholder(secret) and len(secret) < 64:
                    # likely hardcoded secret
                    findings.append(_make_finding("VG008", rel, i, line, title="Hardcoded JWT secret literal", secret=secret))
                    continue

        # hardcoded secret in config named jwt secret
        m = re.search(r"(?i)\b(jwt[_-]?secret|jwt[_-]?key)\b\s*[:=]\s*([\"'`])([^\"'`\n]{3,})([\"'`])", stripped)
        if m and not ENV_LOOKUP_RE.search(stripped):
            secret = m.group(3)
            if not _is_placeholder(secret):
                findings.append(_make_finding("VG008", rel, i, line, title="Hardcoded JWT secret", secret=secret))
                continue

    return findings


def detect_vg009(path: Path, root: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = _relpath(path, root)
    lines = text.splitlines()
    # Heuristic: flag clear cases of set_cookie without secure/httponly/samesite.
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        # Python/Flask/Django style set_cookie
        if re.search(r"\bset_cookie\s*\(", stripped):
            low = stripped.lower()
            # ignore if it's clearly setting deletion
            if "max_age=0" in low or "expires=0" in low:
                continue
            missing = []
            if "httponly" not in low:
                missing.append("HttpOnly")
            if "secure" not in low:
                missing.append("Secure")
            if "samesite" not in low:
                missing.append("SameSite")
            # only flag when clearly missing at least two, or missing httponly+secure
            if len(missing) >= 2:
                findings.append(_make_finding(
                    "VG009", rel, i, line,
                    title=f"Cookie set without {', '.join(missing)}",
                ))
            continue

        # Express res.cookie with missing options
        m = re.search(r"\b(?:res|response)\.cookie\s*\(", stripped)
        if m:
            low = stripped.lower()
            if "httponly" not in low or "secure" not in low:
                # if options object present but missing flags
                if "{" in stripped:
                    missing = []
                    if "httponly" not in low:
                        missing.append("HttpOnly")
                    if "secure" not in low:
                        missing.append("Secure")
                    if "samesite" not in low:
                        missing.append("SameSite")
                    if len(missing) >= 2:
                        findings.append(_make_finding(
                            "VG009", rel, i, line,
                            title=f"Cookie set without {', '.join(missing)}",
                        ))
                else:
                    # no options object at all
                    findings.append(_make_finding(
                        "VG009", rel, i, line,
                        title="Cookie set without security options (Secure/HttpOnly/SameSite)",
                    ))
            continue

        # document.cookie assignment (usually insecure)
        if re.search(r"\bdocument\.cookie\s*=", stripped):
            low = stripped.lower()
            if "httponly" in low:
                # nonsense but ignore
                pass
            # JS cookies can't be HttpOnly, but setting sensitive cookie in JS is still risky; only flag clear session/auth names
            if re.search(r"(?i)(session|auth|token|jwt|sid)", stripped):
                findings.append(_make_finding(
                    "VG009", rel, i, line,
                    title="Sensitive cookie set via document.cookie (not HttpOnly)",
                ))
    return findings


def detect_vg010(path: Path, root: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = _relpath(path, root)
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        # Match public env names containing sensitive words
        m = re.search(r"\b((?:NEXT_PUBLIC|VITE)_[A-Z0-9_]*(?:SECRET|PRIVATE|KEY|TOKEN|PASSWORD)[A-Z0-9_]*)\b\s*[:=]\s*([\"'`]?)([^\"'`\n\r#]+)([\"'`]?)", stripped, re.IGNORECASE)
        if not m:
            continue
        name = m.group(1)
        value = m.group(3).strip()
        # skip empty / obvious placeholders / env lookups
        if not value:
            continue
        if ENV_LOOKUP_RE.search(value):
            continue
        if _is_placeholder(value):
            continue
        # ignore boolean/URL-like public config that isn't secret
        if value.lower() in {"true", "false", "1", "0"}:
            continue
        # must look like a realish value
        if not _is_real_secret_value(value):
            continue
        findings.append(_make_finding("VG010", rel, i, line, title=f"Public frontend env var exposes secret-like value ({name})", secret=value))
    return findings


def detect_vg011(path: Path, root: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = _relpath(path, root)
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        # Look for md5/sha1 usage in password context
        if re.search(r"\b(hashlib\.)?(md5|sha1)\s*\(", stripped, re.IGNORECASE) or re.search(r"\bcrypto\.createHash\s*\(\s*['\"](md5|sha1)['\"]\s*\)", stripped, re.IGNORECASE):
            low = stripped.lower()
            context_window = "\n".join(lines[max(0, i - 4): min(len(lines), i + 2)]).lower()
            if "password" in low or "passwd" in low or "pwd" in low or "password" in context_window:
                findings.append(_make_finding("VG011", rel, i, line, title="Weak hash (MD5/SHA1) used in password context"))
                continue
            # also flag explicit "hash password" nearby
            if re.search(r"(?i)hash[_\- ]?(pw|pass|password)", context_window):
                findings.append(_make_finding("VG011", rel, i, line, title="Weak hash (MD5/SHA1) used in password context"))
                continue
    return findings


def detect_vg012(path: Path, root: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = _relpath(path, root)
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        # obvious patterns: redirect(request.args.get("next")) / redirect(req.query.url) / res.redirect(req.params.return)
        # Python/Flask
        m = re.search(r"\b(redirect|send_redirect)\s*\(\s*(request\.(?:args|values|form|GET|POST)\.get\s*\(\s*['\"]([^'\"]+)['\"]|request\.(?:args|values|form|GET|POST)\[['\"]([^'\"]+)['\"]\])", stripped)
        if m:
            param = m.group(3) or m.group(4) or "user-controlled"
            if not _has_redirect_validation_nearby(lines, i):
                findings.append(_make_finding("VG012", rel, i, line, title=f"Possible open redirect from request parameter '{param}'"))
            continue

        # Express/JS
        m = re.search(r"\b(?:res|response)\.redirect\s*\(\s*(?:req\.(?:query|params|body)\.(?:[\w$]+)|req\.(?:query|params|body)\[['\"]([^'\"]+)['\"]\])", stripped)
        if m:
            param = m.group(1) or "user-controlled"
            if not _has_redirect_validation_nearby(lines, i):
                findings.append(_make_finding("VG012", rel, i, line, title=f"Possible open redirect from request parameter '{param}'"))
            continue

        # location header from request param
        m = re.search(r"(?i)(?:Location|setHeader\(\s*['\"]Location['\"]\s*,)\s*[:=,]?\s*(?:request\.(?:args|values|GET|query)\.get\s*\(|req\.(?:query|params|body)\.)", stripped)
        if m:
            if not _has_redirect_validation_nearby(lines, i):
                findings.append(_make_finding("VG012", rel, i, line, title="Possible open redirect via Location header from user input"))
            continue

        # Two-step heuristic: target = request.args.get('next'); ... redirect(target)
        m = re.search(r"\b(?:redirect|send_redirect|res\.redirect|response\.redirect)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", stripped)
        if m:
            var = m.group(1)
            window_start = max(0, i - 8)
            window = "\n".join(lines[window_start:i - 1])
            # was var assigned from a user-controlled request param?
            assigned_from_req = re.search(
                rf"\b{re.escape(var)}\b\s*=\s*(?:request\.(?:args|values|form|GET|POST)\.get\s*\(\s*['\"]([^'\"]+)['\"]|request\.(?:args|values|form|GET|POST)\[['\"]([^'\"]+)['\"]\]|req\.(?:query|params|body)(?:\.(?:[\w$]+)|\[['\"]([^'\"]+)['\"]\]))",
                window,
            )
            if assigned_from_req:
                param = next((g for g in assigned_from_req.groups() if g), "user-controlled")
                if not _has_redirect_validation_nearby(lines, i):
                    findings.append(_make_finding("VG012", rel, i, line, title=f"Possible open redirect from request parameter '{param}'"))
            continue

    return findings


def _has_redirect_validation_nearby(lines: list[str], line_no: int, window: int = 6) -> bool:
    start = max(0, line_no - 1 - window)
    end = min(len(lines), line_no - 1 + 2)
    chunk = "\n".join(lines[start:end]).lower()
    checks = [
        "is_safe_url",
        "issafeurl",
        "allowlist",
        "whitelist",
        "allowed_hosts",
        "startswith('/')",
        "startswith(\"/\")",
        "startswith('/')",
        "url_has_allowed_host_and_scheme",
        "is_relative",
        "validator",
        "validate",
        "sameorigin",
        "same_origin",
    ]
    return any(c.lower() in chunk for c in checks)


# -------------------------
# Main scan
# -------------------------

_DETECTORS = [
    detect_vg001,
    detect_vg003,
    detect_vg004,
    detect_vg005,
    detect_vg006,
    detect_vg007,
    detect_vg008,
    detect_vg009,
    detect_vg010,
    detect_vg011,
    detect_vg012,
]


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int, str]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file, f.line, f.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    # stable sort by severity desc then file/line
    out.sort(key=lambda f: (-severity_rank(f.severity), f.file, f.line, f.rule_id))
    return out


def _compute_score(findings: list[Finding]) -> int:
    total = 0
    for f in findings:
        total += weight_for_severity(f.severity)
    score = 100 - total
    if score < 0:
        score = 0
    if score > 100:
        score = 100
    return score


def scan_path(root: str | Path, max_files: int = 5000, fail_on: str = "high") -> ScanResult:
    """Scan a file or directory for common vibe-coding security footguns.

    Args:
        root: File or directory to scan.
        max_files: Maximum number of text files to analyze.
        fail_on: Minimum severity that causes passed=False (default: high).

    Returns:
        ScanResult with findings, score, grade, and pass/fail status.
    """
    root_path = Path(root).resolve()
    threshold = (fail_on or "high").lower().strip()
    if threshold not in SEVERITY_RANK:
        threshold = "high"

    if not root_path.exists():
        # return empty result; CLI can handle as usage error if desired
        result = ScanResult(
            root=str(root_path),
            files_scanned=0,
            findings=[],
            score=100,
            grade="A",
            passed=True,
            threshold=threshold,
        )
        return result

    findings: list[Finding] = []
    files_scanned = 0

    if root_path.is_file():
        files = [root_path]
    else:
        # VG002 is directory-level
        findings.extend(detect_vg002(root_path))
        files, _ = _iter_files(root_path, max_files=max_files)

    for path in files:
        if files_scanned >= max_files:
            break
        text = _read_text(path)
        if text is None:
            continue
        files_scanned += 1

        # skip very large line-less blobs
        if len(text) > MAX_FILE_SIZE:
            continue

        for detector in _DETECTORS:
            try:
                found = detector(path, root_path if root_path.is_dir() else path.parent, text)
            except Exception:
                # Scanner should be resilient; never crash on a weird file.
                found = []
            if found:
                findings.extend(found)

    findings = _dedupe_findings(findings)
    score = _compute_score(findings)
    grade = grade_for_score(score)

    threshold_rank = severity_rank(threshold)
    passed = not any(severity_rank(f.severity) >= threshold_rank for f in findings)

    return ScanResult(
        root=str(root_path),
        files_scanned=files_scanned,
        findings=findings,
        score=score,
        grade=grade,
        passed=passed,
        threshold=threshold,
    )
