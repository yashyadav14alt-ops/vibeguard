# VibeGuard MVP

Goal: fast, no-BS security scanner for "vibe-coded" projects. Static/local only. No network. Catches common deploy footguns.

## CLI
- `vibeguard scan [PATH] [--format console|json|markdown|html|sarif] [-o FILE] [--fail-on high] [--max-files 5000]`
- exit 0 pass, 1 findings>=threshold, 2 usage error

## Rules (heuristic, evidence-backed)
- VG001 Secret/key leaked in source or committed env file (high/critical)
- VG002 .env file present but not gitignored (high)
- VG003 Debug mode / dev secrets in config (medium/high)
- VG004 CORS wildcard / overly permissive CORS (medium)
- VG005 Hardcoded credential/password/token assignment (high)
- VG006 Dangerous execution sink (eval/exec/os.system/subprocess shell=True) (high)
- VG007 Possible SQL injection (string-concatenated SQL) (high/medium)
- VG008 Weak JWT/auth config (alg none, verify disabled, hardcoded jwt secret) (high)
- VG009 Insecure cookie/session defaults (secure/httpOnly missing when setting cookie) (medium) - only clear cases
- VG010 Frontend public env leaks secret (NEXT_PUBLIC_/VITE_ contains KEY/SECRET/TOKEN) (high)
- VG011 Weak password hashing (md5/sha1 used for password) (medium)
- VG012 Open redirect / unsafe redirect from user input (medium) - heuristic

## Design
- stdlib only, Python 3.10+
- Walk files, skip common vendor dirs (.git,node_modules,.venv,dist,build,__pycache__)
- Text files only; size cap
- Findings include code, severity, title, file, line, evidence(masked), recommendation
- Score 100-weights, grade A-F

## Safety
- Static analysis only. No code execution. No network.
- Redact secrets in evidence.
