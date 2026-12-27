# VibeGuard

**Ship fast. Don't ship secrets.**

VibeGuard is a fast, no-BS security scanner for vibe-coded projects. It catches the deploy footguns that slip in when you're moving quickly: leaked secrets, debug flags, permissive CORS, dangerous `eval`/shell sinks, sketchy SQL string building, weak auth settings, and other "please don't deploy this" mistakes.

It's built for the moment before `git push` or deploy — when you want a quick local sanity check without setting up a heavy security platform.

## What it is (and isn't)

- **Static and local-only.** VibeGuard reads files. It does not execute your code.
- **No network calls.** Nothing leaves your machine.
- **Heuristic.** It finds common risky patterns with evidence, but it is not a proof of security.
- **Fast.** Stdlib-only Python, no dependencies.

If VibeGuard reports nothing, that does **not** mean your app is secure. It means the current rule set didn't detect these specific footguns.

## Install

Requires Python 3.10+.

```bash
# from this repo
python -m pip install -e .

# or run without installing
python -m vibeguard scan .
```

## Usage

```bash
# Scan current directory (console output)
vibeguard scan .

# Scan a specific project
vibeguard scan path/to/project

# JSON report for CI/tooling
vibeguard scan . --format json -o vibeguard-report.json

# Markdown/HTML/SARIF
vibeguard scan . --format markdown -o vibeguard.md
vibeguard scan . --format html -o vibeguard.html
vibeguard scan . --format sarif -o vibeguard.sarif

# Fail the build on medium+ findings (default is high)
vibeguard scan . --fail-on medium

# Limit scan size
vibeguard scan . --max-files 5000
```

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | Scan completed and no findings met/exceeded `--fail-on` threshold |
| `1` | Findings met/exceeded the threshold (useful for CI) |
| `2` | Usage/runtime error (bad args, missing path, invalid format, etc.) |

## What it catches (MVP rules)

| Code | What | Default severity |
|---|---|---|
| `VG001` | Secret/key leaked in source or committed env file | high/critical |
| `VG002` | `.env` file present but not gitignored | high |
| `VG003` | Debug mode / dev secrets in config | medium/high |
| `VG004` | CORS wildcard / overly permissive CORS | medium |
| `VG005` | Hardcoded credential/password/token assignment | high |
| `VG006` | Dangerous execution sink (`eval`/`exec`/`os.system`/`shell=True`) | high |
| `VG007` | Possible SQL injection (string-concatenated SQL) | high/medium |
| `VG008` | Weak JWT/auth config (`alg none`, verify disabled, hardcoded secret) | high |
| `VG009` | Insecure cookie/session defaults (missing Secure/HttpOnly) | medium |
| `VG010` | Frontend public env leaks secret (`NEXT_PUBLIC_`/`VITE_` + secret-like name) | high |
| `VG011` | Weak password hashing (`md5`/`sha1` for passwords) | medium |
| `VG012` | Open redirect / unsafe redirect from user input | medium |

Rules are evidence-backed heuristics. Expect some false positives and false negatives.

## Example

The repo includes a tiny intentionally vulnerable demo app:

```bash
vibeguard scan examples/vuln_app
```

You should see findings like hardcoded credentials, debug mode, weak JWT secret, SQL string concatenation, dangerous command execution, and risky frontend/public env patterns.

## CI

Use the SARIF or JSON output in CI and fail on the severity you care about:

```bash
vibeguard scan . --format sarif -o vibeguard.sarif --fail-on high
```

GitHub Actions can upload SARIF results, or you can keep it simple and gate on the exit code.

## Safe by default

VibeGuard is designed to be safe to run on untrusted repos:

- No code execution
- No dependency installs
- No network access
- Reads text files only, with size/count limits
- Skips common vendor/build dirs (`.git`, `node_modules`, `.venv`, `dist`, `build`, `__pycache__`)
- Redacts/masks secret-like evidence in reports


## Free vs Pro

| | Free (MIT) | Pro (Insane) |
|---|---|---|
| Local static scan | Yes | Yes |
| Secrets/.env/debug/CORS/dangerous-sink rules | Yes | Yes |
| JSON/Markdown/HTML/SARIF reports | Yes | Yes |
| CI exit codes | Yes | Yes |
| AI autofix patches / PR suggestions | - | Yes |
| Deep dataflow/taint rules (framework-aware) | - | Yes |
| Org policy packs + custom rules | - | Yes |
| Continuous monitoring / PR bot | - | Yes |
| Team dashboard & trend history | - | Yes |

**Free CLI stays free (MIT).** Pro is the "insane" tier for teams shipping fast with AI ? contact: yashyadav14alt-ops@users.noreply.github.com.
## Limitations

- Static heuristics only; no taint analysis or runtime proof.
- Can miss vulnerabilities that require deeper dataflow/context.
- Can flag safe code (false positives) — review evidence before acting.
- Secrets detection is pattern-based; rotate any real exposed secret regardless of scanner output.
- Not a replacement for code review, dependency scanning, or a real AppSec program.

## Related tools

If you're building/pressure-testing agent workflows too, these related local tools may be useful:

- **AgentRecon** — recon/mapping for agent/tool surfaces.
- **AgentArena** — deterministic red-team simulation for agent/MCP tool setups.
- **AuthRage** — auth-flow testing / abuse-case checks.
- **PromptMap** — prompt-injection surface mapping.

## Development

```bash
python -m pytest -q
python -m vibeguard scan examples/vuln_app
```

## License

MIT. See [LICENSE](LICENSE).
