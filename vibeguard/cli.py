"""Command-line interface for VibeGuard."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Any, Sequence

from . import __version__
from .pro import pro_status, require_pro
from .report import DEFAULT_THRESHOLD, normalize_severity, render_report, severity_at_or_above

VERSION_TEXT = f"vibeguard {__version__}"


def _load_scan_callable() -> Any:
    """Import the scanner entrypoint lazily.

    Supports a few likely names so the CLI stays compatible with the
    scanner module owned by another agent.
    """
    errors: list[str] = []
    try:
        from .scanner import scan_path as fn  # type: ignore

        return fn
    except Exception as exc:
        errors.append(f"scan_path: {exc}")
    try:
        from .scanner import scan as fn  # type: ignore

        return fn
    except Exception as exc:
        errors.append(f"scan: {exc}")
    raise RuntimeError(
        "unable to import scanner entrypoint (expected vibeguard.scanner.scan_path or scan): "
        + "; ".join(errors)
    )


def _run_scan(path: str, *, max_files: int) -> Any:
    scan_fn = _load_scan_callable()
    try:
        return scan_fn(path, max_files=max_files)
    except TypeError:
        # Fallback for simpler signatures.
        try:
            return scan_fn(path)
        except TypeError:
            return scan_fn(path=path, max_files=max_files)


def _get_findings(result: Any) -> list[Any]:
    findings = getattr(result, "findings", None)
    if findings is None and isinstance(result, dict):
        findings = result.get("findings", [])
    return list(findings or [])


def _set_field(result: Any, name: str, value: Any) -> None:
    if isinstance(result, dict):
        result[name] = value
        return
    try:
        setattr(result, name, value)
    except Exception:
        # Some result objects may be frozen/slots-only; ignore.
        pass


def _apply_threshold(result: Any, threshold: str) -> bool:
    findings = _get_findings(result)
    passed = True
    for finding in findings:
        sev = getattr(finding, "severity", None)
        if sev is None and isinstance(finding, dict):
            sev = finding.get("severity", "info")
        try:
            sev_norm = normalize_severity(str(sev))
        except Exception:
            # Unknown severity: fail safe.
            passed = False
            break
        if severity_at_or_above(sev_norm, threshold):
            passed = False
            break
    _set_field(result, "threshold", threshold)
    _set_field(result, "passed", passed)
    return passed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vibeguard",
        description=(
            "VibeGuard: fast static security scanner for vibe-coded projects. "
            "Local-only checks. No code execution. No network access."
        ),
    )
    parser.add_argument("--version", action="version", version=VERSION_TEXT)
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser(
        "scan",
        help="Scan a path for common deploy footguns.",
        description="Scan files for common security footguns before you ship.",
    )
    scan.add_argument("path", nargs="?", default=".", help="File or directory to scan (default: current directory).")
    scan.add_argument(
        "--format",
        choices=["console", "json", "markdown", "html", "sarif"],
        default="console",
        help="Report format (default: console).",
    )
    scan.add_argument("-o", "--output", help="Write report to FILE instead of stdout.")
    scan.add_argument(
        "--fail-on",
        default=DEFAULT_THRESHOLD,
        metavar="SEVERITY",
        help="Exit 1 when any finding meets or exceeds this severity (default: high).",
    )
    scan.add_argument(
        "--max-files",
        type=int,
        default=5000,
        help="Maximum number of files to scan (default: 5000).",
    )
    scan.add_argument(
        "--autofix",
        metavar="FILE",
        help="Pro (Insane): write deterministic autofix suggestions to FILE.",
    )

    sub.add_parser("pro", help="Show VibeGuard Pro (insane tier) status/info.")
    return parser


def _emit(text: str, output: str | None) -> None:
    if output:
        with open(output, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    else:
        sys.stdout.write(text)


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        threshold = normalize_severity(args.fail_on)
    except ValueError as exc:
        print(f"vibeguard scan: error: {exc}", file=sys.stderr)
        return 2

    try:
        max_files = int(args.max_files)
    except Exception:
        print("vibeguard scan: error: --max-files must be an integer", file=sys.stderr)
        return 2
    if max_files < 1:
        print("vibeguard scan: error: --max-files must be >= 1", file=sys.stderr)
        return 2

    try:
        result = _run_scan(args.path, max_files=max_files)
    except FileNotFoundError as exc:
        print(f"vibeguard scan: error: path not found: {exc}", file=sys.stderr)
        return 2
    except NotADirectoryError as exc:
        print(f"vibeguard scan: error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"vibeguard scan: error: {exc}", file=sys.stderr)
        return 2

    passed = _apply_threshold(result, threshold)

    if getattr(args, "autofix", None):
        ok, msg = require_pro("Autofix patch export")
        if not ok:
            print(f"vibeguard scan: error: {msg}", file=sys.stderr)
            return 2
        try:
            from .autofix import render_autofix
            outp = Path(args.autofix)
            if outp.parent and str(outp.parent) != ".":
                outp.parent.mkdir(parents=True, exist_ok=True)
            outp.write_text(render_autofix(result), encoding="utf-8")
            print(f"Autofix suggestions written: {args.autofix}")
        except Exception as exc:
            print(f"vibeguard scan: error: failed to write autofix: {exc}", file=sys.stderr)
            return 2

    try:
        report = render_report(result, args.format)
    except Exception as exc:
        print(f"vibeguard scan: error: failed to render report: {exc}", file=sys.stderr)
        return 2

    try:
        _emit(report, args.output)
    except Exception as exc:
        print(f"vibeguard scan: error: failed to write output: {exc}", file=sys.stderr)
        return 2

    return 0 if passed else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        return 2

    if not args.command:
        parser.print_help()
        return 2

    try:
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "pro":
            print(pro_status())
            return 0
        if args.command == "pro":
            print(pro_status())
            return 0
        parser.print_help()
        return 2
    except KeyboardInterrupt:
        print("vibeguard: interrupted", file=sys.stderr)
        return 2
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        print(str(code), file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"vibeguard: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
