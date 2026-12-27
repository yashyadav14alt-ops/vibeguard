from __future__ import annotations
import os
from pathlib import Path

PRODUCT = "VibeGuard"
PRO_ENV = "VIBEGUARD_LICENSE_KEY"
PRO_FILE = Path.home() / ".config" / "vibeguard" / "license.key"
UPGRADE_URL = "mailto:yashyadav14alt-ops@users.noreply.github.com?subject=VibeGuard%20Pro%20(Insane)%20Access"


def load_license_key() -> str | None:
    key = (os.environ.get(PRO_ENV) or "").strip()
    if key:
        return key
    try:
        if PRO_FILE.exists():
            key = PRO_FILE.read_text(encoding="utf-8", errors="ignore").strip()
            return key or None
    except Exception:
        return None
    return None


def is_pro_active() -> bool:
    key = load_license_key()
    return bool(key)


def pro_status() -> str:
    key = load_license_key()
    if key:
        masked = key[:6] + "..." + key[-4:] if len(key) > 12 else "***"
        return f"{PRODUCT} Pro: ACTIVE (license key: {masked})"
    return (
        f"{PRODUCT} Pro: not active\n\n"
        "Free (MIT): local scan, core rules, console/JSON/Markdown/HTML/SARIF, CI exit codes.\n"
        "Pro (Insane): AI autofix patch export, deep taint/dataflow rules, org policy packs, PR bot/monitoring, team dashboard.\n\n"
        f"Activate: set {PRO_ENV}=<your-key> or put key in {PRO_FILE}\n"
        f"Get Pro: {UPGRADE_URL}"
    )


def require_pro(feature: str) -> tuple[bool, str]:
    if is_pro_active():
        return True, ""
    return False, (
        f"{feature} is a VibeGuard Pro (Insane) feature.\n"
        f"Free scan still works. Activate Pro with {PRO_ENV} or {PRO_FILE}.\n"
        f"Get access: {UPGRADE_URL}"
    )
