"""Static verification of shell syntax and defensive guardrail hygiene."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SHELL_DIRS = [
    ROOT / "app",
    ROOT / "postinstall",
    ROOT / "scripts",
    ROOT / "kernel",
]

FORBIDDEN_TOKENS = (
    "msfvenom",
    "airgeddon",
    "wifiphisher",
    "hostapd-mana",
    "aireplay-ng",
    "evil-winrm",
    "autoPwnWifi",
    "autoEvilTwinDeauth",
)


def _all_shell_scripts() -> list[Path]:
    scripts: list[Path] = []
    for d in SHELL_DIRS:
        if d.exists():
            scripts.extend(sorted(d.glob("*.sh")))
    for name in ("stage2.sh", "stage2b.sh"):
        p = ROOT / name
        if p.exists():
            scripts.append(p)
    return scripts


def test_shell_scripts_have_lf_and_valid_syntax() -> None:
    bash = shutil.which("bash")
    scripts = _all_shell_scripts()
    assert scripts, "No shell scripts found"
    for script in scripts:
        raw = script.read_bytes()
        assert b"\r\n" not in raw, f"CRLF line endings found in {script}"
        if bash and "WindowsApps" not in bash:
            proc = subprocess.run([bash, "-n", str(script)], capture_output=True, text=True)
            assert proc.returncode == 0, f"bash -n failed for {script}: {proc.stderr}"


def test_defensive_codebase_excludes_offensive_workflows() -> None:
    targets = list((ROOT / "app" / "app" / "src" / "main").rglob("*.kt"))
    targets.extend(list((ROOT / "nh-panel").glob("*.py")))
    targets.extend(list((ROOT / "postinstall").glob("*.sh")))
    for path in targets:
        text = path.read_text(encoding="utf-8", errors="ignore")
        for token in FORBIDDEN_TOKENS:
            assert token not in text, f"Forbidden offensive token '{token}' found in {path}"
