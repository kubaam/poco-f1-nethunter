"""Pinned optional external adapter verifier with SHA-256 checking & graceful fallback."""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from models import AdapterStatus

DEFAULT_MANIFEST_PATH = Path(__file__).resolve().parent.parent / "adapters" / "manifest.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest(manifest_path: Path | None = None) -> list[dict]:
    path = manifest_path or DEFAULT_MANIFEST_PATH
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return list(data.get("adapters", []))


def check_adapters(
    manifest_path: Path | None = None,
    staged_archives: dict[str, Path] | None = None,
    which_fn=shutil.which,
) -> list[AdapterStatus]:
    """Probe optional adapters without making network calls; verify staged SHA-256 if provided."""
    specs = load_manifest(manifest_path)
    staged = staged_archives or {}
    results: list[AdapterStatus] = []

    for spec in specs:
        aid = spec["id"]
        binary_name = spec["requiredBinary"]
        expected_sha = spec["sha256"].lower()
        found_path = which_fn(binary_name)

        checksum_ok: bool | None = None
        if aid in staged and staged[aid].exists():
            actual_sha = sha256_file(staged[aid]).lower()
            checksum_ok = actual_sha == expected_sha
            state = "VERIFIED" if checksum_ok else "CHECKSUM_MISMATCH"
        elif found_path:
            state = "AVAILABLE"
        else:
            state = "FALLBACK_ACTIVE"

        results.append(
            AdapterStatus(
                id=aid,
                name=spec["name"],
                version=spec["version"],
                required_binary=binary_name,
                expected_sha256=expected_sha,
                license=spec.get("license", "UNKNOWN"),
                binary_found=bool(found_path),
                binary_path=found_path,
                checksum_verified=checksum_ok,
                state=state,
                what_it_checks=spec["whatItChecks"],
                fallback_behavior=spec["fallbackBehavior"],
            )
        )
    return results
