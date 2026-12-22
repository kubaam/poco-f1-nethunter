"""Deterministic unit tests for gpt/fix_gpt.py using synthetic 4096-byte UFS GPT images."""
from __future__ import annotations

import json
import struct
import sys
import uuid
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "gpt"))

import fix_gpt  # noqa: E402


def _make_entry(name: str, first_lba: int, last_lba: int, esz: int = 128) -> bytearray:
    e = bytearray(esz)
    e[0:16] = uuid.uuid4().bytes_le
    e[16:32] = uuid.uuid4().bytes_le
    struct.pack_into("<QQ", e, 32, first_lba, last_lba)
    encoded = name.encode("utf-16le")[:72]
    e[56:56 + len(encoded)] = encoded
    return e


def _build_synthetic_primary(disk_lbas: int = 4096) -> bytes:
    ss = fix_gpt.SS
    n_entries = 128
    esz = 128
    entry_lbas = (n_entries * esz + ss - 1) // ss
    first_usable = 2 + entry_lbas
    last_usable = disk_lbas - 1 - entry_lbas - 1

    ents = [bytearray(esz) for _ in range(n_entries)]
    ents[0] = _make_entry("boot", first_usable, first_usable + 15)
    ents[1] = _make_entry("userdata", first_usable + 16, first_usable + 500)
    ents[2] = _make_entry("win", first_usable + 501, first_usable + 700)
    ents[3] = _make_entry("esp", first_usable + 701, last_usable)
    table = b"".join(ents)

    hdr = bytearray(92)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<II", hdr, 8, 0x00010000, 92)
    struct.pack_into("<QQQQ", hdr, 24, 1, disk_lbas - 1, first_usable, last_usable)
    hdr[56:72] = uuid.uuid4().bytes_le
    struct.pack_into("<QII", hdr, 72, 2, n_entries, esz)
    struct.pack_into("<I", hdr, 88, zlib.crc32(table))
    struct.pack_into("<I", hdr, 16, zlib.crc32(hdr))

    protective_mbr = b"\0" * ss
    hdr_block = bytes(hdr) + b"\0" * (ss - len(hdr))
    table_padded = table + b"\0" * (entry_lbas * ss - len(table))
    return protective_mbr + hdr_block + table_padded


def test_audit_and_repair_synthetic_gpt(tmp_path: Path) -> None:
    disk_lbas = 4096
    prim_bytes = _build_synthetic_primary(disk_lbas)
    orig_path = tmp_path / "primary_orig.bin"
    orig_path.write_bytes(prim_bytes)

    pre_audit = fix_gpt.audit_gpt(prim_bytes, disk_lbas=disk_lbas)
    assert pre_audit.healthy
    assert set(pre_audit.removable_partitions) == {"win", "esp"}

    # Dry-run must not write output files
    rc_dry = fix_gpt.main([
        "repair", "--disk-lbas", str(disk_lbas),
        "--primary", str(orig_path),
        "--out-dir", str(tmp_path / "out"),
        "--dry-run", "--json",
    ])
    assert rc_dry == 0
    assert not (tmp_path / "out" / "primary_fixed.bin").exists()

    # Actual repair writes fixed images + SHA-256 rollback manifest
    rc_real = fix_gpt.main([
        "repair", "--disk-lbas", str(disk_lbas),
        "--primary", str(orig_path),
        "--out-dir", str(tmp_path / "out"),
    ])
    assert rc_real == 0
    p_fixed = (tmp_path / "out" / "primary_fixed.bin").read_bytes()
    b_fixed = (tmp_path / "out" / "backup_fixed.bin").read_bytes()
    fix_gpt.self_check(p_fixed, b_fixed, disk_lbas)

    post_audit = fix_gpt.audit_gpt(p_fixed, b_fixed, disk_lbas)
    assert post_audit.healthy
    assert post_audit.removable_partitions == []
    assert post_audit.backup_matches_primary is True

    manifest = json.loads((tmp_path / "out" / "gpt-rollback-manifest.json").read_text(encoding="utf-8"))
    assert len(manifest["artifacts"]["fixed_primary"]["sha256"]) == 64


def test_audit_detects_corrupt_crc() -> None:
    bad = bytearray(_build_synthetic_primary(4096))
    bad[fix_gpt.SS + 88] ^= 0xFF
    rep = fix_gpt.audit_gpt(bytes(bad))
    assert not rep.healthy
    assert any("CRC32" in err for err in rep.errors)
