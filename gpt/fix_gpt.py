"""GPT storage health auditor and repair tool for 4096-byte UFS LUN0 tables.

Supports:
  - Read-only GPT health auditing (CRC32, overlaps, backup alignment, legacy Win/ESP detection).
  - Non-destructive dry-run repair planning and SHA-256 rollback manifest generation.
  - Poco F1 (beryllium) userdata expansion by removing leftover Windows-on-ARM partitions (win, esp).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import uuid
import zlib
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

SS = 4096
REMOVE = {"win", "esp"}
HERE = Path(__file__).parent


@dataclass(frozen=True)
class PartitionInfo:
    index: int
    name: str
    type_guid: str
    unique_guid: str
    first_lba: int
    last_lba: int
    size_bytes: int
    flagged_for_removal: bool


@dataclass(frozen=True)
class GptHealthReport:
    healthy: bool
    sector_size: int
    header_crc_ok: bool
    entries_crc_ok: bool
    backup_present: bool
    backup_crc_ok: bool | None
    backup_matches_primary: bool | None
    my_lba: int
    alternate_lba: int
    first_usable_lba: int
    last_usable_lba: int
    partition_count: int
    removable_partitions: list[str]
    overlaps: list[str]
    warnings: list[str]
    errors: list[str]
    partitions: list[PartitionInfo]


def name_of(entry: bytes) -> str:
    return entry[56:128].decode("utf-16le", errors="replace").rstrip("\0")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _header_crc_valid(hdr: bytes) -> bool:
    if len(hdr) < 92 or hdr[:8] != b"EFI PART":
        return False
    crc = struct.unpack_from("<I", hdr, 16)[0]
    chk = bytearray(hdr)
    struct.pack_into("<I", chk, 16, 0)
    return zlib.crc32(chk) == crc


def parse(img: bytes, hdr_off: int) -> tuple[bytearray, list[bytearray]]:
    if len(img) < hdr_off + 92:
        raise ValueError(f"image too small for GPT header at offset {hdr_off}")
    hdr = bytearray(img[hdr_off:hdr_off + 92])
    if hdr[:8] != b"EFI PART":
        raise ValueError(f"no GPT signature at offset {hdr_off}")
    hsize = struct.unpack_from("<I", hdr, 12)[0]
    if hsize < 92 or hdr_off + hsize > len(img):
        raise ValueError(f"invalid GPT header size {hsize}")
    hdr = bytearray(img[hdr_off:hdr_off + hsize])
    crc = struct.unpack_from("<I", hdr, 16)[0]
    chk = bytearray(hdr)
    struct.pack_into("<I", chk, 16, 0)
    if zlib.crc32(chk) != crc:
        raise ValueError("header CRC mismatch")
    pe_lba, n, esz = struct.unpack_from("<QII", hdr, 72)
    if esz < 128 or pe_lba * SS + n * esz > len(img):
        raise ValueError("partition entries lie outside supplied GPT image")
    return hdr, [
        bytearray(img[pe_lba * SS + i * esz: pe_lba * SS + (i + 1) * esz])
        for i in range(n)
    ]


def audit_gpt(
    primary_bytes: bytes,
    backup_bytes: bytes | None = None,
    disk_lbas: int | None = None,
) -> GptHealthReport:
    """Perform a read-only structural and CRC32 audit of a GPT image."""
    warnings: list[str] = []
    errors: list[str] = []
    partitions: list[PartitionInfo] = []
    overlaps: list[str] = []
    removable: list[str] = []

    if len(primary_bytes) < 2 * SS + 92:
        return GptHealthReport(
            healthy=False,
            sector_size=SS,
            header_crc_ok=False,
            entries_crc_ok=False,
            backup_present=backup_bytes is not None,
            backup_crc_ok=None,
            backup_matches_primary=None,
            my_lba=0,
            alternate_lba=0,
            first_usable_lba=0,
            last_usable_lba=0,
            partition_count=0,
            removable_partitions=[],
            overlaps=[],
            warnings=[],
            errors=[f"primary GPT image too small ({len(primary_bytes)} bytes)"],
            partitions=[],
        )

    raw_hdr_head = primary_bytes[SS:SS + 92]
    if raw_hdr_head[:8] != b"EFI PART":
        return GptHealthReport(
            healthy=False,
            sector_size=SS,
            header_crc_ok=False,
            entries_crc_ok=False,
            backup_present=backup_bytes is not None,
            backup_crc_ok=None,
            backup_matches_primary=None,
            my_lba=0,
            alternate_lba=0,
            first_usable_lba=0,
            last_usable_lba=0,
            partition_count=0,
            removable_partitions=[],
            overlaps=[],
            warnings=[],
            errors=["missing 'EFI PART' signature at LBA 1"],
            partitions=[],
        )

    hsize = struct.unpack_from("<I", raw_hdr_head, 12)[0]
    if hsize < 92 or SS + hsize > len(primary_bytes):
        return GptHealthReport(
            healthy=False,
            sector_size=SS,
            header_crc_ok=False,
            entries_crc_ok=False,
            backup_present=backup_bytes is not None,
            backup_crc_ok=None,
            backup_matches_primary=None,
            my_lba=0,
            alternate_lba=0,
            first_usable_lba=0,
            last_usable_lba=0,
            partition_count=0,
            removable_partitions=[],
            overlaps=[],
            warnings=[],
            errors=[f"invalid GPT header size {hsize}"],
            partitions=[],
        )

    hdr = primary_bytes[SS:SS + hsize]
    hdr_crc_ok = _header_crc_valid(hdr)
    if not hdr_crc_ok:
        errors.append("primary GPT header CRC32 mismatch")

    my_lba, alt_lba, first_usable, last_usable = struct.unpack_from("<QQQQ", hdr, 24)
    pe_lba, n, esz = struct.unpack_from("<QII", hdr, 72)
    expected_entries_crc = struct.unpack_from("<I", hdr, 88)[0]

    entries_offset = pe_lba * SS
    entries_end = entries_offset + n * esz
    if esz < 128 or entries_end > len(primary_bytes):
        errors.append("partition entry array exceeds primary GPT image length")
        entries_crc_ok = False
        ents: list[bytes] = []
    else:
        raw_table = primary_bytes[entries_offset:entries_end]
        entries_crc_ok = zlib.crc32(raw_table) == expected_entries_crc
        if not entries_crc_ok:
            errors.append("primary GPT partition entries CRC32 mismatch")
        ents = [raw_table[i * esz:(i + 1) * esz] for i in range(n)]

    occupied: list[tuple[int, int, str]] = []
    for idx, entry in enumerate(ents):
        if entry[:16] == b"\0" * 16:
            continue
        pname = name_of(entry)
        first_lba, last_lba = struct.unpack_from("<QQ", entry, 32)
        if last_lba < first_lba:
            errors.append(f"partition '{pname}' has inverted LBA range {first_lba}-{last_lba}")
            size_bytes = 0
        else:
            size_bytes = (last_lba - first_lba + 1) * SS
        if first_lba < first_usable or last_lba > last_usable:
            warnings.append(f"partition '{pname}' ({first_lba}-{last_lba}) outside usable range {first_usable}-{last_usable}")
        for prev_first, prev_last, prev_name in occupied:
            if not (last_lba < prev_first or first_lba > prev_last):
                overlaps.append(f"{prev_name} ({prev_first}-{prev_last}) overlaps {pname} ({first_lba}-{last_lba})")
        occupied.append((first_lba, last_lba, pname))
        flagged = pname in REMOVE
        if flagged:
            removable.append(pname)
        partitions.append(
            PartitionInfo(
                index=idx,
                name=pname,
                type_guid=str(uuid.UUID(bytes_le=entry[:16])),
                unique_guid=str(uuid.UUID(bytes_le=entry[16:32])),
                first_lba=first_lba,
                last_lba=last_lba,
                size_bytes=size_bytes,
                flagged_for_removal=flagged,
            )
        )

    if overlaps:
        errors.extend(f"overlap: {o}" for o in overlaps)
    if removable:
        warnings.append(
            f"reclaimable legacy partitions present ({', '.join(removable)}); repair can expand userdata"
        )

    entry_lbas = (n * esz + SS - 1) // SS if esz else 0
    if disk_lbas is not None:
        expected_alt = disk_lbas - 1
        if alt_lba != expected_alt:
            warnings.append(f"alternate_lba={alt_lba} differs from disk_lbas-1={expected_alt}")
        expected_last_usable = disk_lbas - 1 - entry_lbas - 1
        if last_usable > expected_last_usable:
            errors.append(f"last_usable={last_usable} exceeds disk backup table boundary {expected_last_usable}")

    backup_crc_ok: bool | None = None
    backup_matches: bool | None = None
    if backup_bytes is not None:
        expected_backup_len = (entry_lbas + 1) * SS
        if len(backup_bytes) < expected_backup_len or entry_lbas == 0:
            backup_crc_ok = False
            backup_matches = False
            errors.append(f"backup GPT image too small ({len(backup_bytes)} < {expected_backup_len})")
        else:
            bhdr = backup_bytes[-SS:-SS + hsize]
            bhdr_ok = _header_crc_valid(bhdr)
            b_pe_lba, b_n, b_esz = struct.unpack_from("<QII", bhdr, 72) if len(bhdr) >= 88 else (0, 0, 0)
            b_crc = struct.unpack_from("<I", bhdr, 88)[0] if len(bhdr) >= 92 else 0
            b_table = backup_bytes[:b_n * b_esz]
            b_entries_ok = (b_n == n and b_esz == esz and zlib.crc32(b_table) == b_crc)
            backup_crc_ok = bhdr_ok and b_entries_ok
            if not backup_crc_ok:
                errors.append("backup GPT header or entries CRC32 mismatch")
            backup_matches = (b_table == b"".join(ents))
            if not backup_matches:
                errors.append("backup GPT partition entries do not match primary")
            if disk_lbas is not None and len(bhdr) >= 32:
                b_my_lba = struct.unpack_from("<Q", bhdr, 24)[0]
                if b_my_lba != disk_lbas - 1:
                    errors.append(f"backup header my_lba={b_my_lba} != {disk_lbas - 1}")
                if b_pe_lba != disk_lbas - 1 - entry_lbas:
                    errors.append(f"backup header entries_lba={b_pe_lba} != {disk_lbas - 1 - entry_lbas}")

    healthy = not errors
    return GptHealthReport(
        healthy=healthy,
        sector_size=SS,
        header_crc_ok=hdr_crc_ok,
        entries_crc_ok=entries_crc_ok,
        backup_present=backup_bytes is not None,
        backup_crc_ok=backup_crc_ok,
        backup_matches_primary=backup_matches,
        my_lba=my_lba,
        alternate_lba=alt_lba,
        first_usable_lba=first_usable,
        last_usable_lba=last_usable,
        partition_count=len(partitions),
        removable_partitions=removable,
        overlaps=overlaps,
        warnings=warnings,
        errors=errors,
        partitions=partitions,
    )


def plan_repair(img: bytes, disk_lbas: int) -> tuple[bytes, bytes, list[str]]:
    """Compute fixed primary and backup GPT byte images without modifying files."""
    hdr, ents = parse(img, SS)
    _, n, esz = struct.unpack_from("<QII", hdr, 72)
    if zlib.crc32(b"".join(ents)) != struct.unpack_from("<I", hdr, 88)[0]:
        raise ValueError("entries CRC mismatch: refusing to touch a damaged table")
    last_usable = struct.unpack_from("<Q", hdr, 48)[0]
    entry_lbas = (n * esz + SS - 1) // SS
    expect_last_usable = disk_lbas - 1 - entry_lbas - 1
    if expect_last_usable <= 0:
        raise ValueError(f"disk_lbas={disk_lbas} too small for GPT layout")
    report = [f"disk_lbas={disk_lbas} last_usable={last_usable} expected={expect_last_usable}"]

    ud = [e for e in ents if name_of(e) == "userdata"]
    if len(ud) != 1:
        raise ValueError("userdata entry not found exactly once")
    ud_first = struct.unpack_from("<Q", ud[0], 32)[0]
    for e in ents:
        if e[:16] == b"\0" * 16:
            continue
        nm = name_of(e)
        first, last = struct.unpack_from("<QQ", e, 32)
        if nm in REMOVE:
            report.append(f"remove {nm} lba {first}-{last}")
            e[:] = b"\0" * esz
        elif nm != "userdata" and last >= ud_first:
            raise ValueError(f"{nm} lies after userdata start; layout not as expected")

    new_last = min(last_usable, expect_last_usable)
    if new_last < ud_first:
        raise ValueError(f"computed new_last={new_last} precedes userdata start {ud_first}")
    old_last = struct.unpack_from("<Q", ud[0], 40)[0]
    struct.pack_into("<Q", ud[0], 40, new_last)
    report.append(
        f"userdata lba {ud_first}: {old_last} -> {new_last} "
        f"({(new_last - ud_first + 1) * SS / 2**30:.1f} GiB)"
    )

    # Compact live entries first while preserving their relative order.
    live = [e for e in ents if e[:16] != b"\0" * 16]
    ents = live + [bytearray(esz) for _ in range(n - len(live))]
    table = b"".join(ents)
    table_padded = table + b"\0" * (entry_lbas * SS - len(table))

    def header(my_lba: int, alt_lba: int, entries_lba: int) -> bytes:
        h = bytearray(hdr)
        struct.pack_into("<QQ", h, 24, my_lba, alt_lba)
        struct.pack_into("<Q", h, 48, new_last)
        struct.pack_into("<Q", h, 72, entries_lba)
        struct.pack_into("<I", h, 88, zlib.crc32(table))
        struct.pack_into("<I", h, 16, 0)
        struct.pack_into("<I", h, 16, zlib.crc32(h))
        return bytes(h) + b"\0" * (SS - len(h))

    backup_lba = disk_lbas - 1
    primary = img[:SS] + header(1, backup_lba, 2) + table_padded
    backup = table_padded + header(backup_lba, 1, backup_lba - entry_lbas)
    return primary, backup, report


def build(disk_lbas: int, primary_path: Path | None = None) -> tuple[bytes, bytes, list[str]]:
    src = primary_path or (HERE / "primary_orig.bin")
    return plan_repair(src.read_bytes(), disk_lbas)


def self_check(primary: bytes, backup: bytes, disk_lbas: int) -> None:
    hdr, ents = parse(primary, SS)
    names = {name_of(e) for e in ents if e[:16] != b"\0" * 16}
    assert not names & REMOVE, names
    assert "userdata" in names
    bhdr = backup[-SS:-SS + 92]
    n, esz = struct.unpack_from("<II", bhdr, 80)
    bents = [bytearray(backup[i * esz:(i + 1) * esz]) for i in range(n)]
    assert ents == bents
    assert zlib.crc32(b"".join(bents)) == struct.unpack_from("<I", bhdr, 88)[0]
    assert struct.unpack_from("<Q", bhdr, 24)[0] == disk_lbas - 1
    assert struct.unpack_from("<Q", bhdr, 72)[0] == disk_lbas - 1 - (len(backup) // SS - 1)
    uuid.UUID(bytes_le=bytes(ents[0][16:32]))


def write_rollback_manifest(
    out_dir: Path,
    orig_primary: Path,
    orig_backup: Path | None,
    fixed_primary: Path,
    fixed_backup: Path,
    disk_lbas: int,
) -> Path:
    manifest = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "disk_lbas": disk_lbas,
        "sector_size": SS,
        "artifacts": {
            "original_primary": {"path": str(orig_primary), "sha256": _sha256_bytes(orig_primary.read_bytes())},
            "original_backup": (
                {"path": str(orig_backup), "sha256": _sha256_bytes(orig_backup.read_bytes())}
                if orig_backup and orig_backup.exists() else None
            ),
            "fixed_primary": {"path": str(fixed_primary), "sha256": _sha256_bytes(fixed_primary.read_bytes())},
            "fixed_backup": {"path": str(fixed_backup), "sha256": _sha256_bytes(fixed_backup.read_bytes())},
        },
        "rollback_steps": [
            "Verify original_primary SHA-256 matches before restoring.",
            "Boot device into recovery (TWRP) with ADB access and verify block device /dev/block/sda.",
            f"Restore primary GPT: dd if={orig_primary.name} of=/dev/block/sda bs=4096 seek=0 conv=notrunc,fsync",
            (
                f"Restore backup GPT at LBA {disk_lbas - (fixed_backup.stat().st_size // SS)}: "
                f"dd if={orig_backup.name} of=/dev/block/sda bs=4096 seek={disk_lbas - (fixed_backup.stat().st_size // SS)} conv=notrunc,fsync"
                if orig_backup and orig_backup.exists()
                else "Verify backup GPT with sgdisk -v /dev/block/sda after restoring primary."
            ),
        ],
    }
    out_path = out_dir / "gpt-rollback-manifest.json"
    out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return out_path


def _format_audit_text(rep: GptHealthReport) -> str:
    lines = [
        f"GPT Health: {'HEALTHY' if rep.healthy else 'UNHEALTHY'}",
        f"Sector Size: {rep.sector_size}B | Header CRC: {rep.header_crc_ok} | Entries CRC: {rep.entries_crc_ok}",
        f"Partitions: {rep.partition_count} | Usable LBAs: {rep.first_usable_lba}..{rep.last_usable_lba}",
    ]
    if rep.backup_present:
        lines.append(
            f"Backup GPT: crc_ok={rep.backup_crc_ok} matches_primary={rep.backup_matches_primary}"
        )
    if rep.removable_partitions:
        lines.append(f"Removable legacy partitions: {', '.join(rep.removable_partitions)}")
    for w in rep.warnings:
        lines.append(f"WARN: {w}")
    for e in rep.errors:
        lines.append(f"ERR : {e}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Legacy CLI compatibility: `fix_gpt.py <disk_lbas>`
    if raw_argv and raw_argv[0].isdigit():
        lbas = int(raw_argv[0])
        p, b, rep = build(lbas)
        self_check(p, b, lbas)
        (HERE / "primary_fixed.bin").write_bytes(p)
        (HERE / "backup_fixed.bin").write_bytes(b)
        print("\n".join(rep))
        print(f"OK primary={len(p)}B backup={len(b)}B")
        return 0

    parser = argparse.ArgumentParser(
        prog="fix_gpt.py",
        description="Read-only GPT health auditor and Poco F1 LUN0 repair planner.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Read-only GPT CRC, overlap, and layout health check")
    p_audit.add_argument("--primary", type=Path, default=HERE / "primary_orig.bin")
    p_audit.add_argument("--backup", type=Path, default=None)
    p_audit.add_argument("--disk-lbas", type=int, default=None)
    p_audit.add_argument("--json", action="store_true", dest="as_json")

    p_repair = sub.add_parser("repair", help="Generate repaired primary/backup GPT images + rollback manifest")
    p_repair.add_argument("--disk-lbas", type=int, required=True)
    p_repair.add_argument("--primary", type=Path, default=HERE / "primary_orig.bin")
    p_repair.add_argument("--backup", type=Path, default=HERE / "backup_orig.bin")
    p_repair.add_argument("--out-dir", type=Path, default=HERE)
    p_repair.add_argument("--dry-run", action="store_true")
    p_repair.add_argument("--json", action="store_true", dest="as_json")

    p_verify = sub.add_parser("verify", help="Verify generated primary & backup GPT images against disk LBAs")
    p_verify.add_argument("--primary", type=Path, default=HERE / "primary_fixed.bin")
    p_verify.add_argument("--backup", type=Path, default=HERE / "backup_fixed.bin")
    p_verify.add_argument("--disk-lbas", type=int, required=True)
    p_verify.add_argument("--json", action="store_true", dest="as_json")

    args = parser.parse_args(raw_argv)

    if args.cmd == "audit":
        if not args.primary.exists():
            print(f"error: primary GPT image not found: {args.primary}", file=sys.stderr)
            return 2
        b_bytes = args.backup.read_bytes() if args.backup and args.backup.exists() else None
        rep = audit_gpt(args.primary.read_bytes(), b_bytes, args.disk_lbas)
        if args.as_json:
            print(json.dumps(asdict(rep), indent=2))
        else:
            print(_format_audit_text(rep))
        return 0 if rep.healthy else 1

    if args.cmd == "repair":
        if not args.primary.exists():
            print(f"error: primary GPT image not found: {args.primary}", file=sys.stderr)
            return 2
        p_bytes, b_bytes, report = build(args.disk_lbas, args.primary)
        self_check(p_bytes, b_bytes, args.disk_lbas)
        out_primary = args.out_dir / "primary_fixed.bin"
        out_backup = args.out_dir / "backup_fixed.bin"
        manifest_path = args.out_dir / "gpt-rollback-manifest.json"
        if not args.dry_run:
            args.out_dir.mkdir(parents=True, exist_ok=True)
            out_primary.write_bytes(p_bytes)
            out_backup.write_bytes(b_bytes)
            manifest_path = write_rollback_manifest(
                args.out_dir, args.primary, args.backup, out_primary, out_backup, args.disk_lbas
            )
        payload = {
            "dry_run": args.dry_run,
            "report": report,
            "primary_bytes": len(p_bytes),
            "backup_bytes": len(b_bytes),
            "primary_sha256": _sha256_bytes(p_bytes),
            "backup_sha256": _sha256_bytes(b_bytes),
            "rollback_manifest": None if args.dry_run else str(manifest_path),
        }
        if args.as_json:
            print(json.dumps(payload, indent=2))
        else:
            mode = "DRY-RUN" if args.dry_run else "WRITTEN"
            print(f"[{mode}] " + "\n".join(report))
            print(f"primary={len(p_bytes)}B sha256={payload['primary_sha256']}")
            print(f"backup={len(b_bytes)}B sha256={payload['backup_sha256']}")
            if not args.dry_run:
                print(f"rollback_manifest={manifest_path}")
        return 0

    if args.cmd == "verify":
        if not args.primary.exists() or not args.backup.exists():
            print("error: primary or backup GPT image missing", file=sys.stderr)
            return 2
        p_bytes = args.primary.read_bytes()
        b_bytes = args.backup.read_bytes()
        self_check(p_bytes, b_bytes, args.disk_lbas)
        rep = audit_gpt(p_bytes, b_bytes, args.disk_lbas)
        if args.as_json:
            print(json.dumps(asdict(rep), indent=2))
        else:
            print(_format_audit_text(rep))
        return 0 if rep.healthy else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
