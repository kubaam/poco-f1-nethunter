"""Remove Windows-on-ARM partitions (win, esp) from Poco F1 LUN0 GPT and grow userdata
to the end of the disk. Reads primary_orig.bin (LBA 0-5) and writes primary_fixed.bin
(LBA 0-5) and backup_fixed.bin (last 5 LBAs). Sector size 4096 (UFS)."""
import struct
import sys
import uuid
import zlib
from pathlib import Path

SS = 4096
REMOVE = {"win", "esp"}
HERE = Path(__file__).parent


def name_of(entry: bytes) -> str:
    return entry[56:128].decode("utf-16le").rstrip("\0")


def parse(img: bytes, hdr_off: int) -> tuple[bytearray, list[bytearray]]:
    hdr = bytearray(img[hdr_off:hdr_off + 92])
    if hdr[:8] != b"EFI PART":
        raise ValueError(f"no GPT signature at offset {hdr_off}")
    hsize = struct.unpack_from("<I", hdr, 12)[0]
    hdr = bytearray(img[hdr_off:hdr_off + hsize])
    crc = struct.unpack_from("<I", hdr, 16)[0]
    chk = bytearray(hdr)
    struct.pack_into("<I", chk, 16, 0)
    if zlib.crc32(chk) != crc:
        raise ValueError("header CRC mismatch")
    pe_lba, n, esz = struct.unpack_from("<QII", hdr, 72)
    return hdr, [bytearray(img[pe_lba * SS + i * esz: pe_lba * SS + (i + 1) * esz]) for i in range(n)]


def build(disk_lbas: int) -> tuple[bytes, bytes, list[str]]:
    img = (HERE / "primary_orig.bin").read_bytes()
    hdr, ents = parse(img, SS)
    pe_lba, n, esz = struct.unpack_from("<QII", hdr, 72)
    if zlib.crc32(b"".join(ents)) != struct.unpack_from("<I", hdr, 88)[0]:
        raise ValueError("entries CRC mismatch: refusing to touch a damaged table")
    last_usable = struct.unpack_from("<Q", hdr, 48)[0]
    entry_lbas = (n * esz + SS - 1) // SS
    expect_last_usable = disk_lbas - 1 - entry_lbas - 1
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
    old_last = struct.unpack_from("<Q", ud[0], 40)[0]
    struct.pack_into("<Q", ud[0], 40, new_last)
    report.append(f"userdata lba {ud_first}: {old_last} -> {new_last} "
                  f"({(new_last - ud_first + 1) * SS / 2**30:.1f} GiB)")

    # Compact: keep live entries first, preserving their order.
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
    # backup entries must sit right before backup header
    assert struct.unpack_from("<Q", bhdr, 72)[0] == disk_lbas - 1 - (len(backup) // SS - 1)
    uuid.UUID(bytes_le=bytes(ents[0][16:32]))


if __name__ == "__main__":
    lbas = int(sys.argv[1])
    p, b, rep = build(lbas)
    self_check(p, b, lbas)
    (HERE / "primary_fixed.bin").write_bytes(p)
    (HERE / "backup_fixed.bin").write_bytes(b)
    print("\n".join(rep))
    print(f"OK primary={len(p)}B backup={len(b)}B")
