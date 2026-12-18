#!/usr/bin/env python3
"""
Deterministic surgical patcher & ROM builder for ASMedia ASM1351 firmware 170726_B1_2B_80.

Capabilities:
  - patch      : Apply the verified 114-byte UASP stability patch to an original
                 170726_B1_2B_80 .bin or 64 KiB .rom dump (preserving the user's
                 128-byte SPI config header when patching a .rom).
  - build-rom  : Combine a patched 60,902-byte .bin with a device's original
                 128-byte config block (from a 64 KiB .rom backup or 128 B file)
                 into a flash-ready 65,536-byte ASM1351 SPI Flash ROM.
  - extract    : Extract the 60,902-byte firmware .bin (and optional 128-byte config)
                 from a 64 KiB SPI ROM backup.
  - inspect    : Inspect checksums, signatures, and metadata of a .bin or .rom image.
"""

import argparse
import hashlib
import json
import os
import sys
from typing import Any, Dict, Tuple

EXPECTED_FW_LEN = 0xEDE6
EXPECTED_ROM_LEN = 0x10000
CONFIG_LEN = 0x0080
FW_LEN_OFFSET = 0x0080
FW_ROM_OFFSET = 0x0082
FW_SIG_OFFSET = 0xEE68
FW_SUM_OFFSET = 0xEE69
FW_CRC_OFFSET = 0xEE6A
FW_TAIL_OFFSET = 0xEE6E
ASM1351_CHIP_SIG = 0x2D
CONFIG_SIG_OFFSET = 0x007E
CONFIG_SUM_OFFSET = 0x007F
CONFIG_SIG_BYTE = 0x5A
CAVE_START = 0xB65C

DEFAULT_MANIFEST = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "firmware", "patch_manifest.json")
)


def load_manifest(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as stream:
        return json.load(stream)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_config_128(cfg: bytes) -> None:
    if len(cfg) != CONFIG_LEN:
        raise ValueError(f"Config block must be {CONFIG_LEN} bytes, got {len(cfg)}")
    if cfg[CONFIG_SIG_OFFSET] != CONFIG_SIG_BYTE:
        raise ValueError(
            f"Config signature byte at 0x007E must be 0x{CONFIG_SIG_BYTE:02X}, got 0x{cfg[CONFIG_SIG_OFFSET]:02X}"
        )
    calc_sum = sum(cfg[0x04:0x7F]) & 0xFF
    if cfg[CONFIG_SUM_OFFSET] != calc_sum:
        raise ValueError(
            f"Config checksum mismatch at 0x007F: file has 0x{cfg[CONFIG_SUM_OFFSET]:02X}, calculated 0x{calc_sum:02X}"
        )


def validate_rom(rom: bytes) -> Tuple[bytes, bytes]:
    if len(rom) != EXPECTED_ROM_LEN:
        raise ValueError(f"ROM size must be {EXPECTED_ROM_LEN} bytes, got {len(rom)}")
    cfg = rom[0x0000:CONFIG_LEN]
    validate_config_128(cfg)
    fw_len = rom[FW_LEN_OFFSET] | (rom[FW_LEN_OFFSET + 1] << 8)
    if fw_len != EXPECTED_FW_LEN:
        raise ValueError(f"Unexpected firmware length field at 0x0080: 0x{fw_len:04X} (expected 0x{EXPECTED_FW_LEN:04X})")
    fw = rom[FW_ROM_OFFSET : FW_ROM_OFFSET + EXPECTED_FW_LEN]
    if rom[FW_SIG_OFFSET] != ASM1351_CHIP_SIG:
        raise ValueError(
            f"Unexpected chip signature at 0x{FW_SIG_OFFSET:04X}: 0x{rom[FW_SIG_OFFSET]:02X} (expected 0x{ASM1351_CHIP_SIG:02X} for ASM1351)"
        )
    calc_fw_sum = sum(fw) & 0xFF
    if rom[FW_SUM_OFFSET] != calc_fw_sum:
        raise ValueError(
            f"Firmware 8-bit sum mismatch at 0x{FW_SUM_OFFSET:04X}: file has 0x{rom[FW_SUM_OFFSET]:02X}, calculated 0x{calc_fw_sum:02X}"
        )
    if rom[FW_CRC_OFFSET:FW_TAIL_OFFSET] != b"\x00\x00\x00\x00":
        raise ValueError(
            f"Expected disabled CRC32 trailer (00 00 00 00) at 0x{FW_CRC_OFFSET:04X}, got {rom[FW_CRC_OFFSET:FW_TAIL_OFFSET].hex(' ')}"
        )
    if not all(byte == 0xFF for byte in rom[FW_TAIL_OFFSET:]):
        raise ValueError(f"ROM tail 0x{FW_TAIL_OFFSET:04X}..0xFFFF contains non-0xFF bytes")
    return cfg, fw


def build_rom_image(cfg128: bytes, fw_bin: bytes) -> bytes:
    validate_config_128(cfg128)
    if len(fw_bin) != EXPECTED_FW_LEN:
        raise ValueError(f"Firmware .bin must be {EXPECTED_FW_LEN} bytes, got {len(fw_bin)}")
    rom = bytearray(b"\xFF" * EXPECTED_ROM_LEN)
    rom[0x0000:CONFIG_LEN] = cfg128
    rom[FW_LEN_OFFSET] = EXPECTED_FW_LEN & 0xFF
    rom[FW_LEN_OFFSET + 1] = (EXPECTED_FW_LEN >> 8) & 0xFF
    rom[FW_ROM_OFFSET : FW_ROM_OFFSET + EXPECTED_FW_LEN] = fw_bin
    rom[FW_SIG_OFFSET] = ASM1351_CHIP_SIG
    rom[FW_SUM_OFFSET] = sum(fw_bin) & 0xFF
    rom[FW_CRC_OFFSET:FW_TAIL_OFFSET] = b"\x00\x00\x00\x00"
    result = bytes(rom)
    validate_rom(result)
    return result


def apply_patch(orig_fw: bytes, manifest: Dict[str, Any], verbose: bool = True) -> bytes:
    if len(orig_fw) != EXPECTED_FW_LEN:
        raise ValueError(f"Original firmware must be {EXPECTED_FW_LEN} bytes, got {len(orig_fw)}")

    expected_base_sha = manifest["base_firmware"]["sha256"]
    actual_base_sha = sha256_hex(orig_fw)
    if actual_base_sha != expected_base_sha:
        raise ValueError(
            f"Input firmware SHA-256 mismatch!\n"
            f"  Expected (170726_B1_2B_80): {expected_base_sha}\n"
            f"  Actual                    : {actual_base_sha}\n"
            f"Refusing to patch an unrecognized firmware build."
        )

    if not all(byte == 0 for byte in orig_fw[CAVE_START:]):
        raise ValueError(f"Code cave 0x{CAVE_START:04X}..0x{EXPECTED_FW_LEN - 1:04X} is not zero-filled")

    patched = bytearray(orig_fw)
    touched = set()

    for entry in manifest["patches"]:
        name = entry["id"]
        offset = int(entry["offset"], 16)
        expected = bytes.fromhex(entry["expected_hex"])
        replacement = bytes.fromhex(entry["replacement_hex"])
        if len(expected) != len(replacement):
            raise ValueError(f"{name}: expected/replacement length mismatch")
        end = offset + len(expected)
        actual = bytes(patched[offset:end])
        if actual != expected:
            raise ValueError(
                f"{name} @ 0x{offset:04X}: expected {expected.hex(' ')}, got {actual.hex(' ')}"
            )
        for addr in range(offset, end):
            if addr in touched:
                raise ValueError(f"Overlapping patch at 0x{addr:04X} ({name})")
            touched.add(addr)
        patched[offset:end] = replacement
        if verbose:
            print(f"[OK] {name:42s} @ 0x{offset:04X}..0x{end - 1:04X} ({len(replacement):2d} B)")

    result = bytes(patched)
    expected_out_sha = manifest["patched_firmware"]["sha256"]
    actual_out_sha = sha256_hex(result)
    if actual_out_sha != expected_out_sha:
        raise ValueError(
            f"Patched firmware SHA-256 verification failed: got {actual_out_sha}, expected {expected_out_sha}"
        )
    return result


def detect_version_tag(fw_bin: bytes) -> str:
    pattern = bytes.fromhex("90 07 F0 74")
    idx = fw_bin.find(pattern)
    if idx < 0 or idx + 25 > len(fw_bin):
        return "unknown"
    offsets = [idx + 4, idx + 8, idx + 12, idx + 16, idx + 20, idx + 24]
    if (
        fw_bin[idx + 5 : idx + 8] == b"\xF0\xA3\x74"
        and fw_bin[idx + 9 : idx + 12] == b"\xF0\xA3\x74"
        and fw_bin[idx + 13 : idx + 16] == b"\xF0\xA3\x74"
        and fw_bin[idx + 17 : idx + 20] == b"\xF0\xA3\x74"
        and fw_bin[idx + 21 : idx + 24] == b"\xF0\xA3\x74"
    ):
        vals = [fw_bin[pos] for pos in offsets]
        return f"{vals[0]:02X}{vals[1]:02X}{vals[2]:02X}_{vals[3]:02X}_{vals[4]:02X}_{vals[5]:02X}"
    return "unknown"


def cmd_patch(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    cfg128 = None
    if args.orig_rom:
        with open(args.orig_rom, "rb") as stream:
            orig_rom = stream.read()
        cfg128, orig_fw = validate_rom(orig_rom)
    else:
        with open(args.orig_bin, "rb") as stream:
            orig_fw = stream.read()

    if args.out_rom and cfg128 is None:
        if not args.config:
            raise ValueError("--out-rom requires either --orig-rom or --config (128-byte config file)")
        with open(args.config, "rb") as stream:
            cfg128 = stream.read()
        validate_config_128(cfg128)

    new_fw = apply_patch(orig_fw, manifest, verbose=not args.quiet)
    diff_bytes = sum(1 for orig_b, new_b in zip(orig_fw, new_fw) if orig_b != new_b)

    if args.out_bin:
        with open(args.out_bin, "wb") as stream:
            stream.write(new_fw)

    new_rom = None
    if args.out_rom:
        new_rom = build_rom_image(cfg128, new_fw)
        with open(args.out_rom, "wb") as stream:
            stream.write(new_rom)

    print("\n=== Patch Summary ===")
    print(f"Manifest           : {args.manifest}")
    print(f"Base version       : {detect_version_tag(orig_fw)} (sum8=0x{sum(orig_fw) & 0xFF:02X})")
    print(f"Patched version    : {detect_version_tag(new_fw)} (sum8=0x{sum(new_fw) & 0xFF:02X})")
    print(f"Modified bytes     : {diff_bytes} / {len(new_fw)} ({diff_bytes / len(new_fw) * 100:.3f}%)")
    print(f"Patched BIN SHA256 : {sha256_hex(new_fw)}")
    if args.out_bin:
        print(f"Wrote BIN          : {args.out_bin}")
    if args.out_rom and new_rom is not None:
        print(f"Wrote ROM          : {args.out_rom} (sha256={sha256_hex(new_rom)})")
    return 0


def cmd_build_rom(args: argparse.Namespace) -> int:
    with open(args.fw_bin, "rb") as stream:
        fw_bin = stream.read()
    if args.base_rom:
        with open(args.base_rom, "rb") as stream:
            base_rom = stream.read()
        cfg128, _ = validate_rom(base_rom)
    else:
        with open(args.config, "rb") as stream:
            cfg128 = stream.read()
        validate_config_128(cfg128)

    rom = build_rom_image(cfg128, fw_bin)
    with open(args.out_rom, "wb") as stream:
        stream.write(rom)
    print(f"[OK] Built validated 64 KiB ROM: {args.out_rom}")
    print(f"     FW version  : {detect_version_tag(fw_bin)}")
    print(f"     Config sum8 : 0x{rom[CONFIG_SUM_OFFSET]:02X} (sig=0x{rom[CONFIG_SIG_OFFSET]:02X})")
    print(f"     FW sum8     : 0x{rom[FW_SUM_OFFSET]:02X} (chip_sig=0x{rom[FW_SIG_OFFSET]:02X})")
    print(f"     ROM SHA256  : {sha256_hex(rom)}")
    return 0


def cmd_extract(args: argparse.Namespace) -> int:
    with open(args.rom, "rb") as stream:
        rom = stream.read()
    cfg128, fw_bin = validate_rom(rom)
    if args.out_bin:
        with open(args.out_bin, "wb") as stream:
            stream.write(fw_bin)
        print(f"[OK] Extracted {len(fw_bin)} B firmware -> {args.out_bin} (sha256={sha256_hex(fw_bin)})")
    if args.out_config:
        with open(args.out_config, "wb") as stream:
            stream.write(cfg128)
        print(f"[OK] Extracted {len(cfg128)} B config   -> {args.out_config} (sha256={sha256_hex(cfg128)})")
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    with open(args.image, "rb") as stream:
        data = stream.read()
    print(f"File       : {args.image}")
    print(f"Size       : {len(data)} bytes (0x{len(data):X})")
    print(f"SHA-256    : {sha256_hex(data)}")
    if len(data) == EXPECTED_ROM_LEN:
        cfg, fw = validate_rom(data)
        vid = cfg[0x74] | (cfg[0x75] << 8)
        pid = cfg[0x76] | (cfg[0x77] << 8)
        print("Type       : ASM1351 64 KiB SPI ROM (valid)")
        print(f"Config sig : 0x{cfg[CONFIG_SIG_OFFSET]:02X}, sum8=0x{cfg[CONFIG_SUM_OFFSET]:02X}, VID:PID={vid:04X}:{pid:04X}")
        print(f"FW version : {detect_version_tag(fw)}")
        print(f"FW sig     : 0x{data[FW_SIG_OFFSET]:02X} (ASM1351), sum8=0x{data[FW_SUM_OFFSET]:02X}")
        print(f"FW SHA-256 : {sha256_hex(fw)}")
    elif len(data) == EXPECTED_FW_LEN:
        print("Type       : ASM1351 60,902-byte Firmware BIN")
        print(f"FW version : {detect_version_tag(data)}")
        print(f"FW sum8    : 0x{sum(data) & 0xFF:02X}")
        zero_cave = all(byte == 0 for byte in data[CAVE_START:])
        print(f"Cave 0xB65C: {'100% zero' if zero_cave else 'populated'}")
    else:
        print("Type       : Unknown image size")
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic ASM1351 170726_B1_2B_80 -> 170726_B1_2B_81 UASP fix patcher & ROM builder."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_patch = sub.add_parser("patch", help="Apply surgical UASP fix patch to original 170726_B1_2B_80 image")
    src = p_patch.add_mutually_exclusive_group(required=True)
    src.add_argument("--orig-bin", help="Original 60,902-byte 170726_B1_2B_80.bin")
    src.add_argument("--orig-rom", help="Original 65,536-byte ASM1351 SPI Flash .rom backup")
    p_patch.add_argument("--config", help="Optional 128-byte config file when using --orig-bin with --out-rom")
    p_patch.add_argument("--out-bin", help="Output patched 60,902-byte .bin path")
    p_patch.add_argument("--out-rom", help="Output patched 65,536-byte .rom path")
    p_patch.add_argument("--manifest", default=DEFAULT_MANIFEST, help="Path to patch_manifest.json")
    p_patch.add_argument("--quiet", action="store_true", help="Suppress per-hunk output")
    p_patch.set_defaults(func=cmd_patch)

    p_build = sub.add_parser("build-rom", help="Combine patched .bin with a device's 128-byte config into a 64 KiB .rom")
    p_build.add_argument("--fw-bin", required=True, help="60,902-byte firmware .bin")
    cfg_src = p_build.add_mutually_exclusive_group(required=True)
    cfg_src.add_argument("--base-rom", help="Device's original 64 KiB .rom backup (128B config extracted untouched)")
    cfg_src.add_argument("--config", help="Device's 128-byte config binary (dumped via 0xE0)")
    p_build.add_argument("--out-rom", required=True, help="Output 65,536-byte .rom path")
    p_build.set_defaults(func=cmd_build_rom)

    p_ext = sub.add_parser("extract", help="Extract firmware .bin and/or 128-byte config from a 64 KiB .rom")
    p_ext.add_argument("--rom", required=True, help="Input 65,536-byte .rom file")
    p_ext.add_argument("--out-bin", help="Output 60,902-byte firmware .bin path")
    p_ext.add_argument("--out-config", help="Output 128-byte config path")
    p_ext.set_defaults(func=cmd_extract)

    p_ins = sub.add_parser("inspect", help="Inspect checksums and metadata of a .bin or .rom image")
    p_ins.add_argument("image", help="Path to .bin or .rom image")
    p_ins.set_defaults(func=cmd_inspect)

    args = parser.parse_args()
    try:
        return args.func(args)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
