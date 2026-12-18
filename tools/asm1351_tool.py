#!/usr/bin/env python3
"""
ASMedia ASM1351 Linux SG_IO Utility: Scan, Telemetry, Backup, Verify, Safe Flash & Read-Only Stress Test.

Uses Linux SG_IO vendor SCSI commands (0xE0/0xE1/0xE2/0xE3/0xE4/0xE8) verified against
live ASM1351 8051 firmware.

Safety guarantees:
  - Never modifies disk data (all stress tests are strictly read-only).
  - Refuses to flash if any partition on the target block device is mounted.
  - Refuses to flash while bound to UASP (requires BOT / usb-storage mode for flashing).
  - Refuses to flash if SPI write-protect bit (XDATA 0xC804 bit 0) is set.
  - Automatically dumps and validates a full 64 KiB SPI Flash backup before `flash-bin`.
  - Reads back full 64 KiB SPI Flash via 0xE2 and verifies byte-for-byte BEFORE issuing 0xE8 reset.
  - Preserves the user's original 128-byte device config block (VID/PID/serial/strings) during `flash-bin`.
"""

import argparse
import concurrent.futures
import ctypes
import datetime
import fcntl
import glob
import os
import random
import sys
import time
from typing import Dict, List, Optional, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import asm1351_patch as fwfmt

SG_IO = 0x2285
SG_DXFER_NONE = -1
SG_DXFER_TO_DEV = -2
SG_DXFER_FROM_DEV = -3

TEMP_BIN_OFFSET = 0x0080
TEMP_BIN_LEN = 0xEDEE  # 2B len + 60,902B fw + 1B sig(0x2D) + 1B sum8 + 4B crc32(0) = 60,910 bytes
ROM_LEN = fwfmt.EXPECTED_ROM_LEN
FW_LEN = fwfmt.EXPECTED_FW_LEN


class SgIoHdr(ctypes.Structure):
    _fields_ = [
        ("interface_id", ctypes.c_int),
        ("dxfer_direction", ctypes.c_int),
        ("cmd_len", ctypes.c_ubyte),
        ("mx_sb_len", ctypes.c_ubyte),
        ("iovec_count", ctypes.c_ushort),
        ("dxfer_len", ctypes.c_uint),
        ("dxferp", ctypes.c_void_p),
        ("cmdp", ctypes.c_void_p),
        ("sbp", ctypes.c_void_p),
        ("timeout", ctypes.c_uint),
        ("flags", ctypes.c_uint),
        ("pack_id", ctypes.c_int),
        ("usr_ptr", ctypes.c_void_p),
        ("status", ctypes.c_ubyte),
        ("masked_status", ctypes.c_ubyte),
        ("msg_status", ctypes.c_ubyte),
        ("sb_len_wr", ctypes.c_ubyte),
        ("host_status", ctypes.c_ushort),
        ("driver_status", ctypes.c_ushort),
        ("resid", ctypes.c_int),
        ("duration", ctypes.c_uint),
        ("info", ctypes.c_uint),
    ]


def sg_exec(
    fd: int,
    cdb_bytes: bytes,
    direction: int,
    data: bytes = b"",
    rx_len: int = 0,
    timeout_ms: int = 30000,
) -> bytes:
    cdb = (ctypes.c_ubyte * len(cdb_bytes))(*cdb_bytes)
    sense = (ctypes.c_ubyte * 32)()
    hdr = SgIoHdr()
    hdr.interface_id = ord("S")
    hdr.dxfer_direction = direction
    hdr.cmd_len = len(cdb_bytes)
    hdr.mx_sb_len = 32
    hdr.cmdp = ctypes.addressof(cdb)
    hdr.sbp = ctypes.addressof(sense)
    hdr.timeout = timeout_ms

    if direction == SG_DXFER_TO_DEV:
        buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        hdr.dxfer_len = len(data)
        hdr.dxferp = ctypes.addressof(buf)
    elif direction == SG_DXFER_FROM_DEV:
        buf = (ctypes.c_ubyte * rx_len)()
        hdr.dxfer_len = rx_len
        hdr.dxferp = ctypes.addressof(buf)
    else:
        buf = None
        hdr.dxfer_len = 0
        hdr.dxferp = 0

    fcntl.ioctl(fd, SG_IO, hdr)
    sb_hex = bytes(sense[: hdr.sb_len_wr]).hex()
    if hdr.status != 0 or hdr.host_status != 0 or hdr.driver_status != 0:
        raise RuntimeError(
            f"SG_IO error: cdb={cdb_bytes.hex()} status=0x{hdr.status:02X} "
            f"host=0x{hdr.host_status:04X} drv=0x{hdr.driver_status:04X} resid={hdr.resid} sb={sb_hex}"
        )
    if hdr.resid != 0:
        raise RuntimeError(f"SG_IO non-zero resid={hdr.resid} for cdb={cdb_bytes.hex()}")
    return bytes(buf) if direction == SG_DXFER_FROM_DEV else b""


def read_xdata(fd: int, addr: int, count: int) -> bytes:
    cdb = bytes([0xE4, count & 0xFF, 0x00, (addr >> 8) & 0xFF, addr & 0xFF] + [0x00] * 11)
    return sg_exec(fd, cdb, SG_DXFER_FROM_DEV, rx_len=count, timeout_ms=10000)


def read_config_e0(fd: int, bank: int = 0) -> bytes:
    cdb = bytes([0xE0, bank & 0xFF, 0x00, 0x00, 0x00, 0x00])
    return sg_exec(fd, cdb, SG_DXFER_FROM_DEV, rx_len=128, timeout_ms=15000)


def write_config_e1(fd: int, cfg128: bytes, bank: int = 0) -> None:
    if len(cfg128) != 128:
        raise ValueError(f"Expected 128B config, got {len(cfg128)}")
    cdb = bytes([0xE1, bank & 0xFF, 0x00, 0x00, 0x00, 0x00])
    sg_exec(fd, cdb, SG_DXFER_TO_DEV, data=cfg128, timeout_ms=30000)


def read_spi_e2(fd: int, count: int = ROM_LEN, bank: int = 0) -> bytes:
    cdb = bytes([0xE2, bank & 0xFF, (count >> 24) & 0xFF, (count >> 16) & 0xFF, (count >> 8) & 0xFF, count & 0xFF])
    return sg_exec(fd, cdb, SG_DXFER_FROM_DEV, rx_len=count, timeout_ms=60000)


def write_fw_e3(fd: int, payload: bytes, bank: int = 0) -> None:
    count = len(payload)
    cdb = bytes([0xE3, bank & 0xFF, (count >> 24) & 0xFF, (count >> 16) & 0xFF, (count >> 8) & 0xFF, count & 0xFF])
    sg_exec(fd, cdb, SG_DXFER_TO_DEV, data=payload, timeout_ms=60000)


def cpu_reset_e8(fd: int) -> None:
    cdb = bytes([0xE8] + [0x00] * 11)
    sg_exec(fd, cdb, SG_DXFER_NONE, timeout_ms=10000)


def read_sysfs_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as stream:
            return stream.read().strip()
    except OSError:
        return ""


def find_usb_ancestors(sys_dev_real: str) -> Tuple[Optional[str], Optional[str]]:
    usb_iface = None
    usb_dev = None
    cur = sys_dev_real
    while cur and cur != "/":
        if usb_iface is None and os.path.exists(os.path.join(cur, "bInterfaceClass")):
            usb_iface = cur
        if usb_dev is None and os.path.exists(os.path.join(cur, "idVendor")) and os.path.exists(os.path.join(cur, "idProduct")):
            usb_dev = cur
            break
        cur = os.path.dirname(cur)
    return usb_dev, usb_iface


def inspect_sysfs_sg(sg_dev: str) -> Dict[str, object]:
    sg_name = os.path.basename(sg_dev)
    sys_link = f"/sys/class/scsi_generic/{sg_name}/device"
    if not os.path.exists(sys_link):
        raise FileNotFoundError(f"SCSI generic device not found in sysfs: {sg_dev}")
    sys_real = os.path.realpath(sys_link)
    vendor = read_sysfs_text(os.path.join(sys_real, "vendor"))
    model = read_sysfs_text(os.path.join(sys_real, "model"))
    qdepth = read_sysfs_text(os.path.join(sys_real, "queue_depth"))
    block_dir = os.path.join(sys_real, "block")
    blocks = sorted(os.listdir(block_dir)) if os.path.isdir(block_dir) else []
    usb_dev, usb_iface = find_usb_ancestors(sys_real)

    vid = read_sysfs_text(os.path.join(usb_dev, "idVendor")) if usb_dev else ""
    pid = read_sysfs_text(os.path.join(usb_dev, "idProduct")) if usb_dev else ""
    speed = read_sysfs_text(os.path.join(usb_dev, "speed")) if usb_dev else ""
    usb_bus_id = os.path.basename(usb_dev) if usb_dev else ""
    iface_id = os.path.basename(usb_iface) if usb_iface else ""
    driver = ""
    if usb_iface and os.path.islink(os.path.join(usb_iface, "driver")):
        driver = os.path.basename(os.path.realpath(os.path.join(usb_iface, "driver")))

    mounted: List[str] = []
    try:
        with open("/proc/mounts", "r", encoding="utf-8") as stream:
            for line in stream:
                src = line.split()[0]
                for blk in blocks:
                    if src == f"/dev/{blk}" or src.startswith(f"/dev/{blk}"):
                        mounted.append(src)
    except OSError:
        pass

    return {
        "sg_dev": f"/dev/{sg_name}",
        "vendor": vendor,
        "model": model,
        "blocks": blocks,
        "queue_depth": qdepth,
        "vid": vid,
        "pid": pid,
        "speed_mbps": speed,
        "usb_dev": usb_bus_id,
        "usb_iface": iface_id,
        "usb_driver": driver,
        "mounted": mounted,
    }


def ensure_unmounted(info: Dict[str, object]) -> None:
    mounted = info["mounted"]
    if mounted:
        raise RuntimeError(f"Refusing to proceed: mounted partitions found on target ({', '.join(mounted)})")


def read_telemetry(fd: int) -> Dict[str, bytes]:
    return {
        "fw_ver": read_xdata(fd, 0x07F0, 8),
        "r9000": read_xdata(fd, 0x9000, 4),
        "r9280": read_xdata(fd, 0x9280, 1),
        "r9209": read_xdata(fd, 0x9209, 1),
        "c257_59": read_xdata(fd, 0xC257, 3),
        "c40a": read_xdata(fd, 0xC40A, 1),
        "c804": read_xdata(fd, 0xC804, 1),
        "cc38": read_xdata(fd, 0xCC38, 1),
    }


def format_fw_ver(raw: bytes) -> str:
    b = raw[:6]
    return f"{b[0]:02X}{b[1]:02X}{b[2]:02X}_{b[3]:02X}_{b[4]:02X}_{b[5]:02X}"


def write_private_file(path: str, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def cmd_scan(_args: argparse.Namespace) -> int:
    sg_paths = sorted(glob.glob("/sys/class/scsi_generic/sg*"))
    if not sg_paths:
        print("No /dev/sg* devices found.")
        return 0
    print(f"{'DEV':<10} {'VID:PID':<10} {'DRIVER':<12} {'SPEED':<7} {'BLK':<6} {'QD':<4} {'MOUNTED':<8} {'VENDOR / MODEL'}")
    print("-" * 88)
    for path in sg_paths:
        sg_name = os.path.basename(path)
        info = inspect_sysfs_sg(f"/dev/{sg_name}")
        vidpid = f"{info['vid']}:{info['pid']}" if info["vid"] else "-"
        speed = f"{info['speed_mbps']}M" if info["speed_mbps"] else "-"
        blk = ",".join(info["blocks"]) or "-"
        mnt = "YES" if info["mounted"] else "no"
        tag = " [ASMedia]" if str(info["vid"]).lower() == "174c" else ""
        print(
            f"{info['sg_dev']:<10} {vidpid:<10} {str(info['usb_driver'] or '-'):<12} "
            f"{speed:<7} {blk:<6} {str(info['queue_depth'] or '-'):<4} {mnt:<8} "
            f"{info['vendor']} / {info['model']}{tag}"
        )
    return 0


def cmd_info(args: argparse.Namespace) -> int:
    info = inspect_sysfs_sg(args.dev)
    print(f"Device       : {info['sg_dev']} (blocks={info['blocks'] or 'none'})")
    print(f"SCSI ID      : vendor={info['vendor']!r} model={info['model']!r}")
    print(
        f"USB          : VID:PID={info['vid']}:{info['pid']} dev={info['usb_dev']} "
        f"iface={info['usb_iface']} driver={info['usb_driver']} speed={info['speed_mbps']}M qd={info['queue_depth']}"
    )
    print(f"Mounted      : {', '.join(info['mounted']) if info['mounted'] else 'none'}")

    fd = os.open(args.dev, os.O_RDWR)
    try:
        tel = read_telemetry(fd)
        ver_str = format_fw_ver(tel["fw_ver"])
        r9000 = tel["r9000"]
        uasp_active = bool(r9000[0] & 0x80)
        wp_set = bool(tel["c804"][0] & 0x01)
        print(f"FW Version   : {ver_str} (raw={tel['fw_ver'][:6].hex(' ').upper()}, tail={tel['fw_ver'][6:].hex(' ')})")
        print(f"Mode (9000)  : {r9000.hex(' ')} (UASP={'ACTIVE' if uasp_active else 'BOT/off'})")
        print(
            f"Registers    : 9280={tel['r9280'].hex()} 9209={tel['r9209'].hex()} "
            f"C257..59={tel['c257_59'].hex(' ')} C40A={tel['c40a'].hex()} "
            f"C804={tel['c804'].hex()} (SPI_WP={int(wp_set)}) CC38={tel['cc38'].hex()}"
        )
        if args.read_spi:
            cfg = read_config_e0(fd)
            rom = read_spi_e2(fd, ROM_LEN)
            print(f"SPI Config   : 0xE0 len={len(cfg)} sig=0x{cfg[0x7E]:02X} sum8=0x{cfg[0x7F]:02X}")
            print(
                f"SPI Flash    : 0xE2 len={len(rom)} chip_sig=0x{rom[0xEE68]:02X} "
                f"fw_sum8=0x{rom[0xEE69]:02X} fw_sha256={fwfmt.sha256_hex(rom[0x0082:0x0082 + FW_LEN])}"
            )
    finally:
        os.close(fd)
    return 0


def perform_backup(fd: int, out_dir: str, label: str = "backup") -> Tuple[str, str, bytes, bytes]:
    os.makedirs(out_dir, exist_ok=True)
    tel = read_telemetry(fd)
    ver_str = format_fw_ver(tel["fw_ver"])
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    cfg = read_config_e0(fd)
    rom = read_spi_e2(fd, ROM_LEN)
    cfg_from_rom, fw_bin = fwfmt.validate_rom(rom)
    if cfg[0x03:0x80] != cfg_from_rom[0x03:0x80]:
        raise RuntimeError("0xE0 config readback disagrees with 0xE2 ROM config header!")

    rom_path = os.path.join(out_dir, f"{label}_{ver_str}_{stamp}_64K.rom")
    bin_path = os.path.join(out_dir, f"{label}_{ver_str}_{stamp}.bin")
    cfg_path = os.path.join(out_dir, f"{label}_{ver_str}_{stamp}_cfg128.bin")
    write_private_file(rom_path, rom)
    write_private_file(bin_path, fw_bin)
    write_private_file(cfg_path, cfg_from_rom)

    print(f"[BACKUP] Saved 64 KiB ROM (chmod 600): {rom_path}")
    print(f"         ROM SHA-256 : {fwfmt.sha256_hex(rom)}")
    print(f"[BACKUP] Saved Firmware BIN          : {bin_path}")
    print(f"         BIN SHA-256 : {fwfmt.sha256_hex(fw_bin)} (ver={ver_str}, sum8=0x{rom[0xEE69]:02X})")
    print(f"[BACKUP] Saved 128B Config (chmod 600): {cfg_path}")
    print("         NOTE: Keep .rom and _cfg128.bin private — they contain your device's serial number.")
    return rom_path, bin_path, rom, cfg_from_rom


def cmd_backup(args: argparse.Namespace) -> int:
    info = inspect_sysfs_sg(args.dev)
    print(f"[INFO] Target {info['sg_dev']}: {info['vendor']} / {info['model']} (VID:PID={info['vid']}:{info['pid']}, driver={info['usb_driver']})")
    fd = os.open(args.dev, os.O_RDWR)
    try:
        perform_backup(fd, args.out_dir, label=args.prefix)
    finally:
        os.close(fd)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    info = inspect_sysfs_sg(args.dev)
    print(f"[INFO] Target {info['sg_dev']}: {info['vendor']} / {info['model']} (driver={info['usb_driver']}, speed={info['speed_mbps']}M)")
    fd = os.open(args.dev, os.O_RDWR)
    try:
        tel = read_telemetry(fd)
        print(f"[LIVE] Running FW={format_fw_ver(tel['fw_ver'])}, 9000={tel['r9000'].hex(' ')}")
        rb = read_spi_e2(fd, ROM_LEN)
        _, spi_fw = fwfmt.validate_rom(rb)
        if args.bin:
            expected_fw = open(args.bin, "rb").read()
            if len(expected_fw) != FW_LEN:
                raise ValueError(f"Expected {FW_LEN} B .bin, got {len(expected_fw)}")
            ok = spi_fw == expected_fw
            print(f"[VERIFY-BIN] SPI FW sha256={fwfmt.sha256_hex(spi_fw)}")
            print(f"[VERIFY-BIN] Ref FW sha256={fwfmt.sha256_hex(expected_fw)}")
            print(f"[VERIFY-BIN] Chip sig=0x{rb[0xEE68]:02X} FW sum8=0x{rb[0xEE69]:02X} Match={'PASS' if ok else 'FAIL'}")
            return 0 if ok else 1
        expected_rom = open(args.rom, "rb").read()
        fwfmt.validate_rom(expected_rom)
        mismatches = [idx for idx in range(ROM_LEN) if rb[idx] != expected_rom[idx]]
        critical = [idx for idx in mismatches if idx >= 0x03]
        print(f"[VERIFY-ROM] Total byte diffs={len(mismatches)} (critical >=0x03: {len(critical)})")
        if mismatches and not critical:
            print(
                f"             Non-critical SPI header bytes [0x00..0x02] differ: "
                f"spi={rb[:3].hex(' ')} vs file={expected_rom[:3].hex(' ')}"
            )
        if critical:
            print(f"             First critical diffs: {[hex(idx) for idx in critical[:16]]}")
            return 1
        print("[VERIFY-ROM] PASS (0x0003..0xFFFF 100% byte-for-byte identical)")
        return 0
    finally:
        os.close(fd)


def flash_rom_bytes(fd: int, rom: bytes, save_readback: Optional[str], do_reset: bool) -> int:
    fwfmt.validate_rom(rom)
    tel = read_telemetry(fd)
    print(f"[LIVE] FW={format_fw_ver(tel['fw_ver'])} 9000={tel['r9000'].hex(' ')} C804=0x{tel['c804'][0]:02X}")

    if tel["c804"][0] & 0x01:
        raise RuntimeError(f"SPI write-protect bit (0xC804.0) is set (0x{tel['c804'][0]:02X}); cannot flash.")
    if tel["r9000"][0] & 0x80:
        raise RuntimeError(
            "Refusing to flash while device is active in UASP mode (0x9000 bit 7 == 1).\n"
            "Switch the device to BOT (usb-storage) mode first (e.g. usb-storage quirks=174c:55aa:u),\n"
            "verify `lsusb -t` shows Driver=usb-storage, then retry."
        )

    print("\n[STEP 1/4] Sending 0xE1 (SPI unlock + 64 KiB erase + 128 B config write @ 0x0000)...")
    t0 = time.monotonic()
    write_config_e1(fd, rom[0x0000:0x0080], bank=0)
    print(f"  0xE1 completed in {time.monotonic() - t0:.2f}s")
    time.sleep(0.5)

    cfg_rb = read_config_e0(fd, bank=0)
    if cfg_rb[0x03:0x80] != rom[0x03:0x80]:
        raise RuntimeError("0xE0 config readback mismatch! NOT RESETTING — old firmware still running in RAM.")
    print("  [PASS] 128 B config table verified via 0xE0")

    print(
        f"\n[STEP 2/4] Sending 0xE3 ({TEMP_BIN_LEN} B: len + FW + chip sig 0x2D + sum8 0x{rom[0xEE69]:02X} + 00000000 @ 0x0080)..."
    )
    t0 = time.monotonic()
    write_fw_e3(fd, rom[TEMP_BIN_OFFSET : TEMP_BIN_OFFSET + TEMP_BIN_LEN], bank=0)
    print(f"  0xE3 completed in {time.monotonic() - t0:.2f}s")
    time.sleep(0.5)

    print("\n[STEP 3/4] Full 64 KiB SPI Flash readback verification via 0xE2 (PRE-RESET)...")
    t0 = time.monotonic()
    rb = read_spi_e2(fd, ROM_LEN, bank=0)
    print(f"  0xE2 completed in {time.monotonic() - t0:.2f}s (sha256={fwfmt.sha256_hex(rb)[:16]}...)")
    if save_readback:
        write_private_file(save_readback, rb)
        print(f"  Saved readback ROM (chmod 600): {save_readback}")

    mismatches = [idx for idx in range(ROM_LEN) if rb[idx] != rom[idx]]
    critical = [idx for idx in mismatches if idx >= 0x03]
    if critical:
        print(f"  [ABORT] CRITICAL READBACK MISMATCH ({len(critical)} bytes >= 0x03): {[hex(i) for i in critical[:16]]}")
        print("  NOT SENDING RESET! Old firmware is still live in RAM; re-flash your backup ROM now.")
        return 1
    if mismatches:
        print(f"  [NOTE] Non-critical SPI header bytes [0x00..0x02] differ: spi={rb[:3].hex(' ')} vs rom={rom[:3].hex(' ')}")
    print("  [PASS] SPI Flash [0x0003..0xFFFF] verified 100% BYTE-FOR-BYTE IDENTICAL!")

    if do_reset:
        print("\n[STEP 4/4] Verification passed. Sending 0xE8 (CPU Reset / Cold Reload from SPI)...")
        cpu_reset_e8(fd)
        print("  0xE8 accepted. ASM1351 is rebooting into the new firmware.")
    else:
        print("\n[INFO] --reset not passed. SPI Flash is verified; run `reset` or power-cycle the drive to load it.")
    return 0


def cmd_flash_bin(args: argparse.Namespace) -> int:
    if not args.yes_i_backed_up:
        raise RuntimeError("Pass --yes-i-backed-up to acknowledge flashing risk and proceed.")
    info = inspect_sysfs_sg(args.dev)
    ensure_unmounted(info)
    with open(args.bin, "rb") as stream:
        new_fw = stream.read()
    if len(new_fw) != FW_LEN:
        raise ValueError(f"Firmware .bin must be {FW_LEN} bytes, got {len(new_fw)}")

    print(f"[INFO] Target {info['sg_dev']}: {info['vendor']} / {info['model']} (VID:PID={info['vid']}:{info['pid']}, driver={info['usb_driver']})")
    fd = os.open(args.dev, os.O_RDWR)
    try:
        tel = read_telemetry(fd)
        if tel["r9000"][0] & 0x80:
            raise RuntimeError(
                "Device is currently in UASP mode (0x9000.7 == 1). Bind to BOT (usb-storage) mode before flashing."
            )
        print("[PREP] Creating mandatory pre-flash backup of current SPI Flash...")
        _, _, orig_rom, orig_cfg = perform_backup(fd, args.backup_dir, label="pre_flash_backup")
        if orig_rom[0xEE68] != fwfmt.ASM1351_CHIP_SIG:
            raise RuntimeError(f"Target chip signature is 0x{orig_rom[0xEE68]:02X}, not ASM1351 (0x2D)!")

        target_rom = fwfmt.build_rom_image(orig_cfg, new_fw)
        rom_out = os.path.join(args.backup_dir, f"synthesized_{fwfmt.detect_version_tag(new_fw)}_64K.rom")
        write_private_file(rom_out, target_rom)
        print(f"[PREP] Synthesized device-specific 64 KiB ROM (chmod 600): {rom_out}")
        rb_path = os.path.join(args.backup_dir, "last_flash_readback_64K.rom")
        return flash_rom_bytes(fd, target_rom, save_readback=rb_path, do_reset=args.reset)
    finally:
        os.close(fd)


def cmd_flash_rom(args: argparse.Namespace) -> int:
    if not args.yes_i_backed_up:
        raise RuntimeError("Pass --yes-i-backed-up to acknowledge flashing risk and proceed.")
    info = inspect_sysfs_sg(args.dev)
    ensure_unmounted(info)
    with open(args.rom, "rb") as stream:
        rom = stream.read()
    fwfmt.validate_rom(rom)
    print(f"[INFO] Target {info['sg_dev']}: {info['vendor']} / {info['model']} (driver={info['usb_driver']})")
    fd = os.open(args.dev, os.O_RDWR)
    try:
        return flash_rom_bytes(fd, rom, save_readback=args.save_readback, do_reset=args.reset)
    finally:
        os.close(fd)


def cmd_reset(args: argparse.Namespace) -> int:
    info = inspect_sysfs_sg(args.dev)
    ensure_unmounted(info)
    fd = os.open(args.dev, os.O_RDWR)
    try:
        print(f"[RESET] Sending 0xE8 CPU Reset to {args.dev} ({info['vendor']} / {info['model']})...")
        cpu_reset_e8(fd)
        print("[RESET] Done.")
    finally:
        os.close(fd)
    return 0


def cmd_stress(args: argparse.Namespace) -> int:
    info = inspect_sysfs_sg(args.dev)
    if not info["blocks"]:
        raise RuntimeError(f"No block device associated with {args.dev}")
    blk_dev = f"/dev/{info['blocks'][0]}"
    blk_size_bytes = args.block_kb * 1024

    blk_fd = os.open(blk_dev, os.O_RDONLY)
    sg_fd = os.open(args.dev, os.O_RDWR)
    try:
        disk_bytes = os.lseek(blk_fd, 0, os.SEEK_END)
        max_offset = max(0, disk_bytes - blk_size_bytes)
        tel0 = read_telemetry(sg_fd)
        print(
            f"[STRESS] Read-only UASP stress on {blk_dev} ({args.dev}): "
            f"FW={format_fw_ver(tel0['fw_ver'])}, driver={info['usb_driver']}, speed={info['speed_mbps']}M, "
            f"qd={args.qd}, block={args.block_kb} KiB, duration={args.seconds}s"
        )

        stop_time = time.monotonic() + args.seconds
        io_stats = {"ops": 0, "bytes": 0, "errors": 0}
        e4_stats = {"ok": 0, "errors": 0, "stuck_9280": 0}

        def worker(seed: int) -> Tuple[int, int, int]:
            rng = random.Random(seed)
            ops = 0
            total_b = 0
            errs = 0
            align = 4096
            max_slot = max(1, max_offset // align)
            while time.monotonic() < stop_time:
                off = rng.randint(0, max_slot - 1) * align
                try:
                    chunk = os.pread(blk_fd, blk_size_bytes, off)
                    if len(chunk) != blk_size_bytes:
                        errs += 1
                    else:
                        ops += 1
                        total_b += len(chunk)
                except OSError:
                    errs += 1
            return ops, total_b, errs

        t_start = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.qd) as pool:
            futures = [pool.submit(worker, idx + 1) for idx in range(args.qd)]
            while time.monotonic() < stop_time:
                try:
                    tel = read_telemetry(sg_fd)
                    e4_stats["ok"] += 1
                    if tel["r9280"][0] & 0x80:
                        e4_stats["stuck_9280"] += 1
                except Exception:
                    e4_stats["errors"] += 1
                time.sleep(0.5)
            for fut in futures:
                ops, total_b, errs = fut.result()
                io_stats["ops"] += ops
                io_stats["bytes"] += total_b
                io_stats["errors"] += errs

        elapsed = max(0.001, time.monotonic() - t_start)
        mib_s = (io_stats["bytes"] / (1024 * 1024)) / elapsed
        iops = io_stats["ops"] / elapsed
        tel1 = read_telemetry(sg_fd)
        print(
            f"[RESULT] Elapsed={elapsed:.2f}s | Read={io_stats['bytes'] / (1024**3):.2f} GiB "
            f"({mib_s:.1f} MiB/s, {iops:.0f} IOPS, ops={io_stats['ops']}, io_err={io_stats['errors']})"
        )
        print(
            f"[TELEM ] 0xE4 polls={e4_stats['ok']} e4_err={e4_stats['errors']} "
            f"9280.7_hits={e4_stats['stuck_9280']} end_9000={tel1['r9000'].hex(' ')} "
            f"end_C257..59={tel1['c257_59'].hex(' ')}"
        )
        ok = io_stats["errors"] == 0 and e4_stats["errors"] == 0 and e4_stats["stuck_9280"] == 0
        return 0 if ok else 1
    finally:
        os.close(blk_fd)
        os.close(sg_fd)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="ASMedia ASM1351 Linux SG_IO utility (scan / info / backup / verify / flash / reset / stress)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="List all /dev/sg* devices and highlight ASMedia USB bridges")
    p_scan.set_defaults(func=cmd_scan)

    p_info = sub.add_parser("info", help="Read live ASM1351 XDATA telemetry and USB/UASP status")
    p_info.add_argument("--dev", required=True, help="Target SG device (e.g. /dev/sg1)")
    p_info.add_argument("--read-spi", action="store_true", help="Also read 0xE0 config and 0xE2 64 KiB SPI summary")
    p_info.set_defaults(func=cmd_info)

    p_bak = sub.add_parser("backup", help="Dump and verify full 64 KiB SPI Flash ROM, firmware BIN, and 128 B config")
    p_bak.add_argument("--dev", required=True, help="Target SG device (e.g. /dev/sg1)")
    p_bak.add_argument("--out-dir", default="./backups", help="Output directory (default: ./backups)")
    p_bak.add_argument("--prefix", default="backup", help="Filename prefix (default: backup)")
    p_bak.set_defaults(func=cmd_backup)

    p_ver = sub.add_parser("verify", help="Non-destructive read-only SPI Flash verification via 0xE2")
    p_ver.add_argument("--dev", required=True, help="Target SG device (e.g. /dev/sg1)")
    vgrp = p_ver.add_mutually_exclusive_group(required=True)
    vgrp.add_argument("--bin", help="Verify SPI firmware body against a 60,902-byte .bin")
    vgrp.add_argument("--rom", help="Verify full SPI Flash against a 65,536-byte .rom")
    p_ver.set_defaults(func=cmd_verify)

    p_fb = sub.add_parser("flash-bin", help="Auto-backup, synthesize device ROM from .bin + live 128 B config, flash & verify")
    p_fb.add_argument("--dev", required=True, help="Target SG device in BOT mode (e.g. /dev/sg1)")
    p_fb.add_argument("--bin", required=True, help="Patched 60,902-byte firmware .bin")
    p_fb.add_argument("--backup-dir", default="./backups", help="Directory for mandatory pre-flash backup (default: ./backups)")
    p_fb.add_argument("--yes-i-backed-up", action="store_true", help="Required safety acknowledgement flag")
    p_fb.add_argument("--reset", action="store_true", help="Issue 0xE8 cold reload ONLY after 100% readback verification")
    p_fb.set_defaults(func=cmd_flash_bin)

    p_fr = sub.add_parser("flash-rom", help="Flash or restore a complete validated 64 KiB .rom image")
    p_fr.add_argument("--dev", required=True, help="Target SG device in BOT mode (e.g. /dev/sg1)")
    p_fr.add_argument("--rom", required=True, help="Complete 65,536-byte .rom file")
    p_fr.add_argument("--save-readback", help="Optional path to save pre-reset 64 KiB readback")
    p_fr.add_argument("--yes-i-backed-up", action="store_true", help="Required safety acknowledgement flag")
    p_fr.add_argument("--reset", action="store_true", help="Issue 0xE8 cold reload ONLY after 100% readback verification")
    p_fr.set_defaults(func=cmd_flash_rom)

    p_rst = sub.add_parser("reset", help="Send 0xE8 CPU reset to cold-reload SPI Flash (unmounted disks only)")
    p_rst.add_argument("--dev", required=True, help="Target SG device (e.g. /dev/sg1)")
    p_rst.set_defaults(func=cmd_reset)

    p_str = sub.add_parser("stress", help="Run a non-destructive read-only UASP + 0xE4 telemetry stress test")
    p_str.add_argument("--dev", required=True, help="Target SG device (e.g. /dev/sg1)")
    p_str.add_argument("--seconds", type=int, default=15, help="Duration in seconds (default: 15)")
    p_str.add_argument("--qd", type=int, default=24, help="Concurrent reader threads (default: 24)")
    p_str.add_argument("--block-kb", type=int, default=128, help="Read block size in KiB (default: 128)")
    p_str.set_defaults(func=cmd_stress)

    args = parser.parse_args()
    try:
        return args.func(args)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
