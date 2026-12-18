# ASMedia ASM1351 UASP Stability Fix (`170726_B1_2B_81`)

**Surgical 114-byte 8051 firmware fix + complete open-source reverse-engineering, adversarial anti-brick auditing, and Linux `SG_IO` flashing toolchain for the ASMedia ASM1351 USB-to-SATA bridge.**

[中文完整文档 (README_zh.md)](README_zh.md) · [Windows Guide](docs/WINDOWS.md) · [Technical Analysis](docs/TECHNICAL_ANALYSIS.md) · [Disclaimer & Unbrick Guide](docs/DISCLAIMER.md) · [License](LICENSE)

---

> **WARNING / READ FIRST**: Flashing SPI Flash firmware carries a real risk of bricking your USB-to-SATA bridge or losing data. This project is **only** for **ASMedia ASM1351** (`B1` branch, chip signature `0x2D`) and is provided **AS-IS with no warranty**. Read [docs/DISCLAIMER.md](docs/DISCLAIMER.md) completely and back up both your disk data and your original 64 KiB SPI Flash ROM before flashing.

---

## Why This Project Exists

Many USB SSD enclosures and portable SSDs built on **ASMedia ASM1351** (`174c:55aa`, firmware `170726_B1_2B_80`) suffer from severe **UASP** (`uas`) hangs, SCSI command aborts, and random USB 3.0 -> USB 2.0 fallbacks under Linux and Windows. Users are commonly forced to disable UASP with `usb-storage quirks=174c:55aa:u` (losing NCQ queue depth and IOPS) — or risk cross-flashing incompatible **ASM1352R** (`B5` dual-port RAID) firmware.

By disassembling native ASM1351 `170726_B1_2B_80` against newer ASM1352R `180328_B5_20_60` and `220908_B5_48_81`, we isolated the **exact two bugs** ASMedia fixed in later firmware and backported them surgically onto native ASM1351 (`170726_B1_2B_80` -> `170726_B1_2B_81`):

1. **Over-aggressive `XDATA 0x9280` bit 7 (UASP stream hard-reset) toggling (P1–P5)**:
   - Removed spurious `0x9280.7` resets from `SET_INTERFACE`, SATA NCQ SDB error, SATA D2H error, and USB Reset helper paths.
   - Gated `0x9280.7` inside `UASP_ABORT` (`0x9B2D`) on `R7 != 0` via a 22-byte zero-stack-overhead code cave (`0xB660..0xB675`): fatal overlap/error callers pass `R7=1`; routine `CLEAR_FEATURE(HALT)` and `SET_INTERFACE(Alt1)` pass `R7=0`.
2. **Broken USB 3.0 PHY register write order `XDATA 0xC257..0xC259` + uncleared `0xC258` (P6–P7)**:
   - Fixed `main()` and `USB Reset` to write `0xC257` and `0xC258 = 0x00` **before** toggling the enable strobe `0xC259.5`, eliminating link-training races and USB 2.0 fallbacks.
3. **Version marker (P8)**:
   - Increments the write-only XDATA version byte `0x07F5` from `0x80` to `0x81` (`170726_B1_2B_81`) for unambiguous live telemetry verification.

- **Minimal surgical footprint**: only **114 / 60,902 bytes (0.187%)** modified.
- **Recovery guaranteed**: all 8 ASMedia vendor SCSI commands (`0xE0`–`0xE6`, `0xE8`) and the entire BOT (`usb-storage`) code path have **0 bytes modified**.
- **Privacy-clean**: `firmware/170726_B1_2B_81_uaspfix.bin` contains **no** 128-byte config header and **no** personal serial numbers; `tools/asm1351_tool.py flash-bin` preserves your own device's 128-byte config block automatically.

---

## Verified Real-Hardware Benchmark & Stability Results

Tested on live ASM1351 hardware (`170726_B1_2B_81`, Linux `uas` driver, SuperSpeed 5 Gbps, `queue_depth=30`):

| Test | Result | Errors |
|---|---|---:|
| Sequential Read (1 MiB, QD=8) | **336.8 MiB/s** | 0 |
| Random 4 KiB NCQ Read (QD=30) | **202.3 MiB/s (51,795 IOPS)** | 0 |
| Random 128 KiB Read (QD=24) + SAT SMART | **358.6 MiB/s** | 0 |
| 5× Consecutive `uas` Unbind / Rebind (P1/P2) | **5/5 clean (`~370 MiB/s`)** | 0 |
| Online `USBDEVFS_RESET` (P5/P7) | **Immediate `uas` @ 5 Gbps (`370.6 MiB/s`)** | 0 |
| 45 s Mixed 4K–1M QD=30 + 97× SMART + 97× `0xE4` | **68,468 IOs / 16.23 GiB (`366.0 MiB/s`)** | 0 (`UDMA_CRC` +0) |

---

## Repository Structure

```text
.
├── firmware/
│   ├── 170726_B1_2B_81_uaspfix.bin   # Pure 60,902 B patched ASM1351 firmware (no 128 B user config)
│   ├── patch_manifest.json           # Complete deterministic 19-hunk byte patch specification
│   └── SHA256SUMS                    # SHA-256 verification file
├── tools/
│   ├── asm1351_tool.py               # All-in-one Linux SG_IO utility (scan/info/backup/verify/flash/reset/stress)
│   ├── asm1351_patch.py              # Deterministic local patcher & 64 KiB ROM builder/inspector
│   ├── asm1351_audit.py              # Independent 51-check adversarial anti-brick auditor & 8051 micro-emulator
│   ├── dis8051.py                    # Full Intel 8051 disassembler library & CLI
│   ├── verify_all.sh                 # One-command offline verification (SHA256 + unit tests + 42-check audit)
│   └── tests/test_toolchain.py       # Offline unit test suite (roundtrip, checksum, disassembler)
├── docs/
│   ├── TECHNICAL_ANALYSIS.md         # Deep-dive 8051 disassembly, ROM format, SG_IO protocol & audit report
│   ├── WINDOWS.md                    # Windows 10/11 (x64 & ARM64) UASP verification, tuning & flashing guide
│   └── DISCLAIMER.md                 # Safety checklist, liability disclaimer & hardware/software unbrick guide
├── examples/
│   └── 99-asm1351-uasp.rules         # Optional Linux udev rule (no autosuspend, 120s timeout, 512 KiB max_sectors_kb)
├── LICENSE                           # MIT License + Third-Party Firmware Binary Notice
├── README.md                         # English documentation
└── README_zh.md                      # Chinese documentation
```

---

## Quick Start (Linux, Python 3.8+, Zero External Dependencies)

All scripts use only the Python 3 standard library (`ctypes`, `fcntl`, `hashlib`, etc.).

### Step 1: Identify Your ASM1351 Device & Inspect Telemetry

```bash
sudo python3 tools/asm1351_tool.py scan
sudo python3 tools/asm1351_tool.py info --dev /dev/sgX --read-spi
```

Confirm:
- `VID:PID` is `174c:55aa` (or your OEM ASM1351 ID)
- `FW Version` is `170726_B1_2B_80` (or another `B1` ASM1351 build; see [docs/DISCLAIMER.md](docs/DISCLAIMER.md))
- `SPI Flash chip_sig=0x2D` (ASM1351) and `SPI_WP=0`

### Step 2: Mandatory Backup of Your Original 64 KiB SPI Flash

```bash
sudo python3 tools/asm1351_tool.py backup --dev /dev/sgX --out-dir ./backups
```

This creates three `chmod 600` files inside `./backups/`:
- `backup_*_64K.rom` — complete 64 KiB SPI Flash dump (keep safe & **private**, contains your serial number)
- `backup_*.bin` — extracted 60,902-byte original firmware
- `backup_*_cfg128.bin` — your device's 128-byte SPI config header

### Step 3 (Recommended): Reproducibly Build & Adversarially Audit Locally

If your device runs `170726_B1_2B_80`, you can reproduce the patched `.bin` and `.rom` locally from your own backup and run the full **51-check adversarial anti-brick audit + 8051 micro-emulator**:

```bash
python3 tools/asm1351_patch.py patch \
  --orig-rom backups/backup_170726_B1_2B_80_*_64K.rom \
  --out-bin /tmp/rebuilt_170726_B1_2B_81.bin \
  --out-rom /tmp/rebuilt_170726_B1_2B_81_64K.rom

# Confirm byte-for-byte reproducibility against repository binary:
sha256sum /tmp/rebuilt_170726_B1_2B_81.bin firmware/170726_B1_2B_81_uaspfix.bin

# Run all 51 independent anti-brick + 8051 emulation checks (42 BIN + 9 ROM):
python3 tools/asm1351_audit.py \
  --orig-bin backups/backup_170726_B1_2B_80_*.bin \
  --new-bin /tmp/rebuilt_170726_B1_2B_81.bin \
  --orig-rom backups/backup_170726_B1_2B_80_*_64K.rom \
  --new-rom /tmp/rebuilt_170726_B1_2B_81_64K.rom
```

### Step 4: Switch to BOT (`usb-storage`) Mode & Unmount Partitions

**Never flash while mounted or while bound to `uas`.**

```bash
# 1. Unmount all partitions on the target disk (e.g. /dev/sdb*)
sudo umount /dev/sdX* 2>/dev/null || true

# 2. Temporarily force BOT mode if currently bound to uas:
echo "options usb-storage quirks=174c:55aa:u" | sudo tee /etc/modprobe.d/usb-quirks-temp.conf
# Replug the drive (or reload uas/usb-storage) and verify `Driver=usb-storage`:
lsusb -t
```

### Step 5: Flash with Automatic Pre-Flash Backup & Pre-Reset 64 KiB Readback Verify

```bash
sudo python3 tools/asm1351_tool.py flash-bin \
  --dev /dev/sgX \
  --bin firmware/170726_B1_2B_81_uaspfix.bin \
  --backup-dir ./backups \
  --yes-i-backed-up \
  --reset
```

What `flash-bin` enforces automatically:
1. Refuses if any partition is mounted, if `uas` is active, or if SPI write-protect (`0xC804.0`) is set.
2. Dumps a fresh validated 64 KiB backup before erasing anything.
3. Synthesizes a device-specific 64 KiB ROM using **your own** 128-byte config block (`VID`/`PID`/serial/strings untouched).
4. Programs `0xE1` (config) + `0xE3` (firmware + `0x2D` + sum8 `0xAD`).
5. Reads back all 64 KiB via `0xE2` and verifies `0x0003..0xFFFF` **byte-for-byte BEFORE sending `0xE8`**. If a single byte mismatches, it aborts without resetting so the old firmware stays alive in RAM.

### Step 6: Enable Persistent Native UASP on Linux & Verify

```bash
# Remove temporary or old UASP blacklist quirk
sudo rm -f /etc/modprobe.d/usb-quirks-temp.conf /etc/modprobe.d/usb-quirks.conf

# IMPORTANT on Debian/Ubuntu: rebuild initramfs so baked-in modprobe.d quirks are cleared!
sudo update-initramfs -u -k all

# Optional: install udev rule to keep USB autosuspend disabled
sudo cp examples/99-asm1351-uasp.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger

# Replug or reboot, then verify UASP + firmware version + non-destructive read stress:
lsusb -t
sudo python3 tools/asm1351_tool.py info --dev /dev/sgX
sudo python3 tools/asm1351_tool.py verify --dev /dev/sgX --bin firmware/170726_B1_2B_81_uaspfix.bin
sudo python3 tools/asm1351_tool.py stress --dev /dev/sgX --seconds 15 --qd 24 --block-kb 128
```

Expected live output:
- `lsusb -t`: `Driver=uas, 5000M` (or `10000M` on Gen2 host)
- `FW Version`: `170726_B1_2B_81`
- `Mode (9000)`: `UASP=ACTIVE`
- `stress`: `io_err=0`, `e4_err=0`, `9280.7_hits=0`

---

## Windows (x64 & ARM64) Notes

- **No custom driver needed**: Once flashed to `170726_B1_2B_81`, Windows 10/11 automatically uses the inbox Microsoft **`uaspstor.sys`** driver at full USB 3.x SuperSpeed without Explorer freezes, Event ID `129`/`153` resets, or USB 2.0 fallbacks.
- **Recommended flashing path**: Boot a **Linux Live USB** and run `tools/asm1351_tool.py flash-bin` so your original 64 KiB ROM is backed up and your 128-byte config header is preserved automatically. Do **not** flash via WSL2 `usbipd-win` and never flash a Windows To Go disk while booted from it.
- **Offline tools run natively on Windows**: `tools/asm1351_patch.py`, `tools/asm1351_audit.py`, `tools/dis8051.py`, and unit tests work directly in Windows PowerShell with standard Python 3.
- See **[docs/WINDOWS.md](docs/WINDOWS.md)** for PowerShell UASP/Event-Viewer verification commands, USB selective suspend tuning, and recovery steps if you previously forced `usbstor.sys`.

---

## Checksums

| Artifact | Size | 8-bit Sum | SHA-256 |
|---|---:|---:|---|
| Original `170726_B1_2B_80.bin` (not distributed) | 60,902 B | `0x4C` | `c57657f7c5cfbaf24499cbec3989180f7711999de60ada4904d5bb19673a8aa2` |
| Patched `firmware/170726_B1_2B_81_uaspfix.bin` | 60,902 B | `0xAD` | `eb1a60b96568a23b677b1ac8965acd9d72262d71a8855f5ab7ea76ef9ea09280` |

---

## Offline Self-Test

```bash
bash tools/verify_all.sh
```

---

## License & Legal

- Original scripts, disassembler, patcher, adversarial auditor, tests, manifest, and documentation: **MIT License** (see [LICENSE](LICENSE)).
- `firmware/170726_B1_2B_81_uaspfix.bin`: 114-byte interoperability bug-fix derivative of ASMedia ASM1351 `170726_B1_2B_80`; original firmware copyright remains with ASMedia Technology Inc. See [LICENSE](LICENSE) and [docs/DISCLAIMER.md](docs/DISCLAIMER.md).
