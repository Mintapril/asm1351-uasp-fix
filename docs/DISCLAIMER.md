# Safety Notice, Disclaimer & Unbrick Guide

# 安全须知、免责声明与救砖指南

---

## 1. No Warranty & Limitation of Liability (免责声明)

Flashing SPI Flash firmware onto a USB-to-SATA bridge controller (`ASMedia ASM1351`) is a **low-level hardware operation** that carries inherent risk.

By downloading, building, auditing, or flashing any firmware or running any script in this repository, you explicitly acknowledge and agree that:

1. **AS-IS / No Warranty**: All firmware images, binary patches, scripts, and documentation are provided **"AS IS"**, without warranty of any kind, express or implied, including but not limited to warranties of merchantability, fitness for a particular purpose, or non-infringement.
2. **Sole Risk**: You assume **100% of the risk** of hardware bricking, permanent device malfunction, data corruption or loss, system instability, or voided manufacturer warranty.
3. **No Liability**: The author(s) and contributor(s) shall in no event be held liable for any direct, indirect, incidental, special, consequential, or exemplary damages arising out of the use or inability to use this repository.
4. **Independent Project**: This is an independent, community reverse-engineering and interoperability repair project. It is **not** affiliated with, endorsed by, or supported by ASMedia Technology Inc. or any enclosure/SSD vendor.

> **中文摘要**：刷写 USB-SATA 桥接芯片（ASMedia ASM1351）的 SPI Flash 固件属于底层硬件操作，存在**变砖、数据丢失、保修失效**等固有风险。本仓库所有固件、补丁清单、脚手架脚本与文档均按“现状（AS IS）”提供，不附带任何明示或暗示担保。使用本仓库即表示你已充分理解风险并自行承担全部后果，作者及贡献者不对任何硬件损坏或数据损失承担责任。本项目与祥硕（ASMedia）及任何硬盘盒/固态盘厂商均无关联。

---

## 2. Strict Hardware & Firmware Compatibility Boundaries (适用边界)

Before flashing anything, verify **every single item** below:

- **Controller MUST be ASMedia ASM1351**:
  - Verified by SPI Flash chip signature byte `0xEE68 == 0x2D` and running `B1` branch firmware (e.g. `170726_B1_2B_80`).
  - **DO NOT** flash this firmware onto **ASM1051 / ASM1053 / ASM1153 / ASM1153E / ASM1352R / ASM235CM / ASM2362 / ASM2364** or any non-ASMedia controller.
- **Keep your device's original 128-byte SPI config block (`0x0000..0x007F`)**:
  - The first 128 bytes of SPI Flash store board-specific settings (USB VID/PID, serial number, vendor/product strings, LED/power/standby options, SPI parameters).
  - Always use `tools/asm1351_tool.py flash-bin` (or `tools/asm1351_patch.py build-rom`) so your device's **own** 128-byte config block is preserved untouched.
  - **Never** flash another person's full 64 KiB `.rom` dump onto your enclosure!
- **Base firmware requirement for local patching (`asm1351_patch.py`)**:
  - `firmware/patch_manifest.json` targets exact base firmware `170726_B1_2B_80` (`SHA-256: c57657f7c5cfbaf24499cbec3989180f7711999de60ada4904d5bb19673a8aa2`).
  - Other ASM1351 `B1` builds (such as `170726_B1_3D_80` or `161028_B1_26_80`) have completely different function layouts and offsets — `asm1351_patch.py` intentionally verifies SHA-256 and aborts on any mismatch.
  - If your ASM1351 currently runs another `B1` build (e.g., `161028_B1_26_80` or `170726_B1_3D_80`) and you choose to flash `firmware/170726_B1_2B_81_uaspfix.bin`, be aware that OEM board-specific GPIO/LED customizations in your original `B1` build might differ; always keep a verified 64 KiB backup of your original SPI Flash first.

---

## 3. Mandatory Pre-Flash Safety Checklist (刷机前强制检查清单)

1. **Back up user data** stored on the SSD/HDD first.
2. **Unmount all partitions** on the target disk (`lsblk` / `umount`). `asm1351_tool.py` refuses to flash mounted disks.
3. **Back up the original 64 KiB SPI Flash ROM** with `asm1351_tool.py backup` and store a copy on another machine or safe location. Keep `.rom` and `_cfg128.bin` private (they contain your device's serial number).
4. **Flash ONLY in BOT (`usb-storage`) mode**, never while bound to `uas`.
   - Use `options usb-storage quirks=174c:55aa:u` temporarily (or rebind the interface to `usb-storage`) so `lsusb -t` reports `Driver=usb-storage`.
   - `asm1351_tool.py` checks XDATA `0x9000` bit 7 (`UASP active`) and refuses to flash if UASP is active.
5. **Use a stable, direct USB port and reliable cable** — do not flash through a flaky unpowered hub or unstable power supply. Do not unplug power during `0xE1`/`0xE3`.

---

## 4. Recovery & Unbrick Guide (故障恢复与救砖指南)

### Scenario A: Readback verification fails BEFORE reset (软恢复 — 最安全)

`asm1351_tool.py` performs a full 64 KiB `0xE2` SPI Flash readback and compares `0x0003..0xFFFF` byte-for-byte **before** sending `0xE8` (CPU Reset).

- While you have **NOT** sent `0xE8` and have **NOT** unplugged power, the ASM1351 is still executing the **old firmware out of internal RAM**!
- **Do NOT unplug the drive.** Immediately restore your original backup ROM:
  ```bash
  sudo python3 tools/asm1351_tool.py flash-rom \
    --dev /dev/sgX \
    --rom backups/pre_flash_backup_*_64K.rom \
    --yes-i-backed-up --reset
  ```

### Scenario B: Drive enumerates after reset, but you want to roll back (在线回退原厂固件)

Because this patch leaves all vendor SCSI commands (`0xE0`–`0xE6`, `0xE8`) and the entire BOT (`usb-storage`) stack 100% untouched:

1. Temporarily force BOT mode (`usb-storage` quirk `174c:55aa:u`).
2. Unmount all partitions on the drive.
3. Restore your original 64 KiB backup ROM:
   ```bash
   sudo python3 tools/asm1351_tool.py flash-rom \
     --dev /dev/sgX \
     --rom backups/pre_flash_backup_*_64K.rom \
     --yes-i-backed-up --reset
   ```

### Scenario C: Power loss mid-flash / Device fails to enumerate over USB (硬件救砖)

If power was lost between `0xE1` (64 KiB erase) and `0xE3` (firmware write), the external SPI NOR Flash (typically a 64 KiB / 512 Kbit or 128 KiB SOIC-8 chip such as `Pm25LD512`, `MX25L512`, `GD25Q512`, or `W25X05`) may hold an incomplete image:

1. Open the enclosure and locate the 8-pin SOIC SPI Flash chip next to the `ASM1351` IC.
2. Disconnect USB power completely.
3. Attach a **3.3 V** SPI programmer (e.g., CH341A modified for 3.3 V logic, Raspberry Pi SPI, or FT232H) with a SOIC-8 test clip (or desolder the SPI chip cleanly).
   - **Warning**: Check your programmer's VCC/IO voltage! Standard unmodded CH341A boards drive 5 V on IO pins, which can damage 3.3 V SPI chips or the ASM1351. Use a 3.3 V-safe programmer.
4. Pad your backed-up 64 KiB `.rom` with `0xFF` if your SPI chip is larger than 64 KiB (e.g., 128 KiB), then write and verify using `flashrom`:
   ```bash
   flashrom -p <programmer> -w backups/pre_flash_backup_*_64K.rom
   ```
5. Reassemble and reconnect — the bridge will boot straight back into your original factory firmware and original serial number.
