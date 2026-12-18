# Windows Guide: UASP Stability, Verification & Flashing (`Windows 10 / 11`, x64 & ARM64)

# Windows 使用、验证与刷机说明（Windows 10 / 11，x64 与 ARM64）

---

## 1. Why This Fix Matters on Windows (为什么对 Windows 同样关键)

On Windows 10/11 (both **x64** and **ARM64**), ASMedia ASM1351 drives running factory `170726_B1_2B_80` commonly exhibit:

- **File Explorer / System freezes** caused by `uaspstor.sys` SCSI command timeouts (Event ID `129` reset to device / Event ID `153` IO retry) during `SET_INTERFACE`, `CLEAR_FEATURE(ENDPOINT_HALT)`, or queued NCQ error recovery (`XDATA 0x9280.7` hard-reset bug).
- **Random fallback to USB 2.0 (480 Mbps)** on cold plug, reboot, or USB bus reset (`XDATA 0xC257..0xC259` USB 3.0 PHY write-ordering bug).
- **Windows To Go / Windows-on-USB crashes or hangs** shortly after boot when running Windows directly from an ASM1351 SSD.

After flashing `170726_B1_2B_81_uaspfix.bin`, Windows automatically binds the inbox Microsoft **`uaspstor.sys`** driver with full USB 3.x SuperSpeed + NCQ queuing — **no custom or unsigned Windows driver is needed**.

> **中文说明**：在 Windows 10/11（含 x64 与 ARM64，包括装在 ASM1351 移动固态上的 Windows To Go 系统）下，原厂 `170726_B1_2B_80` 的 `0x9280.7` 异常硬复位和 `0xC257..59` PHY 写序问题会导致资源管理器卡死、事件查看器刷屏 Event 129/153，以及开机/重启后随机掉回 USB 2.0。刷入 `170726_B1_2B_81` 后，Windows 自带的 `uaspstor.sys` 即可直接稳定运行，**无需任何第三方驱动**。

---

## 2. How to Flash from a Windows PC (在 Windows 电脑上如何安全刷机)

### Method A (Strongly Recommended): Use a Linux Live USB + `tools/asm1351_tool.py`

Even if you use Windows daily (or run Windows directly from the ASM1351 SSD), the **safest** way to flash is to boot a **Linux Live USB** (e.g. Ubuntu, Debian, or SystemRescue) and run `tools/asm1351_tool.py`:

- Automatically backs up your exact **64 KiB SPI Flash ROM** before erasing anything.
- Preserves your enclosure's original **128-byte config block** (VID/PID, serial number, vendor/product strings, LED/power settings) untouched.
- Enforces safety interlocks (refuses mounted partitions, refuses UASP mode, checks SPI write-protect).
- Performs a **full 64 KiB `0xE2` readback verification BEFORE sending `0xE8` reset**, so a write mismatch never bricks the controller.

> **DO NOT flash from WSL2 (`usbipd-win`)**: USB/IP adds an extra network/virtualization transport layer that can drop bulk transfers mid-erase (`0xE1`/`0xE3`). Always use native Linux or a Linux Live USB.
>
> **NEVER flash the disk Windows is currently booted from** (Windows To Go): Boot from another internal drive or a Linux Live USB so the target ASM1351 disk has zero mounted partitions.

### Method B (Offline Toolchain Natively on Windows PowerShell)

All offline tools in `tools/` use only the Python 3 standard library and run **natively on Windows** (PowerShell / cmd):

```powershell
# Verify firmware SHA-256
Get-FileHash firmware\170726_B1_2B_81_uaspfix.bin -Algorithm SHA256
# Expected: EB1A60B96568A23B677B1AC8965ACD9D72262D71A8855F5AB7EA76EF9EA09280

# Run offline unit tests
python -m unittest discover -s tools\tests -v

# Reproducibly patch your own 64 KiB backup ROM locally on Windows
python tools\asm1351_patch.py patch `
  --orig-rom backups\backup_170726_B1_2B_80_64K.rom `
  --out-bin rebuilt_170726_B1_2B_81.bin `
  --out-rom rebuilt_170726_B1_2B_81_64K.rom

# Run all 51 independent adversarial anti-brick + 8051 emulation checks on Windows
python tools\asm1351_audit.py `
  --orig-bin backups\backup_170726_B1_2B_80.bin `
  --new-bin rebuilt_170726_B1_2B_81.bin `
  --orig-rom backups\backup_170726_B1_2B_80_64K.rom `
  --new-rom rebuilt_170726_B1_2B_81_64K.rom
```

*(Only `tools/asm1351_tool.py` requires Linux because it uses the Linux `SG_IO` ioctl interface.)*

### Method C (Advanced / At Your Own Risk): Proprietary ASMedia Windows MPTool

This repository **does not distribute** ASMedia's closed-source `ASM105xMPTool` Windows utility. If you already possess a legitimate copy and choose to flash `firmware/170726_B1_2B_81_uaspfix.bin` on Windows:

1. **Unplug all other ASMedia USB drives** first so MPTool cannot target the wrong bridge.
2. **Never run MPTool on the currently booted Windows To Go drive.**
3. **Preserve your 128-byte device config**: MPTool generates/overwrites the 128-byte config header (VID/PID/serial/strings/standby/LED) from its GUI/INI settings rather than keeping your existing SPI config block intact. Record or dump your original config first — or prefer Method A (Linux Live USB) which preserves it automatically.
4. **Always back up first** and verify your chip is strictly **ASM1351** (never ASM1153E / ASM1352R / ASM235CM).

---

## 3. Verifying UASP & SuperSpeed on Windows (在 Windows 下验证 UASP 与 USB 3.x 速率)

### 3.1 Confirm UASP (`uaspstor.sys`) Is Active

Open **Device Manager** (`devmgmt.msc`) -> **Storage controllers**:
- Look for **`USB Attached SCSI (UAS) Mass Storage Device`**.
- If it instead appears only under **Universal Serial Bus controllers -> `USB Mass Storage Device`** (`usbstor.sys`), Windows is using legacy BOT mode instead of UASP.

Or run in **PowerShell (Administrator)**:

```powershell
# 1. Verify UAS controller is bound (uaspstor)
Get-PnpDevice -Class SCSIAdapter -Status OK |
  Where-Object { $_.FriendlyName -match 'UAS|Attached SCSI' } |
  Format-Table Status, FriendlyName, InstanceId -AutoSize

# 2. Check USB device presence (VID 174C / PID 55AA) and driver service
Get-PnpDevice |
  Where-Object { $_.InstanceId -match 'VID_174C&PID_55AA' } |
  Get-PnpDeviceProperty -KeyName DEVPKEY_Device_Service, DEVPKEY_Device_BusReportedDeviceDesc |
  Format-Table InstanceId, KeyName, Data -AutoSize

# 3. Check Disk health & bus type
Get-Disk | Where-Object { $_.BusType -eq 'USB' } |
  Format-Table Number, FriendlyName, SerialNumber, PartitionStyle, OperationalStatus, Size -AutoSize
```

### 3.2 Verify USB 3.x SuperSpeed (No USB 2.0 Fallback)

- Use Microsoft's **USBView** (Windows SDK) or **USB Device Tree Viewer (`UsbTreeView`)** and confirm the device is connected under a USB 3.x companion port at **`SuperSpeed` (5 Gbps)** or **`SuperSpeedPlus` (10 Gbps)** — not `High-Speed` (480 Mbps).
- You can also check **CrystalDiskMark** / **AS SSD Benchmark**: USB 2.0 caps around ~35–42 MiB/s, whereas ASM1351 under USB 3.x UASP sustains **330–500+ MiB/s** sequential and high random 4K QD32 IOPS.

### 3.3 Check Event Viewer for Zero Storage / UASP Errors

Run in **PowerShell (Administrator)** after stress-testing (e.g., copying large files or running CrystalDiskMark):

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'System'
    ProviderName = @('uaspstor', 'USBSTOR', 'disk', 'USBXHCI', 'storahci')
    StartTime = (Get-Date).AddHours(-1)
} -ErrorAction SilentlyContinue |
  Format-Table TimeCreated, ProviderName, Id, LevelDisplayName, Message -Wrap
```

Healthy patched operation shows **zero** Event ID `129` (`Reset to device was issued`), **zero** Event ID `153` (`The IO operation was retried`), and **zero** `USBXHCI` controller reset warnings.

---

## 4. Recommended Windows Tuning for 24/7 & Windows-on-USB Stability (Windows 稳定性优化建议)

1. **Disable USB Selective Suspend** (prevents Windows from suspending the USB 3.x link during idle):
   - **Control Panel** -> **Power Options** -> **Change plan settings** -> **Change advanced power settings** -> **USB settings** -> **USB selective suspend setting** -> **Disabled**.
   - Or via **PowerShell (Administrator)** for the active power scheme:
     ```powershell
     powercfg /SETACVALUEINDEX SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 0
     powercfg /SETDCVALUEINDEX SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 0
     powercfg /SETACTIVE SCHEME_CURRENT
     ```
2. **Disable Root Hub Power-Off**:
   - In **Device Manager** -> **Universal Serial Bus controllers** -> open properties of your **USB Root Hub (USB 3.0)** -> **Power Management** -> uncheck *"Allow the computer to turn off this device to save power"*.
3. **Write Caching Policy**:
   - In **Device Manager** -> **Disk drives** -> your ASM1351 disk -> **Properties** -> **Policies**:
     - Choose **Better performance** (enable write caching) if the drive stays connected 24/7 or runs Windows To Go (always use Safely Remove / Shut Down cleanly).
     - Choose **Quick removal** if you frequently hot-unplug the drive.
4. **If You Previously Disabled UASP on Windows**:
   - If you previously switched the device manually to `USB Mass Storage Device` (`usbstor.sys`) in Device Manager: open **Device Manager** -> right-click the device -> **Update driver** -> **Browse my computer** -> **Let me pick from a list** -> select **`USB Attached SCSI (UAS) Mass Storage Device`**, then reconnect the drive.
   - If you previously added a registry override under `HKLM\SYSTEM\CurrentControlSet\Control\usbstor` or `uaspstor` to blacklist `174C55AA`, remove that override and reboot.
