# Technical Analysis: ASMedia ASM1351 UASP Instability Root Cause & Surgical 8051 Patch

This document details the reverse-engineering findings, cross-firmware differential analysis (`B1` vs `B5`), 8051 surgical patch design, adversarial anti-brick verification, SPI Flash ROM format, and ASMedia vendor SCSI flashing protocol behind `170726_B1_2B_81_uaspfix.bin`.

---

## 1. Background: Why ASM1351 Fails Under UASP & Why Cross-Flashing ASM1352R Firmware Is Risky

ASMedia ASM1351 (single-port USB 3.1 Gen 2 to SATA 6 Gb/s bridge, 8051 MCU core, `B1` firmware family) is notorious on Linux and Windows for:

- Random UASP stalls, command timeouts, and SCSI abort loops under queued load or `SET_INTERFACE` / `CLEAR_FEATURE(ENDPOINT_HALT)` transitions.
- USB 3.x SuperSpeed link instability / unexpected fallback to USB 2.0 (High-Speed 480 Mbps) during enumeration or USB bus resets.
- Forcing users to blacklist UASP completely (`usb-storage quirks=174c:55aa:u`), sacrificing NCQ queue depth (30 -> 1) and random 4 KiB IOPS.

Community reports observed that flashing newer **ASM1352R** (`B5` firmware family, e.g., `180328_B5_20_60` or `220908_B5_48_81`, dual-port RAID controller) firmware onto ASM1351 boards often stabilized UASP — **but** ASM1352R is a different silicon SKU (different chip signature, dual SATA port/RAID state machine, different GPIO/LED/power routing). Blindly cross-flashing `B5` onto `B1` risks bricking, broken LEDs/standby, or subtle SATA/power regressions.

Instead of cross-flashing a foreign chip's firmware, we disassembled `170726_B1_2B_80` alongside `180328_B5_20_60` and `220908_B5_48_81` using `tools/dis8051.py` to isolate the **exact UASP and USB 3.0 PHY fixes ASMedia later introduced in `B5`**, and backported ONLY those fixes surgically onto native ASM1351 `170726_B1_2B_80` (modifying just **114 bytes / 0.187%** of the 60,902-byte image).

---

## 2. Two Root-Cause Bugs Identified in `170726_B1_2B_80`

### Root Cause #1: Over-Aggressive Assertion of UASP Stream/Pipe Hard-Reset Bit (`XDATA 0x9280` bit 7)

In ASMedia's USB 3.x / UASP hardware block:

- `XDATA 0x9280` bit 0 (`0x01`): Soft USB/UASP queue/state pulse.
- `XDATA 0x9280` bit 7 (`0x80`): **Heavy UASP stream engine / bulk endpoint hard reset**.

In `170726_B1_2B_80`, the firmware unconditionally asserts and clears `0x9280.7` in **five** routine control/recovery paths where later ASMedia firmware (`220908_B5_48_81`) deliberately stopped touching `0x9280.7`:

| Path | `170726_B1_2B_80` Behavior | `220908_B5_48_81` Behavior | Impact of Bug |
|---|---|---|---|
| **P1: `SET_INTERFACE`** (`0x5EA7`) | Pulses `9280.0` **and** `9280.7` | Pulses `9280.0` only (`0xA5EF`) | Switching Alt0 <-> Alt1 (UASP attach/rebind) violently resets the stream engine mid-handshake, desyncing xHCI stream rings. |
| **P2: `UASP_ABORT`** (`0x9B2D`) | Always asserts `9280.7` for all 4 callers | Gates `9280.7` on `R7 != 0` (`0xA957`): `R7=1` only on fatal overlap-tag / error `0x0686.5`; `R7=0` on `CLEAR_FEATURE(HALT)` and `SET_INTERFACE(Alt1)` | Routine endpoint halt clearing or alt-setting switches nuke active stream hardware state instead of cleanly flushing queues. |
| **P3: SATA NCQ SDB Error** (`0x6070`) | Pulses `9280.0` **and** `9280.7` | Pulses `9280.0` only (`0x72C8`) | A recoverable SATA SDB error tears down the USB3 stream engine, escalating a single NCQ error into a full xHCI UASP hang. |
| **P4: SATA D2H Error** (`0x7CF6`) | Pulses `9280.0` **and** `9280.7` | Pulses `9280.0` only (`0x868A`) | Same escalation on SATA D2H error FIS. |
| **P5: USB Reset Helper** (`0xA1A4`) | If `0x9000.7` (UASP), pulses `9280.7` too | Pulses `9280.0` only (`0xD4E9`) | Online USB reset (`USBDEVFS_RESET` / xHCI warm reset) corrupts UASP re-initialization. |

Meanwhile, genuine hardware-level SATA COMRESET sites (`0x4E88`, `0x4EAA`, `0x5010`, `0x5027`) and the deassert at `0x9B73` inside `UASP_ABORT` retain their original `0x9280.7` handling.

### Root Cause #2: Incorrect USB 3.0 PHY Register Write Sequence (`XDATA 0xC257..0xC259`) + Uninitialized `0xC258`

In the USB 3.0 PHY / link-training control block (`0xC257`, `0xC258`, `0xC259`):

- `0xC257` and `0xC258` configure PHY/LTSSM parameters.
- `0xC259` bit 5 (`0x20`) is the **commit / enable strobe** for that PHY control block.

In `170726_B1_2B_80`, both `main()` (`0x3CCD`) and the USB Reset handler (`0x9EEF`) wrote `0xC259.5` **BEFORE** writing `0xC257`, and **never cleared `0xC258`**:

```asm
; ORIGINAL 170726_B1_2B_80 @ 0x3CCD (WRONG ORDER, C258 UNCLEARED)
3CCD: MOV DPTR, #0xC259
3CD0: MOVX A, @DPTR
3CD1: ANL A, #0xDF
3CD3: ORL A, #0x20        ; <-- enables C259.5 BEFORE C257/C258 are configured!
3CD5: MOVX @DPTR, A
3CD6: MOV DPTR, #0xC257
3CD9: MOV A, #0x3F
3CDB: MOVX @DPTR, A
```

In both `180328_B5_20_60` (`0x23BD`, `0xA7E7`) and `220908_B5_48_81` (`0x2949`, `0xAD17`), ASMedia fixed the ordering to write `0xC257` -> `0xC258 = 0x00` -> **then** update `0xC259.5`:

```asm
; PATCHED P6 @ 0x3CCD (matches B5_18 0x23BD & B5_22 0x2949)
3CCD: MOV DPTR, #0xC257
3CD0: MOV A, #0x3F
3CD2: MOVX @DPTR, A       ; 1. C257 = 0x3F
3CD3: INC DPTR
3CD4: CLR A
3CD5: MOVX @DPTR, A       ; 2. C258 = 0x00
3CD6: INC DPTR
3CD7: MOVX A, @DPTR
3CD8: ORL A, #0x20
3CDA: MOVX @DPTR, A       ; 3. C259 |= 0x20 (strobe/enable LAST)
3CDB: NOP

; PATCHED P7 @ 0x9EEF (byte-for-byte identical to B5_18 0xA7E7 & B5_22 0xAD17)
9EEF: MOV DPTR, #0xC257
9EF2: CLR A
9EF3: MOVX @DPTR, A       ; 1. C257 = 0x00
9EF4: INC DPTR
9EF5: MOVX @DPTR, A       ; 2. C258 = 0x00
9EF6: INC DPTR
9EF7: MOVX A, @DPTR
9EF8: ANL A, #0xDF
9EFA: MOVX @DPTR, A       ; 3. C259 &= 0xDF
```

This eliminates the race window where SuperSpeed link bring-up or bus reset latches stale `C257`/`C258` values and triggers USB 3.0 -> USB 2.0 fallback.

---

## 3. Complete 8-Group Surgical Patch Map (114 Bytes Modified)

Base image: `170726_B1_2B_80` (`60,902 bytes = 0xEDE6`, 8-bit sum `0x4C`, SHA-256 `c57657f7c5cfbaf24499cbec3989180f7711999de60ada4904d5bb19673a8aa2`).
Patched image: `170726_B1_2B_81` (`60,902 bytes = 0xEDE6`, 8-bit sum `0xAD`, SHA-256 `eb1a60b96568a23b677b1ac8965acd9d72262d71a8855f5ab7ea76ef9ea09280`).

### Code Cave Allocation (`0xB660..0xB675`, 22 Bytes)

The original firmware contains **14,218 consecutive zero bytes** at `0xB65C..0xEDE5`. Leaving a 4-byte zero guard at `0xB65C..0xB65F`, P2 places 22 bytes of position-exact 8051 code at `0xB660..0xB675`:

```asm
; Stub for callers that must NOT assert 0x9280.7 (0x4109 CLEAR_FEATURE_HALT, 0x5D4F SET_INTERFACE Alt1)
B660: 7F 00        MOV R7, #0x00
B662: 02 9B 2D     LJMP 0x9B2D          ; Tail jump -> ZERO extra stack bytes!

; Stub for fatal error callers that MUST assert 0x9280.7 (0x1679 overlap tag, 0x1928 err 0x0686.5)
B665: 7F 01        MOV R7, #0x01
B667: 02 9B 2D     LJMP 0x9B2D          ; Tail jump -> ZERO extra stack bytes!

; Hook target jumped from UASP_ABORT @ 0x9B54 (DPTR is already 0x9280)
B66A: EF           MOV A, R7
B66B: 60 06        JZ 0xB673            ; Skip 0x9280.7 assert when R7 == 0
B66D: E0           MOVX A, @DPTR
B66E: 54 7F        ANL A, #0x7F
B670: 44 80        ORL A, #0x80
B672: F0           MOVX @DPTR, A
B673: 02 9B 5A     LJMP 0x9B5A          ; Resume UASP_ABORT seamlessly
```

Because both entry stubs and the mid-function gate use `LJMP` (never `LCALL`), **maximum 8051 call-stack depth is 100% unchanged** for `main`, `INT0`, and `INT1`.

### Summary of All 8 Patch Groups

| Group | Addresses | Bytes | Description |
|---|---|---:|---|
| **P1** | `0x5EB0..0x5EB5`, `0x5EBA..0x5EBD` | 10 | NOP out `0x9280.7` set/clear in `SET_INTERFACE`; 6 NOPs preserve exact `0x9280.0` pulse width. |
| **P2** | `0xB660..0xB675`, `0x9B54..0x9B59`, `0x1679`, `0x1928`, `0x4109`, `0x5D4F` | 40 | Gate `UASP_ABORT` `0x9280.7` via `R7` using zero-stack-overhead code cave; retarget all 4 callers. |
| **P3** | `0x6079..0x607E`, `0x6091..0x6094` | 10 | Remove `0x9280.7` set/clear in SATA NCQ SDB error handler. |
| **P4** | `0x7CFF..0x7D04`, `0x7D17..0x7D1A` | 10 | Remove `0x9280.7` set/clear in SATA D2H error handler. |
| **P5** | `0xA1AD..0xA1BC`, `0xA1CF..0xA1DC` | 30 | Remove conditional `0x9280.7` set/clear in USB Reset helper. |
| **P6** | `0x3CCD..0x3CDB` | 15 | Fix `main()` USB3 PHY init order: `C257=0x3F -> C258=0x00 -> C259\|=0x20`. |
| **P7** | `0x9EEF..0x9EFA` | 12 | Fix `USB Reset` PHY clear order: `C257=0x00 -> C258=0x00 -> C259&=0xDF`. |
| **P8** | `0x506B..0x506C` | 1* | Increment write-only XDATA version marker `0x07F5` (`0x80` -> `0x81`) for unambiguous live telemetry verification (`170726_B1_2B_81`). |

*(Total distinct modified byte addresses across all 19 manifest hunks = **114 bytes**, because several replaced opcode bytes match their original values, e.g., `0x90`, `0xC2`, `0xF0`, `0x12`, `0x74`.)*

---

## 4. ASM1351 64 KiB SPI Flash ROM Layout

ASMedia ASM1351 boots from an external SPI NOR Flash using the following 65,536-byte layout (cross-verified against live `0xE2` dumps and ROM boot checks):

| Offset | Size | Description |
|---|---:|---|
| `0x0000..0x007D` | 126 B | Device-specific SPI configuration block (SPI flags, USB serial number, vendor/product strings, USB VID at `0x74..0x75` LE, PID at `0x76..0x77` LE, power/LED/standby flags). |
| `0x007E` | 1 B | Config signature byte: must be `0x5A`. |
| `0x007F` | 1 B | Config 8-bit checksum: `sum(rom[0x04:0x7F]) & 0xFF`. |
| `0x0080..0x0081` | 2 B | Firmware body length, 16-bit little-endian: `0xE6 0xED` (`0xEDE6 = 60,902` bytes). |
| `0x0082..0xEE67` | 60,902 B | Raw 8051 firmware binary (`.bin`), loaded to internal code RAM starting at `0x0000`. |
| `0xEE68` | 1 B | Chip family signature byte: **`0x2D` = ASM1351**. |
| `0xEE69` | 1 B | Firmware 8-bit sum checksum: `sum(fw_bin) & 0xFF` (`0x4C` for original `_80`, `0xAD` for patched `_81`). |
| `0xEE6A..0xEE6D` | 4 B | Optional CRC32 trailer (`00 00 00 00` = disabled, matching factory `170726_B1_2B_80`). |
| `0xEE6E..0xFFFF` | 4,498 B | Unused SPI Flash space (`0xFF`). |

> **Important note on byte `0x0000`**: During `0xE1` programming or runtime, the controller/SPI flash status header at `0x0000` (outside the config checksum range `0x04..0x7E`) may legitimately read back as `0x20` vs `0x00`. Therefore, pre-reset verification checks `0x0003..0xFFFF` strictly byte-for-byte while reporting any `0x00..0x02` delta transparently.

---

## 5. ASMedia Vendor SCSI Protocol (`0xE0`–`0xE8` over Linux `SG_IO`)

Verified directly against `170726_B1_2B_80` dispatch tables (`0x44C9..0x4547`):

| Opcode | Handler PC | Direction | CDB Format | Function |
|---|---|---|---|---|
| `0xE0` | `0x993A` | IN (128 B) | `E0 <bank> 00 00 00 00` | Read 128-byte SPI config block (`0x0000..0x007F`). |
| `0xE1` | `0xB17C` | OUT (128 B) | `E1 <bank> 00 00 00 00` | Unlock SPI Flash, erase 64 KiB, write 128-byte config block (`0x0000..0x007F`). |
| `0xE2` | `0x5B45` | IN (`N` B) | `E2 <bank> <len_be32>` | Read `N` bytes from SPI Flash starting at `0x0000` (used with `N = 65536`). |
| `0xE3` | `0xADC5` | OUT (`N` B) | `E3 <bank> <len_be32>` | Write `N` bytes to SPI Flash starting at `0x0080` (`N = 60,910`: 2 B len + 60,902 B FW + `0x2D` + sum8 + `00 00 00 00`). |
| `0xE4` | `0x9CF2` | IN (`N` B) | `E4 <N> 00 <addr_hi> <addr_lo> 00..` (16 B) | Read `N` bytes from 8051 XDATA (e.g., `0x07F0` = 6 B FW version, `0x9000` = USB/UASP status, `0xC804` = SPI WP status). |
| `0xE8` | `0x9D82` | NONE | `E8 00..` (12 B) | Trigger 8051 CPU reset and cold reload firmware from SPI Flash. |

---

## 6. Adversarial Anti-Brick Audit (`tools/asm1351_audit.py`)

Before touching real hardware, `tools/asm1351_audit.py` independently audits the original and patched binaries (without importing the patcher) across **51 checks** (42 BIN + 9 ROM) in 4 categories:

1. **Binary & ROM Integrity**: exact lengths, config header untouched, `0x5A` / `0x2D` signatures, 8-bit checksums, 8051 interrupt vectors (`0x0000..0x001A`) untouched, Keil `C_INITSEG` (`0x198F..0x1E1C`) untouched, 4-byte zero guard before cave (`0xB65C..0xB65F`) intact.
2. **Whole-Firmware CFG & Branch Integrity**: reconstructs the 8051 control-flow graph (including Keil `?C?CCASE` switch tables at `0x56F6`), verifies all 17 patched instruction slices align cleanly to instruction boundaries, verifies zero CFG edges land mid-instruction, and verifies 100% of direct and raw byte references to `0x9B2D` route exclusively through the `R7` stubs.
3. **Interrupt Concurrency, Stack Parity & Recovery Survival**:
   - Verifies `IP.0 == 0` & `IP.2 == 0` (equal priority, non-nested `INT0`/`INT1`).
   - Verifies full context save/restore prologues/epilogues in `INT0` (`0x332E`) and `INT1` (`0x68B6`).
   - Runs fixed-point dataflow analysis on `IE.7` across `main()` (`0x3C6C..0x3F67`), proving every `LCALL` executes with `IE.7 == 0`.
   - Proves maximum static call-stack depth is identical for `main`, `INT0`, and `INT1` (**0 extra stack bytes**).
   - Proves all 8 vendor SCSI handlers (`0xE0..0xE6`, `0xE8`) and the entire BOT transport handler (`0xABDF`) have **zero modified bytes** — guaranteeing online recovery/rollback even if UASP were ever disabled.
4. **Concrete 8051 Micro-Emulator Verification**:
   - Executes P1, P2 (all 4 callers × `0x050F ∈ {0,1}` × dirty `R7`), P3, P4, P5 (BOT & UASP), P6 & P7 (all 256 `C259` states), and P8.
   - Simulates adversarial `INT0` preemption invoking P7 (`0x9EEF..0x9EFB`) at **every single instruction boundary** inside P6 (`0x3CCD..0x3CDB`), confirming zero faults, intact `SP`, `C258 == 0x00`, and low bits of `C259` preserved.

---

## 7. Real-Hardware Verification Results

Tested on an ASMedia ASM1351 SATA SSD bridge attached to a Linux 7.0 aarch64 xHCI host (SuperSpeed 5 Gbps, native kernel `uas` driver, `queue_depth=30`):

- **Live Telemetry Post-Flash**: `FW = 170726_B1_2B_81`, `0x9000 = 92 00 02 B1` (UASP active, USB3 5 Gbps), `0x9280 = 0x00`, `0x9209 = 0x20`, `0xC257..59 = 00 00 55`.
- **Sequential Read (1 MiB, QD=8)**: `336.8 MiB/s`, 0 errors.
- **Random 4 KiB NCQ Read (QD=30)**: **`202.3 MiB/s` / `51,795 IOPS`**, 0 errors.
- **Random 128 KiB Read (QD=24) + Concurrent SAT SMART**: `358.6 MiB/s`, 0 errors.
- **`uas` Unbind / Rebind Loop (5×, exercises P1/P2 `SET_INTERFACE`)**: 5/5 clean recovery at `~370 MiB/s`.
- **Online `USBDEVFS_RESET` (exercises P5/P7 USB Reset)**: immediate recovery to `uas` @ 5 Gbps (`370.6 MiB/s`), zero USB 2.0 fallback.
- **45 s Full-Spectrum Stress (4 KiB–1 MiB, QD=30) + 97× Concurrent SAT SMART + 97× `0xE4` Register Reads**: 68,468 I/Os (`16.23 GiB`, `366.0 MiB/s`), `io_err = 0`, `sat_err = 0`, `e4_err = 0`, zero new SATA `UDMA_CRC_Error_Count`, 5/5 `SYNCHRONIZE CACHE(10)` OK.
