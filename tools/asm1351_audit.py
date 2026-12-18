#!/usr/bin/env python3
"""
Independent Adversarial Anti-Brick Audit & 8051 Micro-Emulator Verification
for ASMedia ASM1351 170726_B1_2B_80 -> 170726_B1_2B_81 UASP fix firmware.

Intentionally does NOT import asm1351_patch.py; independently audits original
and patched firmware images (and optional 64 KiB ROMs) from first principles:
  1. ROM format, 128-byte config header, chip signature (0x2D), checksums & code cave guard
  2. Full-firmware 8051 CFG reconstruction & instruction/branch boundary integrity
  3. Interrupt concurrency (IE.7 dataflow, non-nested IP, ISR save/restore), call-stack
     depth parity, boot-path isolation, vendor SCSI 0xE0..0xE8 & BOT survival
  4. Concrete 8051 micro-emulator verification of P1..P8 plus adversarial INT0 preemption
     at every single instruction boundary inside P6
"""

import argparse
import hashlib
import os
import sys
from collections import deque

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import dis8051

OP_LEN = dis8051.OP_LEN


def signed8(byte_val: int) -> int:
    return byte_val - 256 if byte_val >= 128 else byte_val


def decode_targets(buf: bytes, pc: int):
    opcode = buf[pc]
    length = OP_LEN[opcode]
    if pc + length > len(buf):
        return length, False, []
    nxt = pc + length
    targets = []
    fall = True

    if opcode == 0x02:
        targets.append(("LJMP", (buf[pc + 1] << 8) | buf[pc + 2]))
        fall = False
    elif opcode == 0x12:
        targets.append(("LCALL", (buf[pc + 1] << 8) | buf[pc + 2]))
    elif (opcode & 0x1F) == 0x01:
        tgt = (nxt & 0xF800) | (((opcode >> 5) & 7) << 8) | buf[pc + 1]
        targets.append(("AJMP", tgt))
        fall = False
    elif (opcode & 0x1F) == 0x11:
        tgt = (nxt & 0xF800) | (((opcode >> 5) & 7) << 8) | buf[pc + 1]
        targets.append(("ACALL", tgt))
    elif opcode == 0x80:
        targets.append(("SJMP", (nxt + signed8(buf[pc + 1])) & 0xFFFF))
        fall = False
    elif opcode in (0x40, 0x50, 0x60, 0x70):
        targets.append(("Jcc", (nxt + signed8(buf[pc + 1])) & 0xFFFF))
    elif opcode in (0x10, 0x20, 0x30):
        targets.append(("Jbit", (nxt + signed8(buf[pc + 2])) & 0xFFFF))
    elif opcode in range(0xB4, 0xC0):
        targets.append(("CJNE", (nxt + signed8(buf[pc + 2])) & 0xFFFF))
    elif opcode == 0xD5:
        targets.append(("DJNZ", (nxt + signed8(buf[pc + 2])) & 0xFFFF))
    elif opcode in range(0xD8, 0xE0):
        targets.append(("DJNZ", (nxt + signed8(buf[pc + 1])) & 0xFFFF))
    elif opcode in (0x22, 0x32, 0x73):
        fall = False
    return length, fall, targets


def build_cfg(buf: bytes, seeds):
    visited = set()
    inst_map = {}
    call_edges = {}
    queue = deque(seeds)
    while queue:
        pc = queue.popleft()
        if pc in visited or pc >= len(buf):
            continue
        visited.add(pc)
        length, fall, targets = decode_targets(buf, pc)
        inst_map[pc] = (length, fall, targets)
        if buf[pc] == 0x12 and ((buf[pc + 1] << 8) | buf[pc + 2]) == 0x56F6:
            table_pc = pc + 3
            while table_pc + 3 <= len(buf):
                dest = (buf[table_pc] << 8) | buf[table_pc + 1]
                if dest == 0x0000:
                    def_dest = (buf[table_pc + 2] << 8) | buf[table_pc + 3]
                    if def_dest < len(buf):
                        targets.append(("SWITCH_DEF", def_dest))
                        queue.append(def_dest)
                    break
                if dest < len(buf):
                    targets.append(("SWITCH_CASE", dest))
                    queue.append(dest)
                table_pc += 3
            inst_map[pc] = (length, False, targets)
            continue

        if fall and pc + length < len(buf):
            queue.append(pc + length)
        for kind, tgt in targets:
            if kind in ("LCALL", "ACALL"):
                call_edges[pc] = tgt
            if tgt < len(buf):
                queue.append(tgt)
    return visited, inst_map, call_edges


def reachable_from(buf: bytes, start: int):
    vis, inst_map, _ = build_cfg(buf, [start])
    regs = set()
    byte_set = set()
    for pc in vis:
        inst_len = inst_map[pc][0]
        for byte_addr in range(pc, min(len(buf), pc + inst_len)):
            byte_set.add(byte_addr)
        if buf[pc] == 0x90 and pc + 2 < len(buf):
            regs.add((buf[pc + 1] << 8) | buf[pc + 2])
    return vis, byte_set, regs


def max_call_depth(buf: bytes, entry: int) -> int:
    _, cfg, _ = build_cfg(buf, [entry])
    memo = {}

    def func_calls(fn_entry: int):
        seen = set()
        stack = [fn_entry]
        out_calls = set()
        while stack:
            pc = stack.pop()
            if pc in seen or pc not in cfg:
                continue
            seen.add(pc)
            length, fall, tgts = cfg[pc]
            if fall and pc + length < len(buf):
                stack.append(pc + length)
            for kind, tgt in tgts:
                if kind in ("LCALL", "ACALL"):
                    out_calls.add(tgt)
                else:
                    stack.append(tgt)
        return out_calls

    def depth(fn: int, active):
        if fn in memo:
            return memo[fn]
        if fn in active:
            return 0
        active.add(fn)
        best = 0
        for callee in func_calls(fn):
            cand = depth(callee, active) + 1
            if cand > best:
                best = cand
        active.remove(fn)
        memo[fn] = best
        return best

    return depth(entry, set())


class Mini8051:
    def __init__(self, code: bytes, xdata_init=None, iram_init=None, sp: int = 0x4D):
        self.code = code
        self.xdata = dict(xdata_init or {})
        self.iram = bytearray(256)
        for key, val in (iram_init or {}).items():
            self.iram[key] = val & 0xFF
        self.acc = 0
        self.reg_b = 0
        self.dptr = 0
        self.psw = 0
        self.sp = sp
        self.pc = 0
        self.io_log = []
        self.calls = []
        self.steps = 0

    @property
    def carry(self) -> int:
        return (self.psw >> 7) & 1

    @carry.setter
    def carry(self, val: int) -> None:
        self.psw = (self.psw | 0x80) if val else (self.psw & 0x7F)

    def read_xdata(self, addr: int) -> int:
        val = self.xdata.get(addr, 0) & 0xFF
        self.io_log.append(("R", addr, val))
        return val

    def write_xdata(self, addr: int, val: int) -> None:
        val &= 0xFF
        self.xdata[addr] = val
        self.io_log.append(("W", addr, val))

    def push(self, val: int) -> None:
        self.sp = (self.sp + 1) & 0xFF
        self.iram[self.sp] = val & 0xFF

    def pop(self) -> int:
        val = self.iram[self.sp]
        self.sp = (self.sp - 1) & 0xFF
        return val

    def _get_bit(self, bit: int) -> int:
        if 0xE0 <= bit <= 0xE7:
            return (self.acc >> (bit - 0xE0)) & 1
        raise NotImplementedError(f"bit 0x{bit:02X}")

    def step(self, stub_calls=None) -> None:
        opcode = self.code[self.pc]
        self.steps += 1
        if opcode == 0x00:
            self.pc += 1
        elif opcode == 0x02:
            self.pc = (self.code[self.pc + 1] << 8) | self.code[self.pc + 2]
        elif opcode == 0x04:
            self.acc = (self.acc + 1) & 0xFF
            self.pc += 1
        elif opcode == 0x12:
            target = (self.code[self.pc + 1] << 8) | self.code[self.pc + 2]
            ret_addr = self.pc + 3
            self.calls.append((self.pc, target, self.iram[7]))
            if stub_calls and target in stub_calls:
                stub_calls[target](self)
                self.pc = ret_addr
            else:
                self.push(ret_addr & 0xFF)
                self.push((ret_addr >> 8) & 0xFF)
                self.pc = target
        elif opcode == 0x22:
            hi = self.pop()
            lo = self.pop()
            self.pc = (hi << 8) | lo
        elif opcode == 0x20:
            bit, rel = self.code[self.pc + 1], signed8(self.code[self.pc + 2])
            self.pc = (self.pc + 3 + (rel if self._get_bit(bit) else 0)) & 0xFFFF
        elif opcode == 0x30:
            bit, rel = self.code[self.pc + 1], signed8(self.code[self.pc + 2])
            self.pc = (self.pc + 3 + (0 if self._get_bit(bit) else rel)) & 0xFFFF
        elif opcode == 0x44:
            self.acc |= self.code[self.pc + 1]
            self.pc += 2
        elif opcode == 0x54:
            self.acc &= self.code[self.pc + 1]
            self.pc += 2
        elif opcode == 0x60:
            rel = signed8(self.code[self.pc + 1])
            self.pc = (self.pc + 2 + (rel if self.acc == 0 else 0)) & 0xFFFF
        elif opcode == 0x64:
            self.acc ^= self.code[self.pc + 1]
            self.pc += 2
        elif opcode == 0x70:
            rel = signed8(self.code[self.pc + 1])
            self.pc = (self.pc + 2 + (rel if self.acc != 0 else 0)) & 0xFFFF
        elif opcode == 0x74:
            self.acc = self.code[self.pc + 1]
            self.pc += 2
        elif 0x78 <= opcode <= 0x7F:
            self.iram[opcode - 0x78] = self.code[self.pc + 1]
            self.pc += 2
        elif opcode == 0x80:
            self.pc = (self.pc + 2 + signed8(self.code[self.pc + 1])) & 0xFFFF
        elif opcode == 0x90:
            self.dptr = (self.code[self.pc + 1] << 8) | self.code[self.pc + 2]
            self.pc += 3
        elif opcode == 0xA3:
            self.dptr = (self.dptr + 1) & 0xFFFF
            self.pc += 1
        elif opcode == 0xB4:
            imm, rel = self.code[self.pc + 1], signed8(self.code[self.pc + 2])
            self.carry = 1 if self.acc < imm else 0
            self.pc = (self.pc + 3 + (rel if self.acc != imm else 0)) & 0xFFFF
        elif opcode == 0xE0:
            self.acc = self.read_xdata(self.dptr)
            self.pc += 1
        elif opcode == 0xE4:
            self.acc = 0
            self.pc += 1
        elif 0xE8 <= opcode <= 0xEF:
            self.acc = self.iram[opcode - 0xE8]
            self.pc += 1
        elif opcode == 0xF0:
            self.write_xdata(self.dptr, self.acc)
            self.pc += 1
        elif 0xF8 <= opcode <= 0xFF:
            self.iram[opcode - 0xF8] = self.acc
            self.pc += 1
        else:
            raise NotImplementedError(f"opcode 0x{opcode:02X} @ 0x{self.pc:04X}")

    def run(self, start_pc: int, stop_pcs, max_steps: int = 500, stub_calls=None) -> None:
        self.pc = start_pc
        stop_set = set(stop_pcs)
        while self.pc not in stop_set:
            if self.steps >= max_steps:
                raise RuntimeError(f"Step limit exceeded at PC=0x{self.pc:04X}")
            self.step(stub_calls=stub_calls)


def run_audit(orig_fw: bytes, new_fw: bytes, orig_rom: bytes = None, new_rom: bytes = None) -> int:
    failures = []
    passed = 0

    def check(cond: bool, msg: str) -> None:
        nonlocal passed
        if cond:
            passed += 1
            print(f"  [PASS] {msg}")
        else:
            print(f"  [FAIL] {msg}")
            failures.append(msg)

    print("===================================================================")
    print("CHECK 1: Image Format, Config Header, Chip Sig, Checksums & Cave Guard")
    print("===================================================================")
    check(len(orig_fw) == 0xEDE6, f"Original FW length exact: {len(orig_fw)} (0x{len(orig_fw):04X})")
    check(len(new_fw) == 0xEDE6, f"Patched FW length exact: {len(new_fw)} (0x{len(new_fw):04X})")
    check(new_fw[0x0000:0x001B] == orig_fw[0x0000:0x001B], "8051 interrupt vector table (0x0000..0x001A) untouched")
    check(new_fw[0x198F:0x1E1D] == orig_fw[0x198F:0x1E1D], "Keil C_INITSEG table (0x198F..0x1E1C) untouched")
    check(all(byte == 0 for byte in orig_fw[0xB65C:]), "Original code cave 0xB65C..0xEDE5 verified 100% zero")
    check(all(byte == 0 for byte in new_fw[0xB65C:0xB660]), "4-byte zero guard before cave (0xB65C..0xB65F) intact")
    check(all(byte == 0 for byte in new_fw[0xB676:]), "Remainder of cave (0xB676..0xEDE5) remains 100% zero")
    check((sum(orig_fw) & 0xFF) == 0x4C, f"Original FW 8-bit sum == 0x{sum(orig_fw) & 0xFF:02X}")
    check((sum(new_fw) & 0xFF) == 0xAD, f"Patched FW 8-bit sum == 0x{sum(new_fw) & 0xFF:02X}")

    if orig_rom is not None and new_rom is not None:
        check(len(orig_rom) == 0x10000 and len(new_rom) == 0x10000, "Both ROM images exact 65,536 bytes (64 KiB)")
        check(new_rom[0x0000:0x0082] == orig_rom[0x0000:0x0082], "ROM header & 128B config table (0x0000..0x0081) byte-identical")
        check(new_rom[0x007E] == 0x5A, "Config signature 0x007E == 0x5A")
        check((sum(new_rom[0x04:0x7F]) & 0xFF) == new_rom[0x007F], f"Config checksum 0x007F == 0x{new_rom[0x007F]:02X}")
        check(new_rom[0x0082 : 0x0082 + len(new_fw)] == new_fw, "ROM firmware body matches BIN byte-for-byte")
        check(new_rom[0xEE68] == 0x2D, "ASM1351 chip signature 0xEE68 == 0x2D")
        calc_sum = sum(new_fw) & 0xFF
        check(new_rom[0xEE69] == calc_sum, f"ROM firmware checksum 0xEE69 == 0x{calc_sum:02X} (orig 0x{orig_rom[0xEE69]:02X})")
        check(new_rom[0xEE6A:0xEE6E] == b"\x00\x00\x00\x00", "CRC32 trailer disabled (00 00 00 00)")
        check(new_rom[0xEE6E:] == orig_rom[0xEE6E:], "ROM tail 0xEE6E..0xFFFF untouched (all 0xFF)")

    diff_addrs = [idx for idx in range(len(orig_fw)) if orig_fw[idx] != new_fw[idx]]
    print(f"  Modified byte count: {len(diff_addrs)} / {len(new_fw)} bytes ({len(diff_addrs) / len(new_fw) * 100:.3f}%)")

    print("\n===================================================================")
    print("CHECK 2: Full-Firmware CFG & Branch Boundary Integrity")
    print("===================================================================")
    seeds = [0x0000, 0x0003, 0x000B, 0x0013]
    vis_orig, cfg_orig, _ = build_cfg(orig_fw, seeds)
    vis_new, cfg_new, _ = build_cfg(new_fw, seeds)
    check(len(vis_new) >= len(vis_orig) - 20, f"Full CFG discovered cleanly (orig={len(vis_orig)}, new={len(vis_new)} insns)")

    patched_insn_ranges = [
        (0x1679, 0x167B), (0x1928, 0x192A), (0x3CCD, 0x3CDB), (0x4109, 0x410B),
        (0x506B, 0x506C), (0x5D4F, 0x5D51), (0x5EB0, 0x5EB5), (0x5EBA, 0x5EBD),
        (0x6079, 0x607E), (0x6091, 0x6094), (0x7CFF, 0x7D04), (0x7D17, 0x7D1A),
        (0x9B54, 0x9B59), (0x9EEF, 0x9EFA), (0xA1AD, 0xA1BC), (0xA1CF, 0xA1DC),
        (0xB660, 0xB675),
    ]
    legal_entries = {rng[0] for rng in patched_insn_ranges} | {0xB660, 0xB665, 0xB66A, 0xB673}

    bad_align = []
    for lo, hi in patched_insn_ranges:
        pc = lo
        while pc <= hi:
            inst_len, _ = dis8051.dis1(new_fw, pc)
            pc += inst_len
        if pc != hi + 1:
            bad_align.append((hex(lo), hex(hi), hex(pc)))
    check(not bad_align, f"All 17 patched slices align cleanly to instruction boundaries (bad={bad_align})")

    bad_cfg_targets = []
    for src, (_, _, tgts) in cfg_new.items():
        for kind, tgt in tgts:
            for lo, hi in patched_insn_ranges:
                if lo <= tgt <= hi and tgt not in legal_entries:
                    bad_cfg_targets.append((hex(src), kind, hex(tgt)))
    check(not bad_cfg_targets, f"Zero CFG edges land mid-instruction inside any patched region (bad={bad_cfg_targets})")

    illegal_orig_in = []
    for src, (_, _, tgts) in cfg_orig.items():
        for kind, tgt in tgts:
            for lo, hi in patched_insn_ranges:
                if lo <= tgt <= hi and tgt not in legal_entries and not (0xA1AD <= src <= 0xA1DC):
                    illegal_orig_in.append((hex(src), kind, hex(tgt)))
    check(not illegal_orig_in, f"Zero external original CFG edges targeted middle of patched slices (bad={illegal_orig_in})")

    refs_9b2d = [(hex(src), kind) for src, (_, _, tgts) in cfg_new.items() for kind, tgt in tgts if tgt == 0x9B2D]
    check(
        sorted(refs_9b2d) == [("0xb662", "LJMP"), ("0xb667", "LJMP")],
        f"ALL reachable entries to UASP_ABORT (0x9B2D) go exclusively via R7 stubs: {refs_9b2d}",
    )
    raw_9b2d = [hex(idx) for idx in range(len(new_fw) - 1) if new_fw[idx : idx + 2] in (b"\x9b\x2d", b"\x2d\x9b")]
    check(raw_9b2d == ["0xb663", "0xb668"], f"Raw byte scan confirms zero indirect/pointer-table refs to 0x9B2D: {raw_9b2d}")

    print("\n===================================================================")
    print("CHECK 3: Interrupt Concurrency, Stack Depth & Boot/Recovery Safety")
    print("===================================================================")
    check(
        new_fw[0x3C9E:0x3CA2] == bytes.fromhex("C2 B8 C2 BA"),
        "IP.0==0 & IP.2==0 (INT0/INT1 equal priority -> non-nested, zero ISR-to-ISR preemption)",
    )

    int_pro = bytes.fromhex("C0 E0 C0 F0 C0 83 C0 82 C0 D0 75 D0 00 C0 00 C0 01 C0 02 C0 03 C0 04 C0 05 C0 06 C0 07")
    int_epi = bytes.fromhex("D0 07 D0 06 D0 05 D0 04 D0 03 D0 02 D0 01 D0 00 D0 D0 D0 82 D0 83 D0 F0 D0 E0 32")
    check(
        new_fw[0x332E : 0x332E + len(int_pro)] == int_pro and new_fw[0x3644 : 0x3644 + len(int_epi)] == int_epi,
        "INT0 saves & restores full CPU context (ACC/B/DPTR/PSW/R0..R7) + RETI",
    )
    check(
        new_fw[0x68B6 : 0x68B6 + len(int_pro)] == int_pro and new_fw[0x6A23 : 0x6A23 + len(int_epi)] == int_epi,
        "INT1 saves & restores full CPU context (ACC/B/DPTR/PSW/R0..R7) + RETI",
    )

    ie_state = {0x3C6C: {0}}
    queue = deque([0x3C6C])
    while queue:
        pc = queue.popleft()
        if not (0x3C6C <= pc <= 0x3F67):
            continue
        cur = set(ie_state[pc])
        _, text = dis8051.dis1(new_fw, pc)
        out = {0} if text == "CLR IE.7" else ({1} if text == "SETB IE.7" else cur)
        length, fall, tgts = cfg_new[pc]
        nxts = ([pc + length] if fall and 0x3C6C <= pc + length <= 0x3F67 else []) + [
            tgt for kind, tgt in tgts if kind not in ("LCALL", "ACALL") and 0x3C6C <= tgt <= 0x3F67
        ]
        for nxt in nxts:
            prev = ie_state.get(nxt, set())
            if not out.issubset(prev):
                ie_state[nxt] = prev | out
                queue.append(nxt)
    mixed_ie = [hex(pc) for pc, st in ie_state.items() if len(st) > 1]
    check(not mixed_ie, f"IE.7 state is 100% deterministic at every instruction in main() (mixed={mixed_ie})")
    calls_with_ie1 = [hex(pc) for pc, st in ie_state.items() if new_fw[pc] == 0x12 and 1 in st]
    check(not calls_with_ie1, f"EVERY LCALL inside main() executes with IE.7==0 (protected from INT0/INT1): {calls_with_ie1}")

    vis_mainloop, _, _ = reachable_from(new_fw, 0x3CA8)
    check(
        0x9EA0 not in vis_mainloop and 0xA15D not in vis_mainloop,
        "P7 (0x9EA0) & P5 (0xA15D) are never called from main_loop (only boot_init IE.7=0 or ISRs)",
    )

    for name, entry in [("main", 0x3C6C), ("INT0", 0x332E), ("INT1", 0x68B6)]:
        orig_depth = max_call_depth(orig_fw, entry)
        new_depth = max_call_depth(new_fw, entry)
        check(orig_depth == new_depth, f"Max call-stack depth unchanged for {name}: orig={orig_depth}, new={new_depth} (0 extra stack bytes)")

    _, boot_bytes, _ = reachable_from(new_fw, 0x9686)
    boot_diffs = sorted(addr for addr in diff_addrs if addr in boot_bytes)
    expected_boot_diffs = sorted(
        addr for addr in diff_addrs if (0x9EEF <= addr <= 0x9EFA) or (0xA1AD <= addr <= 0xA1DC) or addr == 0x506C
    )
    check(
        boot_diffs == expected_boot_diffs,
        f"Boot init (0x9686) full-byte diffs restricted strictly to P5/P7/P8 ({len(boot_diffs)} bytes)",
    )

    vendor_entries = [
        ("0xE0 (Cfg Read)", 0x993A),
        ("0xE1 (SPI Erase/Cfg Wr)", 0xB17C),
        ("0xE2 (SPI Read)", 0x5B45),
        ("0xE3 (SPI FW Write)", 0xADC5),
        ("0xE4 (XDATA Read)", 0x9CF2),
        ("0xE5 (XDATA Write)", 0xAB2F),
        ("0xE6 (Vendor)", 0x86A1),
        ("0xE8 (CPU Reset/Reload)", 0x9D82),
    ]
    for vname, ventry in vendor_entries:
        _, v_bytes, _ = reachable_from(new_fw, ventry)
        v_diff = [hex(addr) for addr in diff_addrs if addr in v_bytes]
        check(not v_diff, f"Vendor SCSI {vname} full-byte code tree has ZERO modified bytes (hits={v_diff})")

    _, bot_bytes, _ = reachable_from(new_fw, 0xABDF)
    bot_diff = [hex(addr) for addr in diff_addrs if addr in bot_bytes]
    check(not bot_diff, f"BOT Bulk-Only Transport handler (0xABDF) full-byte tree has ZERO modified bytes (hits={bot_diff})")

    bit7_9280_sites = []
    for pc in sorted(vis_new):
        if new_fw[pc] == 0x90 and ((new_fw[pc + 1] << 8) | new_fw[pc + 2]) == 0x9280:
            scan = pc + 3
            ops = []
            while scan < min(len(new_fw), pc + 24):
                inst_len, text = dis8051.dis1(new_fw, scan)
                ops.append((scan, text))
                scan += inst_len
                if "DPTR, #" in text or text in ("RET", "RETI") or text.startswith(("LJMP", "SJMP")):
                    break
            if any("#0x80" in text or "#0x7F" in text for _, text in ops):
                bit7_9280_sites.append(hex(pc))
    expected_9280_b7 = ["0x4e88", "0x4eaa", "0x5010", "0x5027", "0x9b73"]
    check(
        bit7_9280_sites == expected_9280_b7,
        f"Remaining direct 0x9280.7 sites match exact expected set (SATA COMRESET + UASP_ABORT clear): {bit7_9280_sites}",
    )

    print("\n===================================================================")
    print("CHECK 4: 8051 Concrete Micro-Emulator Unit Tests & Preemption Tests")
    print("===================================================================")
    for init_9280 in (0x00, 0x01, 0x54, 0x80, 0xFF):
        emu_orig = Mini8051(orig_fw, xdata_init={0x9280: init_9280, 0x9003: 0x40})
        emu_new = Mini8051(new_fw, xdata_init={0x9280: init_9280, 0x9003: 0x40})
        emu_orig.run(0x5EA7, {0x5EC5})
        emu_new.run(0x5EA7, {0x5EC5})
        new_writes = [val for kind, addr, val in emu_new.io_log if kind == "W" and addr == 0x9280]
        assert new_writes == [init_9280 | 0x01, init_9280 & 0xFE]
        assert emu_new.xdata[0x9003] == 0x00 and emu_new.dptr == emu_orig.dptr == 0x9003 and emu_new.sp == emu_orig.sp
    check(True, "P1 SET_INTERFACE (0x5EA7..0x5EC5): exact 9280.0 pulse only, bit 7 untouched, DPTR/9003/SP identical")

    stub_nop = lambda emu: None
    for caller_pc, expect_bit7, label in [
        (0x1679, True, "0x1679 overlap-tag (R7=1)"),
        (0x1928, True, "0x1928 err86.5 (R7=1)"),
        (0x4109, False, "0x4109 CLEAR_FEATURE(HALT) (R7=0)"),
        (0x5D4F, False, "0x5D4F SET_INTERFACE Alt1 (R7=0)"),
    ]:
        for flag_050f in (0, 1):
            for init_r7 in (0x00, 0x55, 0xFF):
                xinit = {0xC40A: 0x5E, 0x9280: 0x04, 0x050F: flag_050f, 0x9209: 0x20, 0xB000: 0x10, 0xB004: 0x03}
                emu = Mini8051(new_fw, xdata_init=xinit, iram_init={7: init_r7}, sp=0x4D)
                emu.run(caller_pc, {caller_pc + 3}, stub_calls={0xB4BE: stub_nop, 0x9207: stub_nop})
                writes_9280 = [val for kind, addr, val in emu.io_log if kind == "W" and addr == 0x9280]
                assert writes_9280 == ([0x05, 0x85, 0x84, 0x04] if expect_bit7 else [0x05, 0x04, 0x04]), f"{label}: {writes_9280}"
                assert emu.sp == 0x4D and emu.xdata[0x9209] == (0x00 if flag_050f == 1 else 0x20)
                assert emu.xdata[0x06D9] == 0 and emu.xdata[0x0686] == 0 and emu.xdata[0xA007] == 1
                assert emu.xdata[0xC40A] == ((0x5E | 0x40) & 0xDE)
    check(True, "P2 UASP_ABORT (4 callers x 050F={0,1} x dirty R7): exact R7 gating, 0-byte stack delta, full parity")

    for _, start_pc, stop_pc in [("P3 SDB_ERR", 0x6070, 0x609C), ("P4 D2H_ERR", 0x7CF6, 0x7D22)]:
        for init_9280 in (0x00, 0x22, 0x80):
            emu = Mini8051(new_fw, xdata_init={0x9280: init_9280, 0xC40A: 0x7F, 0x9005: 0x01})
            emu.run(start_pc, {stop_pc})
            assert [val for kind, addr, val in emu.io_log if kind == "W" and addr == 0x9280] == [init_9280 | 0x01, init_9280 & 0xFE]
            assert emu.xdata[0xC40A] == (0x7F & 0xDE) and emu.xdata[0x9005] == 0x00 and emu.sp == 0x4D
    check(True, "P3/P4 SDB_ERR & D2H_ERR: exact 9280.0 pulse only, C40A/9005/SP identical")

    for uasp_bit in (0x00, 0x80):
        emu = Mini8051(new_fw, xdata_init={0x9000: uasp_bit, 0x9280: 0x10, 0xC40A: 0x7F})
        emu.run(0xA1A4, {0xA1E3})
        assert [val for kind, addr, val in emu.io_log if kind == "W" and addr == 0x9280] == [0x11, 0x10]
        assert emu.xdata[0xC40A] == (0x7F & 0xDE) and emu.xdata[0xA007] == 0x01 and emu.sp == 0x4D
    check(True, "P5 USB_RST_HLP (0xA1A4..0xA1E3): both BOT & UASP modes pulse 9280.0 only, bit 7 untouched")

    for init_c259 in range(256):
        emu6 = Mini8051(new_fw, xdata_init={0xC257: 0xAA, 0xC258: 0xBB, 0xC259: init_c259})
        emu6.run(0x3CCD, {0x3CDC})
        assert [(addr, val) for kind, addr, val in emu6.io_log if kind == "W"] == [
            (0xC257, 0x3F),
            (0xC258, 0x00),
            (0xC259, init_c259 | 0x20),
        ]
        emu7 = Mini8051(new_fw, xdata_init={0xC257: 0x3F, 0xC258: 0x55, 0xC259: init_c259})
        emu7.run(0x9EEF, {0x9EFB})
        assert [(addr, val) for kind, addr, val in emu7.io_log if kind == "W"] == [
            (0xC257, 0x00),
            (0xC258, 0x00),
            (0xC259, init_c259 & 0xDF),
        ]
    check(True, "P6 & P7 USB3 PHY C257..C259 (all 256 init states): exact B5_22 write order & values")

    p6_pcs = []
    pc = 0x3CCD
    while pc < 0x3CDC:
        p6_pcs.append(pc)
        inst_len, _ = dis8051.dis1(new_fw, pc)
        pc += inst_len
    for preempt_at in p6_pcs:
        emu = Mini8051(new_fw, xdata_init={0xC257: 0x00, 0xC258: 0x00, 0xC259: 0x55})
        emu.pc = 0x3CCD
        while emu.pc != preempt_at:
            emu.step()
        saved = (emu.acc, emu.reg_b, emu.dptr, emu.psw, emu.sp, emu.pc, bytes(emu.iram))
        isr = Mini8051(new_fw, xdata_init=emu.xdata)
        isr.run(0x9EEF, {0x9EFB})
        emu.xdata = isr.xdata
        emu.acc, emu.reg_b, emu.dptr, emu.psw, emu.sp, emu.pc, emu.iram = (
            saved[0], saved[1], saved[2], saved[3], saved[4], saved[5], bytearray(saved[6])
        )
        while emu.pc != 0x3CDC:
            emu.step()
        assert emu.sp == 0x4D and emu.xdata[0xC258] == 0x00 and (emu.xdata[0xC259] & 0xDF) == (0x55 & 0xDF)
    check(True, f"Adversarial INT0 preemption mid-P6 across all {len(p6_pcs)} insn boundaries: zero fault, C258==0x00, C259 low bits preserved")

    emu8 = Mini8051(new_fw)
    emu8.run(0x5054, {0x506E})
    ver = bytes(emu8.xdata[0x07F0 + offset] for offset in range(6))
    check(ver == bytes.fromhex("17 07 26 B1 2B 81"), f"P8 Version tag XDATA 0x07F0..0x07F5 == {ver.hex(' ').upper()}")

    print("\n===================================================================")
    print(f"Original BIN SHA-256 : {hashlib.sha256(orig_fw).hexdigest()}")
    print(f"Patched  BIN SHA-256 : {hashlib.sha256(new_fw).hexdigest()}")
    if failures:
        print(f"AUDIT RESULT: FAILED ({len(failures)} failures, {passed} passed)")
        for item in failures:
            print("  FAIL:", item)
        return 1
    print(f"AUDIT RESULT: ALL {passed} CHECKS PASSED (0 failures, 0 warnings)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Independent adversarial anti-brick auditor for ASM1351 170726_B1_2B_81 UASP fix."
    )
    parser.add_argument("--orig-bin", required=True, help="Original 60,902-byte 170726_B1_2B_80.bin")
    parser.add_argument("--new-bin", required=True, help="Patched 60,902-byte 170726_B1_2B_81_uaspfix.bin")
    parser.add_argument("--orig-rom", help="Optional original 64 KiB .rom backup")
    parser.add_argument("--new-rom", help="Optional patched 64 KiB .rom image")
    args = parser.parse_args()

    if bool(args.orig_rom) != bool(args.new_rom):
        print("[ERROR] Specify both --orig-rom and --new-rom together, or neither.", file=sys.stderr)
        return 2

    with open(args.orig_bin, "rb") as stream:
        orig_fw = stream.read()
    with open(args.new_bin, "rb") as stream:
        new_fw = stream.read()
    orig_rom = open(args.orig_rom, "rb").read() if args.orig_rom else None
    new_rom = open(args.new_rom, "rb").read() if args.new_rom else None

    return run_audit(orig_fw, new_fw, orig_rom=orig_rom, new_rom=new_rom)


if __name__ == "__main__":
    sys.exit(main())
