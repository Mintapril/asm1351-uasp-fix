#!/usr/bin/env python3
"""Full Intel 8051 disassembler library and CLI for ASMedia ASM1351/ASM1352R firmware."""

import argparse
import sys
from typing import List, Tuple

OP_LEN = [
    1, 2, 3, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    3, 2, 3, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    3, 2, 1, 1, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    3, 2, 1, 1, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 3, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 3, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 3, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 1, 2, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 1, 1, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    3, 2, 2, 1, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    2, 2, 2, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 1, 1, 3, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2,
    1, 2, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 2, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
]

SFR_NAMES = {
    0x81: "SP",
    0x82: "DPL",
    0x83: "DPH",
    0x87: "PCON",
    0x88: "TCON",
    0x89: "TMOD",
    0x8A: "TL0",
    0x8B: "TL1",
    0x8C: "TH0",
    0x8D: "TH1",
    0xA8: "IE",
    0xB8: "IP",
    0xD0: "PSW",
    0xE0: "ACC",
    0xF0: "B",
}


def fmt_dir(addr: int) -> str:
    return SFR_NAMES.get(addr, f"0x{addr:02X}")


def fmt_bit(bit_addr: int) -> str:
    if bit_addr >= 0x80:
        base = bit_addr & 0xF8
        bit_index = bit_addr & 7
        name = SFR_NAMES.get(base, f"0x{base:02X}")
        return f"{name}.{bit_index}"
    return f"0x{bit_addr:02X}"


def signed8(value: int) -> int:
    return value - 256 if value >= 128 else value


def dis1(code: bytes, pc: int) -> Tuple[int, str]:
    opcode = code[pc]
    inst_len = OP_LEN[opcode]
    byte1 = code[pc + 1] if inst_len >= 2 and pc + 1 < len(code) else 0
    byte2 = code[pc + 2] if inst_len >= 3 and pc + 2 < len(code) else 0
    next_pc = pc + inst_len

    if opcode == 0x00:
        text = "NOP"
    elif (opcode & 0x1F) == 0x01:
        target = (next_pc & 0xF800) | (((opcode >> 5) & 7) << 8) | byte1
        text = f"AJMP 0x{target:04X}"
    elif (opcode & 0x1F) == 0x11:
        target = (next_pc & 0xF800) | (((opcode >> 5) & 7) << 8) | byte1
        text = f"ACALL 0x{target:04X}"
    elif opcode == 0x02:
        text = f"LJMP 0x{(byte1 << 8) | byte2:04X}"
    elif opcode == 0x12:
        text = f"LCALL 0x{(byte1 << 8) | byte2:04X}"
    elif opcode == 0x03:
        text = "RR A"
    elif opcode == 0x13:
        text = "RRC A"
    elif opcode == 0x23:
        text = "RL A"
    elif opcode == 0x33:
        text = "RLC A"
    elif opcode == 0x04:
        text = "INC A"
    elif opcode == 0x14:
        text = "DEC A"
    elif opcode == 0x05:
        text = f"INC {fmt_dir(byte1)}"
    elif opcode == 0x15:
        text = f"DEC {fmt_dir(byte1)}"
    elif opcode in (0x06, 0x07):
        text = f"INC @R{opcode & 1}"
    elif opcode in (0x16, 0x17):
        text = f"DEC @R{opcode & 1}"
    elif 0x08 <= opcode <= 0x0F:
        text = f"INC R{opcode - 8}"
    elif 0x18 <= opcode <= 0x1F:
        text = f"DEC R{opcode - 0x18}"
    elif opcode == 0x10:
        text = f"JBC {fmt_bit(byte1)}, 0x{(next_pc + signed8(byte2)) & 0xFFFF:04X}"
    elif opcode == 0x20:
        text = f"JB {fmt_bit(byte1)}, 0x{(next_pc + signed8(byte2)) & 0xFFFF:04X}"
    elif opcode == 0x30:
        text = f"JNB {fmt_bit(byte1)}, 0x{(next_pc + signed8(byte2)) & 0xFFFF:04X}"
    elif opcode == 0x22:
        text = "RET"
    elif opcode == 0x32:
        text = "RETI"
    elif opcode == 0x24:
        text = f"ADD A, #0x{byte1:02X}"
    elif opcode == 0x25:
        text = f"ADD A, {fmt_dir(byte1)}"
    elif opcode in (0x26, 0x27):
        text = f"ADD A, @R{opcode & 1}"
    elif 0x28 <= opcode <= 0x2F:
        text = f"ADD A, R{opcode - 0x28}"
    elif opcode == 0x34:
        text = f"ADDC A, #0x{byte1:02X}"
    elif opcode == 0x35:
        text = f"ADDC A, {fmt_dir(byte1)}"
    elif opcode in (0x36, 0x37):
        text = f"ADDC A, @R{opcode & 1}"
    elif 0x38 <= opcode <= 0x3F:
        text = f"ADDC A, R{opcode - 0x38}"
    elif opcode == 0x40:
        text = f"JC 0x{(next_pc + signed8(byte1)) & 0xFFFF:04X}"
    elif opcode == 0x50:
        text = f"JNC 0x{(next_pc + signed8(byte1)) & 0xFFFF:04X}"
    elif opcode == 0x60:
        text = f"JZ 0x{(next_pc + signed8(byte1)) & 0xFFFF:04X}"
    elif opcode == 0x70:
        text = f"JNZ 0x{(next_pc + signed8(byte1)) & 0xFFFF:04X}"
    elif opcode == 0x80:
        text = f"SJMP 0x{(next_pc + signed8(byte1)) & 0xFFFF:04X}"
    elif opcode == 0x42:
        text = f"ORL {fmt_dir(byte1)}, A"
    elif opcode == 0x43:
        text = f"ORL {fmt_dir(byte1)}, #0x{byte2:02X}"
    elif opcode == 0x44:
        text = f"ORL A, #0x{byte1:02X}"
    elif opcode == 0x45:
        text = f"ORL A, {fmt_dir(byte1)}"
    elif opcode in (0x46, 0x47):
        text = f"ORL A, @R{opcode & 1}"
    elif 0x48 <= opcode <= 0x4F:
        text = f"ORL A, R{opcode - 0x48}"
    elif opcode == 0x52:
        text = f"ANL {fmt_dir(byte1)}, A"
    elif opcode == 0x53:
        text = f"ANL {fmt_dir(byte1)}, #0x{byte2:02X}"
    elif opcode == 0x54:
        text = f"ANL A, #0x{byte1:02X}"
    elif opcode == 0x55:
        text = f"ANL A, {fmt_dir(byte1)}"
    elif opcode in (0x56, 0x57):
        text = f"ANL A, @R{opcode & 1}"
    elif 0x58 <= opcode <= 0x5F:
        text = f"ANL A, R{opcode - 0x58}"
    elif opcode == 0x62:
        text = f"XRL {fmt_dir(byte1)}, A"
    elif opcode == 0x63:
        text = f"XRL {fmt_dir(byte1)}, #0x{byte2:02X}"
    elif opcode == 0x64:
        text = f"XRL A, #0x{byte1:02X}"
    elif opcode == 0x65:
        text = f"XRL A, {fmt_dir(byte1)}"
    elif opcode in (0x66, 0x67):
        text = f"XRL A, @R{opcode & 1}"
    elif 0x68 <= opcode <= 0x6F:
        text = f"XRL A, R{opcode - 0x68}"
    elif opcode == 0x72:
        text = f"ORL C, {fmt_bit(byte1)}"
    elif opcode == 0x73:
        text = "JMP @A+DPTR"
    elif opcode == 0x74:
        text = f"MOV A, #0x{byte1:02X}"
    elif opcode == 0x75:
        text = f"MOV {fmt_dir(byte1)}, #0x{byte2:02X}"
    elif opcode in (0x76, 0x77):
        text = f"MOV @R{opcode & 1}, #0x{byte1:02X}"
    elif 0x78 <= opcode <= 0x7F:
        text = f"MOV R{opcode - 0x78}, #0x{byte1:02X}"
    elif opcode == 0x82:
        text = f"ANL C, {fmt_bit(byte1)}"
    elif opcode == 0x83:
        text = "MOVC A, @A+PC"
    elif opcode == 0x84:
        text = "DIV AB"
    elif opcode == 0x85:
        text = f"MOV {fmt_dir(byte2)}, {fmt_dir(byte1)}"
    elif opcode in (0x86, 0x87):
        text = f"MOV {fmt_dir(byte1)}, @R{opcode & 1}"
    elif 0x88 <= opcode <= 0x8F:
        text = f"MOV {fmt_dir(byte1)}, R{opcode - 0x88}"
    elif opcode == 0x90:
        text = f"MOV DPTR, #0x{(byte1 << 8) | byte2:04X}"
    elif opcode == 0x92:
        text = f"MOV {fmt_bit(byte1)}, C"
    elif opcode == 0x93:
        text = "MOVC A, @A+DPTR"
    elif opcode == 0x94:
        text = f"SUBB A, #0x{byte1:02X}"
    elif opcode == 0x95:
        text = f"SUBB A, {fmt_dir(byte1)}"
    elif opcode in (0x96, 0x97):
        text = f"SUBB A, @R{opcode & 1}"
    elif 0x98 <= opcode <= 0x9F:
        text = f"SUBB A, R{opcode - 0x98}"
    elif opcode == 0xA0:
        text = f"ORL C, /{fmt_bit(byte1)}"
    elif opcode == 0xA2:
        text = f"MOV C, {fmt_bit(byte1)}"
    elif opcode == 0xA3:
        text = "INC DPTR"
    elif opcode == 0xA4:
        text = "MUL AB"
    elif opcode == 0xA5:
        text = "DB 0xA5"
    elif opcode in (0xA6, 0xA7):
        text = f"MOV @R{opcode & 1}, {fmt_dir(byte1)}"
    elif 0xA8 <= opcode <= 0xAF:
        text = f"MOV R{opcode - 0xA8}, {fmt_dir(byte1)}"
    elif opcode == 0xB0:
        text = f"ANL C, /{fmt_bit(byte1)}"
    elif opcode == 0xB2:
        text = f"CPL {fmt_bit(byte1)}"
    elif opcode == 0xB3:
        text = "CPL C"
    elif opcode == 0xB4:
        text = f"CJNE A, #0x{byte1:02X}, 0x{(next_pc + signed8(byte2)) & 0xFFFF:04X}"
    elif opcode == 0xB5:
        text = f"CJNE A, {fmt_dir(byte1)}, 0x{(next_pc + signed8(byte2)) & 0xFFFF:04X}"
    elif opcode in (0xB6, 0xB7):
        text = f"CJNE @R{opcode & 1}, #0x{byte1:02X}, 0x{(next_pc + signed8(byte2)) & 0xFFFF:04X}"
    elif 0xB8 <= opcode <= 0xBF:
        text = f"CJNE R{opcode - 0xB8}, #0x{byte1:02X}, 0x{(next_pc + signed8(byte2)) & 0xFFFF:04X}"
    elif opcode == 0xC0:
        text = f"PUSH {fmt_dir(byte1)}"
    elif opcode == 0xC2:
        text = f"CLR {fmt_bit(byte1)}"
    elif opcode == 0xC3:
        text = "CLR C"
    elif opcode == 0xC4:
        text = "SWAP A"
    elif opcode == 0xC5:
        text = f"XCH A, {fmt_dir(byte1)}"
    elif opcode in (0xC6, 0xC7):
        text = f"XCH A, @R{opcode & 1}"
    elif 0xC8 <= opcode <= 0xCF:
        text = f"XCH A, R{opcode - 0xC8}"
    elif opcode == 0xD0:
        text = f"POP {fmt_dir(byte1)}"
    elif opcode == 0xD2:
        text = f"SETB {fmt_bit(byte1)}"
    elif opcode == 0xD3:
        text = "SETB C"
    elif opcode == 0xD4:
        text = "DA A"
    elif opcode == 0xD5:
        text = f"DJNZ {fmt_dir(byte1)}, 0x{(next_pc + signed8(byte2)) & 0xFFFF:04X}"
    elif opcode in (0xD6, 0xD7):
        text = f"XCHD A, @R{opcode & 1}"
    elif 0xD8 <= opcode <= 0xDF:
        text = f"DJNZ R{opcode - 0xD8}, 0x{(next_pc + signed8(byte1)) & 0xFFFF:04X}"
    elif opcode == 0xE0:
        text = "MOVX A, @DPTR"
    elif opcode in (0xE2, 0xE3):
        text = f"MOVX A, @R{opcode & 1}"
    elif opcode == 0xE4:
        text = "CLR A"
    elif opcode == 0xE5:
        text = f"MOV A, {fmt_dir(byte1)}"
    elif opcode in (0xE6, 0xE7):
        text = f"MOV A, @R{opcode & 1}"
    elif 0xE8 <= opcode <= 0xEF:
        text = f"MOV A, R{opcode - 0xE8}"
    elif opcode == 0xF0:
        text = "MOVX @DPTR, A"
    elif opcode in (0xF2, 0xF3):
        text = f"MOVX @R{opcode & 1}, A"
    elif opcode == 0xF4:
        text = "CPL A"
    elif opcode == 0xF5:
        text = f"MOV {fmt_dir(byte1)}, A"
    elif opcode in (0xF6, 0xF7):
        text = f"MOV @R{opcode & 1}, A"
    elif 0xF8 <= opcode <= 0xFF:
        text = f"MOV R{opcode - 0xF8}, A"
    else:
        text = f"DB 0x{opcode:02X}"
    return inst_len, text


def dump_range(code: bytes, start: int, end: int, title: str = "") -> None:
    if title:
        print(f"=== {title} (0x{start:04X}..0x{end:04X}) ===")
    pc = start
    limit = min(end, len(code))
    while pc < limit:
        inst_len, text = dis1(code, pc)
        hex_bytes = " ".join(f"{code[pc + offset]:02X}" for offset in range(min(inst_len, len(code) - pc)))
        print(f"  {pc:04X}: {hex_bytes:<9} {text}")
        pc += inst_len


def find_dptr(code: bytes, addr: int) -> List[int]:
    pattern = bytes([0x90, (addr >> 8) & 0xFF, addr & 0xFF])
    return [offset for offset in range(len(code) - 2) if code[offset : offset + 3] == pattern]


def find_calls(code: bytes, addr: int) -> List[Tuple[str, int]]:
    lcall_pat = bytes([0x12, (addr >> 8) & 0xFF, addr & 0xFF])
    ljmp_pat = bytes([0x02, (addr >> 8) & 0xFF, addr & 0xFF])
    matches: List[Tuple[str, int]] = []
    for offset in range(len(code) - 2):
        chunk = code[offset : offset + 3]
        if chunk == lcall_pat:
            matches.append(("LCALL", offset))
        elif chunk == ljmp_pat:
            matches.append(("LJMP", offset))
    for offset in range(len(code) - 1):
        opcode = code[offset]
        if (opcode & 0x1F) in (0x01, 0x11):
            target = ((offset + 2) & 0xF800) | (((opcode >> 5) & 7) << 8) | code[offset + 1]
            if target == addr:
                matches.append(("ACALL" if (opcode & 0x1F) == 0x11 else "AJMP", offset))
    return matches


def parse_hex_int(raw: str) -> int:
    return int(raw, 0)


def main() -> int:
    parser = argparse.ArgumentParser(description="8051 disassembler for ASMedia ASM1351/ASM1352R firmware.")
    parser.add_argument("image", help="Path to firmware .bin file")
    parser.add_argument("--start", type=parse_hex_int, default=0x0000, help="Start offset (default 0x0000)")
    parser.add_argument("--end", type=parse_hex_int, default=0x0040, help="End offset exclusive (default 0x0040)")
    parser.add_argument("--find-dptr", type=parse_hex_int, help="Find all MOV DPTR, #imm16 references")
    parser.add_argument("--find-calls", type=parse_hex_int, help="Find all LCALL/LJMP/ACALL/AJMP references")
    args = parser.parse_args()

    with open(args.image, "rb") as stream:
        code = stream.read()

    if args.find_dptr is not None:
        hits = find_dptr(code, args.find_dptr)
        print(f"MOV DPTR, #0x{args.find_dptr:04X} ({len(hits)} hits):")
        for addr in hits:
            print(f"  0x{addr:04X}")
        return 0

    if args.find_calls is not None:
        hits = find_calls(code, args.find_calls)
        print(f"Control transfers to 0x{args.find_calls:04X} ({len(hits)} hits):")
        for kind, addr in hits:
            print(f"  0x{addr:04X}: {kind}")
        return 0

    dump_range(code, args.start, args.end, title=args.image)
    return 0


if __name__ == "__main__":
    sys.exit(main())
