#!/usr/bin/env python3
"""Offline unit tests for the ASM1351 UASP fix toolchain (no hardware required)."""

import json
import os
import sys
import unittest

REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
TOOLS_DIR = os.path.join(REPO_ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import asm1351_patch as patcher
import dis8051


def make_synthetic_config_128() -> bytes:
    cfg = bytearray(128)
    cfg[0x00:0x04] = b"\x00\x30\x11\xFF"
    cfg[0x74:0x76] = b"\x4C\x17"  # VID 0x174C
    cfg[0x76:0x78] = b"\xAA\x55"  # PID 0x55AA
    cfg[0x7E] = 0x5A
    cfg[0x7F] = sum(cfg[0x04:0x7F]) & 0xFF
    return bytes(cfg)


class TestToolchain(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest_path = os.path.join(REPO_ROOT, "firmware", "patch_manifest.json")
        self.patched_bin_path = os.path.join(REPO_ROOT, "firmware", "170726_B1_2B_81_uaspfix.bin")
        with open(self.manifest_path, "r", encoding="utf-8") as stream:
            self.manifest = json.load(stream)
        with open(self.patched_bin_path, "rb") as stream:
            self.patched_fw = stream.read()

    def test_patched_binary_matches_manifest_and_sums(self) -> None:
        self.assertEqual(len(self.patched_fw), patcher.EXPECTED_FW_LEN)
        self.assertEqual(patcher.sha256_hex(self.patched_fw), self.manifest["patched_firmware"]["sha256"])
        self.assertEqual(sum(self.patched_fw) & 0xFF, int(self.manifest["patched_firmware"]["sum8_hex"], 16))
        self.assertEqual(patcher.detect_version_tag(self.patched_fw), "170726_B1_2B_81")

    def test_manifest_reverse_roundtrip_reconstructs_exact_base_and_patched(self) -> None:
        reconstructed_orig = bytearray(self.patched_fw)
        for entry in self.manifest["patches"]:
            offset = int(entry["offset"], 16)
            expected = bytes.fromhex(entry["expected_hex"])
            replacement = bytes.fromhex(entry["replacement_hex"])
            self.assertEqual(bytes(self.patched_fw[offset : offset + len(replacement)]), replacement)
            reconstructed_orig[offset : offset + len(expected)] = expected

        orig_bytes = bytes(reconstructed_orig)
        self.assertEqual(patcher.sha256_hex(orig_bytes), self.manifest["base_firmware"]["sha256"])
        self.assertEqual(sum(orig_bytes) & 0xFF, int(self.manifest["base_firmware"]["sum8_hex"], 16))
        self.assertEqual(patcher.detect_version_tag(orig_bytes), "170726_B1_2B_80")

        repatched = patcher.apply_patch(orig_bytes, self.manifest, verbose=False)
        self.assertEqual(repatched, self.patched_fw)
        diff_count = sum(1 for orig_b, new_b in zip(orig_bytes, repatched) if orig_b != new_b)
        self.assertEqual(diff_count, self.manifest["patched_firmware"]["modified_bytes"])

    def test_rom_build_and_validation(self) -> None:
        cfg = make_synthetic_config_128()
        rom = patcher.build_rom_image(cfg, self.patched_fw)
        self.assertEqual(len(rom), patcher.EXPECTED_ROM_LEN)
        parsed_cfg, parsed_fw = patcher.validate_rom(rom)
        self.assertEqual(parsed_cfg, cfg)
        self.assertEqual(parsed_fw, self.patched_fw)
        self.assertEqual(rom[patcher.FW_SIG_OFFSET], 0x2D)
        self.assertEqual(rom[patcher.FW_SUM_OFFSET], 0xAD)

        bad_rom = bytearray(rom)
        bad_rom[patcher.FW_SUM_OFFSET] ^= 0x01
        with self.assertRaises(ValueError):
            patcher.validate_rom(bytes(bad_rom))

    def test_disassembler_on_code_cave(self) -> None:
        insts = []
        pc = 0xB660
        while pc < 0xB676:
            length, text = dis8051.dis1(self.patched_fw, pc)
            insts.append((pc, text))
            pc += length
        self.assertEqual(
            insts,
            [
                (0xB660, "MOV R7, #0x00"),
                (0xB662, "LJMP 0x9B2D"),
                (0xB665, "MOV R7, #0x01"),
                (0xB667, "LJMP 0x9B2D"),
                (0xB66A, "MOV A, R7"),
                (0xB66B, "JZ 0xB673"),
                (0xB66D, "MOVX A, @DPTR"),
                (0xB66E, "ANL A, #0x7F"),
                (0xB670, "ORL A, #0x80"),
                (0xB672, "MOVX @DPTR, A"),
                (0xB673, "LJMP 0x9B5A"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
