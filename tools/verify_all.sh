#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "=== 1. Verify firmware SHA-256 checksum ==="
(cd firmware && sha256sum -c SHA256SUMS)

echo "=== 2. Compile-check Python toolchain ==="
PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile tools/*.py tools/tests/*.py

echo "=== 3. Run offline unit tests ==="
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/tests -v

echo "=== 4. Run 42-check independent adversarial anti-brick audit ==="
TMP_BASE="$(mktemp /tmp/asm1351_base_XXXXXX.bin)"
trap 'rm -f "$TMP_BASE"' EXIT
python3 - "$TMP_BASE" <<'PY'
import json, sys
manifest = json.load(open("firmware/patch_manifest.json"))
patched = bytearray(open("firmware/170726_B1_2B_81_uaspfix.bin", "rb").read())
for entry in manifest["patches"]:
    off = int(entry["offset"], 16)
    exp = bytes.fromhex(entry["expected_hex"])
    patched[off : off + len(exp)] = exp
open(sys.argv[1], "wb").write(patched)
PY
PYTHONDONTWRITEBYTECODE=1 python3 tools/asm1351_audit.py \
  --orig-bin "$TMP_BASE" \
  --new-bin firmware/170726_B1_2B_81_uaspfix.bin
