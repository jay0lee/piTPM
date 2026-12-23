#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
pack_armstub.py - Assemble fixed-size 368,640-byte (0x5A000) armstub8-<soc>-ftpm.bin:
  [0x00000 .. 0x4FEFF] : BL31 + libftpm_el3 binary (padded with 0x00)
  [0x4FF00 .. 0x4FFFF] : struct rpi_ftpm_boot_cfg (256 bytes: magic, flags, 32B install_seed)
  [0x50000 .. 0x54FFF] : Sealed NV Slot A (20,480 bytes; 0xFF when unprovisioned)
  [0x55000 .. 0x59FFF] : Sealed NV Slot B (20,480 bytes; 0xFF when unprovisioned)
"""

import argparse
import os
import secrets
import struct
import sys

PROGBITS_LIMIT     = 0x0004FF00
BOOT_CFG_OFFSET    = 0x0004FF00
BOOT_CFG_SIZE      = 256
SLOT_A_OFFSET      = 0x00050000
SLOT_B_OFFSET      = 0x00055000
SLOT_SIZE          = 20480
ARMSTUB_TOTAL_SIZE = 0x0005A000

BOOT_CFG_MAGIC     = 0x474643424D505452  # "RTPMBCFG"
BOOT_FLAG_ARM_WDOG = 1 << 0
STUB_MAGIC         = 0x5AFE570B


def main() -> int:
    ap = argparse.ArgumentParser(description="Pack BL31 into armstub8-<soc>-ftpm.bin")
    ap.add_argument("--bl31", required=True, help="Input bl31.bin")
    ap.add_argument("--out", required=True, help="Output armstub8-<soc>-ftpm.bin")
    ap.add_argument("--preserve-from", default="", help="Existing armstub to preserve seed & NV slots from")
    ap.add_argument("--seed-hex", default="", help="Explicit 64-hex-char 256-bit install seed")
    ap.add_argument("--arm-wdog", action="store_true", help="Set RPI_FTPM_BOOT_FLAG_ARM_WDOG for tryboot safety")
    args = ap.parse_args()

    with open(args.bl31, "rb") as f:
        bl31 = f.read()

    if len(bl31) > PROGBITS_LIMIT:
        print(f"ERROR: {args.bl31} is {len(bl31)} bytes > PROGBITS_LIMIT ({PROGBITS_LIMIT})!", file=sys.stderr)
        return 1
    if len(bl31) < 0x1004:
        print(f"ERROR: {args.bl31} too small ({len(bl31)} bytes)!", file=sys.stderr)
        return 1

    magic = struct.unpack_from("<I", bl31, 0xF0)[0]
    if magic != STUB_MAGIC:
        print(f"ERROR: armstub8 magic mismatch at +0xF0: got 0x{magic:08x}, expected 0x{STUB_MAGIC:08x}", file=sys.stderr)
        return 1

    install_seed = secrets.token_bytes(32)
    slot_a = b"\xff" * SLOT_SIZE
    slot_b = b"\xff" * SLOT_SIZE

    if args.preserve_from and os.path.isfile(args.preserve_from):
        with open(args.preserve_from, "rb") as pf:
            old = pf.read()
        if len(old) == ARMSTUB_TOTAL_SIZE:
            old_magic, old_ver = struct.unpack_from("<QI", old, BOOT_CFG_OFFSET)
            if old_magic == BOOT_CFG_MAGIC and old_ver == 1:
                install_seed = old[BOOT_CFG_OFFSET + 24 : BOOT_CFG_OFFSET + 56]
            slot_a = old[SLOT_A_OFFSET : SLOT_A_OFFSET + SLOT_SIZE]
            slot_b = old[SLOT_B_OFFSET : SLOT_B_OFFSET + SLOT_SIZE]
            print(f"[pack] Preserved install_seed and A/B NV slots from {args.preserve_from}")

    if args.seed_hex:
        seed_bytes = bytes.fromhex(args.seed_hex)
        if len(seed_bytes) != 32:
            print("ERROR: --seed-hex must be 64 hex chars (32 bytes)", file=sys.stderr)
            return 1
        install_seed = seed_bytes

    flags = BOOT_FLAG_ARM_WDOG if args.arm_wdog else 0
    boot_cfg = struct.pack("<QIIII32s", BOOT_CFG_MAGIC, 1, flags, 16, 0, install_seed)
    boot_cfg += b"\x00" * (BOOT_CFG_SIZE - len(boot_cfg))
    assert len(boot_cfg) == BOOT_CFG_SIZE

    out_img = bytearray(b"\x00" * PROGBITS_LIMIT)
    out_img[0 : len(bl31)] = bl31
    out_img.extend(boot_cfg)
    out_img.extend(slot_a)
    out_img.extend(slot_b)
    assert len(out_img) == ARMSTUB_TOTAL_SIZE

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    tmp_path = args.out + ".tmp"
    with open(tmp_path, "wb") as out_f:
        out_f.write(out_img)
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, args.out)
    print(f"[pack] Wrote {args.out} ({len(out_img)} bytes, BL31={len(bl31)} bytes, wdog={bool(flags)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
