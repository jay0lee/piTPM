#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Ensure upstream ms-tpm-20-ref struct OBJECT is 8-byte aligned on 64-bit ARM.

In ms-tpm-20-ref, AllocateSequenceSlot() overlays HASH_OBJECT (alignof == 8,
containing 64-bit pointers) onto s_objects[i] (EXTERN OBJECT s_objects[]).
Because OBJECT contains only <=4-byte members, sizeof(OBJECT) is 4 (mod 8) when
RSA-4096 is enabled, placing odd slots (&s_objects[1], &s_objects[3], ...) on a
4-byte boundary and triggering an EL3 Alignment Fault (ESR_EL3.DFSC = 0x21) on
Cortex-A76 when SCTLR_EL3.A == 1.
"""

import pathlib
import re
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <path-to-ms-tpm-20-ref/TPMCmd>", file=sys.stderr)
        return 1

    global_h = pathlib.Path(sys.argv[1]) / "tpm" / "include" / "private" / "Global.h"
    if not global_h.is_file():
        print(f"ERROR: {global_h} not found", file=sys.stderr)
        return 1

    src = global_h.read_text(encoding="utf-8")
    if "__attribute__((aligned(8))) OBJECT;" in src:
        print(f"[ok] {global_h} already has 8-byte aligned OBJECT")
        return 0

    pat = re.compile(r"(typedef\s+struct\s+OBJECT\s*\{[\s\S]*?\})\s*OBJECT\s*;")
    patched, count = pat.subn(r"\1 __attribute__((aligned(8))) OBJECT;", src, count=1)
    if count != 1:
        print(f"ERROR: Could not locate typedef struct OBJECT in {global_h}", file=sys.stderr)
        return 1

    global_h.write_text(patched, encoding="utf-8")
    print(f"[patch] Applied 8-byte alignment to typedef struct OBJECT in {global_h}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
