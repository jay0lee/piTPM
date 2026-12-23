#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Native ARM64 builder for all three 64-bit Raspberry Pi EL3 fTPM stubs:
#   1. armstub8-2712-ftpm.bin (BCM2712: Pi 5, Pi 500, CM5)
#   2. armstub8-2711-ftpm.bin (BCM2711: Pi 4, Pi 400, CM4)
#   3. armstub8-2837-ftpm.bin (BCM2837: Pi 3, Zero 2 W, CM3, Pi 2 v1.2)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
SRC_ROOT="${SRC_ROOT:-$HOME/pi5tpm-src}"
FTPM_LIB_DIR="${FTPM_LIB_DIR:-${REPO_ROOT}/build/ftpm-el3}"
WORK_DIR="${REPO_ROOT}/build/tfa-work"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/build/firmware}"

mkdir -p "${WORK_DIR}" "${OUT_DIR}"

audit_bl31_elf() {
    local elf="$1"
    local label="$2"
    echo "[audit] Verifying ELF symbols & instruction set for ${label}: ${elf}"
    if objdump -d "${elf}" | grep -E -q '\b([vqds][0-9]{1,2})\.[0-9]*[bhsdq]\b|\bfmov\b|\bldp\s+q|\bstp\s+q'; then
        echo "FATAL: FP/SIMD instruction detected in ${elf}!"
        exit 1
    fi
    nm -n "${elf}" | grep -E "__BL31_START__|__BL31_END__|__NOBITS_START__|__NOBITS_END__"
}

# --- 1. Build BCM2712 (Pi 5) on official raspberrypi/arm-trusted-firmware ---
echo "=== [1/3] Building BL31 for BCM2712 (Pi 5 / CM5 / Pi 500) ==="
TFA2712="${WORK_DIR}/tfa-2712"
rsync -a --delete --exclude '.git' --exclude 'build/' "${SRC_ROOT}/tfa-rpi5/" "${TFA2712}/"
cp "${SCRIPT_DIR}/plat_2712/include/platform_def.h" "${TFA2712}/plat/rpi/rpi5/include/platform_def.h"
cp "${SCRIPT_DIR}/plat_2712/platform.mk"            "${TFA2712}/plat/rpi/rpi5/platform.mk"
cp "${SCRIPT_DIR}/plat_2712/rpi5_bl31_setup.c"      "${TFA2712}/plat/rpi/rpi5/rpi5_bl31_setup.c"

# Copy shared EL3 service + headers into tree so relative includes resolve cleanly
mkdir -p "${TFA2712}/include/pi5tpm/include" "${TFA2712}/include/pi5tpm/firmware/ftpm-el3/plat"
cp "${REPO_ROOT}/include/rpi_ftpm_abi.h"               "${TFA2712}/include/pi5tpm/include/"
cp "${REPO_ROOT}/firmware/ftpm-el3/plat/rpi_ftpm_el3.h" "${TFA2712}/include/pi5tpm/firmware/ftpm-el3/plat/"
sed 's|"../../ftpm-el3/plat/rpi_ftpm_el3.h"|<pi5tpm/firmware/ftpm-el3/plat/rpi_ftpm_el3.h>|' \
    "${SCRIPT_DIR}/common/rpi_ftpm_el3_svc.c" > "${TFA2712}/plat/rpi/rpi5/rpi_ftpm_el3_svc.c"

# Ensure CRB header registers are refreshed after S3 resume on Pi 5
python3 - "${TFA2712}/plat/rpi/rpi5/rpi5_pm.c" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
if "rpi_ftpm_crb_init_regs" not in s:
    s = "extern void rpi_ftpm_crb_init_regs(void);\n" + s
    s = s.replace("rpi5_gic_init();", "rpi5_gic_init();\n\t\trpi_ftpm_crb_init_regs();", 1)
    open(p, "w").write(s)
PY

make -C "${TFA2712}" -j"$(nproc)" \
    CROSS_COMPILE="${CROSS_COMPILE:-aarch64-linux-gnu-}" \
    PLAT=rpi5 \
    DEBUG=0 \
    LOG_LEVEL=20 \
    FTPM_EL3_LIB="${FTPM_LIB_DIR}/libftpm_el3_a76.a" \
    bl31

audit_bl31_elf "${TFA2712}/build/rpi5/release/bl31/bl31.elf" "BCM2712"
python3 "${SCRIPT_DIR}/pack_armstub.py" \
    --bl31 "${TFA2712}/build/rpi5/release/bl31.bin" \
    --out  "${OUT_DIR}/armstub8-2712-ftpm.bin"

# --- 2 & 3. Build BCM2711 (Pi 4) & BCM2837 (Pi 3 / Zero 2 W) on upstream TF-A ---
TFAUP="${WORK_DIR}/tfa-up"
rsync -a --delete --exclude '.git' --exclude 'build/' "${SRC_ROOT}/tfa-upstream/" "${TFAUP}/"

mkdir -p "${TFAUP}/include/pi5tpm/include" "${TFAUP}/include/pi5tpm/firmware/ftpm-el3/plat"
cp "${REPO_ROOT}/include/rpi_ftpm_abi.h"               "${TFAUP}/include/pi5tpm/include/"
cp "${REPO_ROOT}/firmware/ftpm-el3/plat/rpi_ftpm_el3.h" "${TFAUP}/include/pi5tpm/firmware/ftpm-el3/plat/"
sed 's|"../../ftpm-el3/plat/rpi_ftpm_el3.h"|<pi5tpm/firmware/ftpm-el3/plat/rpi_ftpm_el3.h>|' \
    "${SCRIPT_DIR}/common/rpi_ftpm_el3_svc.c" > "${TFAUP}/plat/rpi/common/rpi_ftpm_el3_svc.c"

cp "${SCRIPT_DIR}/plat_2711_2837/rpi3_console_dual_safe.c"  "${TFAUP}/plat/rpi/common/rpi3_console_dual.c"
cp "${SCRIPT_DIR}/plat_2711_2837/rpi_direct_bl31_setup.c"   "${TFAUP}/plat/rpi/common/rpi_direct_bl31_setup.c"

# Configure PLAT=rpi4 (BCM2711)
cp "${SCRIPT_DIR}/plat_2711_2837/platform_def_common.h" "${TFAUP}/plat/rpi/rpi4/include/platform_def.h"
cp "${SCRIPT_DIR}/plat_2711_2837/platform_2711.mk"      "${TFAUP}/plat/rpi/rpi4/platform.mk"

# Configure PLAT=rpi3_direct (BCM2837)
mkdir -p "${TFAUP}/plat/rpi/rpi3_direct/include"
cp "${SCRIPT_DIR}/plat_2711_2837/platform_def_common.h" "${TFAUP}/plat/rpi/rpi3_direct/include/platform_def.h"
cp "${TFAUP}/plat/rpi/rpi4/include/plat.ld.S"           "${TFAUP}/plat/rpi/rpi3_direct/include/plat.ld.S"
cp "${SCRIPT_DIR}/plat_2711_2837/platform_2837.mk"      "${TFAUP}/plat/rpi/rpi3_direct/platform.mk"

echo "=== [2/3] Building BL31 for BCM2711 (Pi 4 / CM4 / Pi 400) ==="
make -C "${TFAUP}" -j"$(nproc)" \
    CROSS_COMPILE="${CROSS_COMPILE:-aarch64-linux-gnu-}" \
    PLAT=rpi4 \
    DEBUG=0 \
    LOG_LEVEL=20 \
    FTPM_EL3_LIB="${FTPM_LIB_DIR}/libftpm_el3_a72.a" \
    bl31

audit_bl31_elf "${TFAUP}/build/rpi4/release/bl31/bl31.elf" "BCM2711"
python3 "${SCRIPT_DIR}/pack_armstub.py" \
    --bl31 "${TFAUP}/build/rpi4/release/bl31.bin" \
    --out  "${OUT_DIR}/armstub8-2711-ftpm.bin"

echo "=== [3/3] Building BL31 for BCM2837 (Pi 3 / Zero 2 W / CM3) ==="
make -C "${TFAUP}" -j"$(nproc)" \
    CROSS_COMPILE="${CROSS_COMPILE:-aarch64-linux-gnu-}" \
    PLAT=rpi3_direct \
    DEBUG=0 \
    LOG_LEVEL=20 \
    FTPM_EL3_LIB="${FTPM_LIB_DIR}/libftpm_el3_a53.a" \
    bl31

audit_bl31_elf "${TFAUP}/build/rpi3_direct/release/bl31/bl31.elf" "BCM2837"
python3 "${SCRIPT_DIR}/pack_armstub.py" \
    --bl31 "${TFAUP}/build/rpi3_direct/release/bl31.bin" \
    --out  "${OUT_DIR}/armstub8-2837-ftpm.bin"

ls -lh "${OUT_DIR}"/armstub8-*-ftpm.bin
echo "=== ALL THREE EL3 ARMSTUB BINARIES BUILT & VERIFIED ==="
