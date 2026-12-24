#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Native ARM64 builder for libftpm_el3_{a76,a72,a53}.a with strict FP/SIMD audit.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
SRC_ROOT="${SRC_ROOT:-$HOME/pi5tpm-src}"
TPM_ROOT="${TPM_ROOT:-${SRC_ROOT}/ms-tpm-20-ref/TPMCmd}"
WOLF_ROOT="${WOLF_ROOT:-${SRC_ROOT}/wolfssl}"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/build/ftpm-el3}"

CC="${CC:-gcc}"
AR="${AR:-ar}"
OBJDUMP="${OBJDUMP:-objdump}"

mkdir -p "${OUT_DIR}"
python3 "${REPO_ROOT}/scripts/patch-ms-tpm.py" "${TPM_ROOT}"

build_variant() {
    local variant="$1"   # a76 | a72 | a53
    local arch_flags="$2"
    local extra_def="$3"
    local obj_dir="${OUT_DIR}/obj_${variant}"
    local out_lib="${OUT_DIR}/libftpm_el3_${variant}.a"

    rm -rf "${obj_dir}"
    mkdir -p "${obj_dir}"

    # shellcheck disable=SC2206
    local ARCH_ARR=(${arch_flags})
    local CFLAGS=(
        -Os
        "${ARCH_ARR[@]}"
        -mgeneral-regs-only
        -mstrict-align
        -U_FORTIFY_SOURCE
        -D_FORTIFY_SOURCE=0
        -fno-stack-protector
        -fno-pic
        -fno-pie
        -ffunction-sections
        -fdata-sections
        -DNDEBUG
        -DWOLFSSL_USER_SETTINGS
        -DWOLFSSL_LIB
        -DHASH_LIB=Wolf
        -DSYM_LIB=Wolf
        -DMATH_LIB=TpmBigNum
        -DBN_MATH_LIB=Wolf
        -I"${SCRIPT_DIR}/wolf_cfg"
        -I"${SCRIPT_DIR}/cfg"
        -I"${REPO_ROOT}/include"
        -I"${WOLF_ROOT}"
        -I"${TPM_ROOT}/Platform/include"
        -I"${TPM_ROOT}/Platform/include/prototypes"
        -I"${TPM_ROOT}/tpm/include"
        -I"${TPM_ROOT}/tpm/include/public"
        -I"${TPM_ROOT}/tpm/include/public/prototypes"
        -I"${TPM_ROOT}/tpm/include/private"
        -I"${TPM_ROOT}/tpm/include/private/prototypes"
        -I"${TPM_ROOT}/tpm/include/platform_interface"
        -I"${TPM_ROOT}/tpm/include/platform_interface/prototypes"
        -I"${TPM_ROOT}/tpm/cryptolibs/common/include"
        -I"${TPM_ROOT}/tpm/cryptolibs/TpmBigNum"
        -I"${TPM_ROOT}/tpm/cryptolibs/TpmBigNum/include"
        -I"${TPM_ROOT}/tpm/cryptolibs/wolf/include"
    )
    if [ -n "${extra_def}" ]; then
        CFLAGS+=("${extra_def}")
    fi

    echo "=== [${variant}] [1/4] Compiling wolfCrypt primitives (${arch_flags}) ==="
    local WOLF_SRCS=(
        "${WOLF_ROOT}/wolfcrypt/src/sha.c"
        "${WOLF_ROOT}/wolfcrypt/src/sha256.c"
        "${WOLF_ROOT}/wolfcrypt/src/sha512.c"
        "${WOLF_ROOT}/wolfcrypt/src/aes.c"
        "${WOLF_ROOT}/wolfcrypt/src/tfm.c"
        "${WOLF_ROOT}/wolfcrypt/src/ecc.c"
        "${WOLF_ROOT}/wolfcrypt/src/wolfmath.c"
        "${WOLF_ROOT}/wolfcrypt/src/wc_port.c"
    )
    for src in "${WOLF_SRCS[@]}"; do
        local base
        base=$(basename "${src}" .c)
        "${CC}" "${CFLAGS[@]}" -c "${src}" -o "${obj_dir}/wolf_${base}.o" &
    done
    wait

    echo "=== [${variant}] [2/4] Compiling TpmBigNum & Wolf glue ==="
    for src in "${TPM_ROOT}"/tpm/cryptolibs/TpmBigNum/*.c "${TPM_ROOT}"/tpm/cryptolibs/wolf/*.c; do
        [ -f "${src}" ] || continue
        local base
        base=$(basename "${src}" .c)
        "${CC}" "${CFLAGS[@]}" -c "${src}" -o "${obj_dir}/bn_${base}.o" &
    done
    wait

    echo "=== [${variant}] [3/4] Compiling Microsoft TPM 2.0 Core ==="
    while IFS= read -r -d '' src; do
        local rel="${src#${TPM_ROOT}/tpm/src/}"
        local out="tpm_${rel//\//_}"
        out="${out%.c}.o"
        "${CC}" "${CFLAGS[@]}" -c "${src}" -o "${obj_dir}/${out}" &
        if (( $(jobs -r | wc -l) >= 4 )); then
            wait -n
        fi
    done < <(find "${TPM_ROOT}/tpm/src" -name "*.c" -print0)
    wait

    echo "=== [${variant}] [4/4] Compiling Platform HAL, Measured Boot & Archiving ==="
    "${CC}" "${CFLAGS[@]}" -c "${SCRIPT_DIR}/plat/rpi_ftpm_platform.c" -o "${obj_dir}/plat_rpi.o"
    "${CC}" "${CFLAGS[@]}" -c "${SCRIPT_DIR}/plat/rpi_ftpm_measured_boot.c" -o "${obj_dir}/measured_boot.o"
    "${CC}" "${ARCH_ARR[@]}" -mgeneral-regs-only -c "${SCRIPT_DIR}/plat/setjmp_aarch64.S" -o "${obj_dir}/setjmp_aarch64.o"

    rm -f "${out_lib}"
    "${AR}" rcs "${out_lib}" "${obj_dir}"/*.o
    ls -lh "${out_lib}"

    # Verify zero FP/SIMD register usage across the entire EL3 archive
    if "${OBJDUMP}" -d "${out_lib}" | grep -E -q '\b([vqds][0-9]{1,2})\.[0-9]*[bhsdq]\b|\bfmov\b|\bldp\s+q|\bstp\s+q'; then
        echo "FATAL: FP/SIMD instructions detected in ${out_lib}!"
        exit 1
    fi
    echo "[ok] ${out_lib} verified 100% general-regs-only (zero FP/SIMD instructions)."
}

TARGETS="${TARGETS:-a76 a72 a53}"
for t in ${TARGETS}; do
    case "$t" in
        a76) build_variant "a76" "-march=armv8-a -mtune=cortex-a76" "" ;;
        a72) build_variant "a72" "-mcpu=cortex-a72" "" ;;
        a53) build_variant "a53" "-mcpu=cortex-a53" "-DRPI_FTPM_CORTEX_A53" ;;
        *) echo "Unknown target: $t"; exit 1 ;;
    esac
done
