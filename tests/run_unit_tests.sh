#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Build & execute native ARM64 unit tests for rpi-ftpm core + measured boot + A/B sealer.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
FTPM_DIR="${REPO_ROOT}/firmware/ftpm-el3"
SRC_ROOT="${SRC_ROOT:-$HOME/pi5tpm-src}"
TPM_ROOT="${TPM_ROOT:-${SRC_ROOT}/ms-tpm-20-ref/TPMCmd}"
WOLF_ROOT="${WOLF_ROOT:-${SRC_ROOT}/wolfssl}"
OUT_DIR="${REPO_ROOT}/build/unit-test"

CC="${CC:-gcc}"
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}/obj"
python3 "${REPO_ROOT}/scripts/patch-ms-tpm.py" "${TPM_ROOT}"

CFLAGS=(
    -O2
    -g
    -mstrict-align
    -fsanitize=alignment
    -fno-sanitize-recover=alignment
    -ffunction-sections
    -fdata-sections
    -DFTPM_USERSPACE_TEST
    -DNDEBUG
    -DWOLFSSL_USER_SETTINGS
    -DWOLFSSL_LIB
    -DHASH_LIB=Wolf
    -DSYM_LIB=Wolf
    -DMATH_LIB=TpmBigNum
    -DBN_MATH_LIB=Wolf
    -I"${FTPM_DIR}/wolf_cfg"
    -I"${FTPM_DIR}/cfg"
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

echo "[test] Compiling wolfCrypt, TpmBigNum, and ms-tpm-20-ref for userspace harness..."
for src in \
    "${WOLF_ROOT}/wolfcrypt/src/sha.c" \
    "${WOLF_ROOT}/wolfcrypt/src/sha256.c" \
    "${WOLF_ROOT}/wolfcrypt/src/sha512.c" \
    "${WOLF_ROOT}/wolfcrypt/src/aes.c" \
    "${WOLF_ROOT}/wolfcrypt/src/tfm.c" \
    "${WOLF_ROOT}/wolfcrypt/src/ecc.c" \
    "${WOLF_ROOT}/wolfcrypt/src/wolfmath.c" \
    "${WOLF_ROOT}/wolfcrypt/src/wc_port.c"; do
    base=$(basename "${src}" .c)
    "${CC}" "${CFLAGS[@]}" -c "${src}" -o "${OUT_DIR}/obj/wolf_${base}.o" &
done
wait

for src in "${TPM_ROOT}"/tpm/cryptolibs/TpmBigNum/*.c "${TPM_ROOT}"/tpm/cryptolibs/wolf/*.c; do
    [ -f "${src}" ] || continue
    base=$(basename "${src}" .c)
    "${CC}" "${CFLAGS[@]}" -c "${src}" -o "${OUT_DIR}/obj/bn_${base}.o" &
done
wait

while IFS= read -r -d '' src; do
    rel="${src#${TPM_ROOT}/tpm/src/}"
    out="tpm_${rel//\//_}"
    out="${out%.c}.o"
    "${CC}" "${CFLAGS[@]}" -c "${src}" -o "${OUT_DIR}/obj/${out}" &
    if (( $(jobs -r | wc -l) >= 4 )); then
        wait -n
    fi
done < <(find "${TPM_ROOT}/tpm/src" -name "*.c" -print0)
wait

"${CC}" "${CFLAGS[@]}" -c "${FTPM_DIR}/plat/rpi_ftpm_platform.c" -o "${OUT_DIR}/obj/plat_rpi.o"
"${CC}" "${CFLAGS[@]}" -c "${FTPM_DIR}/plat/rpi_ftpm_measured_boot.c" -o "${OUT_DIR}/obj/measured_boot.o"
"${CC}" -c "${FTPM_DIR}/plat/setjmp_aarch64.S" -o "${OUT_DIR}/obj/setjmp_aarch64.o"
"${CC}" -O2 -I"${REPO_ROOT}/include" -c "${SCRIPT_DIR}/test_ftpm_core.c" -o "${OUT_DIR}/obj/test_ftpm_core.o"

ar rcs "${OUT_DIR}/libftpm_test.a" "${OUT_DIR}/obj"/wolf_*.o "${OUT_DIR}/obj"/bn_*.o "${OUT_DIR}/obj"/tpm_*.o "${OUT_DIR}/obj/plat_rpi.o" "${OUT_DIR}/obj/measured_boot.o" "${OUT_DIR}/obj/setjmp_aarch64.o"
"${CC}" -fsanitize=alignment -fno-sanitize-recover=alignment -Wl,--gc-sections "${OUT_DIR}/obj/test_ftpm_core.o" "${OUT_DIR}/libftpm_test.a" -o "${OUT_DIR}/test_ftpm_core"
echo "[test] Running ${OUT_DIR}/test_ftpm_core..."
"${OUT_DIR}/test_ftpm_core"
