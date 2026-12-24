#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Fetch pinned upstream sources for native ARM64 builds on Raspberry Pi OS.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_ROOT="${SRC_ROOT:-$HOME/pi5tpm-src}"
mkdir -p "$SRC_ROOT"

clone_if_missing() {
    local name="$1"
    local url="$2"
    local ref="$3"
    local dest="${SRC_ROOT}/${name}"

    if [ -d "${dest}/.git" ]; then
        echo "[ok] ${name} already present at ${dest}"
        return 0
    fi

    echo "[fetch] Cloning ${name} (${ref}) from ${url}..."
    git clone --depth=1 --branch "${ref}" "${url}" "${dest}"
}

# 1. Official Raspberry Pi TF-A (bcm2712 branch for Pi 5 S3/hotplug/cache tuning)
clone_if_missing "tfa-rpi5" "https://github.com/raspberrypi/arm-trusted-firmware.git" "bcm2712"

# 2. Official Upstream TF-A v2.11 (for Pi 4 bcm2711 & Pi 3/Zero 2 W bcm2837 direct-boot BL31)
clone_if_missing "tfa-upstream" "https://github.com/ARM-software/arm-trusted-firmware.git" "v2.11"

# 3. Official Microsoft TCG TPM 2.0 Reference Implementation
if [ ! -d "${SRC_ROOT}/ms-tpm-20-ref/.git" ]; then
    echo "[fetch] Cloning ms-tpm-20-ref..."
    git clone --depth=1 "https://github.com/microsoft/ms-tpm-20-ref.git" "${SRC_ROOT}/ms-tpm-20-ref"
else
    echo "[ok] ms-tpm-20-ref already present"
fi

python3 "${SCRIPT_DIR}/patch-ms-tpm.py" "${SRC_ROOT}/ms-tpm-20-ref/TPMCmd"

# 4. Official wolfSSL (wolfCrypt bare-metal crypto primitives)
clone_if_missing "wolfssl" "https://github.com/wolfSSL/wolfssl.git" "v5.7.6-stable"

echo "=== All upstream sources ready in ${SRC_ROOT} ==="
