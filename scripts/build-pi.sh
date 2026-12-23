#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Full native ARM64 build pipeline on Raspberry Pi OS:
#   1. Fetch upstream sources (if needed)
#   2. Run native ARM64 TPM 2.0 core & measured boot unit tests
#   3. Build libftpm_el3_{a76,a72,a53}.a
#   4. Build TF-A BL31 armstub8-{2712,2711,2837}-ftpm.bin
#   5. Build universal Debian packages (rpi-ftpm-dkms_all.deb + rpi-ftpm_arm64.deb)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

./scripts/fetch-sources.sh
./tests/run_unit_tests.sh
./firmware/ftpm-el3/build_ftpm_el3.sh
./firmware/tfa/build_tfa_all.sh

echo "=== Building Universal Debian Packages (.deb) ==="
chmod +x debian/rules debian/*.postinst debian/*.prerm
dpkg-buildpackage -us -uc -b

mkdir -p "${REPO_ROOT}/dist"
rm -f "${REPO_ROOT}/dist/"*.deb
mv -f ../pitpm_*.deb ../rpi-ftpm-dkms_*.deb ../rpi-ftpm_*.deb "${REPO_ROOT}/dist/"
rm -f ../rpi-ftpm_*.buildinfo ../rpi-ftpm_*.changes ../rpi-ftpm-dbgsym_*.deb ../rpi-ftpm_*.ddeb
ls -lh "${REPO_ROOT}/dist/"*.deb
echo "=== BUILD COMPLETE: Packages ready in ${REPO_ROOT}/dist/ ==="
