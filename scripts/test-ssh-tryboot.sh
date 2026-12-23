#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Automated end-to-end hardware verification suite (runs locally on a target Pi
# after tryboot or permanent boot with rpi-ftpm enabled).
set -euo pipefail

echo "=== [1/6] Checking rpi-ftpm EL3 & Linux Device Status ==="
sudo rpi-ftpm-ctl status
test -c /dev/tpm0
test -c /dev/tpmrm0
test -c /dev/rpi-ftpm-nv
sudo test -f /sys/kernel/security/tpm0/binary_bios_measurements

echo "=== [2/6] Querying TPM 2.0 Fixed Properties & Hardware TRNG ==="
sudo tpm2_getcap properties-fixed | grep -E "TPM2_PT_MANUFACTURER|TPM2_PT_VENDOR_STRING|TPM2_PT_FIRMWARE_VERSION" -A 2
RND_HEX="$(sudo tpm2_getrandom --hex 32)"
echo "TPM2_GetRandom(32B): ${RND_HEX}"
[ "${#RND_HEX}" -eq 64 ]

echo "=== [3/6] Verifying Pre-OS Measured Boot PCRs (0, 1, 4, 8, 9) ==="
sudo tpm2_pcrread sha256:0,1,4,8,9

echo "=== [4/6] Parsing Kernel TCG2 Crypto Agile Event Log ==="
sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements

if [ "${1:-}" = "--verify-restored" ]; then
    echo "=== [5/6] Verifying Restored Persistent Keys & NV Index Across Reboot ==="
    sudo rpi-ftpm-ctl status | grep -q "NV_RESTORED"
    sudo tpm2_getcap handles-persistent | grep -q "0x81000001"
    sudo tpm2_getcap handles-persistent | grep -q "0x81000002"
    NV_VAL="$(sudo tpm2_nvread -C o 0x01500001 | tr -d '\0')"
    echo "Restored NV 0x01500001: '${NV_VAL}'"
    [ "${NV_VAL}" = "pi5tpm-nv-persist-ok" ]

    echo "=== [6/6] Testing PCR-Bound Sealing & Unsealing (PolicyPCR sha256:0,4,8) ==="
    TMPD="$(mktemp -d)"
    trap 'rm -rf "$TMPD"' EXIT
    sudo tpm2_startauthsession -S "${TMPD}/sess.ctx"
    sudo tpm2_policypcr -S "${TMPD}/sess.ctx" -l sha256:0,4,8 -L "${TMPD}/pcr.pol"
    sudo tpm2_flushcontext "${TMPD}/sess.ctx"
    printf "luks-demo-master-secret" > "${TMPD}/secret.bin"
    sudo tpm2_create -C 0x81000001 -L "${TMPD}/pcr.pol" -i "${TMPD}/secret.bin" \
        -u "${TMPD}/seal.pub" -r "${TMPD}/seal.priv"
    sudo tpm2_load -C 0x81000001 -u "${TMPD}/seal.pub" -r "${TMPD}/seal.priv" -c "${TMPD}/seal.ctx"
    sudo tpm2_startauthsession --policy-session -S "${TMPD}/usess.ctx"
    sudo tpm2_policypcr -S "${TMPD}/usess.ctx" -l sha256:0,4,8
    UNSEALED="$(sudo tpm2_unseal -c "${TMPD}/seal.ctx" -p "session:${TMPD}/usess.ctx")"
    sudo tpm2_flushcontext "${TMPD}/usess.ctx"
    [ "${UNSEALED}" = "luks-demo-master-secret" ]
    echo "=== [PASS] ALL PERSISTENCE & PCR-POLICY UNSEAL CHECKS SUCCEEDED ==="
else
    echo "=== [5/6] Provisioning Persistent ECC (0x81000001), RSA-2048 (0x81000002) & NV (0x01500001) ==="
    TMPD="$(mktemp -d)"
    trap 'rm -rf "$TMPD"' EXIT
    # Clean up if handles already exist
    sudo tpm2_evictcontrol -C o -c 0x81000001 2>/dev/null || true
    sudo tpm2_evictcontrol -C o -c 0x81000002 2>/dev/null || true
    sudo tpm2_nvundefine -C o 0x01500001 2>/dev/null || true

    sudo tpm2_createprimary -C o -G ecc -c "${TMPD}/ecc.ctx"
    sudo tpm2_evictcontrol -C o -c "${TMPD}/ecc.ctx" 0x81000001

    sudo tpm2_createprimary -C o -G rsa2048 -c "${TMPD}/rsa.ctx"
    sudo tpm2_evictcontrol -C o -c "${TMPD}/rsa.ctx" 0x81000002

    sudo tpm2_nvdefine -C o -s 20 -a "ownerread|ownerwrite|authread|authwrite" 0x01500001
    printf "pi5tpm-nv-persist-ok" | sudo tpm2_nvwrite -C o -i - 0x01500001

    echo "=== [6/6] Syncing Encrypted NV Slots to Storage ==="
    sudo rpi-ftpm-ctl sync
    sudo rpi-ftpm-ctl status
    echo "=== [PASS] INITIAL TRYBOOT HARDWARE VALIDATION & NV PROVISIONING COMPLETE ==="
fi
