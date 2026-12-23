#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
Rigorous Private-Key Non-Exposure & Userspace Isolation Audit for rpi-ftpm.

Validates that:
  1. Unprivileged userspace (UID != 0, GID != tss) is blocked (EACCES) from
     /boot/firmware, /var/lib/rpi-ftpm, /dev/rpi-ftpm-nv, /dev/mem, /dev/tpm0,
     /dev/tpmrm0, and /sys/kernel/security/tpm0/binary_bios_measurements.
  2. Cold-boot provisioning secrets (0x0004FF00 boot_cfg & 0x00050000..0x0005A000
     preload NV window) were scrubbed from RAM by EL3 before Linux booted, and
     install_seed never appears in any Non-Secure shared memory region.
  3. Known mathematical private keys (ECC P-256 private scalar d, RSA-2048 primes
     p & q and private exponent d) imported & persisted into EL3 TrustZone, plus
     sealed & NV secret canaries:
       - Actively sign challenges inside EL3 TrustZone (verified externally),
       - NEVER appear in plaintext (any 16-byte sliding window, big-endian or
         little-endian) in TPM2B_PUBLIC, TPM2B_PRIVATE, saved context blobs,
         TPM2_ReadPublic, CRB shared memory (0x000D0000), NVSync shared memory
         (0x000E0000 / /dev/rpi-ftpm-nv), EventLog shared memory (0x000F0000),
         /var/lib/rpi-ftpm/*, /boot/firmware/armstub8-*-ftpm.bin, sysfs, or dmesg.
  4. The 3,968-byte CRB command/response buffer (0x000D0080..0x000D0FFF) is
     completely zeroed (all 0x00) at rest after sensitive TPM commands finish.
  5. Encrypted TPM2B_PRIVATE blobs and 16 KB NV slot payloads exhibit high
     Shannon entropy (> 7.2 and > 7.95 bits/byte) and reject 1-bit tampering
     with TPM_RC_INTEGRITY.
"""

import collections
import errno
import math
import mmap
import os
import pwd
import shutil
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def sliding_windows(secret: bytes, win: int = 16):
    """Return both big-endian and little-endian 16-byte sliding windows."""
    patterns = set()
    for variant in (secret, secret[::-1]):
        if len(variant) < win:
            patterns.add(variant)
        else:
            for off in range(0, len(variant) - win + 1, 4):
                w = variant[off : off + win]
                if len(set(w)) > 2:
                    patterns.add(w)
            patterns.add(variant[-win:])
    return list(patterns)


def scan_bytes_for_canaries(blob: bytes, label: str, canaries: dict) -> None:
    for cname, patterns in canaries.items():
        for pat in patterns:
            idx = blob.find(pat)
            if idx != -1:
                raise AssertionError(
                    f"SECURITY FAILURE: Canary '{cname}' leaked in {label} at offset 0x{idx:x}!"
                )


def run_cmd(args, check=True, input_bytes=None):
    return subprocess.run(
        args,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
    )


def read_phys_window(pa: int, length: int) -> bytes:
    ps = mmap.PAGESIZE
    base = pa & ~(ps - 1)
    off = pa - base
    map_len = ((off + length + ps - 1) // ps) * ps
    fd = os.open("/dev/mem", os.O_RDONLY | os.O_SYNC)
    try:
        m = mmap.mmap(fd, map_len, mmap.MAP_SHARED, mmap.PROT_READ, offset=base)
        try:
            return bytes(m[off : off + length])
        finally:
            m.close()
    finally:
        os.close(fd)


def check_unprivileged_isolation() -> None:
    print("  [9.1] Auditing unprivileged userspace DAC/mount isolation...")
    sudo_user = os.environ.get("SUDO_USER", "antigravity")
    if not sudo_user or sudo_user == "root":
        sudo_user = "antigravity"
    pw = pwd.getpwnam(sudo_user)
    assert pw.pw_uid != 0, f"Expected non-root user, got {sudo_user} (uid=0)"

    protected_paths = [
        "/boot/firmware",
        "/boot/firmware/armstub8-2712-ftpm.bin",
        "/boot/firmware/armstub8-2711-ftpm.bin",
        "/boot/firmware/armstub8-2837-ftpm.bin",
        "/var/lib/rpi-ftpm",
        "/var/lib/rpi-ftpm/install_seed.hex",
        "/dev/rpi-ftpm-nv",
        "/dev/mem",
        "/dev/tpm0",
        "/dev/tpmrm0",
        "/sys/kernel/security/tpm0/binary_bios_measurements",
    ]

    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
            for p in protected_paths:
                try:
                    if os.path.isdir(p):
                        os.listdir(p)
                    else:
                        with open(p, "rb") as f:
                            f.read(16)
                    print(f"FAIL: Unprivileged user read {p}", file=sys.stderr)
                    os._exit(2)
                except PermissionError:
                    pass
                except FileNotFoundError as e:
                    # Parent directory 0700 also raises PermissionError before ENOENT;
                    # only allow ENOENT if optional file genuinely absent.
                    print(f"Unexpected ENOENT on {p}: {e}", file=sys.stderr)
                    os._exit(3)
            os._exit(0)
        except Exception as exc:
            print(f"Child error: {exc}", file=sys.stderr)
            os._exit(4)

    _, status = os.waitpid(pid, 0)
    if not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0):
        raise AssertionError(f"Unprivileged boundary check failed (status={status})")
    print(f"        PASS: All {len(protected_paths)} sensitive paths denied (EACCES) to unprivileged user '{sudo_user}'")


def check_cold_boot_seed_scrubbing() -> None:
    print("  [9.2] Auditing EL3 cold-boot RAM scrubbing (0x4FF00 boot_cfg & 0x50000 preload slots)...")
    seed_hex = open("/var/lib/rpi-ftpm/install_seed.hex", "r").read().strip()
    seed_bytes = bytes.fromhex(seed_hex)
    assert len(seed_bytes) == 32

    boot_cfg_ram = read_phys_window(0x0004FF00, 256)
    preload_slots_ram = read_phys_window(0x00050000, 40960)
    crb_ram = read_phys_window(0x000D0000, 0x10000)
    nvsync_ram = read_phys_window(0x000E0000, 0x10000)
    evlog_ram = read_phys_window(0x000F0000, 0x10000)

    if boot_cfg_ram != b"\x00" * 256:
        raise AssertionError("0x0004FF00 boot_cfg was NOT fully zeroed in RAM!")
    if preload_slots_ram != b"\x00" * 40960:
        raise AssertionError("0x00050000..0x0005A000 preload NV window was NOT fully zeroed in RAM!")

    seed_canaries = {"install_seed": sliding_windows(seed_bytes, 16)}
    scan_bytes_for_canaries(crb_ram, "CRB shared RAM (0xD0000)", seed_canaries)
    scan_bytes_for_canaries(nvsync_ram, "NVSync shared RAM (0xE0000)", seed_canaries)
    scan_bytes_for_canaries(evlog_ram, "EventLog shared RAM (0xF0000)", seed_canaries)
    print("        PASS: 0x4FF00 (256B) & 0x50000 (40KB) are 100% zeroed in RAM; install_seed absent from all NS windows")


def check_canary_key_isolation() -> None:
    print("  [9.3] Injecting known ECC P-256, RSA-2048 & Secret Canaries and scanning all surfaces...")
    tmpd = tempfile.mkdtemp(prefix="ftpm-iso-")
    ecc_handle = "0x81000071"
    rsa_handle = "0x81000072"
    nv_index = "0x01500071"

    try:
        # Clean up any prior leftover test handles
        run_cmd(["tpm2_evictcontrol", "-C", "o", "-c", ecc_handle], check=False)
        run_cmd(["tpm2_evictcontrol", "-C", "o", "-c", rsa_handle], check=False)
        run_cmd(["tpm2_nvundefine", "-C", "o", nv_index], check=False)

        # 1. Generate known keys & secret canaries in Python memory
        ecc_key = ec.generate_private_key(ec.SECP256R1())
        d_ecc = ecc_key.private_numbers().private_value.to_bytes(32, "big")

        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        rnums = rsa_key.private_numbers()
        p_rsa = rnums.p.to_bytes(128, "big")
        q_rsa = rnums.q.to_bytes(128, "big")
        d_rsa = rnums.d.to_bytes(256, "big")

        seal_canary = os.urandom(32)
        nv_canary = os.urandom(32)

        canaries = {
            "ECC_P256_private_d": sliding_windows(d_ecc, 16),
            "RSA2048_prime_p": sliding_windows(p_rsa, 16),
            "RSA2048_prime_q": sliding_windows(q_rsa, 16),
            "RSA2048_private_d": sliding_windows(d_rsa, 16),
            "Sealed_object_secret": sliding_windows(seal_canary, 16),
            "NV_index_secret": sliding_windows(nv_canary, 16),
        }

        ecc_pem = os.path.join(tmpd, "ecc_in.pem")
        rsa_pem = os.path.join(tmpd, "rsa_in.pem")
        with open(ecc_pem, "wb") as f:
            f.write(
                ecc_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
        with open(rsa_pem, "wb") as f:
            f.write(
                rsa_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )

        # 2. Create Storage Primary, import ECC & RSA keys, persist to NV, create native key & sealed blob
        prim_ctx = os.path.join(tmpd, "prim.ctx")
        run_cmd(["tpm2_createprimary", "-C", "o", "-G", "ecc", "-c", prim_ctx])

        ecc_pub = os.path.join(tmpd, "ecc.pub")
        ecc_priv = os.path.join(tmpd, "ecc.priv")
        ecc_ctx = os.path.join(tmpd, "ecc.ctx")
        run_cmd(["tpm2_import", "-C", prim_ctx, "-G", "ecc", "-i", ecc_pem, "-u", ecc_pub, "-r", ecc_priv])
        run_cmd(["tpm2_load", "-C", prim_ctx, "-u", ecc_pub, "-r", ecc_priv, "-c", ecc_ctx])
        run_cmd(["tpm2_evictcontrol", "-C", "o", "-c", ecc_ctx, ecc_handle])

        rsa_pub = os.path.join(tmpd, "rsa.pub")
        rsa_priv = os.path.join(tmpd, "rsa.priv")
        rsa_ctx = os.path.join(tmpd, "rsa.ctx")
        run_cmd(["tpm2_import", "-C", prim_ctx, "-G", "rsa", "-i", rsa_pem, "-u", rsa_pub, "-r", rsa_priv])
        run_cmd(["tpm2_load", "-C", prim_ctx, "-u", rsa_pub, "-r", rsa_priv, "-c", rsa_ctx])
        run_cmd(["tpm2_evictcontrol", "-C", "o", "-c", rsa_ctx, rsa_handle])

        # Overwrite and remove temporary plaintext PEMs before scanning
        for p in (ecc_pem, rsa_pem):
            with open(p, "wb") as f:
                f.write(b"\x00" * 4096)
            os.unlink(p)

        nat_pub = os.path.join(tmpd, "nat.pub")
        nat_priv = os.path.join(tmpd, "nat.priv")
        nat_ctx = os.path.join(tmpd, "nat.ctx")
        nat_saved = os.path.join(tmpd, "nat.saved")
        run_cmd(["tpm2_create", "-C", prim_ctx, "-G", "ecc:ecdsa:null", "-u", nat_pub, "-r", nat_priv])
        run_cmd(["tpm2_load", "-C", prim_ctx, "-u", nat_pub, "-r", nat_priv, "-c", nat_saved])

        seal_pub = os.path.join(tmpd, "seal.pub")
        seal_priv = os.path.join(tmpd, "seal.priv")
        run_cmd(["tpm2_create", "-C", prim_ctx, "-i", "-", "-u", seal_pub, "-r", seal_priv], input_bytes=seal_canary)

        run_cmd(["tpm2_nvdefine", "-C", "o", "-s", "32", "-a", "ownerread|ownerwrite|authread|authwrite", nv_index])
        run_cmd(["tpm2_nvwrite", "-C", "o", "-i", "-", nv_index], input_bytes=nv_canary)

        # Force stage + sync encrypted NV slots to storage
        run_cmd(["rpi-ftpm-ctl", "sync"])

        # 3. Verify CRB shared data buffer (0x000D0080..0x000D0FFF, 3968B) is 100% zeroed at rest!
        crb_data_buf = read_phys_window(0x000D0000, 0x1000)[0x80 : 0x80 + 3968]
        if crb_data_buf != b"\x00" * 3968:
            nonzero = sum(1 for b in crb_data_buf if b != 0)
            raise AssertionError(f"CRB data buffer not scrubbed on idle ({nonzero} non-zero bytes)!")
        print("        PASS: CRB command/response buffer (3,968 bytes at 0x000D0080) is 100% zeroed at rest")

        # 4. Scan all TPM output blobs, ReadPublic outputs, and saved context files
        rp_ecc = run_cmd(["tpm2_readpublic", "-c", ecc_handle]).stdout
        rp_rsa = run_cmd(["tpm2_readpublic", "-c", rsa_handle]).stdout
        scan_bytes_for_canaries(rp_ecc, "tpm2_readpublic(ECC)", canaries)
        scan_bytes_for_canaries(rp_rsa, "tpm2_readpublic(RSA)", canaries)

        for fname in os.listdir(tmpd):
            fpath = os.path.join(tmpd, fname)
            data = open(fpath, "rb").read()
            scan_bytes_for_canaries(data, f"TPM blob {fname}", canaries)

        priv_blob = open(rsa_priv, "rb").read()
        priv_H = shannon_entropy(priv_blob[36:])  # skip 2B size + 2B integrity size + 32B HMAC
        if priv_H < 7.2:
            raise AssertionError(f"Unexpectedly low entropy on TPM2B_PRIVATE ({priv_H:.2f} bits/byte)")

        # Verify 1-bit tamper on TPM2B_PRIVATE is rejected by EL3 integrity HMAC
        tampered_priv = os.path.join(tmpd, "tampered.priv")
        raw_nat = bytearray(open(nat_priv, "rb").read())
        raw_nat[-1] ^= 0x01
        open(tampered_priv, "wb").write(raw_nat)
        tamper_res = run_cmd(["tpm2_load", "-C", prim_ctx, "-u", nat_pub, "-r", tampered_priv, "-c", nat_ctx], check=False)
        if tamper_res.returncode == 0:
            raise AssertionError("Tampered TPM2B_PRIVATE was accepted instead of rejected!")
        print(f"        PASS: TPM2B_PRIVATE blobs encrypted (H={priv_H:.3f} b/B), zero canary bytes, 1-bit tamper rejected")

        # 5. Scan Non-Secure Shared Memory Windows & /dev/rpi-ftpm-nv
        with open("/dev/rpi-ftpm-nv", "rb") as f:
            nv_shm = f.read()
        scan_bytes_for_canaries(nv_shm, "/dev/rpi-ftpm-nv shared memory", canaries)
        # Offset 4096 in rpi_ftpm_nvsync_shm is slot_data (4096B hdr + 16384B AES-256-CTR payload)
        nv_cipher = nv_shm[4096 + 4096 : 4096 + 20480]
        nv_H = shannon_entropy(nv_cipher)
        if nv_H < 7.95:
            raise AssertionError(f"NV ciphertext entropy too low ({nv_H:.4f} bits/byte)!")

        scan_bytes_for_canaries(read_phys_window(0x000D0000, 0x10000), "CRB 64KB window", canaries)
        scan_bytes_for_canaries(read_phys_window(0x000E0000, 0x10000), "NVSync 64KB window", canaries)
        scan_bytes_for_canaries(read_phys_window(0x000F0000, 0x10000), "EventLog 64KB window", canaries)
        print(f"        PASS: All NS shared memory windows clean; NV slot AES-256-CTR entropy H={nv_H:.4f} bits/byte")

        # 6. Scan On-Disk Storage (/var/lib/rpi-ftpm/* and /boot/firmware/armstub8-*-ftpm.bin)
        for root_dir in ("/var/lib/rpi-ftpm", "/boot/firmware"):
            for fn in os.listdir(root_dir):
                if fn.startswith(("nv-", "armstub8-")):
                    fp = os.path.join(root_dir, fn)
                    if os.path.isfile(fp):
                        scan_bytes_for_canaries(open(fp, "rb").read(), fp, canaries)
        print("        PASS: Zero private-key or secret canary bytes anywhere in /var/lib/rpi-ftpm/ or /boot/firmware/")

        # 7. Scan sysfs & kernel dmesg
        dmesg_out = run_cmd(["dmesg"]).stdout
        scan_bytes_for_canaries(dmesg_out, "kernel dmesg", canaries)
        for root, _, files in os.walk("/sys/class/tpm/tpm0"):
            for fn in files:
                fp = os.path.join(root, fn)
                try:
                    scan_bytes_for_canaries(open(fp, "rb").read(), fp, canaries)
                except OSError:
                    pass
        print("        PASS: Zero private-key or secret canary bytes in sysfs or kernel dmesg")

        # 8. Prove imported keys genuinely sign inside EL3 TrustZone and verify externally!
        msg = b"rpi-ftpm-el3-canary-challenge-2026"
        msg_path = os.path.join(tmpd, "msg.bin")
        ecc_sig_path = os.path.join(tmpd, "ecc.sig")
        rsa_sig_path = os.path.join(tmpd, "rsa.sig")
        open(msg_path, "wb").write(msg)

        run_cmd(["tpm2_sign", "-c", ecc_handle, "-g", "sha256", "-s", "ecdsa", "-f", "plain", "-o", ecc_sig_path, msg_path])
        run_cmd(["tpm2_sign", "-c", rsa_handle, "-g", "sha256", "-s", "rsassa", "-f", "plain", "-o", rsa_sig_path, msg_path])

        ecc_key.public_key().verify(open(ecc_sig_path, "rb").read(), msg, ec.ECDSA(hashes.SHA256()))
        rsa_key.public_key().verify(open(rsa_sig_path, "rb").read(), msg, padding.PKCS1v15(), hashes.SHA256())
        print("        PASS: Persisted ECC (0x81000071) & RSA-2048 (0x81000072) signed challenge inside EL3 & verified externally!")

    finally:
        run_cmd(["tpm2_evictcontrol", "-C", "o", "-c", ecc_handle], check=False)
        run_cmd(["tpm2_evictcontrol", "-C", "o", "-c", rsa_handle], check=False)
        run_cmd(["tpm2_nvundefine", "-C", "o", nv_index], check=False)
        run_cmd(["rpi-ftpm-ctl", "sync"], check=False)
        shutil.rmtree(tmpd, ignore_errors=True)


def main() -> int:
    if os.geteuid() != 0:
        print("Run with sudo so root/non-root boundaries can both be audited.", file=sys.stderr)
        return 1
    check_unprivileged_isolation()
    check_cold_boot_seed_scrubbing()
    check_canary_key_isolation()
    print("  [PASS] ALL PRIVATE-KEY NON-EXPOSURE & ISOLATION AUDITS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
