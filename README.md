# piTPM — ARM TrustZone Firmware TPM 2.0 for Raspberry Pi

Standards-compliant **TPM 2.0 device (`/dev/tpm0` & `/dev/tpmrm0`)** for 64-bit Raspberry Pi OS built purely on existing onboard ARM TrustZone (`EL3`) hardware and encrypted SD/USB/NVMe storage persistence — **zero extra hardware, zero UEFI replacement, zero SPI EEPROM modifications, and zero OTP fuse writes**.

## Supported Raspberry Pi Models (Single Universal Install)

| SoC | Firmware Stub | Kernel Flavour | Supported Models |
| :--- | :--- | :--- | :--- |
| **BCM2712** | `armstub8-2712-ftpm.bin` | `rpi-2712` (16K) / `rpi-v8` (4K) | Raspberry Pi 5, Pi 500, Compute Module 5 (CM5) |
| **BCM2711** | `armstub8-2711-ftpm.bin` | `rpi-v8` (4K) | Raspberry Pi 4 Model B, Pi 400, Compute Module 4 (CM4 / CM4S) |
| **BCM2837** | `armstub8-2837-ftpm.bin` | `rpi-v8` (4K) | Raspberry Pi 3B / 3B+ / 3A+, Pi Zero 2 W, CM3 / CM3+, Pi 2 v1.2 |

## Quick Install (APT Repository — Recommended)

Pre-compiled packages are built automatically every 6 hours against the latest **Raspberry Pi OS Trixie (Debian 13)** and **Bookworm (Debian 12)** kernels (`rpi-v8` and `rpi-2712`), so `sudo apt upgrade` keeps your kernel module seamlessly in sync with Raspberry Pi OS kernel updates without compiling on-device:

```bash
curl -fsSL https://jay0lee.github.io/piTPM/install.sh | sudo sh
sudo reboot
```

### Manual DEB822 APT Setup

```bash
curl -fsSL https://jay0lee.github.io/piTPM/pitpm-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/pitpm-archive-keyring.gpg >/dev/null

SUITE="$(. /etc/os-release && echo "${VERSION_CODENAME:-trixie}")"
cat <<EOF | sudo tee /etc/apt/sources.list.d/pitpm.sources >/dev/null
Types: deb
URIs: https://jay0lee.github.io/piTPM/
Suites: ${SUITE}
Components: main
Architectures: arm64
Signed-By: /usr/share/keyrings/pitpm-archive-keyring.gpg
EOF

sudo apt update
sudo apt install -y pitpm
sudo reboot
```

> **Custom Kernels:** If you run a self-compiled kernel rather than stock `linux-image-rpi-v8` / `linux-image-rpi-2712`, install the DKMS source package instead:
> ```bash
> sudo apt install -y rpi-ftpm rpi-ftpm-dkms
> ```

## Verification After Reboot

```bash
sudo rpi-ftpm-ctl status
sudo tpm2_getcap properties-fixed
sudo tpm2_pcrread sha256:0,1,4,8,9
sudo tpm2_getrandom --hex 32
```

### Headless / Remote Fail-Safe `tryboot` Mode

If installing over SSH on a remote device where you want to test-boot with a 16-second `EL3` hardware watchdog before touching `/boot/firmware/config.txt`:

```bash
sudo env RPI_FTPM_NO_AUTO_COMMIT=1 apt install -y pitpm
sudo rpi-ftpm-ctl stage-tryboot
sudo reboot '0 tryboot'

# Once reconnected and verified:
sudo rpi-ftpm-ctl status
sudo rpi-ftpm-ctl commit-boot
```

## Architecture & Security Highlights

- **Microsoft TCG TPM 2.0 Reference Engine (`ms-tpm-20-ref` Rev 1.83) + `wolfCrypt`** executing in isolated `EL3` Secure RAM (`0x00000000–0x000CEFFF`, `MT_SECURE`, `no-map` + `iomem_resource` reserved in Linux).
- **Hardware TRNG + Forward-Secret `EL3` DRBG:** Harvests 4,096 bits from Broadcom hardware TRNG at cold boot (`iproc-rng200` on Pi 4/5, `bcm2835-rng` on Pi 3/Zero 2 W) into a Fast-Key-Erasure AES-256-CTR + HMAC-SHA256 DRBG with continuous non-secure entropy mixing.
- **Crash-Safe A/B Encrypted NV Persistence:** Monotonic-generation dual-slot (`A`/`B`) AES-256-CTR + HMAC-SHA256 storage persistence (`/boot/firmware/rpi-ftpm.nv.{a,b}` + `/var/lib/rpi-ftpm/nv.slot.{a,b}`) sealed via HKDF-SHA256 over Board Serial + OTP Revision + `0600` Installation Secret + optional Pi 5 `rpifwcrypto` OTP key (`0x00030092`).
- **Pre-OS Deterministic Measured Boot & TCG2 Event Log:** Measures `BL31` (`PCR 0`), canonicalized FDT (`PCR 1`), PE/COFF Linux `Image` (`PCR 4`), `cmdline.txt` (`PCR 8`), and `initramfs` (`PCR 9`) prior to kernel entry, exposing `/sys/kernel/security/tpm0/binary_bios_measurements` to Linux.
- **Early `initramfs` Readiness:** Preloads sealed NV slots inside `armstub` before Linux starts and loads `rpi_ftpm.ko` in `initramfs` `init-top`, supporting LUKS2 root-unlock (`systemd-cryptenroll --tpm2-device=auto` / `clevis-luks-tpm2`).

### Threat Model Note

Raspberry Pi SoCs boot from unencrypted external storage unless Raspberry Pi Signed Boot is provisioned, and off-chip LPDDR SDRAM is not bus-encrypted against physical interposers. `piTPM` enforces full `EL1`/`EL0` OS memory isolation (keys never leave `EL3` Secure RAM in plaintext) and provides complete TPM 2.0 functionality for Linux ecosystems (`tpm2-tools`, `tpm2-tss`, OpenSSL 3 `tpm2` provider, `clevis`, `systemd-cryptenroll`, `strongSwan`, PKCS#11), while recognizing that an attacker with physical hardware access to the boot media and board can compromise platform trust unless combined with signed boot.

## Building From Source Natively on ARM64

```bash
./scripts/build-pi.sh
```

Produces universal packages in `dist/`:
- `pitpm_<ver>_all.deb`
- `rpi-ftpm_<ver>_arm64.deb`
- `rpi-ftpm-dkms_<ver>_all.deb`

To run the full 9-suite conformance, ecosystem, SMP stress, and key-isolation red-team validation suite on a booted Raspberry Pi:

```bash
sudo ./tests/run_rigorous_validation.sh
```

## License

- Repository license: **Apache-2.0** (`LICENSE`), with the Linux kernel module (`kernel/rpi-ftpm-dkms/`) licensed under **GPL-2.0-only** as required by Linux kernel `MODULE_LICENSE("GPL")` interfaces, and bare-metal TF-A / TPM platform glue under permissive **BSD-3-Clause** / **Apache-2.0** headers.
- Upstream `ARM Trusted Firmware-A`, `microsoft/ms-tpm-20-ref`, and `wolfSSL` are fetched at build time under their respective upstream licenses.
