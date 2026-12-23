# piTPM — ARM TrustZone Firmware TPM 2.0 for Raspberry Pi

Standards-compliant **[TCG TPM 2.0](https://trustedcomputinggroup.org/resource/tpm-library-specification/) interface (`/dev/tpm0` & `/dev/tpmrm0`)** for 64-bit [Raspberry Pi OS](https://www.raspberrypi.com/software/) built on [ARM Trusted Firmware-A](https://github.com/ARM-software/arm-trusted-firmware) (`EL3`), [Microsoft's `ms-tpm-20-ref`](https://github.com/microsoft/ms-tpm-20-ref), and [wolfSSL (`wolfCrypt`)](https://github.com/wolfSSL/wolfssl), with encrypted SD/USB/NVMe storage persistence — requiring **zero extra hardware, zero UEFI replacement, zero SPI EEPROM modifications, and zero OTP fuse writes**. Inspired by and adapted for native DeviceTree Linux from [RasPutWin](https://github.com/jay0lee/rasputwin).

> [!CAUTION]
> **`piTPM` IS NOT A REAL HARDWARE TPM AND IS NOT CONSIDERED SECURE.**
>
> Due to fundamental hardware limitations of Raspberry Pi SoCs (`BCM2837`, `BCM2711`, `BCM2712`), **do NOT rely on `piTPM` to protect high-value secrets, production LUKS full-disk encryption against physical device theft, or environments where `root` or physical access is untrusted:**
> - **No Hardware Secure Enclave or Isolated Crypto Co-Processor:** `EL3` firmware executes on the main ARM cores and stores runtime state in off-chip LPDDR SDRAM (reserved from Linux as `MT_SECURE` / `no-map`, but not hardware-bus-encrypted against physical probing).
> - **Mutable External Boot Media:** On a standard Raspberry Pi without permanently fused [OTP Signed Boot](https://github.com/raspberrypi/usbboot/tree/master/secure-boot-recovery5), `armstub8-*-ftpm.bin` is loaded from the unencrypted `/boot/firmware` FAT32 partition. Anyone with physical access to the SD/USB/NVMe drive (or `root` access on the running OS) can replace `armstub` with a modified `EL3` binary to extract keys on the next boot, or read the local sealing inputs to decrypt NV state offline.
> - **Need Real Hardware Security?** Attach a discrete SPI/I2C hardware TPM 2.0 module (such as an **[Infineon OPTIGA TPM SLB 9670 / SLB 9672](https://www.infineon.com/cms/en/product/security-smart-card-solutions/optiga-embedded-security-solutions/optiga-tpm/)** HAT like [LetsTrust TPM](https://letstrust.de/)) instead. See **[Security Comparison: Real Hardware TPM vs. `piTPM` vs. Keys on Disk](#security-comparison-real-hardware-tpm-vs-pitpm-vs-keys-on-disk)** below for a full breakdown.

## Supported Raspberry Pi Models (Single Universal Install)

| Supported Models | SoC | Kernel Flavour | Firmware Stub |
| :--- | :--- | :--- | :--- |
| **[Raspberry Pi 5](https://www.raspberrypi.com/products/raspberry-pi-5/)**, **[Pi 500](https://www.raspberrypi.com/products/raspberry-pi-500/)**, **[Pi 500+](https://www.raspberrypi.com/products/raspberry-pi-500-plus/)**, **[Compute Module 5 (CM5)](https://www.raspberrypi.com/products/compute-module-5/)** | [BCM2712](https://www.raspberrypi.com/documentation/computers/processors.html#bcm2712) | `rpi-2712` (16K) / `rpi-v8` (4K) | `armstub8-2712-ftpm.bin` |
| **[Raspberry Pi 4 Model B](https://www.raspberrypi.com/products/raspberry-pi-4-model-b/)**, **[Pi 400](https://www.raspberrypi.com/products/raspberry-pi-400-unit/)**, **[Compute Module 4 (CM4)](https://www.raspberrypi.com/products/compute-module-4/)**, **[CM4S](https://pip.raspberrypi.com/documents/RP-008177-DS-cm4s-datasheet.pdf)** | [BCM2711](https://www.raspberrypi.com/documentation/computers/processors.html#bcm2711) | `rpi-v8` (4K) | `armstub8-2711-ftpm.bin` |
| **[Raspberry Pi 3B+](https://www.raspberrypi.com/products/raspberry-pi-3-model-b-plus/)**, **[3B](https://www.raspberrypi.com/products/raspberry-pi-3-model-b/)**, **[3A+](https://www.raspberrypi.com/products/raspberry-pi-3-model-a-plus/)**, **[Pi Zero 2 W](https://www.raspberrypi.com/products/raspberry-pi-zero-2-w/)**, **[CM3+](https://www.raspberrypi.com/products/compute-module-3-plus/)**, **[CM3](https://www.raspberrypi.com/products/compute-module-3/)**, **[Pi 2B v1.2](https://www.raspberrypi.com/products/raspberry-pi-2-model-b/)** | [BCM2837](https://www.raspberrypi.com/documentation/computers/processors.html#bcm2837) / [RP3A0](https://www.raspberrypi.com/documentation/computers/processors.html#rp3a0) | `rpi-v8` (4K) | `armstub8-2837-ftpm.bin` |

## Security Comparison: Real Hardware TPM vs. `piTPM` vs. Keys on Disk

While `piTPM` cannot provide hardware-grade tamper or theft resistance, it still provides meaningful operational and process-isolation benefits compared to leaving raw `.pem`/`.key` private keys on the Linux filesystem, and enables full TPM 2.0 software workflows without buying add-on HATs.

| Capability / Threat Scenario | Discrete Hardware TPM 2.0 (e.g., [OPTIGA SLB 9670/9672](https://www.infineon.com/cms/en/product/security-smart-card-solutions/optiga-embedded-security-solutions/optiga-tpm/)) | `piTPM` (ARM TrustZone `EL3` + Storage NV) | Plaintext Private Keys on Disk (e.g., `/etc/ssl/*.key`) |
| :--- | :--- | :--- | :--- |
| **Hardware Cost & GPIO Usage** | ~15–40 USD add-on HAT; occupies SPI/GPIO pins | **None; uses zero GPIO pins** | None; uses zero GPIO pins |
| **TPM 2.0 Software Compatibility** ([`tpm2-tools`](https://github.com/tpm2-software/tpm2-tools), [`tpm2-tss`](https://github.com/tpm2-software/tpm2-tss), [`tpm2-openssl`](https://github.com/tpm2-software/tpm2-openssl), [`tpm2-pkcs11`](https://github.com/tpm2-software/tpm2-pkcs11), [`clevis`](https://github.com/latchset/clevis), [`systemd-cryptenroll`](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html), Measured Boot PCRs) | **Full** | **Full** | **None** |
| **Where Private Keys Exist at Runtime** | Dedicated tamper-resistant security chip | ARM `EL3` Secure RAM (`MT_SECURE`, unmapped from Linux `EL1`/`EL0`) | Normal Linux process memory (`nginx`, `openssl`, Python, etc.) |
| **Compromised App / Memory Disclosure Bug** (e.g., Heartbleed-style heap leak, core dump, `/proc/<pid>/mem`, container escape as non-root) | **Protected** — app can request signatures via `/dev/tpmrm0` but never holds key bytes | **Protected** — app only holds an encrypted TSS2 key handle; raw private scalars never enter `EL0`/`EL1` RAM | **Compromised** — raw private key is directly readable in process memory and key files |
| **Accidental Exfiltration via Backups, `scp`, Logs, or Git** | **Protected** — keys are hardware-bound and non-exportable | **Protected** — TSS2 key files are encrypted under the `EL3` Storage Hierarchy; copying `/etc/ssl/*.key` to another machine yields nothing usable | **Compromised** — copying the `.key` file immediately clones the private key |
| **Compromised `root` User (`EL1`) on the Running Pi** | **Protected against key export** — `root` can ask the TPM to sign while on the box, but **cannot** extract the private key to use elsewhere | **NOT Protected** — although `/dev/mem` cannot read live `EL3` RAM, `root` can read `/var/lib/rpi-ftpm/install.seed` + board serial + NV files to decrypt NV state offline, or replace `/boot/firmware/armstub8-*-ftpm.bin` | **NOT Protected** — `root` runs `cat /path/to/private.key` and immediately steals the key |
| **Physical Theft of SD Card / USB / NVMe Only** (Raspberry Pi board stays behind) | **Protected** — TPM keys remain inside the physical chip soldered to the HAT | **Weak / Partial** — NV files are encrypted with a key derived from the board's OTP Serial/Revision (+ Pi 5 OTP key if provisioned), raising the bar above plaintext files, *unless* the attacker already knows the 32-bit serial | **Compromised** — mounting the SD card on any laptop exposes all plaintext `.key` files |
| **Physical Theft of the Entire Raspberry Pi** (Board + SD/NVMe stolen together) | **Protected** (when paired with PIN/PCR policies & encrypted root; hardened against chip decapping) | **NOT Protected** — attacker has both the board and unencrypted `/boot/firmware`, and can swap `armstub8-*-ftpm.bin` with a custom `EL3` key-dumper on next boot (unless [OTP Signed Boot](https://github.com/raspberrypi/usbboot/tree/master/secure-boot-recovery5) is permanently fused) | **Compromised** — attacker reads the unencrypted filesystem directly |
| **Hardware Tamper / Side-Channel Resistance** | Common Criteria / FIPS certified silicon anti-tamper & bus protections | **None** — consumer SoC & unencrypted external LPDDR bus | **None** |

### When Should You Use `piTPM`?
- **Good Fit:** Developing, CI-testing, and prototyping TPM 2.0 / Measured Boot / Attestation / [OpenSSL 3 `tpm2` provider](https://github.com/tpm2-software/tpm2-openssl) / [PKCS#11](https://github.com/tpm2-software/tpm2-pkcs11) / [`clevis`](https://github.com/latchset/clevis) / [`systemd-cryptenroll`](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html) workflows on stock Raspberry Pis; homelabs where physical access is trusted; keeping TLS/SSH/VPN private keys out of application process memory and backups.
- **Wrong Fit (Buy a Hardware TPM Instead):** Unattended edge deployments exposed to physical tampering or theft; compliance regimes requiring a FIPS 140-2/3 or TCG-certified hardware Root of Trust; defending persistent secrets against a malicious local `root` attacker.

## Quick Install (APT Repository — Recommended)

Pre-compiled packages are built automatically every 6 hours against the latest **[Raspberry Pi OS](https://www.raspberrypi.com/software/) Trixie ([Debian 13](https://www.debian.org/releases/trixie/))** and **Bookworm ([Debian 12](https://www.debian.org/releases/bookworm/))** kernels (`rpi-v8` and `rpi-2712` from [`archive.raspberrypi.com`](http://archive.raspberrypi.com/debian/)), so `sudo apt upgrade` keeps your kernel module in sync with Raspberry Pi OS kernel updates without compiling on-device:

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

> **Custom Kernels:** If you run a self-compiled [Raspberry Pi Linux kernel](https://github.com/raspberrypi/linux) rather than stock `linux-image-rpi-v8` / `linux-image-rpi-2712`, install the [DKMS](https://github.com/dell/dkms) source package instead:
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

If installing over SSH on a remote device where you want to test-boot via Raspberry Pi's one-shot [`tryboot`](https://www.raspberrypi.com/documentation/computers/config_txt.html#tryboot) mechanism with a 16-second `EL3` hardware watchdog before touching `/boot/firmware/config.txt`:

```bash
sudo env RPI_FTPM_NO_AUTO_COMMIT=1 apt install -y pitpm
sudo rpi-ftpm-ctl stage-tryboot
sudo reboot '0 tryboot'

# Once reconnected and verified:
sudo rpi-ftpm-ctl status
sudo rpi-ftpm-ctl commit-boot
```

## Technical Architecture

- **[Microsoft TCG TPM 2.0 Reference Engine (`ms-tpm-20-ref`)](https://github.com/microsoft/ms-tpm-20-ref) + [wolfCrypt (`wolfSSL`)](https://github.com/wolfSSL/wolfssl):** Executes inside [ARM Trusted Firmware-A (`BL31`)](https://www.trustedfirmware.org/projects/tf-a/) `EL3` Secure RAM (`0x00000000–0x000CEFFF`, `MT_SECURE`, `no-map` + `iomem_resource` reserved in Linux).
- **Hardware TRNG + Forward-Secret `EL3` DRBG:** Harvests 4,096 bits from Broadcom hardware TRNG at cold boot (`iproc-rng200` on Pi 4/5, `bcm2835-rng` on Pi 3/Zero 2 W) into a Fast-Key-Erasure AES-256-CTR + HMAC-SHA256 DRBG with continuous non-secure entropy mixing.
- **Crash-Safe A/B Encrypted NV Persistence:** Monotonic-generation dual-slot (`A`/`B`) AES-256-CTR + HMAC-SHA256 storage persistence (`/boot/firmware/rpi-ftpm.nv.{a,b}` + `/var/lib/rpi-ftpm/nv.slot.{a,b}`) derived via HKDF-SHA256 over Board Serial + OTP Revision + `0600` Installation Secret + optional Pi 5 [`rpifwcrypto`](https://github.com/raspberrypi/rpi-eeprom) OTP key (`0x00030092`).
- **Pre-OS Deterministic Measured Boot & TCG2 Event Log:** Measures `BL31` (`PCR 0`), canonicalized FDT (`PCR 1`), PE/COFF Linux `Image` (`PCR 4`), `cmdline.txt` (`PCR 8`), and `initramfs` (`PCR 9`) prior to kernel entry, exposing `/sys/kernel/security/tpm0/binary_bios_measurements` to Linux.
- **Early `initramfs` Readiness:** Preloads NV slots inside `armstub` before Linux starts and loads `rpi_ftpm.ko` in `initramfs` `init-top`.

## Building From Source Natively on ARM64

```bash
./scripts/build-pi.sh
```

Produces universal packages in `dist/`:
- `pitpm_<ver>_all.deb`
- `rpi-ftpm_<ver>_arm64.deb`
- `rpi-ftpm-dkms_<ver>_all.deb`

To run the full 9-suite conformance, ecosystem, SMP stress, and userspace key-isolation validation suite on a booted Raspberry Pi:

```bash
sudo ./tests/run_rigorous_validation.sh
```

## Upstream Projects & Credits

`piTPM` stands on the shoulders of these open-source projects:

- **[Microsoft `ms-tpm-20-ref`](https://github.com/microsoft/ms-tpm-20-ref)** — Official reference implementation of the [Trusted Computing Group (TCG) TPM 2.0 Library Specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/).
- **[wolfSSL / wolfCrypt](https://www.wolfssl.com/products/wolfcrypt-2/)** ([GitHub](https://github.com/wolfSSL/wolfssl)) — Freestanding `EL3`-safe cryptographic engine powering symmetric, hash, RSA, and ECC operations inside `ms-tpm-20-ref`.
- **[ARM Trusted Firmware-A (TF-A)](https://www.trustedfirmware.org/projects/tf-a/)** ([Upstream `ARM-software/arm-trusted-firmware`](https://github.com/ARM-software/arm-trusted-firmware) for `BCM2711`/`BCM2837` and [Raspberry Pi's `raspberrypi/arm-trusted-firmware`](https://github.com/raspberrypi/arm-trusted-firmware) for `BCM2712`) — Secure World `EL3` monitor (`BL31`) and SMC dispatcher.
- **[RasPutWin](https://github.com/jay0lee/rasputwin)** — Sister project bringing retail Windows 11 ARM64 and UEFI `EL3` fTPM 2.0 to Raspberry Pi 5.
- **[tpm2-software](https://tpm2-software.github.io/)** ([`tpm2-tss`](https://github.com/tpm2-software/tpm2-tss), [`tpm2-tools`](https://github.com/tpm2-software/tpm2-tools), [`tpm2-openssl`](https://github.com/tpm2-software/tpm2-openssl), [`tpm2-pkcs11`](https://github.com/tpm2-software/tpm2-pkcs11)) — Linux userspace TPM 2.0 software stack.

## License

- Repository license: **[Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0)** (`LICENSE`), with the Linux kernel module (`kernel/rpi-ftpm-dkms/`) licensed under **[GPL-2.0-only](https://spdx.org/licenses/GPL-2.0-only.html)** as required by Linux kernel `MODULE_LICENSE("GPL")` interfaces, and bare-metal TF-A / TPM platform glue under permissive **[BSD-3-Clause](https://spdx.org/licenses/BSD-3-Clause.html)** / **Apache-2.0** headers.
- Upstream [ARM Trusted Firmware-A](https://github.com/ARM-software/arm-trusted-firmware/blob/master/docs/license.rst), [Microsoft `ms-tpm-20-ref`](https://github.com/microsoft/ms-tpm-20-ref/blob/main/LICENSE), and [wolfSSL](https://github.com/wolfSSL/wolfssl/blob/master/LICENSING) are fetched at build time under their respective upstream licenses.
