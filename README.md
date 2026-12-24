# piTPM — ARM TrustZone Firmware TPM 2.0 for Raspberry Pi

Standards-compliant **[TCG TPM 2.0](https://trustedcomputinggroup.org/resource/tpm-library-specification/)** device exposing `/dev/tpm0` and `/dev/tpmrm0` on 64-bit [Raspberry Pi OS](https://www.raspberrypi.com/software/). Built on [ARM Trusted Firmware-A](https://github.com/ARM-software/arm-trusted-firmware) at `EL3`, [Microsoft's `ms-tpm-20-ref`](https://github.com/microsoft/ms-tpm-20-ref), and [wolfCrypt](https://www.wolfssl.com/products/wolfcrypt-2/) from [wolfSSL](https://github.com/wolfSSL/wolfssl) with encrypted SD, USB, or NVMe storage persistence, `piTPM` requires **zero extra hardware, zero UEFI replacement, zero SPI EEPROM modifications, and zero OTP fuse writes**. Inspired by and adapted for native DeviceTree Linux from [RasPutWin](https://github.com/jay0lee/rasputwin).

> [!CAUTION]
> **`piTPM` IS NOT A REAL HARDWARE TPM AND IS NOT CONSIDERED SECURE.**
>
> Due to fundamental hardware limitations of Raspberry Pi SoCs, **do NOT rely on `piTPM` to protect high-value secrets, production LUKS full-disk encryption against physical device theft, or environments where `root` or physical access is untrusted:**
> - **No Hardware Secure Enclave or Isolated Crypto Co-Processor:** `EL3` firmware executes on the main ARM cores and stores runtime state in off-chip LPDDR SDRAM. Although that region is reserved from Linux as `MT_SECURE` and `no-map`, the external memory bus is not encrypted against physical probing.
> - **Mutable External Boot Media:** On a standard Raspberry Pi without permanently fused [OTP Signed Boot](https://github.com/raspberrypi/usbboot/tree/master/secure-boot-recovery5), `armstub8-*-ftpm.bin` loads from the unencrypted `/boot/firmware` FAT32 partition. Anyone with physical access to the boot drive or `root` access on the running OS can replace `armstub` with a modified `EL3` binary to extract keys on the next boot, or read local sealing inputs to decrypt NV state offline.
> - **Need Real Hardware Security?** Attach a discrete SPI or I2C hardware TPM 2.0 module such as an **[Infineon OPTIGA TPM SLB 9670 / SLB 9672](https://www.infineon.com/cms/en/product/security-smart-card-solutions/optiga-embedded-security-solutions/optiga-tpm/)** HAT like [LetsTrust TPM](https://letstrust.de/). See **[Security Comparison: Real Hardware TPM vs. `piTPM` vs. Keys on Disk](#security-comparison-real-hardware-tpm-vs-pitpm-vs-keys-on-disk)** below for a full breakdown.

## Table of Contents

- [Supported Raspberry Pi Models](#supported-raspberry-pi-models)
- [Security Comparison: Real Hardware TPM vs. `piTPM` vs. Keys on Disk](#security-comparison-real-hardware-tpm-vs-pitpm-vs-keys-on-disk)
  - [When Should You Use `piTPM`?](#when-should-you-use-pitpm)
- [Install via APT Repository](#install-via-apt-repository)
- [Verification After Reboot](#verification-after-reboot)
  - [Headless Fail-Safe `tryboot` Mode](#headless-fail-safe-tryboot-mode)
- [Technical Architecture](#technical-architecture)
- [Building From Source Natively on ARM64](#building-from-source-natively-on-arm64)
- [Why Are TPMs Awesome?](#why-are-tpms-awesome)
- [What Raspberry Pi Needs for True Secure Built-In TPM](#what-raspberry-pi-needs-for-true-secure-built-in-tpm)
  - [1. Firmware Additions Possible Today on Raspberry Pi 5](#1-firmware-additions-possible-today-on-raspberry-pi-5)
  - [2. Silicon Additions Needed in a Future Raspberry Pi SoC](#2-silicon-additions-needed-in-a-future-raspberry-pi-soc)
- [Upstream Projects & Credits](#upstream-projects--credits)
- [License](#license)

## Supported Raspberry Pi Models

One universal `pitpm` package supports all 64-bit Raspberry Pi families automatically:

| Supported Models | SoC | Kernel Flavour | Firmware Stub |
| :--- | :--- | :--- | :--- |
| **[Raspberry Pi 5](https://www.raspberrypi.com/products/raspberry-pi-5/)**, **[Pi 500](https://www.raspberrypi.com/products/raspberry-pi-500/)**, **[Pi 500+](https://www.raspberrypi.com/products/raspberry-pi-500-plus/)**, **[Compute Module 5](https://www.raspberrypi.com/products/compute-module-5/)** | [BCM2712](https://www.raspberrypi.com/documentation/computers/processors.html#bcm2712) | `rpi-2712` 16K / `rpi-v8` 4K | `armstub8-2712-ftpm.bin` |
| **[Raspberry Pi 4 Model B](https://www.raspberrypi.com/products/raspberry-pi-4-model-b/)**, **[Pi 400](https://www.raspberrypi.com/products/raspberry-pi-400-unit/)**, **[Compute Module 4](https://www.raspberrypi.com/products/compute-module-4/)**, **[CM4S](https://pip.raspberrypi.com/documents/RP-008177-DS-cm4s-datasheet.pdf)** | [BCM2711](https://www.raspberrypi.com/documentation/computers/processors.html#bcm2711) | `rpi-v8` 4K | `armstub8-2711-ftpm.bin` |
| **[Raspberry Pi 3B+](https://www.raspberrypi.com/products/raspberry-pi-3-model-b-plus/)**, **[3B](https://www.raspberrypi.com/products/raspberry-pi-3-model-b/)**, **[3A+](https://www.raspberrypi.com/products/raspberry-pi-3-model-a-plus/)**, **[Pi Zero 2 W](https://www.raspberrypi.com/products/raspberry-pi-zero-2-w/)**, **[CM3+](https://www.raspberrypi.com/products/compute-module-3-plus/)**, **[CM3](https://www.raspberrypi.com/products/compute-module-3/)**, **[Pi 2B v1.2](https://www.raspberrypi.com/products/raspberry-pi-2-model-b/)** | [BCM2837](https://www.raspberrypi.com/documentation/computers/processors.html#bcm2837) / [RP3A0](https://www.raspberrypi.com/documentation/computers/processors.html#rp3a0) | `rpi-v8` 4K | `armstub8-2837-ftpm.bin` |

## Security Comparison: Real Hardware TPM vs. `piTPM` vs. Keys on Disk

While `piTPM` cannot provide hardware-grade tamper or theft resistance, it provides meaningful operational and process-isolation benefits over leaving raw `.pem` or `.key` files on the Linux filesystem, and unlocks standard TPM 2.0 software workflows without add-on HATs.

| Capability / Threat Scenario | Discrete Hardware TPM 2.0 — [OPTIGA SLB 9670/9672](https://www.infineon.com/cms/en/product/security-smart-card-solutions/optiga-embedded-security-solutions/optiga-tpm/) | `piTPM` — ARM TrustZone `EL3` + Storage NV | Plaintext Private Keys on Disk — `/etc/ssl/*.key` |
| :--- | :--- | :--- | :--- |
| **Hardware Cost & GPIO Usage** | $\textcolor{orange}{\textsf{\textbf{Extra Hardware}}}$ — ~15–40 USD add-on HAT; occupies SPI and GPIO pins | $\textcolor{green}{\textsf{\textbf{Zero Cost}}}$ — Uses onboard SoC hardware and zero GPIO pins | $\textcolor{green}{\textsf{\textbf{Zero Cost}}}$ — Uses standard filesystem storage and zero GPIO pins |
| **TPM 2.0 Software Compatibility:** [`tpm2-tools`](https://github.com/tpm2-software/tpm2-tools), [`tpm2-tss`](https://github.com/tpm2-software/tpm2-tss), [`tpm2-openssl`](https://github.com/tpm2-software/tpm2-openssl), [`tpm2-pkcs11`](https://github.com/tpm2-software/tpm2-pkcs11), [`clevis`](https://github.com/latchset/clevis), [`systemd-cryptenroll`](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html), Measured Boot PCRs | $\textcolor{green}{\textsf{\textbf{Full Support}}}$ — Standard hardware `/dev/tpm0` and `/dev/tpmrm0` | $\textcolor{green}{\textsf{\textbf{Full Support}}}$ — Standard `EL3`-backed `/dev/tpm0` and `/dev/tpmrm0` | $\textcolor{red}{\textsf{\textbf{Unsupported}}}$ — Cannot run TPM 2.0 policies, PCR sealing, or attestation |
| **Where Private Keys Exist at Runtime** | $\textcolor{green}{\textsf{\textbf{Isolated Silicon}}}$ — Keys stay inside a dedicated tamper-resistant security chip | $\textcolor{orange}{\textsf{\textbf{TrustZone EL3 RAM}}}$ — Unmapped from Linux `EL1`/`EL0` via `MT_SECURE`, but resides in off-chip LPDDR SDRAM | $\textcolor{red}{\textsf{\textbf{Exposed in Process RAM}}}$ — Loaded directly into userspace memory inside `nginx`, `openssl`, Python, etc. |
| **Compromised App or Memory Disclosure Bug:** heap leak, core dump, `/proc/<pid>/mem`, or non-root container escape | $\textcolor{green}{\textsf{\textbf{Protected}}}$ — App requests signatures via `/dev/tpmrm0` and never holds key bytes | $\textcolor{green}{\textsf{\textbf{Protected}}}$ — App holds only an encrypted TSS2 key handle; raw private scalars never enter `EL0` or `EL1` RAM | $\textcolor{red}{\textsf{\textbf{Compromised}}}$ — Raw private key is directly readable in process memory and key files |
| **Accidental Exfiltration via Backups, `scp`, Logs, or Git** | $\textcolor{green}{\textsf{\textbf{Protected}}}$ — Keys are hardware-bound and non-exportable | $\textcolor{green}{\textsf{\textbf{Protected}}}$ — TSS2 key files are encrypted under the `EL3` Storage Hierarchy; copying `/etc/ssl/*.key` yields nothing usable | $\textcolor{red}{\textsf{\textbf{Compromised}}}$ — Copying `.key` or `.pem` files immediately clones the private key |
| **Compromised `root` User on the Running Pi** | $\textcolor{green}{\textsf{\textbf{Protected Against Export}}}$ — `root` can ask the TPM to sign on-device, but cannot extract the private key for external use | $\textcolor{red}{\textsf{\textbf{Not Protected}}}$ — `/dev/mem` cannot read live `EL3` RAM, yet `root` can read `/var/lib/rpi-ftpm/install.seed`, board serial, and NV files to decrypt NV state offline or replace `/boot/firmware/armstub8-*-ftpm.bin` | $\textcolor{red}{\textsf{\textbf{Not Protected}}}$ — `root` reads `/path/to/private.key` and immediately steals the key |
| **Physical Theft of SD, USB, or NVMe Drive Only** while the Pi board stays behind | $\textcolor{green}{\textsf{\textbf{Protected}}}$ — Keys remain inside the physical TPM chip soldered to the HAT | $\textcolor{orange}{\textsf{\textbf{Partial Protection}}}$ — NV files are encrypted under the board's OTP Serial and Revision plus an optional Pi 5 OTP key, unless the attacker already recorded the 32-bit serial | $\textcolor{red}{\textsf{\textbf{Compromised}}}$ — Mounting the drive on any computer exposes all plaintext `.key` files |
| **Physical Theft of the Entire Raspberry Pi** with board and storage together | $\textcolor{green}{\textsf{\textbf{Protected}}}$ — Safe when paired with PIN or PCR policies and encrypted root; hardened against chip decapping | $\textcolor{red}{\textsf{\textbf{Not Protected}}}$ — Attacker controls both board and unencrypted `/boot/firmware`, and can swap `armstub8-*-ftpm.bin` with a custom `EL3` key-dumper on next boot unless [OTP Signed Boot](https://github.com/raspberrypi/usbboot/tree/master/secure-boot-recovery5) is permanently fused | $\textcolor{red}{\textsf{\textbf{Compromised}}}$ — Attacker reads the unencrypted filesystem directly |
| **Hardware Tamper & Side-Channel Resistance** | $\textcolor{green}{\textsf{\textbf{Certified Silicon}}}$ — Common Criteria and FIPS certified anti-tamper protections | $\textcolor{red}{\textsf{\textbf{None}}}$ — Consumer SoC and unencrypted external LPDDR bus | $\textcolor{red}{\textsf{\textbf{None}}}$ — No hardware isolation or tamper resistance |

### When Should You Use `piTPM`?
- **Good Fit:** Developing, CI-testing, and prototyping TPM 2.0, Measured Boot, Attestation, [OpenSSL 3 `tpm2` provider](https://github.com/tpm2-software/tpm2-openssl), [PKCS#11](https://github.com/tpm2-software/tpm2-pkcs11), [`clevis`](https://github.com/latchset/clevis), and [`systemd-cryptenroll`](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html) workflows on stock Raspberry Pis; homelabs where physical access is trusted; keeping TLS, SSH, and VPN private keys out of application process memory and backups.
- **Wrong Fit — Buy a Hardware TPM Instead:** Unattended edge deployments exposed to physical tampering or theft; compliance regimes requiring a FIPS 140-2/3 or TCG-certified hardware Root of Trust; defending persistent secrets against a malicious local `root` attacker.

## Install via APT Repository

Pre-compiled packages build automatically every 6 hours against the latest **[Raspberry Pi OS](https://www.raspberrypi.com/software/)** kernels for **[Debian 13 Trixie](https://www.debian.org/releases/trixie/)** and **[Debian 12 Bookworm](https://www.debian.org/releases/bookworm/)** across both `rpi-v8` and `rpi-2712` flavours from [`archive.raspberrypi.com`](http://archive.raspberrypi.com/debian/), so `sudo apt upgrade` keeps your kernel module in sync with Raspberry Pi OS kernel updates without compiling on-device.

Add the repository signing key, configure the DEB822 APT source, and install `pitpm`:

```bash
sudo install -d -m 0755 /usr/share/keyrings /etc/apt/sources.list.d
curl -fsSL https://jay0lee.github.io/piTPM/pitpm-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/pitpm-archive-keyring.gpg >/dev/null
sudo chmod 0644 /usr/share/keyrings/pitpm-archive-keyring.gpg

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

> **Custom Kernels:** If you run a self-compiled [Raspberry Pi Linux kernel](https://github.com/raspberrypi/linux) rather than stock `linux-image-rpi-v8` or `linux-image-rpi-2712`, install the [DKMS](https://github.com/dell/dkms) source package instead:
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

### Headless Fail-Safe `tryboot` Mode

When installing over SSH on a remote Pi, you can test-boot via Raspberry Pi's one-shot [`tryboot`](https://www.raspberrypi.com/documentation/computers/config_txt.html#tryboot) mechanism with a 16-second `EL3` hardware watchdog before modifying `/boot/firmware/config.txt`:

```bash
sudo env RPI_FTPM_NO_AUTO_COMMIT=1 apt install -y pitpm
sudo rpi-ftpm-ctl stage-tryboot
sudo reboot '0 tryboot'

# Once reconnected and verified:
sudo rpi-ftpm-ctl status
sudo rpi-ftpm-ctl commit-boot
```

## Technical Architecture

- **[Microsoft `ms-tpm-20-ref`](https://github.com/microsoft/ms-tpm-20-ref) + [wolfCrypt](https://www.wolfssl.com/products/wolfcrypt-2/):** Executes inside [ARM Trusted Firmware-A](https://www.trustedfirmware.org/projects/tf-a/) `BL31` `EL3` Secure RAM at `0x00000000–0x000CEFFF`, mapped `MT_SECURE` in `EL3` and marked `no-map` plus `iomem_resource`-reserved in Linux.
- **Hardware TRNG + Forward-Secret `EL3` DRBG:** Harvests 4,096 bits at cold boot from Broadcom hardware TRNG — `iproc-rng200` on Pi 4/5 and `bcm2835-rng` on Pi 3/Zero 2 W — into a Fast-Key-Erasure AES-256-CTR + HMAC-SHA256 DRBG with continuous non-secure entropy mixing.
- **Crash-Safe A/B Encrypted NV Persistence:** Monotonic-generation dual-slot AES-256-CTR + HMAC-SHA256 storage in `/boot/firmware/rpi-ftpm.nv.{a,b}` and `/var/lib/rpi-ftpm/nv.slot.{a,b}`, sealed via HKDF-SHA256 over Board Serial, OTP Revision, a `0600` Installation Secret, and an optional Pi 5 [`rpifwcrypto`](https://github.com/raspberrypi/rpi-eeprom) OTP key.
- **Pre-OS Deterministic Measured Boot & TCG2 Event Log:** Measures `BL31` into `PCR 0`, canonicalized FDT into `PCR 1`, PE/COFF Linux `Image` into `PCR 4`, `cmdline.txt` into `PCR 8`, and `initramfs` into `PCR 9` prior to kernel entry, exposing `/sys/kernel/security/tpm0/binary_bios_measurements` to Linux.
- **Early `initramfs` Readiness:** Preloads NV slots inside `armstub` before Linux starts and loads `rpi_ftpm.ko` during `initramfs` `init-top`.

## Building From Source Natively on ARM64

```bash
./scripts/build-pi.sh
```

Produces universal packages in `dist/`:
- `pitpm_<ver>_all.deb`
- `rpi-ftpm_<ver>_arm64.deb`
- `rpi-ftpm-dkms_<ver>_all.deb`

To run the 9-suite conformance, ecosystem, SMP stress, and userspace key-isolation validation suite on a booted Raspberry Pi:

```bash
sudo ./tests/run_rigorous_validation.sh
```

## Why Are TPMs Awesome?

TPMs earned an understandably rough reputation among PC enthusiasts. Between [Windows 11's hardware upgrade mandate](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-recommendations), early industry proposals around media DRM, and fears that vendors might use remote attestation to lock owners out of their own computers, many hobbyists came to view a TPM as a tool that works *against* the device owner rather than *for* them.

On Linux, that dynamic flips completely: **you** own the TPM hierarchies, **you** write the policies, nothing phones home, and nothing restricts what kernel or operating system you boot. Treated as an open cryptographic building block under your own control, a TPM 2.0 device solves real security problems that plain software keys on a filesystem simply cannot:

- **Use Private Keys Without Ever Holding Them:** A web server using the [OpenSSL 3 `tpm2` provider](https://github.com/tpm2-software/tpm2-openssl), an [OpenSSH client](https://www.openssh.com/) using [`tpm2-pkcs11`](https://github.com/tpm2-software/tpm2-pkcs11), an [mTLS workload](https://smallstep.com/docs/step-ca/), or an IPsec VPN via [strongSwan](https://www.strongswan.org/) can authenticate by asking `/dev/tpmrm0` to sign a challenge without ever loading raw key bytes into process RAM. If an application vulnerability leaks heap memory or an attacker steals a full filesystem backup, your device identity cannot be cloned onto another machine.
- **Unattended Yet Tamper-Aware Disk Unlocking:** Tools like [`systemd-cryptenroll`](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html) and [`clevis`](https://github.com/latchset/clevis) let a headless server unlock its [LUKS2](https://gitlab.com/cryptsetup/cryptsetup) root filesystem automatically at boot *only* when the Platform Configuration Registers prove the expected firmware, kernel, command line, and `initramfs` have not been altered.
- **Short Human PINs That Resist Offline Brute Force:** A 6-digit passphrase protecting a raw disk key file can be cracked in milliseconds on a modern GPU. Inside a hardware TPM, the Dictionary Attack lockout counter halts further attempts after a handful of wrong guesses, making a short, memorable boot or key PIN genuinely resilient.
- **Cryptographic Proof of What Actually Booted:** Measured Boot records a SHA-256 chain of every boot component into hardware PCRs before handing control to the next stage. Using `TPM2_Quote`, a remote node on your network or [Tailscale](https://tailscale.com/) tailnet can cryptographically prove it booted a clean kernel and `initramfs` before receiving production secrets.
- **Second Independent Entropy Source:** While Raspberry Pi OS already includes a built-in Broadcom SoC hardware RNG, a discrete TPM 2.0 chip adds a second, physically independent silicon TRNG via `TPM2_GetRandom` and `/dev/hwrng` to hedge against single-vendor RNG flaws.

## What Raspberry Pi Needs for True Secure Built-In TPM

Because [Raspberry Pi](https://www.raspberrypi.com/) designs its own boot firmware and co-designs silicon like RP1 alongside Broadcom SoCs, closing the security gaps documented above is achievable — partially in firmware on existing [Raspberry Pi 5](https://www.raspberrypi.com/products/raspberry-pi-5/) hardware, and fully in silicon on a future Raspberry Pi SoC.

### 1. Firmware Additions Possible Today on Raspberry Pi 5

- **Boot-Latched or `EL3`-Exclusive `rpifwcrypto` Key Derivation in VideoCore VII:** Raspberry Pi 5 already includes per-device OTP key slots and the [`rpifwcrypto`](https://github.com/raspberrypi/rpi-eeprom) mailbox service in SPI EEPROM firmware. However, Non-Secure Linux `EL1` `root` can currently invoke the exact same VideoCore mailbox channel as Secure World `EL3`, allowing a compromised `root` user to re-derive any mailbox-based storage key. Adding a dedicated fTPM key-derivation mailbox call that either checks Secure AXI bus attributes — `AxPROT[1] == 0` — or permanently latches shut until hardware reset once `armstub` calls `LOCK_FTPM_SEED` before dropping to `EL2` would prevent Linux `root` from extracting the TPM storage root key.
- **First-Class Signed `armstub` Enforcement Paired with Measured Boot:** Provisioning [Raspberry Pi OTP Signed Boot](https://github.com/raspberrypi/usbboot/tree/master/secure-boot-recovery5) currently requires signing an entire custom `boot.img` ramdisk workflow. Supporting standalone ROM/EEPROM signature verification of `armstub8-2712.bin` with an owner-enrolled key — while letting `armstub` measure the standard Raspberry Pi OS kernel and `initramfs` into TPM PCRs — would stop offline SD-card attackers from swapping `armstub` with an `EL3` key-dumper without breaking normal `apt upgrade` kernel updates.

### 2. Silicon Additions Needed in a Future Raspberry Pi SoC

- **Dedicated On-Die Secure SRAM for `EL3` / `S-EL1`:** Carving out 128–256 KB of on-die SRAM gated by an [Arm TrustZone Address Space Controller](https://developer.arm.com/documentation/ddi0504/latest/) allows the TPM engine, expanded key schedules, and active object slots to live entirely inside the SoC package, eliminating unencrypted off-chip LPDDR SDRAM exposure against physical bus interposers and cold-boot attacks.
- **[TCG DICE](https://trustedcomputinggroup.org/work-groups/dice-architectures/) Hardware Unique Key Ladder:** A factory-fused, CPU-unreadable 256-bit Hardware Unique Key wired directly into an on-die cryptographic KDF that mixes the SHA-256 hash of `BL31` before deriving the fTPM seed — and hardware-locks the parent secret prior to executing `BL31` — guarantees that modifying even a single bit of firmware produces a completely different key, rendering sealed TPM blobs undecryptable to tampered firmware.
- **Hardware Anti-Rollback Non-Volatile Storage:** Storing encrypted TPM state solely on a user-writable SD or NVMe partition allows a physical attacker to snapshot the drive, guess a PIN until Dictionary Attack lockout triggers, restore the snapshot, and repeat indefinitely. Eliminating state-rollback attacks requires either dedicated Secure-only monotonic counters in onboard QSPI flash, eMMC Replay Protected Memory Block integration via [OP-TEE](https://www.op-tee.org/), or a small integrated security core modeled after [OpenTitan](https://opentitan.org/).
- **Inline DRAM Memory Encryption:** Adding an ephemeral per-boot AES-XTS inline memory encryption engine on the LPDDR controller — comparable to [AMD SME](https://www.amd.com/en/developer/sev.html) or [Intel TME](https://www.intel.com/content/www/us/en/Secure/total-memory-encryption.html) — would protect larger Secure World workloads against physical PCB probing without constraining everything to small on-die SRAM.

## Upstream Projects & Credits

`piTPM` builds on these open-source projects:

- **[Microsoft `ms-tpm-20-ref`](https://github.com/microsoft/ms-tpm-20-ref)** — Official reference implementation of the [Trusted Computing Group TPM 2.0 Library Specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/).
- **[wolfCrypt](https://www.wolfssl.com/products/wolfcrypt-2/) by [wolfSSL](https://github.com/wolfSSL/wolfssl)** — Freestanding `EL3`-safe cryptographic library powering symmetric, hash, RSA, and ECC operations inside `ms-tpm-20-ref`.
- **[ARM Trusted Firmware-A](https://www.trustedfirmware.org/projects/tf-a/)** — Secure World `EL3` monitor and SMC dispatcher, using [upstream TF-A](https://github.com/ARM-software/arm-trusted-firmware) for `BCM2711`/`BCM2837` and [Raspberry Pi's TF-A fork](https://github.com/raspberrypi/arm-trusted-firmware) for `BCM2712`.
- **[RasPutWin](https://github.com/jay0lee/rasputwin)** — Sister project bringing retail Windows 11 ARM64 and UEFI `EL3` fTPM 2.0 to Raspberry Pi 5.
- **[tpm2-software](https://tpm2-software.github.io/)** — Linux userspace TPM 2.0 stack including [`tpm2-tss`](https://github.com/tpm2-software/tpm2-tss), [`tpm2-tools`](https://github.com/tpm2-software/tpm2-tools), [`tpm2-openssl`](https://github.com/tpm2-software/tpm2-openssl), and [`tpm2-pkcs11`](https://github.com/tpm2-software/tpm2-pkcs11).

## License

- Repository license: **[Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0)** in `LICENSE`, with the Linux kernel module under `kernel/rpi-ftpm-dkms/` licensed as **[GPL-2.0-only](https://spdx.org/licenses/GPL-2.0-only.html)** for Linux kernel `MODULE_LICENSE` compatibility, and bare-metal TF-A / TPM platform glue under **[BSD-3-Clause](https://spdx.org/licenses/BSD-3-Clause.html)** and **Apache-2.0** headers.
- Upstream [ARM Trusted Firmware-A](https://github.com/ARM-software/arm-trusted-firmware/blob/master/docs/license.rst), [Microsoft `ms-tpm-20-ref`](https://github.com/microsoft/ms-tpm-20-ref/blob/main/LICENSE), and [wolfSSL](https://github.com/wolfSSL/wolfssl/blob/master/LICENSING) are fetched at build time under their respective upstream licenses.
