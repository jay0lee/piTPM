# piTPM Developer & Testing Guide

This document covers native ARM64 builds, headless firmware bring-up with `tryboot`, `EL3` memory layout and crash telemetry, and the automated conformance and key-isolation test suites.

## 1. Building From Source Natively on ARM64

Run on any 64-bit Debian / Ubuntu / Raspberry Pi OS ARM64 host:

```bash
./scripts/build-pi.sh
```

`build-pi.sh` fetches pinned upstream sources (`tfa-rpi5`, `tfa-upstream`, `ms-tpm-20-ref`, `wolfssl`), applies `scripts/patch-ms-tpm.py`, compiles `libftpm_el3_{a76,a72,a53}.a` with `-mgeneral-regs-only -mstrict-align` (auditing every object file for zero FP/SIMD instructions), links all three `BL31` stubs, runs the userspace unit test suite under `-fsanitize=alignment`, and builds `.deb` packages into `dist/`:

- `pitpm_<ver>_all.deb`
- `rpi-ftpm_<ver>_arm64.deb`
- `rpi-ftpm-dkms_<ver>_all.deb`

To build pre-compiled per-kernel binary module packages (`rpi-ftpm-modules-<kver>_arm64.deb`) against `archive.raspberrypi.com`:

```bash
python3 scripts/ci/resolve_rpi_kernels.py --out build/kernel-manifest.json
python3 scripts/ci/build_prebuilt_kmods.py --manifest build/kernel-manifest.json --repo-root . --out-dir dist/suites
```

## 2. Headless Fail-Safe `tryboot` Mode

When developing or testing custom `BL31` / `armstub` changes over SSH on a remote Raspberry Pi without serial/HDMI access, install in uncommitted mode and stage a one-shot [`tryboot`](https://www.raspberrypi.com/documentation/computers/config_txt.html#tryboot) with the 16-second `EL3` `PM_WDOG` hardware watchdog armed (`/boot/firmware/config.txt` remains untouched so a bad build automatically resets back to stock on power-cycle/watchdog expiry):

```bash
sudo env RPI_FTPM_NO_AUTO_COMMIT=1 apt install -y ./dist/*.deb
sudo rpi-ftpm-ctl stage-tryboot
sudo reboot '0 tryboot'

# Once reconnected and verified:
sudo rpi-ftpm-ctl status
sudo rpi-ftpm-ctl commit-boot
```

If repacking `/usr/share/rpi-ftpm/bl31-<soc>.bin` manually during iterative `EL3` debugging, re-run `pack_armstub.py` to update `/boot/firmware/armstub8-<soc>-ftpm.bin` while preserving `install_seed` and A/B NV slots:

```bash
SEED_HEX="$(sudo tr -d ' \n\r' < /var/lib/rpi-ftpm/install_seed.hex)"
sudo python3 /usr/share/rpi-ftpm/pack_armstub.py \
  --bl31 /usr/share/rpi-ftpm/bl31-2712.bin \
  --out /boot/firmware/armstub8-2712-ftpm.bin \
  --preserve-from /boot/firmware/armstub8-2712-ftpm.bin \
  --seed-hex "${SEED_HEX}"
```

## 3. Physical Memory Map & `EL3` Panic Telemetry

| Physical Range | Size | Mapping & World | Purpose |
| :--- | :--- | :--- | :--- |
| `0x00000000–0x000CEFFF` | `828 KB` | `MT_SECURE` (`no-map` in Linux) | `BL31` code/rodata, `ms-tpm-20-ref` + `wolfCrypt` state, 4 × `52 KB` per-CPU `EL3` stacks |
| `0x0004FF00–0x0004FFFF` | `256 B` | Scrubbed at cold boot | Boot config & `install_seed` handoff (wiped to `0x00` before `EL2` entry) |
| `0x00050000–0x00059FFF` | `40 KB` | Scrubbed at cold boot | Preloaded A/B NV slots (unsealed & wiped to `0x00` before `EL2` entry) |
| `0x000D0000–0x000DFFFF` | `64 KB` | Non-Secure (`MEMREMAP_WC`) | TCG Command Response Buffer (`CRB`); payload scrubbed on idle/relinquish |
| `0x000E0000–0x000EFFFF` | `64 KB` | Non-Secure (`MEMREMAP_WC`) | A/B encrypted NV staging window (`0x000E0F00`: `plat_panic_handler` syndrome dump: magic `0xDEADCAFE52504654`, `ESR_EL3`, `ELR_EL3`, `FAR_EL3`, `SP`, `MPIDR_EL1` prior to 1.5s `PM_WDOG` reset) |
| `0x000F0000–0x000FFFFF` | `64 KB` | Non-Secure (`no-map`) | Pre-OS TCG2 Crypto Agile Event Log (`PCR 0, 1, 4, 8, 9`) |

## 4. Validation & Conformance Suites

1. **Userspace Core + UBSan Alignment Unit Tests (no TPM hardware required):**
   ```bash
   ./tests/run_unit_tests.sh
   ```
2. **End-to-End Persistence & `PolicyPCR` Smoke Test (across a reboot):**
   ```bash
   ./scripts/test-ssh-tryboot.sh
   sudo reboot
   ./scripts/test-ssh-tryboot.sh --verify-restored
   ```
3. **Full 9-Suite Rigorous Conformance, Ecosystem, SMP & Key-Isolation Audit:**
   Exercises Linux `kselftest/tpm2`, FIPS 140-2 `rngtest`, RSA/ECC/ECDH/OAEP, `TPM2_Import` / `Duplicate`, `EK`/`AK` `ActivateCredential` + `Quote`, `HMAC` / `PolicyPCR` / `PolicyOR` / DA lockout / NV counters, OpenSSL 3 `-provider tpm2` + LUKS2 `clevis-tpm2`, 80-flow SMP stress, and `tests/audit_key_isolation.py`:
   ```bash
   sudo ./tests/run_rigorous_validation.sh
   ```
