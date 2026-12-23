#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Assemble, prune, index, and GPG-sign the multi-suite piTPM APT repository
# (Suites: trixie, bookworm | Component: main | Architectures: arm64, all).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

MANIFEST="${1:?Usage: build_apt_repo.sh <kernel-manifest.json> <common-debs-dir> <suites-debs-dir> <out-repo-dir> [prev-repo-dir]}"
COMMON_DEBS_DIR="${2:?}"
SUITES_DEBS_DIR="${3:?}"
OUT_REPO="${4:?}"
PREV_REPO="${5:-}"

mkdir -p "${OUT_REPO}/pool/common" "${OUT_REPO}/pool/trixie" "${OUT_REPO}/pool/bookworm"

# 1. Carry forward recent module packages from previous gh-pages repo (keep last 3 kernel versions per flavour)
if [ -n "${PREV_REPO}" ] && [ -d "${PREV_REPO}/pool" ]; then
    for suite in trixie bookworm; do
        if [ -d "${PREV_REPO}/pool/${suite}" ]; then
            cp -n "${PREV_REPO}/pool/${suite}/"*.deb "${OUT_REPO}/pool/${suite}/" 2>/dev/null || true
        fi
    done
fi

# 2. Copy fresh common packages (replace older versions of pitpm / rpi-ftpm / rpi-ftpm-dkms)
for deb in "${COMMON_DEBS_DIR}"/*.deb; do
    [ -f "${deb}" ] || continue
    case "${deb}" in
        *dbgsym*) continue ;;
    esac
    # Sanitize '+' or '~' in filename for CDN/GitHub Pages safety
    base="$(basename "${deb}" | tr '+~' '--')"
    cp -f "${deb}" "${OUT_REPO}/pool/common/${base}"
done

# 3. Copy fresh suite module packages & prune older >3 historical kernel module versions
for suite in trixie bookworm; do
    if [ -d "${SUITES_DEBS_DIR}/${suite}" ]; then
        # Only keep the latest rolling rpi-ftpm-modules-rpi metapackage per suite
        rm -f "${OUT_REPO}/pool/${suite}/rpi-ftpm-modules-rpi_"*.deb
        cp -f "${SUITES_DEBS_DIR}/${suite}/"*.deb "${OUT_REPO}/pool/${suite}/"
    fi

    python3 - "${OUT_REPO}/pool/${suite}" <<'PY'
import glob, os, subprocess, sys

pool_dir = sys.argv[1]
by_flavour = {"v8": [], "2712": []}
for p in glob.glob(os.path.join(pool_dir, "rpi-ftpm-modules-*.deb")):
    bn = os.path.basename(p)
    if bn.startswith("rpi-ftpm-modules-rpi_"):
        continue
    ver = subprocess.check_output(["dpkg-deb", "-f", p, "Version"], text=True).strip()
    pkg = subprocess.check_output(["dpkg-deb", "-f", p, "Package"], text=True).strip()
    if pkg.endswith("-rpi-v8"):
        by_flavour["v8"].append((ver, p))
    elif pkg.endswith("-rpi-2712"):
        by_flavour["2712"].append((ver, p))

from functools import cmp_to_key
def cmp_ver(a, b):
    if a[0] == b[0]:
        return 0
    rc = subprocess.run(["dpkg", "--compare-versions", a[0], "gt", b[0]]).returncode
    return -1 if rc == 0 else 1  # newest first

for flav, items in by_flavour.items():
    items.sort(key=cmp_to_key(cmp_ver))
    # Keep up to 3 most recent kernel releases per flavour for safe rollback
    for _, stale_path in items[3:]:
        print(f"  [prune] Removing old module package: {os.path.basename(stale_path)}")
        os.unlink(stale_path)
PY
done

# 4. Generate Packages, Packages.gz, Release, InRelease & Release.gpg per suite
if [ -n "${APT_GPG_PRIVATE_KEY:-}" ]; then
    GPG_HOME="$(mktemp -d)"
    chmod 0700 "${GPG_HOME}"
    trap 'rm -rf "${GPG_HOME}"' EXIT
    printf "%s\n" "${APT_GPG_PRIVATE_KEY}" | gpg --homedir "${GPG_HOME}" --batch --import
fi

pushd "${OUT_REPO}" >/dev/null
for suite in trixie bookworm; do
    mkdir -p "dists/${suite}/main/binary-arm64" "dists/${suite}/main/binary-all"

    {
        dpkg-scanpackages --multiversion pool/common /dev/null 2>/dev/null
        dpkg-scanpackages --multiversion "pool/${suite}" /dev/null 2>/dev/null
    } > "dists/${suite}/main/binary-arm64/Packages"
    gzip -9nc "dists/${suite}/main/binary-arm64/Packages" > "dists/${suite}/main/binary-arm64/Packages.gz"

    dpkg-scanpackages --arch all --multiversion pool/common /dev/null 2>/dev/null \
        > "dists/${suite}/main/binary-all/Packages"
    gzip -9nc "dists/${suite}/main/binary-all/Packages" > "dists/${suite}/main/binary-all/Packages.gz"

    apt-ftparchive \
        -o "APT::FTPArchive::Release::Origin=piTPM" \
        -o "APT::FTPArchive::Release::Label=piTPM" \
        -o "APT::FTPArchive::Release::Suite=${suite}" \
        -o "APT::FTPArchive::Release::Codename=${suite}" \
        -o "APT::FTPArchive::Release::Architectures=arm64 all" \
        -o "APT::FTPArchive::Release::Components=main" \
        -o "APT::FTPArchive::Release::Description=piTPM ARM TrustZone Firmware TPM 2.0 Repository for 64-bit Raspberry Pi OS (${suite})" \
        release "dists/${suite}" > "dists/${suite}/Release"

    if [ -n "${APT_GPG_PRIVATE_KEY:-}" ]; then
        gpg --homedir "${GPG_HOME}" --batch --yes --digest-algo SHA256 \
            --clearsign -o "dists/${suite}/InRelease" "dists/${suite}/Release"
        gpg --homedir "${GPG_HOME}" --batch --yes --digest-algo SHA256 \
            -abs -o "dists/${suite}/Release.gpg" "dists/${suite}/Release"
    fi
done
popd >/dev/null

# 5. Copy public keyring, build-state.json, one-line installer, .nojekyll, and index.html
cp -f "${MANIFEST}" "${OUT_REPO}/build-state.json"
touch "${OUT_REPO}/.nojekyll"

if [ -f "${REPO_ROOT}/keyring/pitpm-archive-keyring.gpg" ]; then
    cp -f "${REPO_ROOT}/keyring/pitpm-archive-keyring.gpg" "${OUT_REPO}/pitpm-archive-keyring.gpg"
fi
if [ -f "${REPO_ROOT}/keyring/pitpm.gpg.asc" ]; then
    cp -f "${REPO_ROOT}/keyring/pitpm.gpg.asc" "${OUT_REPO}/pitpm.gpg.asc"
fi

cat > "${OUT_REPO}/install.sh" <<'SH'
#!/bin/sh
# One-step APT repository setup & installation script for piTPM (64-bit Raspberry Pi OS)
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root: curl -fsSL https://jay0lee.github.io/piTPM/install.sh | sudo sh" >&2
    exit 1
fi

ARCH="$(dpkg --print-architecture)"
if [ "${ARCH}" != "arm64" ]; then
    echo "Error: piTPM requires 64-bit (arm64) Raspberry Pi OS (detected: ${ARCH})." >&2
    exit 1
fi

SUITE="trixie"
if [ -f /etc/os-release ]; then
    . /etc/os-release
    case "${VERSION_CODENAME:-}" in
        bookworm|trixie) SUITE="${VERSION_CODENAME}" ;;
    esac
fi

install -d -m 0755 /usr/share/keyrings /etc/apt/sources.list.d
curl -fsSL https://jay0lee.github.io/piTPM/pitpm-archive-keyring.gpg \
    -o /usr/share/keyrings/pitpm-archive-keyring.gpg
chmod 0644 /usr/share/keyrings/pitpm-archive-keyring.gpg

cat > /etc/apt/sources.list.d/pitpm.sources <<EOF
Types: deb
URIs: https://jay0lee.github.io/piTPM/
Suites: ${SUITE}
Components: main
Architectures: arm64
Signed-By: /usr/share/keyrings/pitpm-archive-keyring.gpg
EOF

apt-get update
apt-get install -y pitpm
echo ""
echo "[piTPM] Installed! Reboot your Raspberry Pi to activate /dev/tpm0 and /dev/tpmrm0."
SH
chmod 0755 "${OUT_REPO}/install.sh"

python3 - "${MANIFEST}" "${OUT_REPO}/index.html" <<'PY'
import datetime, html, json, sys

m = json.loads(open(sys.argv[1]).read())
ver = html.escape(m["pitpm_version"])
trixie_v8 = html.escape(m["suites"]["trixie"]["flavours"]["v8"]["kver"])
trixie_p5 = html.escape(m["suites"]["trixie"]["flavours"]["2712"]["kver"])
bw_v8 = html.escape(m["suites"]["bookworm"]["flavours"]["v8"]["kver"])
bw_p5 = html.escape(m["suites"]["bookworm"]["flavours"]["2712"]["kver"])
now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>piTPM APT Repository — ARM TrustZone TPM 2.0 for Raspberry Pi</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 820px; margin: 2.5rem auto; padding: 0 1.25rem; line-height: 1.6; color: #1f2328; }}
    pre {{ background: #f6f8fa; padding: 1rem; border-radius: 6px; overflow-x: auto; border: 1px solid #d0d7de; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.92em; }}
    table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
    th, td {{ border: 1px solid #d0d7de; padding: 0.55rem 0.75rem; text-align: left; }}
    th {{ background: #f6f8fa; }}
    .caution {{ background: #ffebe9; border-left: 5px solid #cf222e; padding: 0.9rem 1.1rem; border-radius: 6px; margin: 1.25rem 0; }}
    .caution strong {{ color: #a40e26; }}
  </style>
</head>
<body>
  <h1>piTPM Debian / Raspberry Pi OS APT Repository</h1>
  <p>Official GPG-signed APT repository for <a href="https://github.com/jay0lee/piTPM"><strong>piTPM</strong></a> — unified 64-bit <a href="https://www.trustedfirmware.org/projects/tf-a/">ARM Trusted Firmware-A</a> <code>EL3</code> Firmware TPM 2.0 interface powered by <a href="https://github.com/microsoft/ms-tpm-20-ref">Microsoft <code>ms-tpm-20-ref</code></a> and <a href="https://github.com/wolfSSL/wolfssl">wolfSSL <code>wolfCrypt</code></a>, adapted from <a href="https://github.com/jay0lee/rasputwin">RasPutWin</a> for <a href="https://www.raspberrypi.com/software/">Raspberry Pi OS</a> on <a href="https://www.raspberrypi.com/products/raspberry-pi-5/">Raspberry Pi 5</a> / <a href="https://www.raspberrypi.com/products/raspberry-pi-500/">500</a> / <a href="https://www.raspberrypi.com/products/raspberry-pi-500-plus/">500+</a> / <a href="https://www.raspberrypi.com/products/compute-module-5/">CM5</a>, <a href="https://www.raspberrypi.com/products/raspberry-pi-4-model-b/">Pi 4</a> / <a href="https://www.raspberrypi.com/products/raspberry-pi-400-unit/">400</a> / <a href="https://www.raspberrypi.com/products/compute-module-4/">CM4</a>, and <a href="https://www.raspberrypi.com/products/raspberry-pi-3-model-b-plus/">Pi 3</a> / <a href="https://www.raspberrypi.com/products/raspberry-pi-zero-2-w/">Zero 2 W</a> / <a href="https://www.raspberrypi.com/products/compute-module-3-plus/">CM3+</a>.</p>

  <div class="caution">
    <strong>Security Warning — Not a Real Hardware TPM:</strong> <code>piTPM</code> is <strong>NOT</strong> a discrete hardware TPM and is <strong>NOT considered cryptographically secure</strong> against physical access, SD/NVMe tampering, or local <code>root</code> attackers because Raspberry Pi SoCs lack a hardware Secure Enclave and boot <code>EL3</code> firmware from unencrypted storage by default. If you need real hardware tamper or theft protection, attach a discrete SPI or I2C TPM 2.0 HAT such as <a href="https://www.infineon.com/cms/en/product/security-smart-card-solutions/optiga-embedded-security-solutions/optiga-tpm/">Infineon OPTIGA SLB 9670/9672</a> or <a href="https://letstrust.de/">LetsTrust TPM</a>. See the <a href="https://github.com/jay0lee/piTPM#security-comparison-real-hardware-tpm-vs-pitpm-vs-keys-on-disk">full comparison of Real TPM vs. piTPM vs. Keys on Disk</a>.
  </div>

  <h2>Quick Install</h2>
  <pre><code>curl -fsSL https://jay0lee.github.io/piTPM/install.sh | sudo sh</code></pre>

  <h2>Manual APT Setup (DEB822)</h2>
  <pre><code>curl -fsSL https://jay0lee.github.io/piTPM/pitpm-archive-keyring.gpg \\
  | sudo tee /usr/share/keyrings/pitpm-archive-keyring.gpg &gt;/dev/null

SUITE="$(. /etc/os-release &amp;&amp; echo "${{VERSION_CODENAME:-trixie}}")"
cat &lt;&lt;EOF | sudo tee /etc/apt/sources.list.d/pitpm.sources &gt;/dev/null
Types: deb
URIs: https://jay0lee.github.io/piTPM/
Suites: ${{SUITE}}
Components: main
Architectures: arm64
Signed-By: /usr/share/keyrings/pitpm-archive-keyring.gpg
EOF

sudo apt update &amp;&amp; sudo apt install -y pitpm</code></pre>

  <h2>Current Pre-Compiled Kernel Coverage (piTPM <code>{ver}</code>)</h2>
  <table>
    <thead><tr><th>Suite</th><th>4K Kernel (<code>rpi-v8</code>: Pi 3 / Zero 2 W / Pi 4 / 400)</th><th>16K Kernel (<code>rpi-2712</code>: Pi 5 / 500 / CM5)</th></tr></thead>
    <tbody>
      <tr><td><strong>trixie</strong> (Debian 13)</td><td><code>{trixie_v8}</code></td><td><code>{trixie_p5}</code></td></tr>
      <tr><td><strong>bookworm</strong> (Debian 12)</td><td><code>{bw_v8}</code></td><td><code>{bw_p5}</code></td></tr>
    </tbody>
  </table>
  <p><small>Last updated automatically by GitHub Actions: {now_utc}</small></p>
</body>
</html>
"""
open(sys.argv[2], "w", encoding="utf-8").write(page)
PY

echo "=== [ok] APT repository generated at ${OUT_REPO} ==="
