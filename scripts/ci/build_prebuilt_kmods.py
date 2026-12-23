#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
Download & SHA256-verify official Raspberry Pi OS kernel header/kbuild packages
for each target suite (trixie, bookworm), compile rpi_ftpm.ko natively on arm64
using the exact kernel-matched GCC version (gcc-14 on trixie, gcc-12 on bookworm),
verify vermagic, and package CDN-safe pre-built Debian module packages:
  - rpi-ftpm-modules-<kver>  (co-installable per-ABI binary module package)
  - rpi-ftpm-modules-rpi     (suite rolling metapackage pulling both -v8 & -2712)
"""

import argparse
import hashlib
import json
import lzma
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request


def safe_filename(name: str) -> str:
    """Sanitize '+' and '~' out of pool filenames so GitHub Pages/CDN URLs never need %2B."""
    return re.sub(r"[^A-Za-z0-9._-]", "-", name)


def download_verified(url: str, sha256_hex: str, cache_dir: str) -> str:
    os.makedirs(cache_dir, exist_ok=True)
    fname = os.path.basename(url)
    dst = os.path.join(cache_dir, fname)
    if os.path.isfile(dst):
        h = hashlib.sha256(open(dst, "rb").read()).hexdigest()
        if h == sha256_hex:
            return dst

    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "piTPM-CI/1.0"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
            h = hashlib.sha256(data).hexdigest()
            if h != sha256_hex:
                raise RuntimeError(f"SHA256 mismatch for {url}: got {h}, expected {sha256_hex}")
            with open(dst, "wb") as f:
                f.write(data)
            return dst
        except Exception:
            if attempt == 3:
                raise
            time.sleep(2 ** attempt)
    raise RuntimeError(f"Unreachable download failure: {url}")


def extract_deb_to_root(deb_path: str) -> None:
    """Extract .deb onto / while strictly preserving usrmerge directory symlinks (/lib -> usr/lib)."""
    p1 = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", deb_path], stdout=subprocess.PIPE)
    tar_cmd = ["tar", "-C", "/", "--keep-directory-symlink", "-xf", "-"]
    if os.geteuid() != 0:
        tar_cmd = ["sudo"] + tar_cmd
    rc = subprocess.call(tar_cmd, stdin=p1.stdout)
    if p1.stdout:
        p1.stdout.close()
    rc1 = p1.wait()
    if rc != 0 or rc1 != 0:
        raise RuntimeError(f"Failed to extract {deb_path} (dpkg-deb={rc1}, tar={rc})")


def xz_compress_crc32(raw_ko: bytes) -> bytes:
    """Linux kernel module loader requires CRC32 or NONE integrity check for .ko.xz."""
    return lzma.compress(raw_ko, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32, preset=6)


def build_kmod_deb(
    repo_root: str,
    suite: str,
    kver: str,
    mod_pkg_ver: str,
    out_dir: str,
) -> tuple[str, str]:
    kmod_src = os.path.join(repo_root, "kernel", "rpi-ftpm-dkms")
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("CC", "CXX", "CPP", "LD", "AR", "CFLAGS", "CPPFLAGS", "LDFLAGS")
    }
    subprocess.run(["make", "-C", kmod_src, f"KVER={kver}", "clean", "all"], env=clean_env, check=True)

    ko_path = os.path.join(kmod_src, "rpi_ftpm.ko")
    modinfo_bin = "/sbin/modinfo" if os.path.exists("/sbin/modinfo") else "/usr/sbin/modinfo"
    mi = subprocess.check_output([modinfo_bin, ko_path], text=True)
    m_vm = re.search(r"^vermagic:\s*(.+)$", mi, re.M)
    if not m_vm or not m_vm.group(1).startswith(kver + " "):
        raise RuntimeError(f"vermagic mismatch for {kver}: {m_vm.group(1) if m_vm else mi}")
    print(f"  [modinfo] {kver} -> vermagic='{m_vm.group(1).strip()}'")

    ko_xz = xz_compress_crc32(open(ko_path, "rb").read())
    subprocess.run(["make", "-C", kmod_src, f"KVER={kver}", "clean"], env=clean_env, check=True)

    pkg_name = f"rpi-ftpm-modules-{kver}"
    os.makedirs(out_dir, exist_ok=True)
    deb_fname = safe_filename(f"{pkg_name}_{mod_pkg_ver}_arm64.deb")
    deb_out = os.path.join(out_dir, deb_fname)

    with tempfile.TemporaryDirectory(prefix="pitpm-kmod-") as stage:
        if suite == "bookworm":
            mod_dst_dir = os.path.join(stage, "lib", "modules", kver, "updates")
        else:
            mod_dst_dir = os.path.join(stage, "usr", "lib", "modules", kver, "updates")
        os.makedirs(mod_dst_dir, mode=0o755, exist_ok=True)
        with open(os.path.join(mod_dst_dir, "rpi_ftpm.ko.xz"), "wb") as f:
            f.write(ko_xz)
        os.chmod(os.path.join(mod_dst_dir, "rpi_ftpm.ko.xz"), 0o644)

        doc_dir = os.path.join(stage, "usr", "share", "doc", pkg_name)
        os.makedirs(doc_dir, mode=0o755, exist_ok=True)
        with open(os.path.join(doc_dir, "vermagic"), "w", encoding="utf-8") as f:
            f.write(m_vm.group(1).strip() + "\n")

        deb_meta = os.path.join(stage, "DEBIAN")
        os.makedirs(deb_meta, mode=0o755, exist_ok=True)
        with open(os.path.join(deb_meta, "control"), "w", encoding="utf-8") as f:
            f.write(
                f"Package: {pkg_name}\n"
                f"Version: {mod_pkg_ver}\n"
                f"Section: kernel\n"
                f"Priority: optional\n"
                f"Architecture: arm64\n"
                f"Maintainer: Jay Lee <jay0lee@users.noreply.github.com>\n"
                f"Homepage: https://github.com/jay0lee/piTPM\n"
                f"Provides: rpi-ftpm-kmod\n"
                f"Recommends: linux-image-{kver}\n"
                f"Description: Pre-compiled piTPM TrustZone fTPM 2.0 kernel module for Linux {kver}\n"
                f" Pre-built rpi_ftpm.ko.xz kernel module compiled against official Raspberry Pi OS\n"
                f" headers for Linux {kver}.\n"
            )

        postinst = os.path.join(deb_meta, "postinst")
        with open(postinst, "w", encoding="utf-8") as f:
            f.write(
                "#!/bin/sh\n"
                "set -e\n"
                f'KVER="{kver}"\n'
                'if [ "$1" = "configure" ]; then\n'
                '    if [ -d "/lib/modules/${KVER}" ]; then\n'
                '        depmod -a "${KVER}" || true\n'
                "    fi\n"
                '    if [ -d "/lib/modules/${KVER}/kernel" ] && command -v update-initramfs >/dev/null 2>&1; then\n'
                '        update-initramfs -u -k "${KVER}" || true\n'
                "    fi\n"
                "fi\n"
                "exit 0\n"
            )
        os.chmod(postinst, 0o755)

        postrm = os.path.join(deb_meta, "postrm")
        with open(postrm, "w", encoding="utf-8") as f:
            f.write(
                "#!/bin/sh\n"
                "set -e\n"
                f'KVER="{kver}"\n'
                'if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then\n'
                '    if [ -d "/lib/modules/${KVER}" ]; then\n'
                '        depmod -a "${KVER}" || true\n'
                "    fi\n"
                "fi\n"
                "exit 0\n"
            )
        os.chmod(postrm, 0o755)

        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", stage, deb_out], check=True)

    return pkg_name, deb_out


def build_suite_meta_deb(
    suite: str,
    meta_ver: str,
    deps_list: list[tuple[str, str]],
    out_dir: str,
) -> str:
    pkg_name = "rpi-ftpm-modules-rpi"
    deb_fname = safe_filename(f"{pkg_name}_{meta_ver}_arm64.deb")
    deb_out = os.path.join(out_dir, deb_fname)
    dep_str = ", ".join(f"{n} (= {v})" for n, v in deps_list)

    with tempfile.TemporaryDirectory(prefix="pitpm-meta-") as stage:
        doc_dir = os.path.join(stage, "usr", "share", "doc", pkg_name)
        os.makedirs(doc_dir, mode=0o755, exist_ok=True)
        with open(os.path.join(doc_dir, "README"), "w", encoding="utf-8") as f:
            f.write(f"piTPM rolling kernel-module metapackage for Raspberry Pi OS ({suite}).\n")

        deb_meta = os.path.join(stage, "DEBIAN")
        os.makedirs(deb_meta, mode=0o755, exist_ok=True)
        with open(os.path.join(deb_meta, "control"), "w", encoding="utf-8") as f:
            f.write(
                f"Package: {pkg_name}\n"
                f"Version: {meta_ver}\n"
                f"Section: kernel\n"
                f"Priority: optional\n"
                f"Architecture: arm64\n"
                f"Maintainer: Jay Lee <jay0lee@users.noreply.github.com>\n"
                f"Homepage: https://github.com/jay0lee/piTPM\n"
                f"Provides: rpi-ftpm-kmod\n"
                f"Depends: {dep_str}\n"
                f"Description: Pre-compiled piTPM kernel modules for 64-bit Raspberry Pi OS ({suite})\n"
                f" Rolling metapackage pulling in pre-built rpi_ftpm.ko.xz modules for both\n"
                f" rpi-v8 (4K page: Pi 3 / Zero 2 W / Pi 4 / Pi 400) and rpi-2712 (16K page: Pi 5)\n"
                f" kernels on Raspberry Pi OS {suite}.\n"
            )
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", stage, deb_out], check=True)
    return deb_out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--cache-dir", default="build/rpi-debs")
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    manifest = json.loads(open(args.manifest, "r", encoding="utf-8").read())
    up_ver = manifest["pitpm_upstream_version"]

    # Track already-extracted header packages across suites/flavours
    extracted = set()
    built_kvers = {}

    for suite, sinfo in manifest["suites"].items():
        print(f"=== Building pre-compiled kernel modules for suite: {suite} ===")
        suite_out = os.path.join(args.out_dir, suite)
        os.makedirs(suite_out, exist_ok=True)
        suite_deps = []

        for flav in ("v8", "2712"):
            finfo = sinfo["flavours"][flav]
            kver = finfo["kver"]
            mod_ver = f"{up_ver}+{finfo['deb_version_no_epoch']}"

            for d in finfo["debs"]:
                key = (d["package"], d["version"])
                if key not in extracted:
                    local_deb = download_verified(d["url"], d["sha256"], args.cache_dir)
                    print(f"  [extract] {os.path.basename(local_deb)}")
                    extract_deb_to_root(local_deb)
                    extracted.add(key)

            if (suite, kver, mod_ver) in built_kvers:
                pkg_name, prev_path = built_kvers[(suite, kver, mod_ver)]
                dst_path = os.path.join(suite_out, os.path.basename(prev_path))
                if os.path.abspath(prev_path) != os.path.abspath(dst_path):
                    shutil.copy2(prev_path, dst_path)
            else:
                pkg_name, dst_path = build_kmod_deb(args.repo_root, suite, kver, mod_ver, suite_out)
                built_kvers[(suite, kver, mod_ver)] = (pkg_name, dst_path)

            suite_deps.append((pkg_name, mod_ver))

        v8_no_epoch = sinfo["flavours"]["v8"]["deb_version_no_epoch"]
        meta_ver = f"{up_ver}+{v8_no_epoch}~{suite}"
        meta_deb = build_suite_meta_deb(suite, meta_ver, suite_deps, suite_out)
        print(f"  [ok] Built suite metapackage: {meta_deb}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
