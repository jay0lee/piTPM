#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
Query archive.raspberrypi.com/debian for the latest arm64 Raspberry Pi OS
kernels across supported Debian suites (trixie and bookworm), resolve exact
header/kbuild .deb URLs & SHA256 checksums, and determine whether the hosted
APT repository needs a rebuild.
"""

import argparse
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

RPI_ARCHIVE_BASE = "http://archive.raspberrypi.com/debian"
DEFAULT_SUITES = ["trixie", "bookworm"]
FLAVOURS = ["v8", "2712"]


def http_get(url: str, retries: int = 4) -> bytes:
    last_err = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "piTPM-CI/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.read()
        except Exception as exc:
            last_err = exc
            time.sleep(2 ** attempt)
    raise RuntimeError(f"Failed to fetch {url}: {last_err}")


def dpkg_ver_gt(v1: str, v2: str) -> bool:
    rc = subprocess.run(
        ["dpkg", "--compare-versions", v1, "gt", v2],
        check=False,
    ).returncode
    return rc == 0


def parse_packages_index(raw_text: str) -> dict:
    """Return {pkg_name: newest_stanza_dict} sorted by dpkg version."""
    best = {}
    for block in raw_text.split("\n\n"):
        if not block.strip():
            continue
        entry = {}
        cur_key = None
        for line in block.splitlines():
            if not line:
                continue
            if line[0] in (" ", "\t") and cur_key:
                entry[cur_key] += "\n" + line.strip()
            elif ":" in line:
                k, v = line.split(":", 1)
                cur_key = k.strip()
                entry[cur_key] = v.strip()
        pkg = entry.get("Package")
        ver = entry.get("Version")
        if not pkg or not ver:
            continue
        if pkg not in best or dpkg_ver_gt(ver, best[pkg]["Version"]):
            best[pkg] = entry
    return best


def resolve_suite(suite: str) -> dict:
    idx_url = f"{RPI_ARCHIVE_BASE}/dists/{suite}/main/binary-arm64/Packages.gz"
    raw = gzip.decompress(http_get(idx_url)).decode("utf-8", errors="replace")
    index = parse_packages_index(raw)

    suite_info = {"suite": suite, "flavours": {}}
    for flav in FLAVOURS:
        meta_name = f"linux-headers-rpi-{flav}"
        if meta_name not in index:
            raise RuntimeError(f"{meta_name} not found in {suite}")
        meta = index[meta_name]
        deps = meta.get("Depends", "")
        # Match linux-headers-<kver> (e.g. linux-headers-6.18.65+rpt-rpi-v8)
        m = re.search(rf"(linux-headers-([0-9][^\s,()]*-rpi-{re.escape(flav)}))", deps)
        if not m:
            raise RuntimeError(f"Cannot parse concrete headers package from {meta_name} Depends: {deps}")
        hdr_pkg_name = m.group(1)
        kver = m.group(2)  # e.g. 6.18.65+rpt-rpi-v8
        base_prefix = kver[: -len(f"-rpi-{flav}")]  # e.g. 6.18.65+rpt

        hdr_pkg = index.get(hdr_pkg_name)
        if not hdr_pkg:
            raise RuntimeError(f"Concrete package {hdr_pkg_name} missing from {suite} index")

        hdr_deps = hdr_pkg.get("Depends", "")
        m_common = re.search(r"(linux-headers-[^\s,()]*-common-rpi)", hdr_deps)
        m_kbuild = re.search(r"(linux-kbuild-[^\s,()]+)", hdr_deps)
        if not m_common or not m_kbuild:
            raise RuntimeError(f"Missing common/kbuild deps in {hdr_pkg_name}: {hdr_deps}")

        common_name = m_common.group(1)
        kbuild_name = m_kbuild.group(1)
        # Strip :arch qualifier if any
        kbuild_name = kbuild_name.split(":")[0]

        debs = []
        for req_name in (common_name, kbuild_name, hdr_pkg_name):
            st = index.get(req_name)
            if not st:
                raise RuntimeError(f"Required dependency {req_name} not found in {suite} arm64 index")
            debs.append(
                {
                    "package": req_name,
                    "version": st["Version"],
                    "url": f"{RPI_ARCHIVE_BASE}/{st['Filename']}",
                    "sha256": st["SHA256"],
                }
            )

        deb_ver = hdr_pkg["Version"]
        deb_ver_no_epoch = deb_ver.split(":", 1)[-1]

        suite_info["flavours"][flav] = {
            "kver": kver,
            "base_prefix": base_prefix,
            "headers_pkg": hdr_pkg_name,
            "deb_version": deb_ver,
            "deb_version_no_epoch": deb_ver_no_epoch,
            "debs": debs,
        }
    return suite_info


def get_pitpm_version(repo_root: str) -> str:
    cl_path = os.path.join(repo_root, "debian", "changelog")
    with open(cl_path, "r", encoding="utf-8") as f:
        first_line = f.readline().strip()
    m = re.match(r"^\S+\s+\(([^)]+)\)", first_line)
    if not m:
        raise RuntimeError(f"Unable to parse version from {cl_path}: {first_line}")
    return m.group(1)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--suites", nargs="+", default=DEFAULT_SUITES)
    ap.add_argument("--check-remote-url", default="")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    pitpm_ver = get_pitpm_version(args.repo_root)
    pitpm_upstream_ver = pitpm_ver.split("-", 1)[0]

    suites_data = {}
    fp_items = {"pitpm_version": pitpm_ver, "suites": {}}
    for s in args.suites:
        info = resolve_suite(s)
        suites_data[s] = info
        fp_items["suites"][s] = {
            fl: {
                "kver": info["flavours"][fl]["kver"],
                "deb_version": info["flavours"][fl]["deb_version"],
            }
            for fl in sorted(info["flavours"])
        }

    fp_json = json.dumps(fp_items, sort_keys=True, separators=(",", ":"))
    fingerprint = hashlib.sha256(fp_json.encode("utf-8")).hexdigest()[:24]

    needs_build = True
    if args.check_remote_url and not args.force:
        try:
            rem_raw = http_get(args.check_remote_url, retries=2)
            rem = json.loads(rem_raw.decode("utf-8"))
            if rem.get("fingerprint") == fingerprint:
                needs_build = False
                print(f"[resolve] Remote APT repo already up-to-date (fingerprint={fingerprint}).")
        except Exception as exc:
            print(f"[resolve] Remote build-state unavailable or changed ({exc}); scheduling build.")

    manifest = {
        "pitpm_version": pitpm_ver,
        "pitpm_upstream_version": pitpm_upstream_ver,
        "fingerprint": fingerprint,
        "needs_build": needs_build,
        "suites": suites_data,
    }

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)

    print(f"[resolve] piTPM={pitpm_ver} fingerprint={fingerprint} needs_build={needs_build}")
    for s, info in suites_data.items():
        v8 = info["flavours"]["v8"]
        p5 = info["flavours"]["2712"]
        print(f"  - {s}: v8={v8['kver']} ({v8['deb_version']}), 2712={p5['kver']} ({p5['deb_version']})")

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(f"needs_build={'true' if needs_build else 'false'}\n")
            f.write(f"fingerprint={fingerprint}\n")
            f.write(f"pitpm_version={pitpm_ver}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
