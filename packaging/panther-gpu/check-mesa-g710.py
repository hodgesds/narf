#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
"""Host-side Mesa/Panfrost G710 packaging checker for panther (#5693).

Fail-closed for the D3 exit criteria: a stock packaged Mesa does not
recognise the Mali-G710 model ID (upstream v10 table lists G310/G610
only), so an unpatched or unknown-patch-status Mesa is a FAIL, as is
any software renderer. This tool inspects a manifest and, optionally,
a rootfs directory assembled by the rootfs lane (#5688). It never
touches a device and never downloads or commits firmware.
"""

import argparse
import json
from pathlib import Path
import re
import sys
import tomllib

HERE = Path(__file__).resolve().parent
SOFTWARE_RENDERERS = ("llvmpipe", "softpipe", "swrast", "software rasterizer")
FORBIDDEN_ENV = (
    "LIBGL_ALWAYS_SOFTWARE=1",
    "LIBGL_ALWAYS_SOFTWARE=true",
    "WLR_RENDERER=pixman",
    "KWIN_COMPOSE=Q",
    "AQ_NO_MODIFIERS=1",
)
LIB_DIRS = ("usr/lib", "usr/lib/aarch64-linux-gnu", "usr/lib64", "lib", "lib/aarch64-linux-gnu")
REQUIRED_ROOTFS_FILES = {
    "panfrost gallium driver": ("dri/panfrost_dri.so",),
    "kmsro gallium driver": ("dri/kmsro_dri.so",),
    "GBM library": ("libgbm.so.1",),
    "EGL library": ("libEGL.so.1",),
    "GLESv2 library": ("libGLESv2.so.2",),
}
# G710 CSF firmware candidates. arch10.8 is the G610 generation
# (the path #5716 pinned in error; corrected in #5737): it must
# never satisfy a G710 rootfs check. Which of 10.10/10.12 panther
# reports is unread GPU_ID fact, so until silicon reads it the
# rootfs carries both and the probe selects.
FIRMWARE_CANDIDATES = {
    10: "arm/mali/arch10.10/mali_csffw.bin",
    12: "arm/mali/arch10.12/mali_csffw.bin",
}
FIRMWARE_EXCLUDED = "arm/mali/arch10.8/mali_csffw.bin"


def parse_version(text):
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())


def check_manifest(manifest):
    problems = []
    mesa = manifest.get("mesa", {})
    if parse_version(mesa.get("minimum_version", "")) is None:
        problems.append("manifest: mesa.minimum_version missing/unparseable")
    if parse_version(mesa.get("minimum_version", "0")) < (24, 1, 0):
        problems.append("manifest: minimum Mesa below 24.1 (no Panthor support)")
    drivers = mesa.get("gallium_drivers", [])
    for driver in ("panfrost", "kmsro"):
        if driver not in drivers:
            problems.append(f"manifest: gallium driver {driver!r} not required")
    if mesa.get("g710_patch_required") is not True:
        problems.append("manifest: g710_patch_required must stay true until upstream lists G710")
    firmware = manifest.get("firmware", {})
    if firmware.get("paths") != [FIRMWARE_CANDIDATES[m] for m in sorted(FIRMWARE_CANDIDATES)]:
        problems.append(
            "manifest: firmware paths must be the G710 candidates "
            f"{sorted(FIRMWARE_CANDIDATES.values())} (arch10.8 is G610, not G710)"
        )
    if "path" in firmware:
        problems.append("manifest: firmware.path is the pre-#5737 single-path schema; use paths")
    if firmware.get("committed") is not False:
        problems.append("manifest: firmware must never be committed")
    if manifest.get("compositor", {}).get("cpu_fallback_allowed") is not False:
        problems.append("manifest: CPU fallback must stay disallowed at D3")
    return problems


def check_mesa_version(version, patched_g710, minimum):
    problems = []
    parsed = parse_version(version)
    if parsed is None:
        return [f"mesa version {version!r} unparseable"]
    if parsed < parse_version(minimum):
        problems.append(f"Mesa {version} < {minimum}: no Panthor (CSF) support")
    if patched_g710 is not True:
        problems.append(
            "Mesa is not confirmed G710-patched: stock packaged Mesa "
            "(Arch 26.3.x, Debian trixie 25.0.7) lacks the G710 model "
            "ID and will not enable Panfrost on panther"
        )
    return problems


def check_renderer(renderer):
    lowered = (renderer or "").lower()
    if any(name in lowered for name in SOFTWARE_RENDERERS):
        return [f"renderer {renderer!r} is a CPU rasterizer: D3 exit forbids CPU fallback"]
    if "g710" not in lowered:
        return [f"renderer {renderer!r} does not name Mali-G710"]
    return []


def check_rootfs(rootfs, gpu_arch_minor=None):
    problems = []
    rootfs = Path(rootfs)
    if not rootfs.is_dir():
        return [f"rootfs {rootfs} is not a directory"]
    for label, rels in REQUIRED_ROOTFS_FILES.items():
        found = any((rootfs / lib / rel).exists() for lib in LIB_DIRS for rel in rels)
        if not found:
            problems.append(f"rootfs: missing {label} ({', '.join(rels)})")
    def firmware_present(rel):
        return any(
            (rootfs / base / rel).exists()
            for base in ("usr/lib/firmware", "lib/firmware")
        )

    if gpu_arch_minor is not None:
        # GPU_ID has been read: exactly that arch's firmware
        # is required, and an unknown minor fails closed.
        rel = FIRMWARE_CANDIDATES.get(gpu_arch_minor)
        if rel is None:
            problems.append(
                f"gpu arch10.{gpu_arch_minor} is not a declared G710 CSF "
                f"firmware arch {sorted(FIRMWARE_CANDIDATES)}; refusing to guess"
            )
        elif not firmware_present(rel):
            problems.append(
                f"rootfs: missing CSF firmware {rel} for GPU_ID arch10.{gpu_arch_minor} "
                "(install from linux-firmware, never commit)"
            )
    else:
        # GPU_ID unread: both candidates must be installed so
        # whichever arch silicon reports is present. The G610
        # arch10.8 file satisfies neither.
        for minor, rel in sorted(FIRMWARE_CANDIDATES.items()):
            if not firmware_present(rel):
                problems.append(
                    f"rootfs: missing CSF firmware {rel} (GPU_ID arch unread; "
                    "both arch10.10 and arch10.12 candidates required, "
                    "arch10.8 is G610 and does not count)"
                )
    return problems


def check_overlay(overlay):
    problems = []
    overlay = Path(overlay)
    if not overlay.is_dir():
        return [f"overlay {overlay} is not a directory"]
    for path in sorted(overlay.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix in (".bin", ".fw", ".elf"):
            problems.append(f"overlay: binary blob committed: {path}")
            continue
        text = path.read_text(errors="replace")
        for forbidden in FORBIDDEN_ENV:
            # Commented-out mentions documenting the ban are fine.
            for line in text.splitlines():
                if forbidden in line and not line.lstrip().startswith("#"):
                    problems.append(f"overlay: {path.name} enables CPU fallback via {forbidden}")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=str(HERE / "mesa-g710-manifest.toml"))
    parser.add_argument("--rootfs", help="assembled rootfs directory to inspect")
    parser.add_argument("--mesa-version", help="packaged Mesa version, e.g. 26.3.2")
    parser.add_argument("--patched-g710", action="store_true",
                        help="confirm the packaged Mesa carries the G710 model entry")
    parser.add_argument("--renderer", help="EGL renderer string from eglinfo, if known")
    parser.add_argument("--gpu-arch-minor", type=int,
                        help="GPU_ID arch minor read from silicon (10 or 12); "
                             "omit while unread and both candidates are required")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    manifest = tomllib.loads(Path(args.manifest).read_text())
    problems = check_manifest(manifest)
    problems += check_overlay(HERE / "overlay")
    problems += check_overlay(HERE / "compositor")
    if args.mesa_version:
        problems += check_mesa_version(
            args.mesa_version, args.patched_g710,
            manifest["mesa"]["minimum_version"],
        )
    if args.rootfs:
        problems += check_rootfs(args.rootfs, gpu_arch_minor=args.gpu_arch_minor)
        if not args.mesa_version:
            problems.append("rootfs check needs --mesa-version (and --patched-g710 if applicable)")
    if args.renderer:
        problems += check_renderer(args.renderer)

    verdict = "FAIL" if problems else "PASS"
    if args.json:
        print(json.dumps({"verdict": verdict, "problems": problems}, indent=2))
    else:
        print(f"panther Mesa G710 packaging: {verdict}")
        for problem in problems:
            print(f"  - {problem}")
        if not problems:
            print("  manifest, overlay and supplied checks are consistent with D3 exit criteria")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
