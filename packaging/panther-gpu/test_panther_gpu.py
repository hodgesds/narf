#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
"""Fixture tests for panther Mesa G710 packaging (#5693).

Host-only: builds disposable fixture rootfs trees in a temp dir.
No device, no firmware bytes, no network. Run with pytest or plain
python3 (exit code is the verdict either way).
"""

import importlib.util
from pathlib import Path
import sys
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_mesa_g710", HERE / "check-mesa-g710.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

MANIFEST = tomllib.loads((HERE / "mesa-g710-manifest.toml").read_text())


def make_rootfs(base, omit=()):
    files = [
        "usr/lib/dri/panfrost_dri.so",
        "usr/lib/dri/kmsro_dri.so",
        "usr/lib/libgbm.so.1",
        "usr/lib/libEGL.so.1",
        "usr/lib/libGLESv2.so.2",
        "usr/lib/firmware/arm/mali/arch10.8/mali_csffw.bin",
    ]
    for rel in files:
        if rel in omit:
            continue
        path = Path(base) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"fixture")
    return base


def test_manifest_is_consistent():
    assert checker.check_manifest(MANIFEST) == []


def test_overlay_has_no_cpu_fallback_or_blobs():
    assert checker.check_overlay(HERE / "overlay") == []
    assert checker.check_overlay(HERE / "compositor") == []


def test_stock_mesa_fails_without_g710_patch():
    # Arch 26.3.x and Debian trixie 25.0.7 are both new enough for
    # Panthor but unpatched for the G710 model ID.
    for version in ("26.3.2", "25.0.7"):
        problems = checker.check_mesa_version(version, False, "24.1")
        assert any("G710" in p for p in problems), (version, problems)


def test_patched_mesa_passes_and_old_mesa_fails():
    assert checker.check_mesa_version("26.3.2", True, "24.1") == []
    assert checker.check_mesa_version("24.0.7", True, "24.1") != []
    assert checker.check_mesa_version("not-a-version", True, "24.1") != []


def test_renderer_must_be_g710_not_cpu():
    assert checker.check_renderer("Mali-G710") == []
    for cpu in ("llvmpipe (LLVM 19.1)", "softpipe", "Mesa llvmpipe"):
        assert checker.check_renderer(cpu) != []
    assert checker.check_renderer("Mali-G610") != []


def test_complete_fixture_rootfs_passes():
    with tempfile.TemporaryDirectory() as tmp:
        assert checker.check_rootfs(make_rootfs(tmp)) == []


def test_rootfs_missing_pieces_fail():
    cases = {
        "usr/lib/dri/kmsro_dri.so": "kmsro",
        "usr/lib/dri/panfrost_dri.so": "panfrost",
        "usr/lib/libgbm.so.1": "GBM",
        "usr/lib/firmware/arm/mali/arch10.8/mali_csffw.bin": "firmware",
    }
    for omit, needle in cases.items():
        with tempfile.TemporaryDirectory() as tmp:
            problems = checker.check_rootfs(make_rootfs(tmp, omit={omit}))
            assert any(needle in p for p in problems), (omit, problems)


def test_debian_lib_layout_passes():
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        for rel in [
            "usr/lib/aarch64-linux-gnu/dri/panfrost_dri.so",
            "usr/lib/aarch64-linux-gnu/dri/kmsro_dri.so",
            "usr/lib/aarch64-linux-gnu/libgbm.so.1",
            "usr/lib/aarch64-linux-gnu/libEGL.so.1",
            "usr/lib/aarch64-linux-gnu/libGLESv2.so.2",
            "lib/firmware/arm/mali/arch10.8/mali_csffw.bin",
        ]:
            path = base / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture")
        assert checker.check_rootfs(base) == []


def test_cli_verdicts():
    assert checker.main([]) == 0
    assert checker.main(["--mesa-version", "26.3.2"]) == 1
    assert checker.main(["--mesa-version", "26.3.2", "--patched-g710"]) == 0
    assert checker.main(["--renderer", "llvmpipe"]) == 1


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"ok {name}")
            except AssertionError as exc:
                failures += 1
                print(f"FAIL {name}: {exc}")
    sys.exit(1 if failures else 0)
