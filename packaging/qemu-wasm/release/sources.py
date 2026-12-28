#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Collect the pinned third-party sources of a public browser demo.

The files written here are both the input of the builds (Dockerfile and
busybox.sh) and the source that is published beside the binaries.
"""

import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile

ARCHIVES = {
    "zlib-1.3.1.tar.xz": (
        "https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.xz",
        "38ef96b8dfe510d42707d9c781877914792541133e1870841463bfa73f883e32"),
    "pixman-0.42.2.tar.gz": (
        "https://cairographics.org/releases/pixman-0.42.2.tar.gz",
        "ea1480efada2fd948bc75366f7c349e1c96d3297d09a3fe62626e38e234a625e"),
    "busybox-1.36.1.tar.bz2": (
        "https://busybox.net/downloads/busybox-1.36.1.tar.bz2",
        "b8cc24c9574d809e7279c3be349795c5d5ceb6fdf19ca709f80cde50e47de314"),
}

# A commit identifies its whole tree, so these need no further digest.
QEMU = ("https://github.com/ktock/qemu-wasm", "0ef7b4e2814b231705d8371dd7997f5b72e70baf")
SEABIOS = ("https://gitlab.com/qemu-project/seabios.git",
           "a6ed6b701f0a57db0569ab98b0661c12a6ec3ff8")
LIBFFI = ("https://github.com/libffi/libffi", "adbcf2b247696dde2667ab552cb93e0c79455c84")
GLIB = ("https://gitlab.gnome.org/GNOME/glib.git", "069fd1d8cf3983f3d824ccb4aa6af4028570b9ab")

# Firmware for machines this build does not have. QEMU's tree carries it
# as binaries only, so it is left out of the published source. The edk2
# images stay, because QEMU's build files name them.
QEMU_BLOBS = [
    "*.rom", "*.img", "*.ndrv", "*.rsrc", "openbios-*", "opensbi-*", "u-boot*",
    "skiboot.lid", "slof.bin", "palcode-clipper", "npcm7xx_bootrom.bin", "QEMU,*.bin",
]


def run(*command, cwd=None):
    subprocess.run([str(part) for part in command], cwd=cwd, check=True)


def pack(tree, output):
    """Write a reproducible archive of `tree`, without its git metadata."""
    run("tar", "--create", "--xz", "--file", output, "--sort=name", "--owner=0", "--group=0",
        "--numeric-owner", "--mtime=2025-09-04 00:00Z", "--exclude-vcs",
        "--directory", tree.parent, tree.name)


def checkout(work, name, url, revision):
    tree = work / name
    tree.mkdir()
    run("git", "init", "--quiet", cwd=tree)
    run("git", "fetch", "--quiet", "--depth=1", url, revision, cwd=tree)
    run("git", "checkout", "--quiet", "FETCH_HEAD", cwd=tree)
    return tree


def collect(output):
    output.mkdir(parents=True, exist_ok=True)
    for name, (url, digest) in ARCHIVES.items():
        target = output / name
        if not target.exists():
            run("curl", "-fsSL", "--retry", "3", "--proto", "=https", "--output", target, url)
        if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            raise SystemExit(f"unexpected digest for {target}")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        tree = checkout(work, "qemu-wasm", *QEMU)
        run("meson", "subprojects", "download", "keycodemapdb", "dtc", "berkeley-softfloat-3",
            "berkeley-testfloat-3", cwd=tree)
        for pattern in QEMU_BLOBS:
            for blob in (tree / "pc-bios").glob(pattern):
                blob.unlink()
        seabios = checkout(work, "seabios", *SEABIOS)
        shutil.rmtree(tree / "roms/seabios", ignore_errors=True)
        shutil.copytree(seabios, tree / "roms/seabios", ignore=shutil.ignore_patterns(".git"),
                        symlinks=True)
        pack(tree, output / "qemu-wasm.tar.xz")

        tree = checkout(work, "glib", *GLIB)
        # An empty submodule directory, which would hide the wrap file.
        (tree / "subprojects/gvdb").rmdir()
        run("meson", "subprojects", "download", "gvdb", "pcre2", cwd=tree)
        shutil.rmtree(tree / "subprojects/packagecache", ignore_errors=True)
        pack(tree, output / "glib-2.75.0.tar.xz")

        pack(checkout(work, "libffi", *LIBFFI), output / "libffi.tar.xz")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    collect(parser.parse_args().output.resolve())
