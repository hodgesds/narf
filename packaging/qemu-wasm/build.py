#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
# Use the Xen PVH entry in github.com/hodgesds/narf frame/src/x86_64/boot.S
# (d399a6bd2) and Linux's newc initramfs format (usr/gen_init_cpio.c, v7.3).

"""Stage an offline-capable, static QEMU Wasm serial console."""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
IMAGES = ("https://raw.githubusercontent.com/ktock/qemu-wasm-demo-images/"
          "b7c549b5e6f4c376f76483a03e983214421434ad/alpine-x86_64/")
QEMU = {
    "out.js": "dab94140dc2ea847181ba47ae4cbd759728e551d8fd9ba9de409711ed25eddcc",
    "qemu-system-x86_64.wasm": "f53107a35029d676aa551cd00d042f4f65af39a89bf72464494321fafdf54191",
    "qemu-system-x86_64.worker.js": "8efab02a9cb5ee63ced22e9853bce74cbb895d15a5fb3d5139fef855c50f62ea",
    "load-rom.data": "15de099e1363ceb13a31b9d11836337bab974f9460836449330b20c0534d06c9",
}
# Offsets in load-rom.data. The image also has a network card's ROM, which
# this machine does not have.
ROMS = {
    "bios-256k.bin": (0, 262144),
    "kvmvapic.bin": (422912, 432128),
    "linuxboot_dma.bin": (432128, 433664),
    "vgabios-stdvga.bin": (433664, 473088),
}
TERMINAL = [
    ("xterm", "5.3.0", "1f528168b828af1e05070a2e8639e96f96c50b5b57029215aac4dbed5410ab85",
     {"lib/xterm.js": "xterm.js", "css/xterm.css": "xterm.css", "LICENSE": "xterm.LICENSE"}),
    ("xterm-pty", "0.11.1", "641e9e096521a7005a389303eb6035f6cd02d8673b3cda44308f2eeabb27a46c",
     {"index.js": "pty.js", "LICENSE.txt": "pty.LICENSE"}),
]


def fetch(cache, url, digest):
    target = cache / url.rsplit("/", 1)[1]
    if not target.exists():
        with tempfile.NamedTemporaryFile(dir=cache) as tmp:
            subprocess.run(["curl", "-fsSL", "--retry", "3", "--proto", "=https",
                            "--output", tmp.name, url], check=True)
            if hashlib.sha256(tmp.read()).hexdigest() != digest:
                raise ValueError(f"unexpected content for {url}")
            shutil.copyfile(tmp.name, target)
    if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
        raise ValueError(f"unexpected digest for {target}")
    return target


def runtime(args, output):
    cache = args.cache
    cache.mkdir(parents=True, exist_ok=True)
    if args.qemu:
        # The build in release/ gives the very files of the download.
        for name, digest in QEMU.items():
            if name != "load-rom.data":
                if hashlib.sha256((args.qemu / name).read_bytes()).hexdigest() != digest:
                    raise ValueError(f"unexpected digest for {args.qemu / name}")
                shutil.copyfile(args.qemu / name, output / name)
        for name in ROMS:
            shutil.copyfile(args.qemu / name, output / name)
    else:
        for name, digest in QEMU.items():
            shutil.copyfile(fetch(cache, IMAGES + name, digest), output / name)
        packed = (output / "load-rom.data").read_bytes()
        (output / "load-rom.data").unlink()
        for name, (start, end) in ROMS.items():
            (output / name).write_bytes(packed[start:end])
    strip_wasm(output / "qemu-system-x86_64.wasm")
    signal_before_unlock(output / "qemu-system-x86_64.wasm")
    for package, version, digest, members in TERMINAL:
        url = f"https://registry.npmjs.org/{package}/-/{package}-{version}.tgz"
        with tarfile.open(fetch(cache, url, digest)) as archive:
            for member, name in members.items():
                data = archive.extractfile("package/" + member).read()
                (output / name).write_bytes(data)

    # The 1 kHz LAPIC timer can starve translated user code. All QEMU
    # threads need the same monotonic time, including across a rate change.
    # Apply these local adaptations only to the pinned Emscripten glue.
    glue = output / "out.js"
    worker = output / "qemu-system-x86_64.worker.js"
    patch(glue, '"wasmMemory": wasmMemory,', '"narfClock": Module.narfClock, "wasmMemory": wasmMemory,')
    patch(worker, "Module['wasmMemory'] = e.data.wasmMemory;",
          "Module.narfClock = e.data.narfClock; Module['wasmMemory'] = e.data.wasmMemory;")
    patch(glue, "_emscripten_get_now = () => performance.timeOrigin + performance.now();",
          """_emscripten_get_now = () => {
    const now = performance.timeOrigin + performance.now();
    const at = Number(Atomics.load(Module.narfClock, 0));
    return !at || now <= at ? now : at + (now - at) / 512;
};""")


def strip_wasm(path):
    """Drop the custom sections, which hold two thirds of QEMU as debug data."""
    data = path.read_bytes()
    kept = [data[:8]]
    at = 8
    while at < len(data):
        start = at
        section = data[at]
        at += 1
        size = shift = 0
        while True:
            byte = data[at]
            at += 1
            size |= (byte & 0x7f) << shift
            shift += 7
            if byte < 0x80:
                break
        at += size
        if section != 0:
            kept.append(data[start:at])
    if data[:4] != b"\0asm" or at != len(data):
        raise ValueError(f"expected a WebAssembly module in {path}")
    path.write_bytes(b"".join(kept))


def signal_before_unlock(path):
    """Keep QEMU's threads from missing a wakeup.

    A thread that asks the browser's main thread for a system call waits on a
    condition variable on its own stack. Emscripten 3.1.50 unlocks the mutex
    beside it and then signals. By then the thread may have seen the result and
    be in its next call, whose condition variable lies at the same address. The
    late signal can take that call's waiter off the list, and it sleeps forever.
    When this hits QEMU's main loop, the console takes no more keys.

    Swap the two calls in emscripten_proxy_finish() and cancel_ctx(), as in
    system/lib/pthread/proxying.c since Emscripten's pull request 26582."""
    code = bytes.fromhex
    # mutex.unlock(); object += cond; if (not rewinding) { cond.signal() }
    before = code("200210d290012102" "200041286a2100" "0b232a452005410146720440" "200010929001" "2101")
    # (object + cond).signal(); object = mutex; if (not rewinding) { unlock() }
    after = code("200041286a10929001" "1a20022100" "01" "0b232a452005410146720440" "200010d29001" "2101")
    data = path.read_bytes()
    if len(before) != len(after) or data.count(before) != 2:
        raise ValueError(f"check Emscripten's proxying code in {path}")
    path.write_bytes(data.replace(before, after))


def patch(path, before, after):
    source = path.read_text()
    if source.count(before) != 1:
        raise ValueError(f"check QEMU Wasm bindings in {path}")
    path.write_text(source.replace(before, after))


def check_busybox(busybox, copy):
    """Refuse a BusyBox that QEMU's CPU cannot run. A distribution that builds
    for x86-64-v4 has AVX-512 in it, and init would die of an illegal
    instruction, which panics the kernel. `copy` is the executable copy."""
    advice = "use one built for baseline x86-64, such as Debian's busybox-static"
    notes = subprocess.check_output(["readelf", "-hlnW", busybox], text=True)
    if "X86-64" not in notes or "INTERP" in notes:
        raise ValueError(f"{busybox} is not a static x86_64 program, {advice}")
    if any("ISA needed" in line and "x86-64-v4" in line for line in notes.splitlines()):
        raise ValueError(f"{busybox} needs an x86-64-v4 CPU, which QEMU does not emulate, {advice}")
    # Few builds have that note. QEMU's user mode emulates the same CPU.
    emulator = shutil.which("qemu-x86_64") or shutil.which("qemu-x86_64-static")
    if not emulator:
        print("Install qemu-user to have BusyBox tried on the CPU that QEMU emulates.")
        return
    result = subprocess.run([emulator, "-cpu", "max", copy, "sh", "-c", "echo $((6*7))"],
                            capture_output=True, text=True, timeout=60)
    if result.returncode or result.stdout.strip() != "42":
        raise ValueError(f"{busybox} does not run on the CPU that QEMU emulates "
                         f"(exit status {result.returncode}), {advice}")


def initramfs(busybox, root, output):
    for directory in ["bin", "dev", "proc", "run", "sys", "tmp"]:
        (root / directory).mkdir()
    shutil.copyfile(busybox, root / "bin/busybox")
    (root / "bin/busybox").chmod(0o755)
    check_busybox(busybox, root / "bin/busybox")
    shutil.copyfile(HERE / "init.sh", root / "init.sh")
    entries = sorted(str(path.relative_to(root)) for path in root.rglob("*"))
    with (output / "initramfs.cpio").open("wb") as archive:
        subprocess.run(["cpio", "--quiet", "-o", "-H", "newc", "--owner=0:0"],
                       cwd=root, input=("\n".join(entries) + "\n").encode(),
                       stdout=archive, check=True)


def hide_home(path, home):
    """Panic messages name source files, those of downloaded crates by their
    full path. Put dashes in place of the builder's home directory, whose
    length stays the same so that nothing in the image moves."""
    if home == Path("/"):
        return
    name = os.fsencode(home)
    data = path.read_bytes()
    path.write_bytes(data.replace(name + b"/", b"/" + b"-" * (len(name) - 1) + b"/"))


def prepare(args):
    if args.output.exists():
        raise ValueError(f"choose a fresh output directory, {args.output} exists")
    with args.kernel.open("rb") as src:
        header = src.read(20)
    if header[:6] != b"\x7fELF\x02\x01" or header[18:] != b"\x3e\x00":
        raise ValueError("expected a little endian x86_64 ELF")
    notes = subprocess.check_output(["readelf", "-n", args.kernel])
    if b"Xen" not in notes:
        raise ValueError("expected an x86_64 NARF ELF with a Xen PVH note")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        work = Path(tmp)
        public = work / "site"
        shutil.copytree(HERE / "site", public)
        runtime(args, public)
        shutil.copyfile(args.pvh or args.qemu / "pvh.bin", public / "pvh.bin")
        kernel = work / "narf-frame"
        subprocess.run(["objcopy", "--strip-all", args.kernel, kernel], check=True)
        if b"Xen" not in subprocess.check_output(["readelf", "-n", kernel]):
            raise ValueError("objcopy dropped the Xen boot note")
        hide_home(kernel, Path.home())
        with kernel.open("rb") as src, gzip.open(public / "kernel.gz", "wb", compresslevel=3) as dst:
            shutil.copyfileobj(src, dst)
        root = work / "root"
        root.mkdir()
        initramfs(args.busybox, root, public)
        public.rename(args.output)
    print(f"Serve {args.output} over HTTPS or localhost.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True, help="production x86_64 narf-frame ELF")
    parser.add_argument("--busybox", type=Path, required=True, help="static x86_64 BusyBox")
    parser.add_argument("--pvh", type=Path, help="QEMU's PVH option ROM, by default the one with "
                        "--qemu or /usr/share/qemu/pvh.bin")
    parser.add_argument("--qemu", type=Path, help="directory with a QEMU Wasm build and its ROMs, "
                        "in place of the pinned download (see release/)")
    parser.add_argument("--cache", type=Path, default=Path("target/qemu-wasm-cache"))
    parser.add_argument("--output", type=Path, default=Path("target/qemu-wasm"))
    try:
        arguments = parser.parse_args()
        if not (arguments.pvh or arguments.qemu):
            arguments.pvh = Path("/usr/share/qemu/pvh.bin")
        prepare(arguments)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error)) from error
