#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Boot installed SysVinit on a disposable ext4 root and reboot it through its FIFO.

Requires x86_64 SysVinit tools, BusyBox, mkfs.ext4, QEMU and a boot-init kernel.
Use KVM for binaries compiled for the host CPU.
"""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

UUID = "4152464e-0000-0011-9000-000000000001"


def copy_executable(source, tree, name):
    destination = tree / name
    shutil.copy2(source, destination)
    headers = subprocess.check_output(["readelf", "-l", source], text=True)
    if "INTERP" in headers:
        dependencies = subprocess.check_output(["ldd", source], text=True)
        if "not found" in dependencies:
            raise RuntimeError(f"unresolved library for {source}: {dependencies}")
        for path in set(re.findall(r"(/[^\s()]+)", dependencies)):
            library = tree / path.lstrip("/")
            library.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, library)


def make_root(work):
    tree = work / "root"
    for directory in ("etc", "bin", "sbin", "dev", "proc", "sys", "run", "var/log", "tmp", "mnt"):
        (tree / directory).mkdir(parents=True)
    (tree / "var/run").symlink_to("/run")
    for name in ("init", "reboot", "telinit", "shutdown"):
        copy_executable(f"/sbin/{name}", tree, f"sbin/{name}")
    busybox = shutil.which("busybox")
    if not busybox:
        raise RuntimeError("the guest fixture needs busybox")
    copy_executable(busybox, tree, "bin/busybox")
    (tree / "bin/sh").symlink_to("busybox")

    # Mirror the Gentoo transition, including SysVinit re-exec at runlevel 6.
    (tree / "etc/inittab").write_text("""id:3:initdefault:
si::sysinit:/bin/sh /etc/sysinit
r3:3:once:/bin/sh /etc/request
l6u:6:wait:/sbin/telinit u
l6:6:wait:/bin/sh /etc/ack
l6r:6:wait:/sbin/reboot -dkn
""")
    (tree / "etc/sysinit").write_text("""set -e
/bin/busybox mount -t tmpfs tmpfs /run
: >/run/utmp
""")
    (tree / "etc/request").write_text("""exec >/dev/console 2>&1
for i in 1 2 3 4 5 6 7 8 9 10; do
    test -p /run/initctl && break
    /bin/busybox sleep 1
done
test -p /run/initctl || { echo SYSV-MISSING-FIFO; exit 1; }
echo SYSV-REQUEST-REBOOT
exec /sbin/reboot
""")
    (tree / "etc/ack").write_text("echo SYSV-RUNLEVEL-6 >/dev/console\n")
    disk = work / "root.ext4"
    with disk.open("wb") as image:
        image.truncate(64 * 1024**2)
    subprocess.run(["mkfs.ext4", "-F", "-q", "-U", UUID, "-d", tree, disk], check=True)
    return disk


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--initramfs", type=Path, required=True)
    parser.add_argument("--accel", choices=("kvm", "tcg"), default="kvm")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="narf-sysv-reboot-") as temporary:
        disk = make_root(Path(temporary))
        command = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", args.accel,
            "-cpu", "host" if args.accel == "kvm" else "max", "-smp", "2", "-m", "4096",
            "-kernel", args.kernel, "-initrd", args.initramfs,
            "-append", f"root=UUID={UUID} init=/sbin/init console=ttyS0",
            "-drive", f"if=none,id=root,format=raw,file={disk}",
            "-device", "virtio-blk-pci,drive=root,disable-legacy=on,disable-modern=off",
            "-display", "none", "-monitor", "none", "-serial", "stdio", "-nic", "none", "-no-reboot",
        ]
        try:
            vm = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=150, check=False)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError((exc.stdout or b"").decode(errors="replace")[-4096:]) from exc
        output = vm.stdout.decode(errors="replace")
        markers = ("starting /mnt/sbin/init as PID 1", "SYSV-REQUEST-REBOOT",
                   "Switching to runlevel: 6", "SYSV-RUNLEVEL-6", "reboot: Restarting system")
        remaining = output
        for marker in markers:
            if marker not in remaining:
                raise RuntimeError(f"missing {marker!r} in serial log\n{output[-4096:]}")
            remaining = remaining.split(marker, 1)[1]
        vm.check_returncode()
        print("SysVinit accepted /sbin/reboot through /run/initctl, ran level 6 and reset the guest.")


if __name__ == "__main__":
    main()
