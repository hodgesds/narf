#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Verify installed-root write/log defaults through native x86 EFI boots.

Uses regular ext4 image files only, without mounts or host block devices.
The installed-init fixture is the shared Linux syscall write/fsync program.
Requires a boot-init kernel and its generated newc initramfs.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
UUID = "4152464e-524f-4f54-9000-000000000001"


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--initramfs", type=Path, required=True)
    parser.add_argument("--ovmf", type=Path, required=True)
    args = parser.parse_args()
    kernel, archive, ovmf = (p.resolve() for p in (args.kernel, args.initramfs, args.ovmf))
    report_dir = ROOT / "target/native-root-defaults"
    report_dir.mkdir(exist_ok=True)
    results = []
    (report_dir / "report.json").write_text("[]\n")
    with tempfile.TemporaryDirectory(prefix="narf-root-defaults-") as temporary:
        work = Path(temporary)
        tree = work / "root"
        for directory in ("sbin", "etc", "var/log", "dev", "proc", "sys", "mnt"):
            (tree / directory).mkdir(parents=True, exist_ok=True)
        # Exercise installed-fstab discovery under the default policy too.
        (tree / "etc/fstab").write_text("UUID=1234-5678 /efi vfat defaults 0 2\n")
        run("cc", "-nostdlib", "-static", "-Wl,--build-id=none",
            "-Wl,-T," + str(ROOT / "userspace/coreutils/cat/cat.ld"),
            "-o", tree / "sbin/openrc-init", ROOT / "packaging/native-luks-write.S")
        pristine = work / "root.ext4"
        with pristine.open("wb") as image:
            image.truncate(128 * 1024**2)
        run("mkfs.ext4", "-q", "-F", "-U", UUID, "-d", tree, pristine)
        pristine_hash = hashlib.sha256(pristine.read_bytes()).digest()
        esp = work / "esp"
        efi = esp / "EFI/BOOT/BOOTX64.EFI"
        efi.parent.mkdir(parents=True)
        # No narf.disks=, rw, or narf.rootlog flag: exercise kernel defaults.
        base = f"root=UUID={UUID} init=/sbin/openrc-init console=ttyS0 loglevel=7"
        for name, extra, writable, logging in (
            ("default-rw-log", "", True, True),
            ("explicit-ro", " ro", False, False),
            ("explicit-log-off", " narf.rootlog=off", True, False),
        ):
            disk = work / f"{name}.ext4"
            shutil.copyfile(pristine, disk)
            with (report_dir / f"{name}-build.log").open("w") as build_log:
                run("cargo", "narf", "build", "efi-image", "--prebuilt", kernel,
                    "--initramfs", archive, "--cmdline", base + extra, "--output", efi,
                    cwd=ROOT, stdout=build_log, stderr=subprocess.STDOUT)
            serial = report_dir / f"{name}.serial.log"
            serial.write_bytes(b"")
            command = [
                "qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "4096M",
                "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
                "-drive", f"if=virtio,format=raw,readonly=on,file=fat:{esp}",
                "-drive", f"if=none,id=root,format=raw,file={disk}",
                "-device", "virtio-blk-pci,drive=root,disable-legacy=on,disable-modern=off",
                "-serial", f"file:{serial}", "-display", "none", "-monitor", "none",
                "-no-reboot", "-nic", "none",
            ]
            with (report_dir / f"{name}-qemu.log").open("w") as qemu_log:
                process = subprocess.Popen(command, stdout=qemu_log, stderr=subprocess.STDOUT)
                try:
                    deadline = time.monotonic() + 180
                    marker = "NARF-LUKS-RW-SYNCED" if writable else "NARF-LUKS-RW-OPEN-FAILED"
                    while True:
                        output = serial.read_text(errors="replace") if serial.exists() else ""
                        if any(s in output for s in ("*** KERNEL PANIC ***", "FATAL EXCEPTION")):
                            raise RuntimeError(f"{name}: kernel fault; see {serial}")
                        if marker in output:
                            break
                        if process.poll() is not None or time.monotonic() > deadline:
                            raise RuntimeError(f"{name}: init did not report {marker}; see {serial}")
                        time.sleep(0.25)
                    # Let the periodic writer run after init, then inspect the disk
                    # from the host: RAM overlays cannot satisfy these assertions.
                    time.sleep(3)
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
            proof = work / f"{name}.proof"
            run("debugfs", "-R", f"dump /luks-rw-proof {proof}", disk,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if writable:
                assert proof.read_bytes() == b"NARF-LUKS-PERSISTED\n", name
            else:
                assert not proof.exists(), name
                assert hashlib.sha256(disk.read_bytes()).digest() == pristine_hash, name
            bootlog = report_dir / f"{name}.persisted.log"
            # Previous reports must not turn a missing log into a false pass.
            if bootlog.exists():
                bootlog.unlink()
            run("debugfs", "-R", f"dump /var/log/narf-boot-0001.log {bootlog}", disk,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            assert bootlog.exists() == logging, name
            if logging:
                text = bootlog.read_text(errors="replace")
                assert "NARF writable root mounted" in text, name
                assert "boot-init: starting /mnt/sbin/openrc-init as PID" in text, name
            results.append({
                "case": name,
                "passed": True,
                "kernel_sha256": hashlib.sha256(kernel.read_bytes()).hexdigest(),
                "efi_sha256": hashlib.sha256(efi.read_bytes()).hexdigest(),
            })
            (report_dir / "report.json").write_text(json.dumps(results, indent=2) + "\n")
            print(f"{name}: passed", flush=True)


if __name__ == "__main__":
    main()
