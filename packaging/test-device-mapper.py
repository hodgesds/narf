#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Run Linux cryptsetup and mount against NARF and verify encrypted Btrfs writes.

All disks and credentials are disposable fixture files. No host mappings,
mounts, loop devices, or physical disks are opened. Requires cryptsetup,
dmsetup, mount, umount, musl-gcc, mkfs.ext4, btrfs tools, QEMU and Python cryptography.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = Path(__file__).resolve().parent.parent
ROOT_UUID = "4152464e-444d-524f-9000-000000000001"
PASSWORD = b"narf-disposable-dm-test"


def run(*args, **kwargs):
    return subprocess.run([str(x) for x in args], check=True, **kwargs)


def copy_program(source, tree):
    source = Path(source)
    destination = tree / source.relative_to("/")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(0o755)
    libraries = subprocess.check_output(["ldd", str(source)], text=True)
    for library in set(re.findall(r"(/[^\s()]+)", libraries)):
        library = Path(library)
        dest = tree / library.relative_to("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(library, dest)


def crypt_payload(source, destination, key, length, offset, decrypt=False):
    with source.open("rb") as src, destination.open("r+b" if not decrypt else "wb") as dst:
        if decrypt:
            src.seek(offset)
        else:
            dst.seek(offset)
        for sector in range(length // 512):
            block = src.read(512)
            assert len(block) == 512
            cipher = Cipher(algorithms.AES(key), modes.XTS(sector.to_bytes(16, "little")))
            transform = cipher.decryptor() if decrypt else cipher.encryptor()
            dst.write(transform.update(block) + transform.finalize())


def prepare(work, stress=False):
    tree = work / "root"
    for directory in ("sbin", "usr/bin", "etc", "var/log", "run", "dev", "proc", "sys", "mnt", "data"):
        (tree / directory).mkdir(parents=True, exist_ok=True)
    copy_program(shutil.which("cryptsetup"), tree)
    copy_program(shutil.which("dmsetup"), tree)
    copy_program(shutil.which("mount"), tree)
    copy_program(shutil.which("umount"), tree)
    run("musl-gcc", "-static", "-O2", "-Wall", "-Wextra", "-Werror",
        ROOT / "packaging/device-mapper-init.c", "-o", tree / "sbin/openrc-init")
    (tree / "fixture-password").write_bytes(PASSWORD)
    (tree / "wrong-password").write_bytes(b"wrong-disposable-password")
    stress_marker = tree / "fixture-stress"
    if stress:
        stress_marker.touch()
    else:
        stress_marker.unlink(missing_ok=True)
    (tree / "etc/fstab").write_text("/dev/mapper/data /data btrfs defaults 0 0\n")
    root_disk = work / "root.ext4"
    with root_disk.open("wb") as f:
        f.truncate(128 * 1024**2)
    run("mkfs.ext4", "-q", "-F", "-U", ROOT_UUID, "-d", tree, root_disk)
    data_tree = work / "data-tree"
    data_tree.mkdir(exist_ok=True)
    (data_tree / "preexisting").write_bytes(b"NARF-DM-PREEXISTING\n")
    plain = work / "plain.btrfs"
    with plain.open("wb") as f:
        f.truncate(128 * 1024**2)
    run("mkfs.btrfs", "-q", "-f", "-d", "single", "-m", "single", "--rootdir", data_tree, plain)
    encrypted = work / "data.luks"
    with encrypted.open("wb") as f:
        f.truncate(160 * 1024**2)
    key = os.urandom(64)
    key_path = work / "fixture-volume-key"
    key_path.write_bytes(key)
    key_path.chmod(0o600)
    run("cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode",
        "--cipher", "aes-xts-plain64", "--key-size", "512", "--sector-size", "512",
        "--pbkdf", "argon2id", "--pbkdf-memory", "16384", "--pbkdf-parallel", "1",
        "--pbkdf-force-iterations", "4", "--volume-key-file", key_path,
        "--key-file", tree / "fixture-password", encrypted)
    metadata = json.loads(subprocess.check_output([
        "cryptsetup", "luksDump", "--dump-json-metadata", str(encrypted)]))
    offset = int(metadata["segments"]["0"]["offset"])
    crypt_payload(plain, encrypted, key, plain.stat().st_size, offset)
    (work / "fixture.json").write_text(json.dumps({
        "offset": offset, "bytes": plain.stat().st_size, "stress": stress}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--initramfs", type=Path, required=True)
    parser.add_argument("--work", type=Path, default=ROOT / "target/device-mapper-smoke")
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--reuse", action="store_true", help="reuse previously prepared fixture images")
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--stress", action="store_true",
                        help="exercise concurrent mapped I/O, fsync, rename and a heartbeat")
    parser.add_argument("--cpus", type=int, choices=range(1, 65), default=2)
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="tcg",
                        help="KVM uses host CPU features for distribution binaries built for this machine")
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not args.reuse:
        prepare(work, args.stress)
    fixture = json.loads((work / "fixture.json").read_text())
    if fixture.get("stress", False) != args.stress:
        parser.error("reused fixture stress mode differs; prepare a fresh fixture")
    if args.prepare_only:
        return
    kernel, archive = args.kernel.resolve(), args.initramfs.resolve()
    serial = work / "serial.log"
    serial.write_bytes(b"")
    report = {"passed": False, "kernel_sha256": hashlib.sha256(kernel.read_bytes()).hexdigest(),
              "stress": args.stress, "cpus": args.cpus, "accel": args.accel}
    (work / "report.json").write_text(json.dumps(report, indent=2))
    command = ["qemu-system-x86_64", "-machine", "q35", "-accel", args.accel,
               "-cpu", "host" if args.accel == "kvm" else "max", "-smp", str(args.cpus), "-m", "4096",
               "-display", "none", "-monitor", "none", "-nic", "none", "-no-reboot",
               "-serial", f"file:{serial}", "-kernel", str(kernel), "-initrd", str(archive),
               "-append", f"root=UUID={ROOT_UUID} init=/sbin/openrc-init narf.disks=all console=ttyS0"]
    command += ["-drive", f"if=none,id=root,format=raw,file={work / 'root.ext4'}",
                "-device", "virtio-blk-pci,drive=root,disable-legacy=on,disable-modern=off",
                "-drive", f"if=none,id=data,format=raw,file={work / 'data.luks'}",
                "-device", "nvme,drive=data,serial=NARF-DM-FIXTURE"]
    with (work / "qemu.log").open("w") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + args.timeout
            while True:
                output = serial.read_text(errors="replace")
                if "NARF-DM-PASS" in output:
                    if args.stress and "NARF-DM-STRESS-PERSISTED-PASS" not in output:
                        raise RuntimeError("guest did not run the requested stress test")
                    break
                if ("NARF-DM-FAIL" in output or "KERNEL PANIC" in output or
                        "CPU EXCEPTION" in output or "FATAL EXCEPTION" in output or
                        process.poll() is not None or time.monotonic() > deadline):
                    raise RuntimeError(f"device-mapper smoke failed; see {serial}")
                time.sleep(0.25)
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    decrypted = work / "persisted.btrfs"
    crypt_payload(work / "data.luks", decrypted, (work / "fixture-volume-key").read_bytes(),
                  fixture["bytes"], fixture["offset"], decrypt=True)
    run("btrfs", "check", "--readonly", "--check-data-csum", decrypted)
    restored = work / "restored"
    restored.mkdir(exist_ok=True)
    run("btrfs", "restore", "-o", decrypted, restored)
    assert (restored / "proof").read_bytes() == b"NARF-DM-PERSISTED\n"
    if args.stress:
        for worker in range(2):
            expected = b"".join(bytes((worker * 53 + block * 7 + i % 251) & 255
                                     for i in range(65536)) for block in range(64))
            assert (restored / f"stress-{worker}").read_bytes() == expected
    report["passed"] = True
    (work / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print("device-mapper cryptsetup/Btrfs interoperability: passed")


if __name__ == "__main__":
    main()
