#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Boot real cryptsetup LUKS1/LUKS2 fixtures through NARF's native EFI image.

Only regular files in a temporary directory are used. No device mapper,
mounts, loop devices, host disks, or persistent credentials are needed.
Requires a current boot-init kernel ELF and generated initramfs arguments.
"""
import argparse
import hashlib
import json
import os
import pathlib
import selectors
import shutil
import struct
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUTER = "4152464e-4c55-4b53-9000-000000000001"
PASS = b"narf-test-passphrase"
PROOF = b"NARF-LUKS-ROOT-PROOF"


def run(*args, **kwargs):
    subprocess.run([str(a) for a in args], check=True, **kwargs)


def log_super(image):
    """The primary superblock's generation and tree-log fields, as Linux's
    own `btrfs inspect-internal dump-super` prints them (the same reading
    verification/btrfs-host's log-oracle scenario judges a log by)."""
    dump = subprocess.check_output(
        ["btrfs", "inspect-internal", "dump-super", str(image)], text=True)
    fields = {}
    for line in dump.splitlines():
        words = line.split()
        if not words:
            continue
        # `log_root_transid (deprecated)` carries its value last.
        if words[0] in ("generation", "log_root", "log_root_transid"):
            fields[words[0]] = int(words[-1])
    if len(fields) != 3:
        raise RuntimeError(f"dump-super of {image} lacks a log field: {fields}")
    return fields


def extract_archive(source, directory):
    data = source.read_bytes()
    offset = 0
    while data[offset:offset + 6] == b"070701":
        size = int(data[offset + 54:offset + 62], 16)
        namesize = int(data[offset + 94:offset + 102], 16)
        name = data[offset + 110:offset + 109 + namesize].decode()
        offset = (offset + 110 + namesize + 3) & ~3
        if name == "TRAILER!!!":
            return
        relative = pathlib.PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise RuntimeError("archive path escapes fixture tree")
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data[offset:offset + size])
        path.chmod(0o755)
        offset = (offset + size + 3) & ~3
    raise RuntimeError("archive has no newc trailer")


def make_disk(work, version, plaintext):
    container = work / f"{plaintext.stem}-{version}.luks"
    container_size = plaintext.stat().st_size + 32 * 1024**2
    with container.open("wb") as output:
        output.truncate(container_size)
    volume_key = os.urandom(64)
    keyfile, password = work / "volume.key", work / "password"
    keyfile.write_bytes(volume_key)
    password.write_bytes(PASS)
    run("cryptsetup", "luksFormat", "--type", version, "--batch-mode", "--cipher", "aes-xts-plain64",
        "--key-size", "512", "--hash", "sha256", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
        "--sector-size", "512", "--uuid", OUTER, "--volume-key-file", keyfile, "--key-file", password, container)
    if version == "luks1":
        with container.open("rb") as source:
            header = source.read(112)
        payload = struct.unpack_from(">I", header, 104)[0] * 512
    else:
        metadata = json.loads(subprocess.check_output(["cryptsetup", "luksDump", "--dump-json-metadata", str(container)]))
        payload = int(metadata["segments"]["0"]["offset"])
    with plaintext.open("rb") as source, container.open("r+b") as output:
        output.seek(payload)
        sector = 0
        while block := source.read(512):
            encryptor = Cipher(algorithms.AES(volume_key), modes.XTS(sector.to_bytes(16, "little"))).encryptor()
            output.write(encryptor.update(block) + encryptor.finalize())
            sector += 1
    # A GPT partition is necessary for root-ro/root-rw's identity/designation
    # checks. Its parent guard must remain read-only even when cryptroot is RW.
    disk = work / f"{plaintext.stem}-{version}.img"
    with disk.open("wb") as output:
        output.truncate(container_size + 4 * 1024**2)
    partition = f"label: gpt\nstart=2048, size={container_size // 512}, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4\n"
    subprocess.run(["sfdisk", str(disk)], input=partition.encode(),
                   check=True, stdout=subprocess.DEVNULL)
    with disk.open("r+b") as output, container.open("rb") as source:
        output.seek(1024**2)
        shutil.copyfileobj(source, output)
    keyfile.unlink()
    password.unlink()
    return {"disk": disk, "key": volume_key, "offset": payload}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=pathlib.Path)
    parser.add_argument("--initramfs", required=True, type=pathlib.Path)
    parser.add_argument("--case", choices=("all", "write", "ext4"), default="all")
    parser.add_argument("--block-transport", choices=("virtio", "nvme"), default="virtio")
    parser.add_argument("--amd-iommu", action="store_true",
                        help="exercise the default translated DMA mode with AMD-Vi")
    firmware = os.environ.get("OVMF_CODE") or next((p for p in (
        "/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/edk2/x64/OVMF_CODE.fd", "/usr/share/edk2/OvmfX64/OVMF_CODE.fd")
        if pathlib.Path(p).is_file()), "")
    parser.add_argument("--ovmf", default=firmware)
    args = parser.parse_args()
    kernel, archive = args.kernel.resolve(), args.initramfs.resolve()
    if not args.ovmf or not pathlib.Path(args.ovmf).is_file():
        parser.error("set OVMF_CODE or --ovmf to a raw OVMF CODE file")
    report_name = "native-luks-tests"
    if args.block_transport != "virtio" or args.amd_iommu:
        report_name += f"-{args.block_transport}" + ("-amd-iommu" if args.amd_iommu else "")
    report_dir = ROOT / "target" / report_name
    report_dir.mkdir(parents=True, exist_ok=True)
    report = {"selection": args.case, "block_transport": args.block_transport,
              "amd_iommu": args.amd_iommu,
              "kernel_sha256": hashlib.sha256(kernel.read_bytes()).hexdigest(),
              "initramfs_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
              "cases": []}
    (report_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    with tempfile.TemporaryDirectory(prefix="narf-luks-") as temporary:
        work = pathlib.Path(temporary)
        work.chmod(0o700)
        tree = work / "root"
        tree.mkdir()
        extract_archive(archive, tree)
        (tree / "luks-proof").write_bytes(PROOF + b"\n")
        run("cc", "-nostdlib", "-static", "-Wl,--build-id=none", "-Wl,-T," + str(ROOT / "userspace/coreutils/cat/cat.ld"),
            "-o", tree / "narf-luks-write",
            ROOT / "packaging/native-luks-write.S")
        plaintext = work / "plain.ext2"
        with plaintext.open("wb") as output:
            output.truncate(32 * 1024**2)
        run("mke2fs", "-q", "-t", "ext2", "-b", "4096", "-d", tree, plaintext)
        disks = {version: make_disk(work, version, plaintext) for version in ("luks1", "luks2")} if args.case == "all" else {}
        command = f"narf.disks=root-ro root=UUID={OUTER} rd.luks.uuid={OUTER} rd.luks.prompt=serial rd.luks.timeout=10 console=ttyS0"
        efi = work / "esp/EFI/BOOT/BOOTX64.EFI"
        efi.parent.mkdir(parents=True)
        run("cargo", "narf", "build", "efi-image", "--prebuilt", kernel, "--initramfs", archive,
            "--cmdline", command, "--output", efi, cwd=ROOT)

        def boot_session(name, version, interaction, overlay=None, defer_pass=False):
            disk = disks[version]["disk"]
            before = hashlib.sha256(disk.read_bytes()).hexdigest()
            log_path = report_dir / f"{name}.log"
            case = {"name": name, "passed": False, "log": str(log_path),
                    "image_sha256": hashlib.sha256(efi.read_bytes()).hexdigest()}
            report["cases"].append(case)
            (report_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
            qemu = ["qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "4096M",
                    "-drive", f"if=pflash,format=raw,readonly=on,file={args.ovmf}",
                    *(["-device", "amd-iommu,dma-remap=on"] if args.amd_iommu else []),
                    "-drive", f"if=virtio,format=raw,readonly=on,file=fat:{work / 'esp'}",
                    "-drive", f"if=none,id=luks-root,format=raw,snapshot=on,file={disk}",
                    "-device", ("nvme,drive=luks-root,serial=NARF-LUKS-TEST"
                                if args.block_transport == "nvme" else
                                "virtio-blk-pci,drive=luks-root,disable-legacy=on,disable-modern=off"),
                    "-serial", "stdio", "-display", "none", "-monitor", "none", "-no-reboot", "-nic", "none"]
            if interaction == "write" and overlay is None:
                overlay = work / f"{name}.qcow2"
                run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "raw", "-b", disk, overlay)
            if overlay is not None:
                qemu[qemu.index(f"if=none,id=luks-root,format=raw,snapshot=on,file={disk}")] = \
                    f"if=none,id=luks-root,format=qcow2,file={overlay}"
            process = subprocess.Popen(qemu, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                       bufsize=0, env=dict(os.environ, TMPDIR=str(work)))
            selector = selectors.DefaultSelector()
            selector.register(process.stdout, selectors.EVENT_READ)
            received = bytearray()
            cursor = 0
            deadline = time.monotonic() + 180

            def expect(marker):
                nonlocal cursor
                while time.monotonic() < deadline:
                    index = received.find(marker, cursor)
                    if index >= 0:
                        cursor = index + len(marker)
                        return
                    if selector.select(0.1):
                        block = os.read(process.stdout.fileno(), 65536)
                        if not block:
                            break
                        received.extend(block)
                        log_path.write_bytes(received)
                print(received[-20000:].decode(errors="replace"), file=sys.stderr)
                raise RuntimeError(f"{name}: missing {marker!r}; see {log_path}")

            def send(data):
                process.stdin.write(data)
                process.stdin.flush()

            try:
                expect(b"passphrase (serial; no echo):")
                if args.amd_iommu and b"initialised in PerDomain mode" not in received:
                    raise RuntimeError("AMD-Vi fixture did not enable translated DMA")
                if args.block_transport == "nvme" and b"nvme0n1 nsid 1" not in received:
                    raise RuntimeError("NVMe fixture did not register its namespace")
                if interaction == "cancel":
                    send(b"\x03")
                    expect(b"encrypted root required; refusing initramfs fallback")
                elif interaction == "timeout":
                    expect(b"encrypted root required; refusing initramfs fallback")
                else:
                    if interaction == "retry":
                        send(b"wrong-passphrase\r")
                        expect(b"passphrase (serial; no echo):")
                    send(PASS + b"\r")
                    expect(b'mounted at "/" (cmdline root= selector)')
                    expect(b"login:")
                    send(b"root\r")
                    expect(b"Password:")
                    send(b"narf\r")
                    expect(b"narf>")
                    send(b"cat /luks-proof\r")
                    expect(PROOF)
                    if interaction in ("write", "replay"):
                        expect(b"narf>")
                        if interaction == "replay":
                            # The mount must have replayed the fsync
                            # tree-log: the proof is readable before
                            # anything commits it.
                            send(b"cat /luks-rw-proof\r")
                            expect(b"NARF-LUKS-PERSISTED")
                            expect(b"narf>")
                        # boot-init mounts its baked coreutils over /bin;
                        # execute this fixture from the selected root itself.
                        # Write boot: creates and fsyncs the proof. Replay
                        # boot: the proof exists, so it syncs instead,
                        # committing the replayed state.
                        send(b"/narf-luks-write\r")
                        expect(b"NARF-LUKS-RW-SYNCED" if interaction == "write"
                               else b"NARF-LUKS-SYNCED")
                if PASS in received or b"wrong-passphrase" in received:
                    raise RuntimeError("credential echoed or logged")
                if interaction in ("cancel", "timeout") and b"login:" in received:
                    raise RuntimeError("encrypted-root failure launched a fallback login")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                selector.close()
                process.stdin.close()
                process.stdout.close()
                log_path.write_bytes(received)
            if hashlib.sha256(disk.read_bytes()).hexdigest() != before:
                raise RuntimeError("root-ro test changed its source disk")
            if not defer_pass:
                case["passed"] = True
                (report_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
                print(f"native LUKS {name}: passed", flush=True)
            return overlay, case

        def decrypt_overlay(version, overlay, stem, plaintext_source=None):
            changed = work / f"{stem}.img"
            run("qemu-img", "convert", "-O", "raw", overlay, changed)
            decrypted = work / f"{stem}.btrfs"
            with changed.open("rb") as source, decrypted.open("wb") as output:
                source.seek(1024**2 + disks[version]["offset"])
                plaintext_source = plaintext_source or plain_btrfs
                for sector in range(plaintext_source.stat().st_size // 512):
                    block = source.read(512)
                    decryptor = Cipher(algorithms.AES(disks[version]["key"]), modes.XTS(sector.to_bytes(16, "little"))).decryptor()
                    output.write(decryptor.update(block) + decryptor.finalize())
            return decrypted

        def boot_write_case():
            # The guest's fsync makes the proof durable the way Linux
            # btrfs does: a tree-log named by the committed superblock's
            # log_root, replayed at the next mount — not a transaction
            # commit. Only a mount replays that log. `btrfs restore`
            # extracts the committed tree only, and `btrfs check` never
            # replays either: it is read-only by default (its log phase
            # validates the log tree in place), and even `--repair`
            # opens the filesystem partial and commits past the log
            # without replaying it. So Linux userspace judges the log
            # before replay — a read-only check must pass, log phase
            # included, and the log must name the committed generation
            # + 1 — and a second guest boot is the mount that replays
            # it: the proof must read back in the guest, the fixture's
            # sync must commit the replayed state (log cleared,
            # generation advanced), and only then must Linux check and
            # restore hold the proof. A log_root of zero after the
            # first boot means a commit already covered the fsync (the
            # commit timer, or a log fallback); the second boot and
            # the restore must still hold the proof. Either way, an
            # fsync that left neither a log nor a commit fails here.
            # Mirrors the log-oracle scenario in verification/btrfs-host.
            overlay, write_case = boot_session(
                "luks2-btrfs-write", "luks2-rw", "write", defer_pass=True)
            decrypted = decrypt_overlay("luks2-rw", overlay, "persisted")
            run("btrfs", "check", "--readonly", decrypted)
            before = log_super(decrypted)
            if before["log_root"] and before["log_root_transid"] != before["generation"] + 1:
                raise RuntimeError(
                    f"fsync log names transid {before['log_root_transid']}, "
                    f"want committed generation {before['generation']} + 1")
            overlay, replay_case = boot_session(
                "luks2-btrfs-replay", "luks2-rw", "replay",
                overlay=overlay, defer_pass=True)
            decrypted = decrypt_overlay("luks2-rw", overlay, "replayed")
            after = log_super(decrypted)
            if after["log_root"] or after["log_root_transid"]:
                raise RuntimeError(f"replay boot left the log set: {after}")
            if before["log_root"] and after["generation"] <= before["generation"]:
                raise RuntimeError(
                    f"replay boot left the generation at {after['generation']}, "
                    f"want past {before['generation']}")
            run("btrfs", "check", "--readonly", decrypted)
            restored = work / "restored"
            restored.mkdir()
            run("btrfs", "restore", decrypted, restored)
            proof = restored / "luks-rw-proof"
            if not proof.is_file() or proof.read_bytes() != b"NARF-LUKS-PERSISTED\n":
                raise RuntimeError(
                    "fsynced encrypted-root data did not survive host "
                    f"decryption and log replay (superblock before replay: {before})")
            for case in (write_case, replay_case):
                case["passed"] = True
                print(f"native LUKS {case['name']}: passed", flush=True)
            (report_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")

        if args.case == "all":
            boot_session("luks1-unlock", "luks1", "unlock")
            boot_session("luks2-retry", "luks2", "retry")
            boot_session("luks2-cancel", "luks2", "cancel")
            boot_session("luks1-timeout", "luks1", "timeout")
        if args.case in ("all", "ext4"):
            plain_ext4 = work / "plain.ext4"
            with plain_ext4.open("wb") as output:
                output.truncate(64 * 1024**2)
            run("mke2fs", "-q", "-t", "ext4", "-b", "4096", "-d", tree, plain_ext4)
            disks["luks1-ext4-rw"] = make_disk(work, "luks1", plain_ext4)
            run("cargo", "narf", "build", "efi-image", "--prebuilt", kernel, "--initramfs", archive,
                "--cmdline", command.replace("narf.disks=root-ro", "narf.disks=root-rw"),
                "--output", efi, cwd=ROOT)
            overlay, write_case = boot_session(
                "luks1-ext4-write", "luks1-ext4-rw", "write", defer_pass=True)
            _, replay_case = boot_session(
                "luks1-ext4-replay", "luks1-ext4-rw", "replay", overlay=overlay,
                defer_pass=True)
            decrypted = decrypt_overlay("luks1-ext4-rw", overlay, "ext4-replayed", plain_ext4)
            proof = subprocess.check_output(["debugfs", "-R", "cat /luks-rw-proof", str(decrypted)])
            if proof != b"NARF-LUKS-PERSISTED\n":
                raise RuntimeError("encrypted ext4 write did not survive host decryption")
            run("e2fsck", "-f", "-n", decrypted)
            for case in (write_case, replay_case):
                case["passed"] = True
                print(f"native LUKS {case['name']}: passed", flush=True)
            (report_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        if args.case == "ext4":
            return
        plain_btrfs = work / "plain.btrfs"
        with plain_btrfs.open("wb") as output:
            output.truncate(128 * 1024**2)
        run("mkfs.btrfs", "-q", "-f", "-d", "single", "-m", "single", "--rootdir", tree, plain_btrfs)
        disks["luks2-rw"] = make_disk(work, "luks2", plain_btrfs)
        run("cargo", "narf", "build", "efi-image", "--prebuilt", kernel, "--initramfs", archive,
            "--cmdline", command.replace("narf.disks=root-ro", "narf.disks=root-rw") + " rootflags=subvolid=5", "--output", efi, cwd=ROOT)
        boot_write_case()


if __name__ == "__main__":
    main()
