#!/usr/bin/env python3
"""Exercise a split Btrfs/FAT NARF self-install and two successive OVMF boots."""
import argparse
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from unittest.mock import patch
import uuid

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("installer", HERE / "install-grub-oneshot.py")
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


def run(*args):
    subprocess.run(list(map(str, args)), check=True, stdout=subprocess.DEVNULL)


def guest(esp, root, firmware, logfile, marker, timeout, *, readonly=False):
    cmd = ["qemu-system-x86_64", "-accel", "tcg", "-machine", "q35", "-cpu", "max",
           "-m", "3072", "-smp", "2", "-bios", str(firmware), "-no-reboot", "-nic", "none",
           "-display", "none", "-monitor", "none", "-serial", f"file:{logfile}",
           "-drive", f"if=virtio,format=raw,readonly={'on' if readonly else 'off'},file={esp}",
           "-drive", f"if=virtio,format=raw,readonly=on,file={root}"]
    with subprocess.Popen(cmd) as process:
        try:
            deadline = time.monotonic() + timeout
            while True:
                text = logfile.read_bytes() if logfile.exists() else b""
                if marker in text:
                    break
                if process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f"Missing {marker!r} in {logfile}: {text[-1500:]!r}")
                time.sleep(0.5)
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=20)
    return text


def check(image, firmware, work, timeout):
    tree = work / "tree"
    boot = tree / "@" / "boot"
    grub = boot / "grub"
    esp = work / "esp"
    grub.mkdir(parents=True)
    (esp / "EFI" / "BOOT").mkdir(parents=True)
    root_uuid = str(uuid.uuid4())
    esp_uuid = "1234-ABCD"
    grub_path = "/@/boot/grub"
    # A normal GRUB config sources its custom hook before choosing the default.
    (grub / "grub.cfg").write_text("source ${config_directory}/custom.cfg\necho NORMAL_DEFAULT\nhalt\n")
    real_output = installer.output

    def discover(*args):
        if args[0] == "findmnt":
            return {("FSTYPE", esp): "vfat", ("FSTYPE", grub): "btrfs",
                    ("UUID", esp): esp_uuid, ("UUID", grub): root_uuid}[(args[2], args[-1])]
        if args[0] == "grub-mkrelpath":
            return grub_path
        return real_output(*args)

    # The fixtures are ordinary user-owned directories until mkfs imports them.
    # Exercise the real image inspection, staging, selector writes and readbacks.
    with patch.object(installer, "output", discover), patch.object(installer, "secure_dir"), \
         patch.object(installer, "regular"), patch.object(os, "geteuid", return_value=0), \
         patch.object(installer, "EFI", esp):
        custom = grub / "custom.cfg"
        custom.write_text("echo MY_CUSTOM_CONFIG\n")
        try:
            installer.install(image, boot, esp, False)
        except ValueError as error:
            assert "Add this line" in str(error)
        else:
            raise AssertionError("overwrote an unmanaged custom.cfg")
        assert custom.read_text() == "echo MY_CUSTOM_CONFIG\n"
        custom.write_text("echo MY_CUSTOM_CONFIG\n" + installer.INCLUDE + "\n")
        installer.install(image, boot, esp, True)
        assert not (esp / installer.SELECTOR).exists()
        installer.install(image, boot, esp, False)
        installer.install(image, boot, esp, False)
    bootstrap = work / "bootstrap.cfg"
    bootstrap.write_text(f"""serial --unit=0 --speed=115200
terminal_output serial
search --no-floppy --fs-uuid --set=root {root_uuid}
configfile ($root){grub_path}/grub.cfg
""")
    run("grub-mkstandalone", "-O", "x86_64-efi", "--locales=", "--fonts=",
        "--install-modules=normal configfile search search_fs_uuid btrfs fat part_gpt part_msdos serial chain loadenv halt test echo",
        "-o", esp / "EFI/BOOT/BOOTX64.EFI", f"boot/grub/grub.cfg={bootstrap}")
    fat_disk, root_disk = work / "esp.raw", work / "boot.raw"
    with fat_disk.open("wb") as fp:
        fp.truncate(64 << 20)
    run("mkfs.fat", "-F", "32", "-i", esp_uuid.replace("-", ""), fat_disk)
    run("mcopy", "-s", "-i", fat_disk, esp / "EFI", "::/")
    with root_disk.open("wb") as fp:
        fp.truncate(2 * image.stat().st_size + (256 << 20))
    run("mkfs.btrfs", "-q", "-f", "-U", root_uuid, "--rootdir", tree, root_disk)
    refused = guest(fat_disk, root_disk, firmware, work / "readonly.log",
                    b"NORMAL_DEFAULT", timeout, readonly=True)
    assert b"exiting boot services" not in refused
    first = guest(fat_disk, root_disk, firmware, work / "first.log", b"hello from a bare kernel", timeout)
    assert b"NORMAL_DEFAULT" not in first
    env = work / "once.env"
    run("mcopy", "-i", fat_disk, "::/" + installer.SELECTOR, env)
    assert real_output("grub-editenv", env, "list") == "narf_once=0"
    second = guest(fat_disk, root_disk, firmware, work / "second.log", b"NORMAL_DEFAULT", timeout)
    assert b"exiting boot services" not in second
    print("PASS: read-only selector used the default; writable selector booted the NARF "
          "kernel once; second boot reached the default")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--firmware", required=True, type=Path, help="combined x86 OVMF firmware file")
    parser.add_argument("--timeout", type=int, default=360)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix=".test-narf-oneshot-") as tmp:
        check(args.image.resolve(strict=True), args.firmware.resolve(strict=True), Path(tmp), args.timeout)
