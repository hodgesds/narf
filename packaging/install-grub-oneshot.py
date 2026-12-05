#!/usr/bin/env python3
"""Install a native x86_64 image for one boot by the existing EFI GRUB."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import tempfile

SELECTOR = "EFI/NARF-ONCE/once.env"
EFI = Path("/sys/firmware/efi")
INCLUDE = "source ${config_directory}/narf-oneshot.cfg"
HERE = Path(__file__).resolve().parent


def require(ok, message):
    if not ok:
        raise ValueError(message)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def grub_config(esp_uuid, boot_uuid, grub_path):
    for uuid in (esp_uuid, boot_uuid):
        require(re.fullmatch(r"[a-fA-F0-9-]+", uuid), "Expected a filesystem UUID")
    require(re.fullmatch(r"/[a-zA-Z0-9@_./+-]*", grub_path), "Unsupported GRUB directory name")
    return f"""# Managed by NARF install-grub-oneshot.py
if [ "$grub_platform" = efi -a -z "$boot_once" ]; then
    if search --no-floppy --fs-uuid --set=narf_esp {esp_uuid}; then
        set narf_env="($narf_esp)/{SELECTOR}"
        set narf_once=0
        if [ -f "$narf_env" ]; then
            load_env -f "$narf_env" narf_once
        fi
        if [ "$narf_once" = 1 ]; then
            set narf_once=0
            if save_env -f "$narf_env" narf_once; then
                set narf_once=unread
                if load_env -f "$narf_env" narf_once; then
                    if [ "$narf_once" = 0 ]; then
                        if search --no-floppy --fs-uuid --set=narf_boot {boot_uuid}; then
                            if chainloader "($narf_boot){grub_path}/narf-next.efi"; then
                                boot
                            fi
                        fi
                    fi
                fi
            fi
        fi
    fi
fi
"""


def secure_dir(path):
    for directory in (path, *path.parents):
        mode = directory.lstat()
        require(stat.S_ISDIR(mode.st_mode) and mode.st_uid == 0 and not mode.st_mode & 0o022,
                f"Expected a root-owned protected directory at {directory}")


def regular(path):
    mode = path.lstat()
    require(stat.S_ISREG(mode.st_mode) and mode.st_uid == 0 and not mode.st_mode & 0o022,
            f"Expected a root-owned protected file at {path}")


def flush_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, write, validate):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as fp:
        temporary = Path(fp.name)
    try:
        with temporary.open("wb") as fp:
            write(fp)
            fp.flush()
            os.fsync(fp.fileno())
        validate(temporary)
        os.replace(temporary, path)
        flush_dir(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def install(image, boot, esp, dry_run):
    grub = boot / "grub"
    secure_dir(grub)
    secure_dir(esp / "EFI")
    require(output("findmnt", "-nro", "FSTYPE", "--target", grub) == "btrfs",
            "The GRUB directory must be on Btrfs")
    require(output("findmnt", "-nro", "FSTYPE", "--mountpoint", esp) in ("vfat", "fat", "fat32"),
            "Expected the mounted FAT EFI System Partition")
    require(EFI.is_dir(), "EFI GRUB is required")
    boot_uuid = output("findmnt", "-nro", "UUID", "--target", grub)
    esp_uuid = output("findmnt", "-nro", "UUID", "--mountpoint", esp)
    cfg = grub_config(esp_uuid, boot_uuid, output("grub-mkrelpath", grub))
    # GRUB's stock 41_custom hook sources the custom configuration at menu load.
    active = grub / "grub.cfg"
    regular(active)
    require(any(line.strip() in ("source ${config_directory}/custom.cfg", "source $prefix/custom.cfg")
                for line in active.read_text().splitlines()), "Installed GRUB must source custom.cfg")
    custom, hook, payload = grub / "custom.cfg", grub / "narf-oneshot.cfg", grub / "narf-next.efi"
    selector = esp / SELECTOR
    if os.path.lexists(custom):
        regular(custom)
        require(INCLUDE in (line.strip() for line in custom.read_text().splitlines()),
                f"Add this line to {custom} to enable the NARF hook: {INCLUDE}")
    if os.path.lexists(hook):
        regular(hook)
        require(hook.read_text() == cfg, f"Conflicting GRUB hook at {hook}")
    if os.path.lexists(payload):
        regular(payload)
        require(hook.exists(), f"Unmanaged EFI image at {payload}")
    if os.path.lexists(selector.parent):
        secure_dir(selector.parent)
    if os.path.lexists(selector):
        regular(selector)
        require(hook.exists() and selector.stat().st_size == 1024, "Unmanaged GRUB selector")
        state = output("grub-editenv", selector, "list")
        require(state in ("narf_once=0", "narf_once=1"), "Unexpected GRUB selector state")
    else:
        state = ""
    # Inspect the exact bytes that will be written, then verify their readback.
    inspect = runpy.run_path(str(HERE / "native-efi.py"))["inspect"]
    with image.open("rb") as src:
        data = src.read()
    inspect(data)
    expected = hashlib.sha256(data).digest()

    def verify_copy(path):
        with path.open("rb") as fp:
            require(hashlib.file_digest(fp, "sha256").digest() == expected, "EFI image readback failed")

    if state == "narf_once=1":
        verify_copy(payload)
        require(custom.exists(), "Pending selector has no GRUB hook")
        print("This image is already selected for the next GRUB boot.")
        return
    if dry_run:
        print(f"Would install {image} at {payload} and arm {selector}")
        return
    require(os.geteuid() == 0, "Installation requires root")
    if not hook.exists():
        publish(hook, lambda fp: fp.write(cfg.encode()), lambda p: output("grub-script-check", p))
    if not custom.exists():
        publish(custom, lambda fp: fp.write((INCLUDE + "\n").encode()), lambda p: output("grub-script-check", p))
    publish(payload, lambda fp: fp.write(data), verify_copy)
    if not selector.parent.exists():
        selector.parent.mkdir()
        flush_dir(selector.parent.parent)
    # FAT rename-over-existing is unavailable on NARF. Only this dedicated
    # fixed-size environment block is updated in place, after image readback.
    with tempfile.TemporaryDirectory() as scratch:
        tmp = Path(scratch) / "env"
        output("grub-editenv", tmp, "create")
        output("grub-editenv", tmp, "set", "narf_once=1")
        armed = tmp.read_bytes()
    require(len(armed) == 1024, "Unexpected GRUB environment size")
    if state:
        with selector.open("r+b") as fp:
            fp.write(armed)
            fp.flush()
            os.fsync(fp.fileno())
    else:
        # Publish a complete FAT directory entry on the first install. A
        # power loss while filling the temporary file leaves the hook idle.
        publish(selector, lambda fp: fp.write(armed), lambda p: output("grub-editenv", p, "list"))
    require(selector.read_bytes() == armed, "One-shot selector readback failed")
    print(f"Installed {payload}. The next EFI GRUB boot will launch it once.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--esp", type=Path, default=Path("/boot/efi"))
    parser.add_argument("--boot-directory", type=Path, default=Path("/boot"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    boot, esp = args.boot_directory.absolute(), args.esp.absolute()
    secure_dir(boot / "grub")
    fd = os.open(boot / "grub", os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        install(args.image, boot, esp, args.dry_run)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"NARF installation failed: {error}") from error
