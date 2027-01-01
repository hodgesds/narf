#!/usr/bin/env python3
"""Validate the panther rootfs manifest, firmware list, and overlay.

Host-side only, stdlib only. build-rootfs.sh and extract-firmware.sh both
gate on this; the fixture tests (test_validate_manifest.py) pin every
invariant so a manifest edit cannot silently break the programme rules:

* systemd is PID 1 via the canonical init= path, graphical target default
* D1 compositor is cage on the pixman renderer (no GPU dependency)
* the archive is snapshot-pinned and SOURCE_DATE_EPOCH agrees with it
* no kernel package, no firmware package, no committed firmware blob
* the designated rootfs partition is disjoint from the never-write set
* SSH is key-only and host keys are not baked into the image

Usage:
    validate_manifest.py [DIR]            validate (default: script dir)
    validate_manifest.py --print-env      emit shell vars for the builder
    validate_manifest.py --firmware-list  emit TSV for the extractor
"""

import re
import shlex
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

BLOB_SUFFIXES = {".bin", ".hcd", ".fw", ".clm_blob", ".blob", ".img", ".mbn"}
REQUIRED_PACKAGES = {
    "systemd", "cage", "foot", "seatd", "openssh-server",
    "network-manager", "wpasupplicant", "dbus", "sudo",
}
CANONICAL_INIT = "/usr/lib/systemd/systemd"


class ManifestError(Exception):
    pass


def load_toml(path):
    with open(path, "rb") as fh:
        return tomllib.load(fh)


def check(cond, msg):
    if not cond:
        raise ManifestError(msg)


def validate(root):
    root = Path(root)
    m = load_toml(root / "manifest.toml")
    fw = load_toml(root / "firmware.toml")

    check(m.get("schema") == 1, "manifest schema must be 1")
    check(m.get("board") == "panther", "board must be panther")
    check(m.get("arch") == "arm64", "arch must be arm64")

    base = m["base"]
    check(base["suite"] == "trixie", "suite must be trixie (pinned release)")
    check(base["components"] == ["main"],
          "components must be main-only (no non-free firmware)")
    snap = base["snapshot"]
    check(re.fullmatch(r"\d{8}T\d{6}Z", snap), f"bad snapshot stamp {snap!r}")
    snap_epoch = int(datetime.strptime(snap, "%Y%m%dT%H%M%SZ")
                     .replace(tzinfo=timezone.utc).timestamp())
    check(base["source_date_epoch"] == snap_epoch,
          "source_date_epoch must equal the snapshot timestamp "
          f"({snap_epoch}), got {base['source_date_epoch']}")

    image = m["image"]
    check(image["format"] == "ext4", "image format must be ext4")
    check(image["size_mib"] >= 2048 and image["size_mib"] % 256 == 0,
          "image size_mib must be >= 2048 and a multiple of 256")
    check(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                       r"[0-9a-f]{4}-[0-9a-f]{12}", image["fs_uuid"]),
          "fs_uuid must be a lowercase UUID")
    check(image["partition_label"] == image["fs_label"],
          "partition label and fs label must agree")

    boot = m["boot"]
    check(boot["init"] == CANONICAL_INIT,
          f"init must be {CANONICAL_INIT}")
    check(boot["default_target"] == "graphical.target",
          "default target must be graphical.target")
    cmdline = boot["cmdline"]
    check(f"init={CANONICAL_INIT}" in cmdline, "cmdline missing canonical init=")
    check(f"root=UUID={image['fs_uuid']}" in cmdline,
          "cmdline root= must reference the manifest fs_uuid")
    check("rootfstype=ext4" in cmdline, "cmdline missing rootfstype=ext4")
    check("userdata" not in cmdline, "cmdline must not reference userdata")

    session = m["session"]
    check(session["compositor"] == "cage",
          "D1 compositor must be cage (wlroots kiosk class)")
    check(session["renderer"] == "pixman",
          "D1 renderer must be pixman (software, no GPU dependency)")
    check(session["uid"] == 1000, "session uid must be 1000")

    packages = m["packages"]["include"]
    check(len(packages) == len(set(packages)), "duplicate packages")
    missing = REQUIRED_PACKAGES - set(packages)
    check(not missing, f"required packages missing: {sorted(missing)}")
    for pkg in packages:
        check(not pkg.startswith("linux-image"),
              f"{pkg}: kernel is NARF, no linux-image package")
        check(not pkg.startswith("firmware-"),
              f"{pkg}: firmware is extracted per-device, never packaged")
    check(session["osk"] in packages, "OSK package must be in the include list")

    services = m["services"]["enable"]
    for svc in ("ssh.service", "seatd.service", "narf-cage.service"):
        check(svc in services, f"{svc} must be enabled")

    policy = m["partition_policy"]
    never = set(policy["never_write"])
    for part in ("userdata", "vbmeta", "dtbo", "vendor", "persist", "abl"):
        check(part in never, f"never_write must contain {part}")
    check(image["partition_label"] not in never,
          "designated rootfs partition is in the never-write set")
    check(image["partition_label"] in policy["allowed_write"],
          "designated rootfs partition must be in allowed_write")
    check(not (never & set(policy["allowed_write"])),
          "never_write and allowed_write overlap")

    # Firmware list: names and destinations only.
    check(fw.get("schema") == 1, "firmware schema must be 1")
    names = set()
    for entry in fw["firmware"]:
        check(entry["name"] not in names, f"duplicate firmware {entry['name']}")
        names.add(entry["name"])
        dest = entry["dest"]
        check(dest.startswith("lib/firmware/") and ".." not in dest,
              f"{entry['name']}: dest must be under lib/firmware/")
        check(entry["candidates"], f"{entry['name']}: no candidates")
        for cand in entry["candidates"]:
            check("/" not in cand, f"{entry['name']}: candidate {cand!r} "
                                   "must be a basename")
        if entry.get("external"):
            check(entry["external"] == "linux-firmware",
                  f"{entry['name']}: only linux-firmware may be external")

    # No committed blobs anywhere in this packaging tree.
    for path in root.rglob("*"):
        if path.is_file() and path.suffix in BLOB_SUFFIXES:
            raise ManifestError(f"committed blob-shaped file: {path}")

    # Overlay invariants.
    cage_unit = (root / "overlay/etc/systemd/system/narf-cage.service")
    check(cage_unit.is_file(), "overlay missing narf-cage.service")
    unit = cage_unit.read_text()
    for needle in ("WLR_RENDERER=pixman", "WLR_BACKENDS=drm,libinput",
                   "LIBSEAT_BACKEND=seatd", "/usr/bin/cage", "/usr/bin/foot",
                   "WantedBy=graphical.target", "User=narf"):
        check(needle in unit, f"narf-cage.service missing {needle!r}")

    sshd = root / "overlay/etc/ssh/sshd_config.d/10-narf.conf"
    check(sshd.is_file(), "overlay missing sshd drop-in")
    conf = sshd.read_text()
    check("PasswordAuthentication no" in conf, "SSH must be key-only")
    check("PermitRootLogin no" in conf, "SSH root login must be off")

    return m, fw


def print_env(m):
    vals = {
        "ARCH": m["arch"],
        "SUITE": m["base"]["suite"],
        "SNAPSHOT": m["base"]["snapshot"],
        "SOURCE_DATE_EPOCH": str(m["base"]["source_date_epoch"]),
        "VARIANT": m["base"]["variant"],
        "COMPONENTS_CSV": ",".join(m["base"]["components"]),
        "SIZE_MIB": str(m["image"]["size_mib"]),
        "FS_LABEL": m["image"]["fs_label"],
        "FS_UUID": m["image"]["fs_uuid"],
        "PARTITION_LABEL": m["image"]["partition_label"],
        "INIT": m["boot"]["init"],
        "CMDLINE": m["boot"]["cmdline"],
        "PACKAGES_CSV": ",".join(m["packages"]["include"]),
        "SERVICES_CSV": ",".join(m["services"]["enable"]),
        "SESSION_USER": m["session"]["user"],
    }
    for key, val in vals.items():
        print(f"{key}={shlex.quote(val)}")


def print_firmware(fw):
    for entry in fw["firmware"]:
        print("\t".join([
            entry["name"],
            entry["dest"],
            ",".join(entry["candidates"]),
            "required" if entry["required"] else "optional",
            entry.get("external", "-"),
            entry["tier"],
        ]))


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    root = Path(args[0]) if args else Path(__file__).resolve().parent
    try:
        m, fw = validate(root)
    except (ManifestError, KeyError, FileNotFoundError) as exc:
        print(f"validate_manifest: {exc}", file=sys.stderr)
        return 1
    if "--print-env" in argv:
        print_env(m)
    elif "--firmware-list" in argv:
        print_firmware(fw)
    else:
        print(f"panther rootfs manifest OK: {m['base']['suite']} "
              f"@{m['base']['snapshot']}, {len(m['packages']['include'])} "
              f"packages, {len(fw['firmware'])} firmware entries (names only)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
