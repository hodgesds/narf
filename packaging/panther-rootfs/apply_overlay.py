#!/usr/bin/env python3
"""Apply the panther rootfs overlay to a bootstrapped rootfs tree.

Runs host-side from build-rootfs.sh as an mmdebstrap customize hook, and
standalone against a fixture tree in the tests. Pure file operations:
no chroot execution, so it works when cross-building arm64 on x86_64.
Everything it writes is deterministic (fixed uid/gid, fixed content);
the only operator input is the SSH authorized-keys file, which lives
outside the repo and is required — an image without a login key is a
brick with a graphical target.
"""

import argparse
import os
import shutil
import sys
from pathlib import Path

# Deterministic gids for groups the overlay needs. Base-passwd groups keep
# their stock gids; `seat` is created by the seatd package postinst when
# present, and pinned here when the fixture tree has no postinst.
GROUP_GIDS = {
    "audio": 29, "video": 44, "plugdev": 46, "input": 101,
    "netdev": 109, "render": 992, "seat": 993, "sudo": 27,
}
USER_GROUPS = ["sudo", "seat", "video", "input", "render", "netdev",
               "audio", "plugdev"]


def read_lines(path):
    return path.read_text().splitlines() if path.exists() else []


def write_lines(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n")


def ensure_user(root, user, uid):
    passwd = root / "etc/passwd"
    lines = [l for l in read_lines(passwd)
             if not l.startswith(f"{user}:")]
    lines.append(f"{user}:x:{uid}:{uid}:NARF panther user,,,:"
                 f"/home/{user}:/bin/bash")
    write_lines(passwd, lines)

    shadow = root / "etc/shadow"
    lines = [l for l in read_lines(shadow)
             if not l.startswith(f"{user}:")]
    lines.append(f"{user}:!::0:99999:7:::")  # locked password, key-only
    write_lines(shadow, lines)
    os.chmod(shadow, 0o640)

    group = root / "etc/group"
    entries = {}
    order = []
    for line in read_lines(group):
        parts = line.split(":")
        if len(parts) == 4:
            entries[parts[0]] = parts
            order.append(parts[0])
    if user not in entries:
        entries[user] = [user, "x", str(uid), ""]
        order.append(user)
    for name in USER_GROUPS:
        if name not in entries:
            entries[name] = [name, "x", str(GROUP_GIDS[name]), ""]
            order.append(name)
        members = [m for m in entries[name][3].split(",") if m]
        if user not in members:
            members.append(user)
        entries[name][3] = ",".join(members)
    write_lines(group, [":".join(entries[name]) for name in order])


def unit_wanted_by(root, unit):
    """WantedBy targets for a unit, from the tree itself (template-aware)."""
    candidates = [unit]
    if "@" in unit:
        candidates.append(unit.split("@")[0] + "@.service")
    for cand in candidates:
        for base in ("etc/systemd/system", "usr/lib/systemd/system",
                     "lib/systemd/system"):
            path = root / base / cand
            if path.is_file():
                targets = []
                for line in path.read_text().splitlines():
                    if line.startswith("WantedBy="):
                        targets.extend(line.split("=", 1)[1].split())
                if targets:
                    return targets
    return ["multi-user.target"]


def enable_services(root, services):
    for unit in services:
        # Resolve the unit's real location for the symlink target.
        target = None
        for base in ("/etc/systemd/system", "/usr/lib/systemd/system"):
            if (root / base.lstrip("/") / unit).exists() or \
               (root / base.lstrip("/") /
                    (unit.split("@")[0] + "@.service")).exists():
                target = f"{base}/{unit}"
                break
        if target is None:
            target = f"/usr/lib/systemd/system/{unit}"
        for wanted in unit_wanted_by(root, unit):
            link_dir = root / f"etc/systemd/system/{wanted}.wants"
            link_dir.mkdir(parents=True, exist_ok=True)
            link = link_dir / unit
            if link.is_symlink() or link.exists():
                link.unlink()
            link.symlink_to(target)


def apply(root, overlay, manifest, authorized_keys):
    root, overlay = Path(root), Path(overlay)
    user = manifest["session"]["user"]
    uid = manifest["session"]["uid"]

    # 1. Overlay files verbatim.
    for src in sorted(overlay.rglob("*")):
        if src.is_file():
            dst = root / src.relative_to(overlay)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)

    # 2. User, groups, sudo, SSH key.
    ensure_user(root, user, uid)
    home = root / f"home/{user}"
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    keys = Path(authorized_keys).read_text().strip()
    if not keys or "PRIVATE KEY" in keys:
        raise SystemExit("authorized-keys file is empty or contains a "
                         "private key; refusing to build")
    (ssh_dir / "authorized_keys").write_text(keys + "\n")
    os.chmod(ssh_dir, 0o700)
    os.chmod(ssh_dir / "authorized_keys", 0o600)
    sudoers = root / "etc/sudoers.d/narf"
    sudoers.parent.mkdir(parents=True, exist_ok=True)
    # Bring-up posture: login is key-only, sudo is passwordless. Tighten
    # once the desktop is usable enough to type a password on (OSK lane).
    sudoers.write_text(f"{user} ALL=(ALL) NOPASSWD: ALL\n")
    os.chmod(sudoers, 0o440)

    # 3. Graphical target is the default; enable the manifest services.
    default = root / "etc/systemd/system/default.target"
    default.parent.mkdir(parents=True, exist_ok=True)
    if default.is_symlink() or default.exists():
        default.unlink()
    default.symlink_to("/usr/lib/systemd/system/graphical.target")
    enable_services(root, manifest["services"]["enable"])

    # 4. fstab by UUID (matches the cmdline root=), resolved stub, and a
    #    clean identity: empty machine-id (systemd generates per-device),
    #    no baked SSH host keys (generated on first boot).
    uuid = manifest["image"]["fs_uuid"]
    write_lines(root / "etc/fstab", [
        f"UUID={uuid} / ext4 defaults,noatime 0 1",
    ])
    resolv = root / "etc/resolv.conf"
    if resolv.is_symlink() or resolv.exists():
        resolv.unlink()
    resolv.symlink_to("/run/systemd/resolve/stub-resolv.conf")
    (root / "etc/machine-id").write_text("")
    for host_key in (root / "etc/ssh").glob("ssh_host_*_key*"):
        host_key.unlink()

    # 5. NetworkManager keyfiles must be 0600 or NM ignores them.
    nm_dir = root / "etc/NetworkManager/system-connections"
    if nm_dir.is_dir():
        for keyfile in nm_dir.glob("*.nmconnection"):
            os.chmod(keyfile, 0o600)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("rootfs")
    ap.add_argument("--overlay", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--authorized-keys", required=True)
    args = ap.parse_args(argv[1:])

    import tomllib
    with open(args.manifest, "rb") as fh:
        manifest = tomllib.load(fh)
    apply(args.rootfs, args.overlay, manifest, args.authorized_keys)
    print(f"overlay applied to {args.rootfs}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
