# panther rootfs image — host-side packaging (#5688)

Reproducible aarch64 rootfs for NARF on the Pixel 7 (panther/GS201),
programme tracker #5676, userspace plan §4. This directory is host-side
packaging tooling and configuration for a stock Debian userland: no NARF
userspace code, no firmware blobs, no
device interaction. Silicon validation is a later, separately disclosed
step once the DWC3 gadget (#5682) and simpledrm (#5683) lanes land.

## What the image is

- **Base:** Debian trixie arm64, `main` only, pinned to a
  snapshot.debian.org timestamp in `manifest.toml`. Debian-class over
  Arch ARM because the snapshot archive makes the build reproducible;
  Arch ARM is rolling with no equivalent pin.
- **PID 1:** systemd, canonical `init=/usr/lib/systemd/systemd`,
  `graphical.target` as the default target.
- **D1 software desktop:** cage (wlroots kiosk compositor) with
  `WLR_RENDERER=pixman` on simpledrm, foot fullscreen, seatd for seat
  management, libinput for FT3658 touch / gpio-keys / USB HID. No GPU,
  GBM, or Mesa dependency until the D3 Panthor lane.
- **Debug loop:** OpenSSH, key-only, `narf` user (uid 1000, passwordless
  sudo during bring-up). D1 reaches it over the USB CDC-NCM gadget
  (NetworkManager DHCP on `usb0`); D2 adds BCM4389 Wi-Fi via
  NetworkManager/wpa_supplicant, already packaged. SSH host keys and
  machine-id are generated on first boot, never baked in.
- **On-screen keyboard:** squeekboard is packaged but not autostarted —
  cage shows exactly one client, so the OSK arrives with the
  multi-window compositor step.

## Build

Host prerequisites: `mmdebstrap` ≥ 1.3, `debian-archive-keyring`,
`e2fsprogs`, `python3` ≥ 3.11; cross-building arm64 on x86_64 also needs
`qemu-user-static` + binfmt for package postinsts.

```sh
# 0. dry-run: validate manifest + print the full build plan.
#    Builds nothing, needs no mmdebstrap; missing host tools are
#    reported with the exact install command (never silent).
./build-rootfs.sh --dry-run

# 0b. opt-in self-heal: install missing host prerequisites via
#     apt (root or passwordless sudo), then re-check. Without
#     --install-host-tools a real build refuses, naming each
#     missing tool; the dry run never installs.
./build-rootfs.sh --out ~/panther-rootfs-out \
                  --authorized-keys ~/.ssh/id_ed25519.pub \
                  --install-host-tools

# 1. (D2+) extract firmware from your own vendor image, outside the repo
./extract-firmware.sh --vendor-dir ~/panther-vendor-dump \
                      --staging ~/panther-firmware-staging

# 2. build; the SSH public key is operator input, never committed
./build-rootfs.sh --out ~/panther-rootfs-out \
                  --authorized-keys ~/.ssh/id_ed25519.pub \
                  --firmware-staging ~/panther-firmware-staging
```

Outputs: `panther-rootfs.tar` (bit-reproducible for identical inputs —
snapshot pin + `SOURCE_DATE_EPOCH` from the manifest),
`panther-rootfs.ext4` (same tree, manifest size/label/UUID, ready to
write to the designated partition), and `build-info.json` with hashes
and the kernel cmdline fragment. The builder runs mmdebstrap twice
(tar, then ext4); the second run is served from the apt cache. The ext4
image is content-identical across rebuilds; e2fsprogs metadata
timestamps may vary, which is why the tarball is the reproducibility
artifact.

Updating the base system = bump `snapshot` and `source_date_epoch`
together in `manifest.toml` (the validator checks they agree), rebuild,
compare `build-info.json`.

## Partition layout

The image targets a **designated UFS partition labelled
`narf-rootfs`** (4 GiB ext4, fixed UUID in the manifest), created
deliberately by the operator. It is never `userdata` until Daniel
explicitly decides that (programme §4: userdata only after an explicit
decision, read-only guard first). The kernel cmdline fragment from
`build-info.json` references the rootfs by filesystem UUID
(`root=UUID=… rootfstype=ext4 rootwait rw init=/usr/lib/systemd/systemd`),
so it survives partition renumbering.

Never-write partitions (programme §5, enforced disjoint from the rootfs
partition by the validator): bootloader chain (`bl1/bl2/bl31/abl`),
`tzsw`, `gsa`, `pvmfw`, `modem`, `efs`/`persist`, `vbmeta*`, `dtbo`,
vendor/product/system partitions, `super`, `metadata`, `misc`, RPMB,
and `userdata`. Allowed writes: inactive-slot `boot`/`init_boot`
(kernel lane), the designated `narf-rootfs` partition, `ramoops`. The
stock slot stays known-good; never relock, never write vbmeta flags
casually.

## Update / recovery loop

- **Bring-up:** kernel via `fastboot boot` (no flash), rootfs image
  written to `narf-rootfs` from the host; SSH over USB NCM is the debug
  loop, getty on tty2 is the on-device fallback.
- **Persistent install:** kernel to the inactive slot's
  `boot`/`init_boot`, rootfs stays on `narf-rootfs`; stock slot remains
  the known-good boot.
- **Rootfs update:** rebuild, write the new ext4 image over
  `narf-rootfs`, reboot. `/home/narf` persistence across image rewrites
  is deliberately not promised yet — keep state in git/SSH until the D2
  lane decides on a separate home/data partition.
- **Recovery:** set-active the stock slot, or factory-reflash. A bad
  rootfs cannot brick the phone because nothing in this programme
  writes the bootloader chain or vbmeta.

## Firmware

`firmware.toml` lists names and in-rootfs destinations only.
`extract-firmware.sh` copies them from Daniel's own vendor dump into a
staging directory **outside any git worktree** (enforced), requires
exactly one match per entry, and records sha256 hashes there. The
builder merges staging into the image; blobs never enter the repo
(validator scans this tree for blob-shaped files). The one external
exception is Mali-G710 CSF firmware from linux-firmware at D3, still
not committed — that lane decides fetch/pin mechanics.

## Tests

```sh
python3 -m unittest test_validate_manifest -v
python3 validate_manifest.py
```

Fixture tests cover: manifest invariants (canonical init, pixman
renderer, snapshot/epoch agreement, never-write disjointness, no
firmware packages, no committed blobs), overlay application against a
synthetic rootfs tree (graphical default, service enablement, key-only
login, unbaked identity, fstab/NM modes), and the firmware extractor
against a fake vendor dump (hash recording, git-worktree refusal,
ambiguity refusal). No network, root, or device required. A full image
build is host/operator-run, not CI: it needs network access to
snapshot.debian.org and qemu-user binfmt.

## Base distro: Debian (current) vs Arch ARM — Daniel call

Full call doc is on #5688 (design lives on the issue). Summary:
Debian trixie is what this builder implements — snapshot-pinned,
bit-reproducible, `main`-only, Mesa 25.0.7 (unpatched for G710
either way). Arch ARM is the #5693 lean for D3 — Mesa 26.3,
Hyprland in extra, omamobile precedent on this SoC — but rolling
with no snapshot pin, so reproducibility needs a dated mirror/
archive discipline that does not exist yet. Lean: stay Debian
for D1/D2, decide Arch-vs-Debian for the D3 graphical rootfs
when the Mesa patch call (#5693) is made; the two calls are
coupled (patched Mesa packaging differs per distro).

## Daniel calls (with leans)

1. **Compositor path.** Lean: cage+foot kiosk for D1 bring-up (this
   image), **labwc** (wlroots stacking, pixman-capable, touch-friendly)
   + squeekboard for the D2 multi-window desktop, Hyprland or
   Plasma/KWin only at D3 when Panthor/Mesa land. Alternative: sway
   instead of labwc (tiling, worse touch story).
2. **On-screen keyboard.** Lean: squeekboard (packaged now, autostart
   with labwc at D2); wvkbd is the lighter fallback if squeekboard's
   phosh-ecosystem deps misbehave under NARF's input stack.
3. **Sudo posture.** Image ships passwordless sudo behind key-only SSH
   for bring-up speed. Lean: keep until the OSK desktop can type a
   password comfortably, then set a password and drop NOPASSWD.
4. **Home persistence.** Lean: separate small `narf-home` partition at
   D2 so rootfs rewrites stop being destructive; until then the image
   is treated as disposable.
