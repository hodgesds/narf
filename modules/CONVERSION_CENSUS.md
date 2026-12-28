<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- SPDX-FileCopyrightText: NARF contributors -->
<!-- Linux kernel credits: see LICENSES.md. -->

# Driver-to-module conversion census

Census at main `92d921c4` (2026-12-24), closing the #3944 tracker:
the census and lane plan it asked for are delivered here, and every
remaining conversion lane is tracked by its own issue (named below),
so the tracker no longer carries state of its own. This document is
a record of what is converted and what is not; it claims no
datapath that does not exist. `"m"` is only ever valid for a crate
whose `.ko` carries a real datapath, modules allocate only when
probed/bound/loaded, and a `"m"` on any other key is a hard error
in `build/cargo-narf/src/dev/configs.rs`, never a silent `"n"`.

## Config surface

75 keys across 14 tables; 58 are valid `"m"` (the `MODULE_CRATES`
rows in `configs.rs`, the translator's only `"m"` authority):
15 net, 11 usb, 8 platform, 8 wireless, 4 storage, 4 fs,
2 bluetooth, 1 accel, 1 serial, 1 sound, 1 thunderbolt, 1 video,
1 virtio.

The 17 keys that are not valid `"m"`, by reason:

- No datapath in either build (conversion is not the blocker):
  net `bnxt`/`cxgb4`/`enic` and storage `megaraid`/`mpt3sas`/
  `smartpqi` — each `module_probe.rs` is registration-only and
  returns `-ENOSYS`; a real engine (MFI + DCMD enumeration,
  MPI2/MPI3 IOC bring-up, PQI queues + SCSI/RAID path, and the
  three NIC transports) must land first, grounded in a named
  wire spec and validated on hardware. Remainder: #3955 (HBA).
- Datapath built in, not yet wired over the KABI: storage
  `ata_piix`/`mptfusion`/`pvscsi` (no block KABI path for the
  SCSI disk layer under them) and `nbd` (no module form yet), net
  `e100`/`ena` (no module form yet), and gpu
  `amdgpu`/`intel` (registration-only `.ko`s declining
  `-ENODEV` until the GPU datapath KABI lands; remainder #3976),
  sound `hda`/`acp` (registration-only `.ko`s until their bodies
  move to the PCM KABI).
- Real `.ko`, `"m"` deliberately withheld: storage `vmd`
  (child-bus publish KABI landed) until autoload-before-root is
  proven for a boot disk behind VMD (#3955).

## Filesystems (#3978)

`[drivers.fs]` exists with 4 keys — `minix`, `iso9660`, `fat`,
`exfat` — each serving paths over `narf_fs_register2` (fat/exfat
and minix read-only until the phase-2b mutation table; iso9660
read-only by design), with built-in suppression under `"m"`/`"n"`
and CI `build-module` coverage. ext4 has a path-serving read-only
consumer but no config key: its `"m"` timing/root call is owed.
Still owed under #3978, in order: phase-2b write/mutation +
getattr + stable cookies; squashfs and udf consumers; ext4
read-write, then btrfs ro/rw/multi; the end-to-end `.ko` fixture
(load, mount image, serve paths, unmount, unload `-EBUSY` while
mounted, reload); mount-time `fs-<name>` autoload (root never
autoloads; `modules/src/module_fs.rs` records its absence);
9p/jffs2/ubifs transport/MTD surfaces; root-on-module last with
an initramfs story. See `FS_MODULE_SCOPING.md`.

## GPU (#3976)

`[drivers.gpu]` is y/n-only (`amdgpu`, `intel`); `"m"` stays a
hard error. The class-match KABI row has landed
(`narf_register_pci_class_driver` in `modules/src/kabi.rs`), so
unlisted display-class boards can reach a loadable probe. Still
owed: the GPU-class datapath KABI (BAR/DMA/IRQ, modeset/scanout
publish, submission, framebuffer/console handoff, clean unload)
with a real first customer — every GPU `.ko` (amdgpu, intel,
nvidia, bochs) is still registration-only — plus the facade
remainder split (aspeed, qxl, vmware_svga, sysfb, display/KMS
core) and a virtio-gpu leaf. First-customer and console-handoff
calls are Daniel's.

## Remainder census (#4080)

Consumed since #4080 was filed: the `[drivers.usb]` table (all
11 leaves), `[drivers.thunderbolt] nhi`, `[drivers.video]
uvcvideo`, `[drivers.virtio] blk`, `[drivers.bluetooth]`,
`[drivers.gpu]` y/n, `[drivers.fs]` (above), platform/serial
bcm2835 leaves, and the class-match row. Still open, each its
own lane rather than a config-row edit:

- Sound: of the `[drivers.sound]` keys only `snd_dummy` is a valid
  `"m"`. The bodies of hda and acp are not on the PCM KABI yet, so
  their keys are y/n and their `.ko`s registration-only.
- Registration/partial remainders: ath12k admission-refuse
  (scope call), rtw PCIe and ath11k AHB/DT and brcm SDIO
  built-in remainders, thunderbolt topology/tunnels built in.
- Facade-split programmes still built-in-only: input
  (HID/PS2/I2C-HID), platform remainder (WMI vendors, EC
  hotkeys, Intel HID), virtio net/console/balloon, backlight,
  hwmon, gpio, i2c/i3c, spi, serial remainder, watchdog, tpm,
  crypto, nfc, extcon, media, usbpd, sdio, psp, pwm-lpss,
  soc-qcom, bluetooth/wireless/net/storage cores, mtd. Each
  needs its own leaf, suppression, and datapath work.
- The ThinkPad hkey `.ko` mic-mute LED no-op under `"m"` (no
  cross-module LED-set export yet; the KEY_MICMUTE report is
  unaffected) — add the export or accept it, a call owed.

## Rules carried

No stacked PRs; `"m"` only with a real datapath in the `.ko`;
modules allocate only when probed/bound/loaded; the boot-disk
caution applies to every storage conversion (built-in fallback
until autoload-before-root is proven per driver); fmt
empty-diff before submission, clippy CI-judged; only Daniel
merges. When a driver gains a real datapath, its `MODULE_CRATES`
row and this census are updated in the same change — never a
row ahead of the crate.
