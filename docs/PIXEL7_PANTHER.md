# Pixel 7 (`panther`, GS201) bare-metal bring-up — M1

M1 is the host-side slice for using a spare Pixel 7 as an aarch64
test device (issue #5675). It delivers a `--board panther` kernel
build, an Android boot-image packer in `cargo narf`, and an early
framebuffer console path. It does **not** deliver a desktop, Wi-Fi,
GPU, USB, or storage driver; those are later milestones. Nothing in
this document has been run on hardware yet: every bootloader
behaviour below is either read out of the stock factory image
(build `CP4A.261205.008.B2`) or labelled unverified.

## Safety rules (read first)

- **Unlocking wipes the phone.** `fastboot flashing unlock`
  factory-resets userdata. Only do this on a spare device with
  nothing on it you need, with OEM unlocking enabled in Developer
  options first.
- **One slot stays stock.** The Pixel 7 is an A/B device. Keep one
  slot running the untouched stock build at all times; it is the
  recovery path. M1 does not flash any partition at all (see
  below), so both slots stay stock.
- **Never relock with custom images.** Relocking re-enables
  verified boot against Google's keys; a custom `boot` (or any
  custom vbmeta chain) then fails verification and the device may
  not boot far enough to unlock again. The M1 image is signed
  with a throwaway dev key for the *unlocked* bootloader's footer
  check only. It is never a trust anchor.
- **Never downgrade bootloader or radio.** Flashing older
  `bootloader`/`radio` images can brick Pixel devices. M1 touches
  neither.
- Charge the phone first. A flat battery mid-unlock is its own
  problem.

## What M1 builds

```sh
cargo narf build android-boot-image --arch=aarch64 --board=panther
# -> target/panther/boot.img (64 MiB, the boot partition size)
```

That builds the kernel for `--board panther` with the
`panther` driver preset (`configs/panther.toml`, every
non-GS201 selectable driver off) and the size-optimized
`[profile.panther]` (opt-level `z`; rtw and gpu stay at
opt-level 2 because `z`/`s` OOM-kill rustc on them on an
8 GiB host) by default; an explicit
`--config` overrides. Size history (#5734): the `embedded`
preset at release opt-level 3 packed to 79,511,648 bytes
against the 64 MiB (67,108,864) partition and the packer
refused it; the packer's LZ4 hash-chain (HC) search alone
reached 68,519,766, still over — preset + opt-`z` + HC +
right-sized reserves stack to fit. Opt-`z` inlines less, so
the kallsyms table grows well past the 5 MiB first cut
(7,552,975 bytes filled) even as `.text` shrinks; panther
reserves 9 MiB kallsyms / 2 MiB reloc and links with
`--icf=safe`. Measured 2026-12-31 on that stack: Image
139,446,968 bytes, LZ4-legacy kernel 56,540,775 bytes —
~10.5 MB of headroom in the partition before the AVB
footer. It flattens the ELF to
a raw arm64 `Image`, and packs it as stock panther's `boot` is
shaped (all verified against the factory image):

- Android boot image **header v4**, empty cmdline, no ramdisk,
  kernel at the 4096-byte page offset.
- Kernel compressed as **LZ4 legacy** framing, matching stock.
- **AVB hash footer** with an embedded vbmeta: hash descriptor
  for `boot`, `SHA256_RSA4096`, rollback index matching stock
  (`1796428800`), and the stock
  `com.android.build.boot.{os_version,fingerprint,security_patch}`
  properties. The footer is required even when unlocked.
- Signing key: `--key <pem>` names an RSA-4096 PEM private key;
  without it, one is generated with the host `openssl` into a
  temp file, used once, and deleted. Never commit a key.
- `--kernel-image <Image>` packs an already-flattened Image
  instead of building (repacking a stock or synthetic kernel).
- The packer verifies its own output (footer shape, vbmeta hash,
  RSA signature, hash-descriptor digest) before writing it, and
  prints the Image size, compressed kernel size, and boot.img
  size against the 64 MiB partition.

`--board panther` itself: same `aarch64-unknown-none` target and
`+lse` baseline as generic (X1/A78/A55 are ARMv8.2+), but linked
at `0x80080000` for DRAM at `0x80000000` (first reserved carveout
at `0x90000000`), physical relocation off, its own target
directory (`target/board-panther`). The boot stub derives the RAM
GiB from the link address, maps GS201 MMIO (GiB 0) as Device, the
first RAM GiB demoted to 2 MiB blocks, and the rest of the 8 GiB
DRAM as Normal blocks so the bootloader-patched DTB and
framebuffer are reachable wherever ABL put them. The allocator
only donates the first RAM GiB for now, minus every
`/reserved-memory` region (panther has 23 static ones in that
GiB: modem, TEE, TPU, AOC, bootloader, ramoops, …).

## First boot (needs Daniel's approval; not yet run)

Prerequisites: spare Pixel 7, OEM unlocking available and
enabled, data backed up or disposable, battery charged, a USB
cable and `fastboot` (platform-tools) on the host, and the
`boot.img` built above.

```sh
# 1. Reboot to the bootloader (from Android, or hold
#    Volume-Down + Power while off).
adb reboot bootloader

# 2. Confirm the device and its current slot. Note the slot;
#    it stays stock.
fastboot devices
fastboot getvar product         # expect: panther — stop if not
fastboot getvar current-slot
fastboot getvar unlocked
fastboot getvar battery-voltage # charge first if low

# 3. Unlock. THIS WIPES THE PHONE. Confirm on-device with the
#    volume/power keys.
fastboot flashing unlock

# 4. The phone reboots/wipes; return to the bootloader
#    (Volume-Down + Power), then confirm:
fastboot getvar unlocked        # expect: yes

# 5. Verify the exact image you are about to boot (host only,
#    no key): header/AVB/LZ4/sizes/headroom.
cargo narf build android-boot-image --verify target/panther/boot.img

# 6. Temporary boot — writes NOTHING to any partition:
fastboot boot target/panther/boot.img
```

`fastboot boot` downloads the image to RAM and boots it once;
the next reboot returns to stock Android on the untouched slot.
That is the whole M1 test loop. Do not `fastboot flash boot`
until `fastboot boot` is proven, and then only the inactive
slot, keeping the other stock — that step needs its own
approval.

### What success looks like

The stock DTB has no `/memory` and no `simple-framebuffer` node;
ABL patches both at runtime (unverified until hardware). If it
does, NARF installs the early framebuffer console and paints:

- `NARF panther M1: framebuffer console up`
- the DTB address, `/memory` ranges, every `/reserved-memory`
  region, `/chosen` bootargs, and the simple-framebuffer
  geometry — the handoff dump, because those patched values are
  the first thing to check;
- then the normal boot log, and panics through the same console
  hook.

There is no UART console: GS201's Exynos UARTs are disabled in
the DTB and a retail unit exposes no header. NARF therefore
selects no UART on this tree rather than poking QEMU's PL011
address, which is some other device on GS201.

### If the screen stays black

In rough order of likelihood, all unverified until hardware:

1. **ABL does not patch a simple-framebuffer node.** Then there
   is no scanout description to consume. The community claim
   that writing `0x3061` to DECON0 `0x1c240030` triggers a
   framebuffer update is **unverified** and deliberately not in
   the tree; do not add DECON register pokes without evidence
   (a Linux GS201 display driver or TRM excerpt).
2. **`fastboot boot` refuses the image** (footer/rollback/
   property mismatch). Capture the exact fastboot error; do not
   reach for `--disable-verity`/`--disable-verification` vbmeta
   flags as a first move.
3. **The kernel faults before the FB console installs** (DTB
   placement, memory map, GIC/timer discovery). There is no
   serial log; the handoff dump never painting is the signal.
   Ramoops exists in the DTB (`0xfd3ff000` + 4 MiB) but a Pixel 7
   Linux port reported pstore does not survive a bootloader
   trip, so do not count on it.
4. **Watchdog reset.** GS201 has two watchdogs
   (`0x10060000`, `0x10070000`); their register semantics are not
   documented in anything M1 read, so NARF neither pets nor
   disables them. If the phone resets on a fixed cadence, that
   is the prime suspect and the next thing to evidence.

### Recovery

- `fastboot boot` wrote nothing: hold Power (or Volume-Down +
  Power) to reboot; stock Android boots from the untouched
  slot.
- If the phone will not leave the bootloader, `fastboot reboot`
  from the host, or pick *Start* with the volume/power keys.
- If Android will not boot after unlocking (it should; unlocking
  only wipes), reflash the **same or newer** stock factory image
  for `panther` from Google's factory-image page, keeping the
  bootloader/radio at their current versions. Do not relock
  until the phone is fully stock and booting, and only if you
  mean to return it to service.

## Reboot-to-bootloader

Existing PSCI `SYSTEM_RESET` paths are in the tree
(`arch/src/aarch64/psci.rs`, `power/src/reboot.rs`; GS201 DTB:
`arm,psci-1.0`, method `smc`). Whether a plain PSCI reset lands
in fastboot or Android on panther, and what Android's
reboot-reason mechanism requires, is unverified; the physical
Volume-Down + Power path above is the known route.

## Unverified until hardware

- ABL patches `/memory`, `simple-framebuffer`, and initrd bounds
  into the runtime DTB, and where it places the DTB/framebuffer.
- `fastboot boot` accepts the self-signed footer with the stock
  rollback index and properties.
- The kernel load address ABL uses for a `fastboot boot` image
  (the stub copies to its link address if loaded elsewhere, but
  the copy destination must be free RAM).
- GICv3 (`0x10400000`/`0x10440000`), the 24.576 MHz timer, and
  PSCI behave as the DTB describes under NARF's drivers.
- Watchdog behaviour (above).
- DRAM above the first GiB is mapped for reach only; donating it
  to the allocator is later work.
