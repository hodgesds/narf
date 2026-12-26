# Booting NARF via kexec (bzImage)

NARF can be loaded straight from a running source kernel with
`kexec` — no firmware reboot, disk untouched, and a reboot returns
to the source kernel. This is general-purpose kexec, not a
Linux-only path: Linux is the source that works today, and
NARF-to-NARF (NARF as its own kexec source, and NARF-to-Linux) is
the same mechanism once NARF implements the source side
(`kexec_load`, segment placement, purgatory-equivalent copy, AP
parking, device quiesce — draft #4275 loader core, remainder #4274). The installer,
preflight and placement logic are written source-agnostically
against the interfaces both kernels publish
(`/sys/firmware/memmap`, efivars, kexec-tools); nothing here
claims the NARF source exists yet. This is the demo/installer
path from issue #4008. Status: the `boot_params` parser, both
entry stubs (32-bit at the payload base, 64-bit at `+0x200`) and
bzImage emission are in tree; the end-to-end guest-kexec
validation (slice 6) has run in CI but has not passed yet. The
guest reaches `/init` under TCG `-cpu max`; the load then failed
`locate_hole` for reasons diagnosed below. Treat the first boot
on any machine as a bring-up experiment, not a supported install
path.

## Build the image

```sh
cargo narf build bzimage \
  --initrd=target/initrd.cpio \
  --append="init=/usr/lib/systemd/systemd root=PARTLABEL=NARF_ROOT"
# -> target/narf-bzImage, plus the exact kexec recipe and SHA256s
cargo narf build bzimage --verify target/narf-bzImage   # re-check a file
```

`--prebuilt ELF` post-processes an existing canonical kernel ELF
(KASLR/kallsyms tables patched, `.symtab` retained) instead of
rebuilding. Emission flattens the ELF's `PT_LOAD` span behind a
2560-byte setup area carrying the protocol 2.12 setup header at
offset `0x1f1`, verifies `bzimage_entry32` sits at the payload base
and the `bzimage_entry64` shim at payload offset `0x200` (the two
places purgatory can jump), and round-trips the written
file through the same header reader the kernel parser uses.

## Load it from the source kernel

```sh
sha256sum -c narf.sha256        # verify what you downloaded, always
sudo kexec -c -l /tmp/narf-bzImage --initrd=/tmp/initrd.cpio \
  --append="init=/usr/lib/systemd/systemd root=PARTLABEL=NARF_ROOT"
sync && sudo kexec -e
```

`-c` is load-bearing, not a preference. kexec-tools ≥ 2.0.27
implies `--kexec-syscall-auto`: it tries `kexec_file_load` first,
whose bzImage64 probe (kernel and tools alike) requires
`XLF_CAN_BE_LOADED_ABOVE_4G` and rejects this image, then falls
back to the userspace loader with an empty memory-range list, so
every `locate_hole` fails with "Could not find a free area of
memory of 0x9000 bytes" no matter how much RAM is free — the
guest failure in CI run 50174382840, where the dumped memmap
showed the image fitting clear (#4158). `-s` (file load) hits the
same probe rejection. `-c` forces the `kexec_load` syscall path,
which populates the ranges and uses the 32-bit-entry userspace
loader this image supports; it needs kexec-tools ≥ 2.0.30, the
first release that honors `pref_address` when placing a
relocatable kernel. The above-4 GiB bit stays clear on purpose:
the bzImage64 loaders place top-down with no 4 GiB cap, and the
entry stub's 32-bit delta arithmetic cannot run an image placed
above 4 GiB, so claiming it would crash on big-RAM hosts instead
of failing at load time.

NARF's own `kexec_file_load` has no such probe and takes this
image; only the kexec-tools front end refuses it, also with NARF as
the source kernel. `packaging/test-kexec-narf-narf.sh` therefore
makes the system call itself (`packaging/kexec-file-load.c`).

## Initrd and cmdline handling

Neither is embedded in the bzImage file. The protocol carries both
through the loader: `kexec --initrd=` and `--append=` fill
`ramdisk_image`/`ramdisk_size`/`cmd_line_ptr` in the zero page, and
the file's copies of those fields are zero. The header advertises
`initrd_addr_max = 0x7fffffff` (the loader must place the initrd
below 2 GiB) and `cmdline_size = 2048` (the kernel's cmdline buffer,
including the terminating NUL).

- **Initrd** must be an **uncompressed CPIO newc** archive — that is
  what the kernel's initramfs parser reads. A gzip/zstd initrd that
  Linux would accept is rejected by `cargo narf build bzimage
  --initrd=` at packaging time; unpack it first.
- **Cmdline**: `--append=` is transport only. The string is stored
  verbatim (`/proc/cmdline` echoes it for userspace), but the kernel
  honors only its own recognized parameter set (`init=`, `root=`,
  `quiet`/`debug`/`loglevel=`, …). Linux parameters NARF does not
  implement (`console=`, `rootwait`, `iommu=`, …) are ignored and
  counted, never silently honored and never fatal; `systemd.*` is
  userspace's, read by PID 1 from `/proc/cmdline`. Tokens after `--`
  are init argv.

## Honest limits

- **Relocatable, pref-bounded.** `relocatable_kernel = 1`,
  `pref_address = code32_start` = the 256 MiB link base, 2 MiB
  alignment. The stub runs the image on the 2 MiB grid at or above
  its link base and below 4 GiB, never below, and stops visibly on
  any other placement. The protocol's runtime-start algorithm
  (load at `pref_address`, or the next aligned free address above
  it) is exactly that window, and loaders honoring `pref_address`
  (kexec-tools ≥ 2.0.30, the kernel file loader) place inside it.
  The named caveat: the protocol also permits placing a
  relocatable image *below* `pref_address` expecting
  self-relocation; NARF does not self-relocate, so a loader that
  ignores `pref_address` gets a visible stop, not a boot.
  `relocatable_kernel = 0` was tried first and is unloadable: the
  userspace loader then pins the payload at 1 MiB regardless of
  `pref_address`, below the link base (#4158). Self-relocation or
  negative-delta support would retire the caveat; later slice.
- **Unsigned.** With Secure Boot on, Linux lockdown restricts kexec
  to signed images and this image has no signature yet (slice 5).
  The demo path is Secure-Boot-off machines first. Never run a
  downloaded image under `sudo` without verifying its hash/signature
  first.
- **No EFI runtime services.** `xloadflags` claims only the 64-bit
  entry — no EFI handover. ACPI comes from `acpi_rsdp_addr` (EBDA
  scan fallback). The loader's `efi_info` + `SETUP_EFI` setup-data
  node are parsed and the configuration tables recorded from the
  physical array the node names (#4269), so DMI/SMBIOS and the TPM
  event log carry over; but `SetVirtualAddressMap` already ran
  under Linux, so runtime services are not adopted yet: efivarfs
  mount refuses, `/sys/firmware/efi` is absent, Secure Boot mode
  reports `Unknown` (the carried `secure_boot` byte is recorded,
  not trusted), and no fake efivars are substituted.
- **`.bss` rides in the file.** Linux zeroes `.bss` in its
  decompressor; NARF has none and the stub does not clear it, while
  kexec copies exactly `syssize` paragraphs — so the payload carries
  the zero tail. The file is larger than a Linux bzImage of the same
  kernel; trimming waits on a stub that clears `.bss` itself.
- **No BIOS boot.** There is no real-mode setup code behind the
  header; it exists for kexec loaders to parse. GRUB/Limine/UEFI
  paths are unchanged. `kexec_file_load` cannot load this image
  until the stub can honestly claim above-4 GiB placement (see
  the `-c` note above); the userspace loader is the path.
- **x86_64 only.** aarch64 kexec (Image header + DTB) is a later
  slice; aarch64 already has a DTB handoff.

## AP bringup after kexec

The source kernel parks the APs and purgatory runs on one CPU,
which need not
be MADT entry 0 or the lowest APIC ID. Logical CPU ids are
assigned from the running boot CPU, not from firmware order: the
MADT map (`acpi::logical_apic_order`) puts the boot CPU's APIC ID
at logical 0 and every other enabled processor — MADT entry 0
included — at dense logical ids in ascending APIC-ID order, so
`start_aps` brings the firmware boot CPU up as an ordinary AP
instead of leaving it offline (#4158 slice 1, pinned by the
`acpi/madt` smoke). Duplicate APIC IDs in the MADT collapse to
one logical CPU. When NARF is the source kernel, `kexec -e` moves
to its boot CPU before it parks the others, as Linux does: INIT
restarts the firmware boot CPU at the reset vector instead of
making it wait for a SIPI. What is *not* yet verified is the end-to-end
result: that is the guest-kexec harness run (slice 6) at
`--cpus 4`, then real hardware.

## Device state after source-kernel quiesce

The source kernel quiesces its drivers before `kexec -e`, but config space
survives the handoff: a function it left with Bus Master Enable
set — or one no NARF driver ever probes — could DMA into RAM
this kernel has already reused, for the whole window between
enumeration and that driver's probe-time reset. Enumeration
therefore parks inherited mastering on every PCI function it
finds (`pci::park_inherited_mastering`, first bus init only):
`BUS_MASTER` clears, memory/IO decode and INTx state are left
exactly as handed off, and each driver re-enables mastering
only after it owns its DMA rings. Parking stops new DMA
initiation; draining a transfer already in flight at handoff
remains the probe-time device reset. Functions discovered
after enumeration (hotplug rescan, VMD children, SR-IOV VFs,
brcmstb) are parked the same way on registration, fresh
functions only, so a live driver's mastering is never cut
(#4243). What remains in the audit is per-driver reset-first
behaviour and the IOMMU translation state Linux leaves
behind (#4158). The same sweeps park inherited MSI/MSI-X
delivery (`pci::park_inherited_interrupts`, #4268): MSI
Enable clears, MSI-X Function Mask sets and Enable clears,
so re-enabling mastering for DMA cannot re-arm a message
naming the source kernel's APIC/vector; probe
(`prepare_memory_probe`) parks both again. Interrupt
controller state parks the same way: every IOAPIC
redirection entry the source kernel left unmasked is
masked right after the MADT parse, before any route is
programmed (`ioapic::park_inherited`), and each CPU's
LAPIC bring-up masks every LVT entry it does not route
(CMCI/Thermal/PMC/LINT0/LINT1, timer until armed) and
clears TPR, in x2APIC mode as well as xAPIC — enabling
x2APIC does not clear LVTs a source kernel programmed
when x2APIC was already live. Routes are reprogrammed
whole before unmasking, so nothing legitimate is lost;
an inherited pending IRR bit can still deliver once into
the dispatch layer, which counts and masks it.

## NARF → NARF

Kexec is general-purpose, not a Linux-only on-ramp: a
running NARF is a source kernel too, and its drivers,
interrupt routing, and firmware state are exactly what
the target inherits. The parking above is therefore
source-agnostic by design — it assumes nothing about how
well the source kernel quiesced, so the same sweeps cover
Linux→NARF and NARF→NARF. Firmware carryover is likewise
symmetric: a NARF source that adopted EFI runtime
services hands over the same `efi_info`/`SETUP_EFI` state
a Linux source does, and the target records the config
tables (DMI, TPM event log) while keeping runtime
services absent and efivars refusing until adoption is
real (#4269).

The source side is landing separately (loader core +
`kexec_load`/`kexec_file_load` ABI, #4275; staging +
quiesce/jump is its remainder). That quiesce must run like
Linux's `machine_kexec` does, through the seams that already
exist for reboot/power-off: the shutdown hooks and bound
PCI drivers' `shutdown` callbacks
(`power::before_transition`, `pci_device_shutdown`), then
mask every IOAPIC entry and disable the LAPICs, park APs,
and only then jump — and it must not re-run
`ExitBootServices`/`SetVirtualAddressMap` on firmware
state the source kernel already converted. Target-side
parking stays regardless: it is the guarantee, source
quiesce is only politeness.

Before a load attempt on real hardware,
`packaging/kexec-preflight.sh --init-size <bytes>` reports
read-only whether `[pref_address, pref_address+init_size)`
fits one System RAM range of `/sys/firmware/memmap` (the
range source `locate_hole` reads), the Secure Boot state,
kexec-tools presence and version (≥ 2.0.30 for
`pref_address` placement), and the IOMMU group count. It loads
and executes nothing; a READY verdict is not a boot claim.


## Installer script (slices 5+7 prep)

`packaging/kexec-install.sh` is the verify-first front
end for the curl demo path: HTTPS-only download of
bzImage + initrd + SHA256 manifest, hash verification of
both files before any `sudo` step, and a Secure-Boot-on
refusal while the image is unsigned. A detached signature
over the manifest (`--signature-url` + `--pubkey`) is
verified before load, and `--load` refuses an unsigned
image by default; `--allow-unsigned` is the explicit demo
opt-in. Default is dry-run (prints the exact
`kexec -c -l` it would run); `--load` and `--exec` each
need a typed confirmation. No release artifacts are
published yet, so URLs are required arguments and there is
no default download location; signing-key ownership
(slice 5) is still Daniel's call, and the script's hash
gate is not a substitute for it.

## NARF as the loader (NARF-to-NARF, general-purpose)

Kexec is not only Linux-to-NARF: a running NARF is a kexec loader
for the next kernel, NARF or Linux. The compat personality carries
the Linux ABI — `kexec_load` (x86_64 246, aarch64 104) and
`kexec_file_load` (x86_64 320, aarch64 294), `CAP_SYS_BOOT`
checked first (`-EPERM` before `-EINVAL`, as Linux), segment
lists and bzImage setup headers validated by
`boot/protocol/src/kexec.rs`, and the zero page the next kernel
parses built by the same module (e820, cmdline, initramfs, RSDP,
framebuffer, `setup_data`, EFI carryover — the mirror of the
parser above, round-trip tested).

Staging placement is planned by the same module
(`kexec::plan_staging`, #4274): every segment destination must
lie wholly inside one usable e820 range and clear of reserved
ranges, and the staging buffers plus the purgatory / zero-page /
cmdline control block are placed top-down in usable RAM outside
every destination, reserved range, and the running kernel's own
memory — so the purgatory copy can never overwrite its source,
while a destination may still overwrite the running kernel once
quiesce has run. Owning those pages and copying into them is
the next slice; until it lands nothing is staged.

The execute accounting is in `boot/protocol/src/kexec_execute.rs`:
staging ownership is claimed/released exactly once, AP parking is
accounted by APIC id with the BSP at logical 0 (not assumed MADT
CPU 0), DMA/MSI/MSI-X/PME quiesce and reset-first adoption refusal
are audited per function, inherited IOMMU translation must tear
down before the jump, firmware carryover publishes only what the
physical `SETUP_EFI` array proved (runtime adoption and efivars
stay refused, PCR sealing refuses by name), and the sequencer makes
the staging copy the point of no return. The seams that park CPUs,
write config space and jump are not wired yet, so execute still
refuses by name at the syscall surface and no boot claim follows
from the accounting alone.

Refused by name, never approximated: crash-kernel/kdump images
(`KEXEC_ON_CRASH`), preserve-context, foreign-arch images, EFI
runtime-service adoption (carryover is recorded, not adopted),
and — until the staging + quiesce/jump slice lands — execute
itself: a well-formed load returns `-ENOSYS` naming the missing
step rather than staging an image `reboot(LINUX_REBOOT_CMD_KEXEC)`
cannot run, and the execute command itself now routes to the
same named refusal (`-ENOSYS`, logged) for initial-namespace
callers instead of `-EINVAL` as if unknown — child pid
namespaces still get `-EINVAL` from `reboot_pid_ns` and can
never reach the host path. `KEXEC_FILE_UNLOAD` of the (always empty) slot
succeeds, as on Linux. CRIU-context state that cannot survive a
kexec is refused by name, not carried: connected TCP already
refuses in the CRIU socket planner; GPU contexts, io_uring rings
and BPF programs are remainder-issue items for the same
treatment before any restore-after-kexec claim.

## Remainder (#4008)

Remaining device-state tolerance (per-driver reset-first audit,
IOMMU state the source kernel leaves behind; #4158 remainder),
Secure Boot signing (slice 5; installer signature gate landed,
key ownership owed), QEMU guest-kexec then real-hardware
validation (slice 6), publishing the artifacts the installer
downloads (slice 7), the above-4 GiB stub that would let
`kexec_file_load` place the image, and the NARF-as-source half
of general-purpose kexec — `kexec_load`/`kexec_file_load`
syscalls, segment placement (the pure planner is in
`boot/protocol`), purgatory-equivalent copy-and-jump, AP
parking and device quiesce on the exec path, signature policy
(refuse unsigned by default), and a NARF-to-NARF guest harness
— so NARF-to-NARF and NARF-to-Linux work, not only
Linux-to-NARF. kdump is a separate issue when it lands.
