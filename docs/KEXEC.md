# Booting NARF via Linux kexec (bzImage)

NARF can be loaded straight from a running Linux host with `kexec` —
no firmware reboot, disk untouched, and a reboot returns to Linux.
This is the demo/installer path from issue #4008. Status: the
`boot_params` parser and 64-bit entry shim (slices 1+2) and bzImage
image emission (slice 1b) are in tree; the end-to-end guest-kexec
validation (slice 6) has run in CI but has not passed yet: the first
guest-kexec runs died before kexec was even issued (guest busybox
init faulted on AVX under TCG `-cpu qemu64`; harness now uses
`-cpu max`, #4158), so treat the first boot on any machine as a
bring-up experiment, not a supported install path.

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
offset `0x1f1`, verifies the `bzimage_entry64` shim sits at payload
offset `0x200` (where purgatory jumps), and round-trips the written
file through the same header reader the kernel parser uses.

## Load it from Linux

```sh
sha256sum -c narf.sha256        # verify what you downloaded, always
sudo kexec -l /tmp/narf-bzImage --initrd=/tmp/initrd.cpio \
  --append="init=/usr/lib/systemd/systemd root=PARTLABEL=NARF_ROOT"
sync && sudo kexec -e
```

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

- **Not relocatable.** `relocatable_kernel = 0`,
  `pref_address = code32_start` = the 256 MiB link base, 2 MiB
  alignment. The stub runs the image at its link address or a 2 MiB
  multiple above it, never below, so the header does not claim
  otherwise: the range `[256 MiB, 256 MiB + init_size)` must be free
  RAM on the host or `kexec -l` fails visibly. Teaching the stub
  negative deltas is a later slice; only then does the byte become 1.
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
  header; it exists for kexec loaders (`kexec-tools`,
  `kexec_file_load`) to parse. GRUB/Limine/UEFI paths are unchanged.
- **x86_64 only.** aarch64 kexec (Image header + DTB) is a later
  slice; aarch64 already has a DTB handoff.

## AP bringup after kexec

Linux parks the APs and purgatory runs on one CPU, which need not
be MADT entry 0 or the lowest APIC ID. Logical CPU ids are
assigned from the running boot CPU, not from firmware order: the
MADT map (`acpi::logical_apic_order`) puts the boot CPU's APIC ID
at logical 0 and every other enabled processor — MADT entry 0
included — at dense logical ids in ascending APIC-ID order, so
`start_aps` brings the firmware boot CPU up as an ordinary AP
instead of leaving it offline (#4158 slice 1, pinned by the
`acpi/madt` smoke). Duplicate APIC IDs in the MADT collapse to
one logical CPU. What is *not* yet verified is the end-to-end
result: that is the guest-kexec harness run (slice 6) at
`--cpus 4`, then real hardware.

## Device state after Linux quiesce

Linux quiesces its drivers before `kexec -e`, but config space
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
naming Linux's APIC/vector; probe (`prepare_memory_probe`)
parks both again.

Before a load attempt on real hardware,
`packaging/kexec-preflight.sh --init-size <bytes>` reports
read-only whether `[pref_address, pref_address+init_size)`
fits one System RAM range of `/sys/firmware/memmap` (the
range source `locate_hole` reads), the Secure Boot state,
kexec-tools presence, and the IOMMU group count. It loads
and executes nothing; a READY verdict is not a boot claim.


## Installer script (slices 5+7 prep)

`packaging/kexec-install.sh` is the verify-first front
end for the curl demo path: HTTPS-only download of
bzImage + initrd + SHA256 manifest, hash verification of
both files before any `sudo` step, and a Secure-Boot-on
refusal while the image is unsigned. Default is dry-run
(prints the exact `kexec -s -l` it would run); `--load`
and `--exec` each need a typed confirmation. No release
artifacts are published yet, so URLs are required
arguments and there is no default download location;
signing-key ownership (slice 5) is still Daniel's call,
and the script's hash gate is not a substitute for it.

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

Refused by name, never approximated: crash-kernel/kdump images
(`KEXEC_ON_CRASH`), preserve-context, foreign-arch images, EFI
runtime-service adoption (carryover is recorded, not adopted),
and — until the staging + quiesce/jump slice lands — execute
itself: a well-formed load returns `-ENOSYS` naming the missing
step rather than staging an image `reboot(LINUX_REBOOT_CMD_KEXEC)`
cannot run. `KEXEC_FILE_UNLOAD` of the (always empty) slot
succeeds, as on Linux. CRIU-context state that cannot survive a
kexec is refused by name, not carried: connected TCP already
refuses in the CRIU socket planner; GPU contexts, io_uring rings
and BPF programs are remainder-issue items for the same
treatment before any restore-after-kexec claim.

## Remainder (#4008)

Remaining device-state tolerance (per-driver reset-first audit,
IOMMU state Linux leaves behind; #4158 slice 2 remainder),
Secure Boot signing
(slice 5; installer prep landed, key ownership owed), QEMU
guest-kexec then real-hardware validation (slice 6), and
publishing the artifacts the installer downloads (slice 7). Reverse
kexec (NARF → Linux) and kdump are separate issues when those
land.
