# boot — Specification

> Status: **v1.0** (Stage 1 design lock). v0.1 outlined entry
> + handoff; v1.0 locks the bootloader portfolio, the
> measured-boot integration that drivers framework signing
> rests on, and the framebuffer handoff.

## 1. Purpose & scope

**Owns:** Entry point from the bootloader, parsing of memory map /
firmware tables / devicetree, hand-off to `frame::init_bsp`.

**Does NOT own:** CPU configuration beyond what's strictly needed to
reach the hand-off (that's `frame/`), paging after hand-off (`memory/`).

## 2. Assumptions

- Bootloader handed us control in a documented state (Multiboot2 or Xen PVH
  on x86_64, Linux/U-Boot FDT entry on aarch64).
- Kernel image is linked at its runtime virtual address.
- **All data supplied via `BootInfo` is treated as untrusted input.**
  "Documented state" does not mean "correct state." `boot/` validates
  every field before handing off to `frame/` — see `validate_boot_info`
  in §3.

## 3. Public interface

`KernelCmdline::distro_init()` selects the installed distro init for a
`boot-init` kernel from `init=<path>`: `init=/usr/lib/systemd/systemd`
selects systemd, `init=/sbin/openrc-init` selects OpenRC, and
`init=/sbin/init` selects the installed root's conventional init executable. Any other value
selects nothing and the kernel launches the in-tree init and getty. The
`systemd_pid1` / `openrc_pid1` bare flags were removed; they no longer
select anything.

The Ethernet registry consumes repeatable `ifname=ethN:aa:bb:cc:dd:ee:ff`
arguments when naming ports at probe time (net §3).

The native x86_64 EFI application (`cargo narf build efi-image`) embeds its
kernel, initramfs and command line, then produces the existing Multiboot2
handoff. `narf-boot-protocol` (`boot/protocol/`) validates the ELF load plan
and constructs the information block without kernel or EFI dependencies.
The loader's mode bridge supplies EAX=`0x36d76289`, EBX=physical information
pointer, paging off and interrupts disabled. Existing kernel entry, KASLR,
and normalized `BootInfo` consumers are shared with other Multiboot2 loaders.

The loader retains the complete final EFI descriptor map in tag 17, in
addition to the coalesced type-6 map, and preserves the system table through
tag 12. EFI loader code/data, the kernel, initramfs, bridge, information block,
runtime and boot-services regions stay reserved. Boot-services reclamation
requires an explicit firmware-table lifetime audit.

The kernel parses tag 17 in `boot::x86_64::multiboot2` and stores the
descriptor map in `boot::firmware` (bounded to 1024 descriptors,
stride 40–64 bytes). Only each descriptor's 40-byte prefix is stored,
so the stored array's stride is always 40;
`efi_memory_map_descriptor_size()` reports the firmware's original
stride (48 on EDK2-derived firmware), which bounds the Memory
Attributes Table's descriptor size but is never handed to
`SetVirtualAddressMap`. `frame::efi_runtime` then performs
`SetVirtualAddressMap` before `init_mmu`, maps the firmware runtime
regions into a dedicated firmware window, and installs the runtime
table — after which efivarfs serves real variables and the installer
can create a UEFI boot entry from within NARF. Every failure in that
path is non-fatal: boot continues with the runtime unavailable, as
on a non-EFI boot.

The kernel goes to its ELF physical load range when the firmware leaves that
range free. When firmware owns part of it (the ThinkPad P14s Gen 5 AMD holds
ACPI NVS, ACPI tables and a reserved block at 0x179ec000-0x1f46bfff, inside
0x10000000-0x1e807000), the loader places the image a whole number of 2 MiB
steps higher, inside one free range below 4 GiB, and enters at the entry
point plus the same delta. The slot is random among all that fit when the
firmware has EFI_RNG_PROTOCOL, and the lowest otherwise, as Linux's EFI stub
places its kernel (`efi_random_alloc`). If no range fits, the loader returns
an error to firmware. Any Multiboot2 or PVH loader may enter this way: the
stub finds its own address (a call/pop on a stack borrowed from the handoff's
first dword, as Linux's `pvh_start_xen` does), runs in place and skips its
own physical relocation. It halts on an entry below the link address or off
the 2 MiB grid. Command-line
and initramfs bytes are embedded before any administrator signing. Firmware
load options do not override them. Build/install/run instructions and limits
are in `docs/NATIVE_UEFI.md`.

```rust
#[repr(C)]
pub struct RawBootInfo {      // bootloader-supplied, untrusted
    pub magic: u64,
    pub payload: PhysAddr,
}

pub struct BootInfo {         // post-validation, trusted
    pub memory_map: &'static [MemRegion],
    pub acpi_rsdp: Option<PhysAddr>,
    pub devicetree: Option<&'static [u8]>,
    pub cmdline: &'static str,
    pub uart_phys: PhysAddr,  // for console::early_init
    pub uart_virt: VirtAddr,  // for console::remap_to_virtual (set by memory/ during MMU bringup)
    pub uart_clock_hz: Option<u32>, // console UART clock when the platform states one; None = unstated, never invented
}

pub unsafe fn parse_raw(raw: &RawBootInfo) -> Result<BootInfo, BootError>;
// aarch64: parse_raw(raw, low_board) — low_board (image loaded below
// 1 GiB, first GiB Normal-mapped) donates sub-1 GiB /memory to the
// allocator after reserving DTB/initrd/firmware carveouts and spin-table
// release words, so dma-ranges-windowed DMA (Pi EMMC2) can allocate;
// otherwise /memory is clipped to RAM_FLOOR (1 GiB, Device MMIO).
// On an EFI boot the RAM comes from the EFI memory map instead of /memory,
// which also covers the runtime services and the ACPI tables: loader,
// boot-services, conventional and persistent regions that are write-back
// cacheable, without EFI_MEMORY_SP ones unless efi=nosoftreserve. ACPI
// reclaim regions are reported as AcpiReclaimable, never as Usable.
pub fn validate_memory_map(map: &[MemRegion]) -> Result<(), BootError>;
#[no_mangle] pub extern "C" fn _start() -> !; // per-arch entry

// Firmware-table pointers copied out of the (transient) handoff by
// parse_raw, for the later SMBIOS scan (`firmware/smbios/`).
pub struct SmbiosEntryCopy { pub bytes: [u8; 32], pub len: u8 } // zero-padded
pub struct FirmwareHandoff {
    pub efi_system_table: Option<u64>,          // multiboot2 tag 12 (EFI64 ST)
    pub smbios3_entry: Option<SmbiosEntryCopy>, // first tag 13 starting "_SM3_"
    pub smbios_entry: Option<SmbiosEntryCopy>,  // first tag 13 starting "_SM_"
}
pub fn firmware_handoff() -> FirmwareHandoff;   // EMPTY on PVH / before parse_raw;
                                                // aarch64: efi_system_table from /chosen linux,uefi-*

// x86_64: the bootloader's memory map with each entry's raw E820 type
// (multiboot2 mmap / PVH memmap `type`), in its order; feeds
// /sys/firmware/memmap. Empty before parse_raw.
pub struct FirmwareMapEntry { pub start: u64, pub len: u64, pub e820_type: u32 }
pub fn x86_64::firmware_memory_map() -> impl Iterator<Item = FirmwareMapEntry>;

// aarch64: the usable RAM handed to the allocator (the EFI memory map's free
// regions, or DT /memory on a boot without that map, minus every
// reservation), e.g. for "is this firmware table in allocator-owned RAM".
// There is no raw firmware map on aarch64 (Linux arm64 has no
// CONFIG_FIRMWARE_MEMMAP populator either). Empty before parse_raw.
pub fn aarch64::usable_memory_map() -> impl Iterator<Item = MemRegion>;

// efi_systab_init's signature check + efi_config_parse_tables, run by
// parse_raw on the handed-over system table before SetVirtualAddressMap
// and recorded for later consumers (Linux `struct efi`). None = not an
// EFI boot / unreadable system table; a None field = no such entry.
pub const SMBIOS3_TABLE_GUID: [u8; 16];
pub const SMBIOS_TABLE_GUID: [u8; 16];
pub const ACPI_20_TABLE_GUID: [u8; 16];  // efi.acpi20 (RSDP rev 2, XSDT)
pub const ACPI_TABLE_GUID: [u8; 16];     // efi.acpi (RSDP rev 1, RSDT only)
pub struct EfiConfigTables {
    pub smbios3: Option<u64>,       // efi.smbios3
    pub smbios: Option<u64>,        // efi.smbios
    pub tpm_log: Option<u64>,       // efi.tpm_log (LINUX_EFI_TPM_EVENT_LOG_GUID)
    pub tpm_final_log: Option<u64>, // efi.tpm_final_log (EFI_TCG2_FINAL_EVENTS_TABLE_GUID)
    pub acpi20: Option<u64>,       // efi.acpi20
    pub acpi: Option<u64>,          // efi.acpi
}
impl EfiConfigTables {
    // The RSDP address for BootInfo::acpi_rsdp_phys: acpi20 when
    // present, else acpi; None when firmware published neither
    // (DTB-only boot). P0 census: the CI AAVMF image publishes RSDP
    // rev 2 with XSDT only (RsdtAddress = 0, no RSDT).
    pub fn acpi_rsdp(&self) -> Option<u64>;
}
pub fn efi_config_parse_tables(efi_system_table: u64,
                               read: &dyn Fn(u64, &mut [u8]) -> bool)
    -> Option<EfiConfigTables>;
pub fn efi_config_tables() -> Option<EfiConfigTables>;

// kexec (bzImage) firmware carryover (#4269): parse_raw walks the
// setup_data chain and, with efi_info + a SETUP_EFI node, records
// efi_config_tables() from the physical array the node names (the
// systab ConfigurationTable field was converted to the previous
// kernel's runtime VA and is never walked). DMI + TPM event log
// carry over; firmware_handoff() stays EMPTY and EFI runtime
// services stay absent (efivarfs refuses) until adoption maps the
// runtime regions at the previous kernel's virtual addresses.
pub struct KexecFirmware {
    pub systab: u64, pub memmap: u64, pub memmap_size: u32,
    pub memdesc_size: u32, pub secure_boot: u8, // recorded, not policy
    pub setup_data_nodes: u32, pub setup_data_malformed: bool,
}
pub fn kexec_firmware() -> Option<KexecFirmware>; // None off kexec

// kexec execute (#4274): narf_boot::kexec_purgatory builds the
// purgatory page (copy list + entry jump, %rsi = zero page) and
// its identity page tables, which also map the one page of loader
// code that switches to them; narf_boot::kexec_state publishes the
// staged-image bit behind /sys/kernel/kexec_loaded. Staging
// ownership, AP INIT parking, DMA/MSI park, IOMMU teardown and
// the jump live in the userspace syscall surface
// (kexec_load/kexec_file_load/reboot LINUX_REBOOT_CMD_KEXEC).
pub mod kexec_purgatory { /* CopyEntry, locate_destination, build_purgatory,
                             build_identity_tables, map_switch_page */ }
pub mod kexec_state { pub fn kexec_loaded() -> bool; }

// One configuration-table entry by GUID (first match), for the
// parse_raw lookups that keep a table (ESRT, BGRT, MAT):
pub fn find_efi_config_table(efi_system_table: u64, guid: &[u8; 16],
                             read: &dyn Fn(u64, &mut [u8]) -> bool) -> Option<u64>;

// narf_boot::tpm_eventlog — Linux efi_tpm_eventlog_init at handoff:
// keep efi.tpm_log (sizeof(*log_tbl) + size) and, when the main log is
// TCG2, efi.tpm_final_log (16-byte header + nr_events records sized by
// the main log's Spec ID event) out of the page allocator. Nothing is
// kept without a main log.
pub const LINUX_EFI_TPM_EVENTLOG_SIZE: u64;       // 12
pub const EFI_TCG2_FINAL_EVENTS_TABLE_SIZE: u64;  // 16
pub struct FinalEventsLog { pub phys: u64, pub nr_events: u64,
                            pub size: u64 }       // efi_tpm_final_log_size
pub struct TpmEventLog { pub log: u64, pub log_size: u64,
                         pub final_log: Option<FinalEventsLog> }
impl TpmEventLog {
    pub fn log_reservation(&self) -> Option<(u64, u64)>;   // page-rounded
    pub fn final_reservation(&self) -> Option<(u64, u64)>;
}
pub enum Note { LogUnreadable { phys: u64 }, LogNotKept { phys: u64, size: u64 },
                FinalAbsent, FinalInvalid, FinalUnreadable { phys: u64 },
                FinalUnparsable, FinalNotKept { phys: u64, size: u64 } } // Display = Linux text
pub fn init(tables: &EfiConfigTables, read: &dyn Fn(u64, &mut [u8]) -> bool)
    -> (Option<TpmEventLog>, Option<Note>);
pub fn handoff() -> Option<TpmEventLog>;         // what parse_raw kept
pub fn note() -> Option<Note>;
```

`frame::measure` ingests the firmware log from `tpm_eventlog::handoff()`
as Linux's `tpm_read_log_efi` reads `efi.tpm_log`: the main log whole,
then the final-events records past `final_events_preboot_size`, reading
only the kept ranges. Without a kept main log nothing is ingested.

Multiboot2 tag 13's payload is `u8 major, u8 minor, u8 reserved[6]`
followed by the loader's copy of the entry-point structure (Limine:
`tag->size = 16 + entry->length`, one tag per entry point found); at
most 32 bytes are kept. A zero tag-12 pointer is treated as absent.

`KernelCmdline::console_loglevel()` evaluates `quiet` (4), `debug` (10), and
`loglevel=N` (clamped to 1..15) in command-line order and returns the final
explicit threshold, or `None` when no verbosity token was supplied.

`KernelCmdline::dyndbg_print(module)` is the boot-time form of Linux dynamic
debug: `<module>.dyndbg=<flags>` tokens apply in command-line order (`+p`
enables, `-p` disables, `=<flags>` sets exactly, so `=p` enables and `=_`
disables; other flag letters are ignored; surrounding quotes are stripped).
It returns whether the module's debug messages print, default `false` as for
`pr_debug`/`dev_dbg`. The quoted `dyndbg="module <name> +p"` query form is not
supported, since the command line splits on whitespace.

**Cmdline store contract (per-arch `parse_raw`):** the bootloader-supplied
command line is copied into a static 2048-byte buffer (`CMDLINE_CAP`,
matching Linux's `COMMAND_LINE_SIZE`); the store keeps at most
`CMDLINE_CAP - 1` bytes. On x86_64 both readers hand the store the whole
string up to that buffer: multiboot2 up to its tag size, PVH (QEMU
`-kernel`) up to `CMDLINE_CAP`, as Linux's PVH entry feeds `cmdline_paddr`
to the same `COMMAND_LINE_SIZE` copy (a 512-byte PVH scan previously cut
long `test_subsystem=` lists silently). On aarch64 the source is the FDT
`/chosen/bootargs`, extracted by `narf-firmware-fdt` at the same 2048-byte
cap (`BOOTARGS_CAP`). Truncation is never silent: the aarch64 store
records it (`narf_boot::aarch64::cmdline_truncated()`) and prints a
warning naming the sizes to the boot UART at store time (#960 — a
256-byte cap previously dropped trailing tokens, including the test
harness's `test_subsystem_exclude=`, without a trace).

`narf_boot::dtb_crc::{record(phys, blob), boot_crc(phys, len) -> Option<u32>}`:
the aarch64 `parse_raw` records `crc32_be(~0, blob)` over the DTB's
`fdt_totalsize` bytes as soon as it has the blob (Linux
`early_init_dt_verify` → `of_fdt_crc32`); `/sys/firmware/fdt` is published
only while the blob still matches it.

`narf_boot::esrt::{find, carve, reserved}`: with an EFI system table and
memory map in the handoff, `parse_raw` applies `efi_esrt_init`'s checks to
the ESRT and, when it lies in `EfiBootServicesData`, keeps its page-rounded
range out of usable RAM before `frame/` donates it (`efi_mem_reserve`): x86_64
returns a copy of the bootloader map with the range split out as `Kernel`
(`firmware_memory_map()` keeps the raw E820 view), aarch64 subtracts it with
the DTB and initrd reservations. `reserved()` reports the range. The ESRT is
optional: a table that fails the checks, or a map with no room, is skipped.

`narf_boot::bgrt::{find, accepted}` does the same for the ACPI BGRT
(`efi_bgrt_init`): the RSDP from the EFI configuration table, the first
BGRT in its XSDT (RSDT for a revision 1 RSDP), at least 56 bytes, version
0 or 1, image type 0, a non-null image in boot-services data (and inside
that descriptor) or ACPI reclaim memory, and a `BM` header giving the image
size. The page-rounded image is kept out of usable RAM like the ESRT, and
`accepted()` returns the table only when it was (or the image is empty),
for `/sys/firmware/acpi/bgrt/`.

```rust
// narf_boot::memattr — EFI Memory Attributes Table at handoff
// (Linux efi_config_parse_tables MEMATTR row + efi_memattr_init).
pub struct MemAttr { pub phys: u64, pub size: u64 }    // efi_mem_attr_table, tbl_size
impl MemAttr { pub fn reservation(&self) -> Option<(u64, u64)>; } // page-rounded
pub enum Refused {
    Unreadable { phys: u64 },                           // "Failed to map"
    Rejected { phys: u64, version: u32, descriptor_size: u32,
               entry_count: u32, error: narf_efi::memattr::TableError },
    NotKept(MemAttr),                                   // no room to reserve
}
pub fn find(efi_system_table: u64, stride: usize,
            read: &dyn Fn(u64, &mut [u8]) -> bool) -> Option<Result<MemAttr, Refused>>;
pub fn handoff() -> Option<Result<MemAttr, Refused>>;
```

With an EFI system table and memory map in the handoff, `parse_raw` looks the
table up through the configuration table, applies `efi_memattr_init`'s header
checks (version ≤ 2, descriptor size in [40, memory-map stride], at most 64k
entries) and keeps the table's page-rounded range out of usable RAM, whatever
its memory type (x86_64: a further copy of the map with the range split out
as `Kernel`; aarch64: one more reservation). `handoff()` is `Ok` only for a
table that was kept; `frame/`'s `efi_runtime` reads it from there when it maps
the firmware window, and reports an `Err` as Linux's `efi_memattr_init` does.
The table is optional: a refused table, or a map with no room, never fails the
boot.

**Handoff validation checks (binding):**

1. Every retained memory-map region is non-empty, its end address does
   not overflow, and no two retained regions overlap.
2. The bootloader's advertised map must fit the architecture's bounded
   early-boot storage. Overflow is rejected, never silently truncated.
3. At least one usable RAM region ≥ 1 MiB (a smaller RAM-only system
   cannot boot NARF).
4. An RSDP pointer is accepted only from a protocol-defined field:
   PVH's `rsdp_paddr` or a bounded Multiboot2 ACPI tag. The ACPI
   subsystem validates the RSDP signature, length, and checksum before
   following any child table.
5. A DTB pointer, if present, has valid magic (`0xD00DFEED`) and a
   sane total size (≤ 2 MiB).
6. FDT `/memreserve/`, `/reserved-memory`, DTB storage, and initramfs
   storage are subtracted before usable RAM is exposed.
7. The kernel image is excluded independently using linker-provided
   physical bounds when `frame/` initializes the allocator. This is
   necessary for PVH/E820 maps, which legitimately describe the
   loaded kernel's containing RAM range as usable.

Raw PC firmware maps need not be page-aligned. Allocators round usable
range starts up and ends down before issuing frames.

A failed validation panics in `boot/` *before* any subsystem
consumes the data; this prevents a malicious or buggy bootloader
from turning into a kernel-side memory-corruption primitive.


aarch64 ACPI boot (#3222): `aarch64::early_efi_rsdp` records the EFI
handoff + configuration tables before `parse_raw` so the frame can
parse MADT/GTDT/SPCR and consume ACPI live (ACPI-preferred, DT
fallback); `aarch64::select_spcr_console` adopts an SPCR PL011 as
the boot console when the boot page tables map it Device. A
devicetree with no usable UART and no EFI handoff selects no
UART at all (`ConsoleKind::None`, Pixel 7/GS201 #5675), and a
presentable, geometry-valid `simple-framebuffer` node becomes
`BootInfo::framebuffer` with its region reserved out of the
allocator.

## 4. Invariants & safety properties

- `BootInfo` is consumed exactly once; never dangles.
- Boot-only code is in its own linker section, reclaimed as free memory
  after `frame::init_bsp` returns. **The linker scripts in
  `build/arch-{x86_64,aarch64}.ld` define a `.boot` section and
  include a static assertion that `.boot` precedes `.text` and `.data`
  in the loaded image** — without this the reclamation guarantee is
  unverifiable.
- **Console is live before MMU enable, and survives it.** `boot/`
  calls `console::early_init(uart_phys, kind)` as its second
  operation (after memory-map parse), so any panic during the
  bring-up sequence is visible. When `memory/` takes the MMU on, it
  must call `console::remap_to_virtual(uart_virt)` inside the
  critical section per `console/` §3.1. `boot/` is responsible for
  passing both the physical UART base and the kernel-virtual UART
  base to `memory/` as part of the MMU-bringup input.
- **The EFI configuration table is walked by physical address only
  before `SetVirtualAddressMap`.** The transition converts the system
  table's `ConfigurationTable` pointer to its runtime virtual address
  (EDK2 `RuntimeDriverSetVirtualAddressMap`; the entries' table
  pointers stay physical). Linux reads the tables in `efi_init`, before
  the transition; `parse_raw` does the same for the Memory Attributes
  Table, the ESRT, the BGRT, the `efi_config_parse_tables` entries
  (`efi_config_tables`) and the TPM event logs (`tpm_eventlog`), and
  records what it found. A walk after
  the transition must first map the pointer back through the final
  memory map's runtime descriptors, as `/sys/firmware/efi` does. A table
  that may live in RAM the allocator is given (`EfiBootServicesData`) is
  kept out of the allocator by `parse_raw`, before `frame/` builds it
  (Linux `efi_mem_reserve` / `memblock_reserve`).

## 5. Architecture notes

### x86_64
- Limine supplies Multiboot2 for existing UEFI media and explicit legacy packages;
  QEMU direct boot uses Xen PVH. Both enter the same 32-bit kernel stub.
- The Stage-5 native EFI loader also supplies Multiboot2, with a small
  64-bit-to-32-bit mode bridge. It embeds all boot payloads in one PE image.
- Memory map, RSDP copy, initramfs and framebuffer use the corresponding
  Multiboot2 tags. Native EFI inspects active GOP framebuffers without
  changing display mode, preferring one marked as a firmware console output.
  It accepts packed 32-bit BGRX, including its explicit bitmask encoding.

### aarch64
- Direct Linux/U-Boot FDT entry and the `BOOTAA64.EFI` removable-media
  loader are supported. The loader obtains the standard EFI DTB
  configuration table, validates the kernel's ELF64 headers and loads its
  `PT_LOAD` segments at their physical addresses. It verifies a
  build-time-bound BLAKE2b-512 digest of the complete kernel over the very
  bytes it loads, the headers included, not over another read of the file. A
  missing binding or mismatch is fatal. A refusal at any step returns every
  page the loader allocated, so the firmware's next boot option finds the
  load range free. The loader then exits Boot Services and enters the same
  Linux-compatible ABI. ACPI-only firmware publishes no DTB
  configuration table (ACPI and DT are mutually exclusive on
  ArmVirtQemu-class firmware), so when an ACPI table is present without a
  DTB the loader synthesizes a minimal DTB — `/memory` from the EFI memory
  map's usable-after-ExitBootServices ranges, merged, plus an empty
  `/chosen` for the EFI handoff — and boots through it; neither table is
  fatal (`MissingDtb`).
- Entry: physical address `0x4008_0000`, MMU off, X0 = DTB physical
  address (Linux/U-Boot ABI).
- Memory map + reserved regions from the FDT `/memory` and
  `/reserved-memory` nodes.
- The `BOOTAA64.EFI` loader writes the final EFI memory map and the
  system-table address into `/chosen` as `linux,uefi-mmap-start`,
  `linux,uefi-mmap-size`, `linux,uefi-mmap-desc-size`,
  `linux,uefi-mmap-desc-ver`, and `linux,uefi-system-table`; the
  kernel copies the map in `parse_raw` and performs the same
  `SetVirtualAddressMap` transition as x86_64 (after `init_mmu`,
  through the TTBR0 identity map).
- The early scan accepts FDT v17+, obtains the command line and Linux
  initrd range from `/chosen`, and subtracts both `/memreserve/` and
  static `/reserved-memory/*/reg` ranges before exposing usable RAM.
  DTB and initrd storage are also excluded from the usable map.

## 6. Dependencies

- **Consumes:** `build/` (linker scripts — the `.boot` section
  definition and `.boot before .text` assertion live in
  `arch-{x86_64,aarch64}.ld`; without this the reclamation guarantee
  is unverifiable), `arch/` (trait implementations), `crypto/` (Stage 4:
  SHA-256/BLAKE3 for measured-boot hash chain).
- **Provides to:** `frame/`, and through it everything.

## 7. Stage assignment

Stage 1.

## 8. Resolved decisions

### 8.1 Bootloader portfolio (resolved)

**Current portfolio:** Limine-backed x86_64 media/legacy packages, default
self-contained x86_64 native EFI packages, aarch64 EFI/FDT, and Xen PVH direct boot
for x86_64 CI. All normalize through the same `BootInfo` consumed by `frame/`.

- **Limine** remains the existing x86_64 media bootloader: well-maintained,
  modern, supports the protocol features we care about
  (high-half kernel, KASLR, Smarter ACPI handoff).
- **Native EFI** is built with `cargo narf build efi-image`; its standard
  Multiboot2 handoff reuses the existing kernel entry. It is not yet the
  default for existing media or distribution-package commands.
- **Xen PVH** is QEMU's x86_64 `-kernel` direct-load path; it lets cargo narf
  boot fresh kernels without re-imaging. Multiboot2 remains supported for
  Limine, GRUB and the native EFI application.
- **UEFI loader** on aarch64 is the SystemReady-compatible removable
  media path and is boot-gated with AAVMF; `-kernel` direct entry
  remains the fast functional-test path. Native packages may place the kernel
  beside the loader under `EFI/NARF`; removable media retains `boot/narf-frame`.
  Both layouts use a loader bound to that exact kernel before any optional
  Authenticode signing.

The three loaders converge on `RawBootInfo` before any
NARF-specific code runs; downstream subsystems see only the
unified structure.

### 8.2 Measured boot / TPM (resolved)

**Decision (was open):** **TPM measured boot is mandatory in
release builds, optional in dev/CI builds.**

Release builds:
- PCR 7 captures Secure Boot state (UEFI standard).
- PCR 14 captures the kernel image SHA-256.
- PCR 15+ are reserved for per-driver firmware measurement
  (see `security-model/spec` §10.3).

The kernel CA root key (signing chain in `security-model/`
§9) is sealed against PCRs 7 + 14. Bootloader compromise is
caught at unseal time; kernel modification is caught at
PCR 14 mismatch.

Dev/CI builds boot without TPM (no `narf.modules.allow_unsigned`
loosening). The CA root is read from an unsealed location;
modules sign with a CI-only CA. Production images explicitly
re-key.

### 8.3 Framebuffer handoff (resolved)

**Decision (was open):** **bootloader provides framebuffer
descriptor in `RawBootInfo`**; `console/` consumes it during
its `Stage::Early` init. Limine fills `framebuffer = Some(fb)`;
UEFI-stub fills from GOP; multiboot2 fills from the framebuffer
tag.

If no framebuffer is described (serial-only QEMU), `console/`
runs serial-only. The framebuffer console is opt-in based on
the descriptor's presence.

`graphics/` (the FB renderer) takes over the framebuffer at
Stage::Late once a real driver (bochs-display, virtio-gpu) is
probed. Until then, `console/` owns the linear FB at the
boot-mapped address.

## 9. RawBootInfo entry wrapper

The implemented entry wrapper in `boot/src/info.rs` is two 64-bit fields.
Architecture assembly constructs it from registers and passes it to Rust;
it is not a serialized copy of the normalized `BootInfo` structure.

```rust
#[repr(C)]
pub struct RawBootInfo {
    pub magic: u64,
    pub payload: PhysAddr,
}
```

`magic` and `payload` identify the protocol-specific structure: Multiboot2
magic plus information pointer, PVH's start-info pointer (identified by its
payload magic), or the FDT handoff. Multiboot2 tags and FDT properties carry
the extensible payload. The earlier inline `NARFBOOT` structure documented
here was never the implemented entry ABI. This correction does not change
the kernel's register or struct layout.

## 10. Open questions

- NARF's UEFI loader publishes `LINUX_EFI_TPM_EVENT_LOG_GUID` as
  Linux's EFI stub does (`build/uefi-loader/src/tpm.rs`, a port of
  `efi_retrieve_eventlog`: `GetEventLog`, a copy in ACPI-reclaim pool,
  `final_events_preboot_size`), built by the same
  `narf_efi::tcg2::LinuxEventLogPlan` the handoff's sizing shares. GRUB's
  Multiboot2 path and Limine do not: with only the firmware's
  final-events table there is no main log, so, as in Linux, no firmware
  log is kept or ingested on those boots.
- `EFI_CC_FINAL_EVENTS_TABLE_GUID` (Linux `CCFinalLog`, also
  `efi.tpm_final_log`) is not recorded: its records carry
  measurement-register indices, which the PCR shadow does not model.
