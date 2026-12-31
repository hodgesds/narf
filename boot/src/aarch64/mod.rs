// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 U-Boot / FDT handoff.
//!
//! Entry: `x0` holds the physical address of a device tree blob. The
//! bootloader hands that to `frame::_start`, which packs it into a
//! `RawBootInfo` and calls `parse_raw`.

use narf_memory::{PhysAddr, VirtAddr};

use crate::info::{
    validate_memory_map, BootError, BootInfo, FramebufferInfo, MemRegion, MemRegionKind,
    RawBootInfo,
};
use narf_firmware_fdt::{Reservation, ReservedRegion};

/// DTB magic per Devicetree Specification (big-endian on the wire).
pub const DTB_MAGIC_BE: u32 = 0xd00d_feed;

/// QEMU `virt` machine's PL011 base MMIO address.
pub const PL011_QEMU_VIRT: u64 = 0x0900_0000;

/// Lowest physical address handed to the allocator on a board the loader
/// did NOT put below 1 GiB. The boot page tables map RAM for the kernel
/// from 0x4000_0000 (`lo_L1[1]` / `hi_L1[1]` in boot.S), which is where
/// QEMU virt's RAM starts, and its first GiB is Device MMIO — a `/memory`
/// range reaching below the floor there is not RAM the kernel can touch.
///
/// On a low-loaded board (`low_board`, the Raspberry Pi 4) boot.S maps the
/// first GiB Normal in both halves instead, so [`parse_raw`] keeps it: it
/// is the only RAM inside the EMMC2 `dma-ranges` window (CPU `[0, 1 GiB)`),
/// and excluding it left every masked DMA allocation unsatisfiable, so
/// SD stayed on PIO. The occupants are accounted before donation: the
/// DTB, initrd, `/memreserve/` and `/reserved-memory` ranges are already
/// subtracted by `normalize_memory_map`, spin-table release words are
/// reserved explicitly, the original `Image` copy is dead once boot.S
/// has copied it to its link address, and the buddy never hands out the
/// first MiB (`LOW_RESERVED_BYTES`). Linux likewise memblock-reserves
/// the spin tables and donates the rest of the low bank
/// (`arm64_memblock_init`).
pub const RAM_FLOOR: u64 = 0x4000_0000;

/// Base of the high-VA Device window `boot.S` maps (`hi_L1[0]`, and on a
/// low-loaded board `hi_L1[3]`): `phys | KERNEL_PHYS_OFFSET`.
const DEVICE_WINDOW_VIRT: u64 = 0xFFFF_FF80_0000_0000;

/// Physical base of the boot console UART. Starts at QEMU virt's and is
/// replaced by [`select_console`]; [`uart_putc`] and [`parse_raw`] read it.
static CONSOLE_PHYS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(PL011_QEMU_VIRT);

/// UARTCLK of the boot console in Hz, 0 when the devicetree states no
/// rate. Starts at QEMU virt's, matching [`CONSOLE_PHYS`]'s start.
static CONSOLE_CLOCK_HZ: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(24_000_000);

/// Whether the boot console is the BCM2835 mini-UART rather than a
/// PL011 ([`select_console`] records it; [`uart_putc`] reads it so
/// boot warnings use the right register model).
static CONSOLE_IS_AUX: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether there is no boot UART at all ([`select_console`]
/// found a devicetree describing none the early console can
/// drive — Pixel 7/GS201, #5675). [`uart_putc`] is then a
/// no-op: the QEMU PL011 address is some other device there.
static CONSOLE_NONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether the boot page tables map `base` as Device memory. QEMU virt's
/// layout maps the first GiB Device; a board the loader put below 1 GiB
/// (`low_board`, see `frame::aarch64::loaded_low`) has RAM there and its
/// MMIO in the fourth GiB instead. Nothing else is mapped until `ioremap`.
pub fn boot_device_window(base: u64, low_board: bool) -> bool {
    if low_board {
        (0xC000_0000..0x1_0000_0000).contains(&base)
    } else {
        base < RAM_FLOOR
    }
}

/// Pick the boot console from the devicetree: the UART `/chosen`
/// `stdout-path` names — a PL011, or the BCM2835 mini-UART on a Pi
/// whose firmware routes the console there — or failing that the
/// first enabled PL011
/// ([`narf_firmware_fdt::console::stdout_console_node`]), as long as
/// the boot page tables map it Device ([`boot_device_window`]).
/// Otherwise QEMU virt's [`PL011_QEMU_VIRT`], which is what NARF
/// always used. Records the choice for [`parse_raw`] and returns
/// its base, family and UARTCLK — the clock only when the tree
/// states a rate (QEMU virt's 24 MHz on the fallback base; `None`
/// on the Pi 4, whose tree states none for either family).
///
/// # Safety
/// As [`locate_dtb`]: called on the boot CPU before the boot identity map is
/// dropped, with the devicetree the loader passed still in place.
pub unsafe fn select_console(
    raw: &RawBootInfo,
    low_board: bool,
) -> (
    PhysAddr,
    Option<u32>,
    narf_firmware_fdt::console::ConsoleKind,
) {
    const MAX_DTB_SIZE: usize = 4 * 1024 * 1024;
    // SAFETY: caller contract.
    let blob = unsafe { locate_dtb(raw) }
        // SAFETY: the loader's devicetree, readable through the boot map; the
        // parser checks the magic and caps the size.
        .and_then(|p| unsafe { narf_firmware_fdt::discover(p.raw() as usize, MAX_DTB_SIZE) });
    let node = blob
        .and_then(narf_firmware_fdt::console::stdout_console_node)
        .filter(|node| boot_device_window(node.base, low_board));
    let (base, clock_hz, kind) = match node {
        Some(node) => (node.base, node.clock_hz, node.kind),
        // A devicetree that describes no usable UART is a board
        // fact, not a missing handoff: GS201's Exynos UARTs are
        // disabled and there is no PL011, so falling back to
        // QEMU virt's PL011 address would poke an unrelated
        // device (#5675). The framebuffer console is the output.
        // An EFI handoff is the exception: SPCR may still name
        // the console UART, and the fallback stands until it
        // does. No devicetree at all keeps the QEMU fallback.
        None if blob.is_some_and(|b| narf_firmware_fdt::chosen_efi_params(b).is_none()) => {
            (0, None, narf_firmware_fdt::console::ConsoleKind::None)
        }
        None => (
            PL011_QEMU_VIRT,
            Some(24_000_000),
            narf_firmware_fdt::console::ConsoleKind::Pl011,
        ),
    };
    CONSOLE_PHYS.store(base, core::sync::atomic::Ordering::Relaxed);
    CONSOLE_CLOCK_HZ.store(clock_hz.unwrap_or(0), core::sync::atomic::Ordering::Relaxed);
    CONSOLE_IS_AUX.store(
        kind == narf_firmware_fdt::console::ConsoleKind::Bcm2835Aux,
        core::sync::atomic::Ordering::Relaxed,
    );
    CONSOLE_NONE.store(
        kind == narf_firmware_fdt::console::ConsoleKind::None,
        core::sync::atomic::Ordering::Relaxed,
    );
    (PhysAddr::new(base), clock_hz, kind)
}

/// Early EFI/ACPI discovery for the aarch64 boot arm (#3222):
/// record the EFI handoff + configuration tables from the DTB
/// `/chosen` properties before `parse_raw`, so the frame can parse
/// MADT/GTDT/SPCR and drive the GIC from ACPI (ACPI-preferred, DT
/// fallback) instead of probing the GIC from DT first and only
/// publishing ACPI discovery afterwards. `parse_raw` repeats the
/// recording idempotently. `None` on a DT-only boot, when firmware
/// published no ACPI GUID, or when the RSDP sits outside the
/// direct map the early table walk can read (the later, post-MMU
/// parse still gets its chance; DT decides the GIC meanwhile).
///
/// # Safety
/// As [`locate_dtb`]: boot CPU, boot identity map installed, the
/// loader's devicetree untouched, single-threaded.
pub unsafe fn early_efi_rsdp(raw: &RawBootInfo) -> Option<PhysAddr> {
    const MAX_DTB_SIZE: usize = 4 * 1024 * 1024;
    // SAFETY: caller contract.
    let blob = unsafe { locate_dtb(raw) }
        // SAFETY: the loader's devicetree, readable through the boot
        // map; the parser checks the magic and caps the size.
        .and_then(|p| unsafe { narf_firmware_fdt::discover(p.raw() as usize, MAX_DTB_SIZE) })?;
    store_efi_handoff(blob);
    let read = crate::esrt::early_reader(narf_memory::direct_map_phys_end());
    // SAFETY: single-threaded boot, before any reader runs.
    unsafe { crate::firmware::record_efi_config_tables(&read) };
    let rsdp = crate::firmware::efi_config_tables()?.acpi_rsdp()?;
    (rsdp != 0 && rsdp < narf_memory::direct_map_phys_end()).then(|| PhysAddr::new(rsdp))
}

/// Adopt an SPCR-described PL011 as the boot console (#3222 P4):
/// ACPI-preferred means the firmware console UART wins over the
/// DT/QEMU-virt default when the boot page tables map it Device.
/// Returns whether the base was adopted; `parse_raw` then reports
/// it as `uart_phys` like a DT-selected console.
pub fn select_spcr_console(base: u64, low_board: bool) -> bool {
    // A DT-selected mini-UART console is a board whose firmware
    // routes stdout there; the console backend refuses a kind
    // switch mid-boot, and SPCR does not override that board fact.
    if base == 0
        || !boot_device_window(base, low_board)
        || CONSOLE_IS_AUX.load(core::sync::atomic::Ordering::Relaxed)
    {
        return false;
    }
    CONSOLE_PHYS.store(base, core::sync::atomic::Ordering::Relaxed);
    // SPCR states no UARTCLK; none is invented (firmware baud stands).
    CONSOLE_CLOCK_HZ.store(0, core::sync::atomic::Ordering::Relaxed);
    CONSOLE_IS_AUX.store(false, core::sync::atomic::Ordering::Relaxed);
    CONSOLE_NONE.store(false, core::sync::atomic::Ordering::Relaxed);
    true
}

fn console_phys() -> u64 {
    CONSOLE_PHYS.load(core::sync::atomic::Ordering::Relaxed)
}

fn console_clock_hz() -> Option<u32> {
    match CONSOLE_CLOCK_HZ.load(core::sync::atomic::Ordering::Relaxed) {
        0 => None,
        hz => Some(hz),
    }
}

/// Drop the part of each `/memory` range below [`RAM_FLOOR`], compacting
/// the survivors to the front. Returns how many remain.
fn clip_to_ram_floor(memory: &mut [Reservation]) -> usize {
    let mut kept = 0;
    let mut i = 0;
    while i < memory.len() {
        let r = memory[i];
        let end = r.addr.saturating_add(r.size);
        let start = r.addr.max(RAM_FLOOR);
        if end > start {
            memory[kept] = Reservation {
                addr: start,
                size: end - start,
            };
            kept += 1;
        }
        i += 1;
    }
    kept
}

/// Maximum number of normalized memory regions handed to the framekernel.
pub const MAX_MEM_REGIONS: usize = 64;

/// Most RAM ranges taken from the EFI memory map. Below
/// [`MAX_MEM_REGIONS`], so that the reservations have room to split them.
const MAX_EFI_RAM_RANGES: usize = 48;

/// Most pieces one RAM range may fall into, and most entries read from
/// each devicetree list of ranges. 64 because panther's static
/// `/reserved-memory` alone has 23 regions inside the first RAM
/// GiB (#5675); truncating that list would donate modem/TEE/
/// bootloader carveouts to the allocator.
const MAX_DT_RANGES: usize = 64;

/// RAM before the reservations are cut out: the EFI memory map's usable
/// ranges, or the devicetree's `/memory`. Static, as it is too large for
/// the boot path's stack frames.
static mut RAM_RANGES: [Reservation; MAX_DT_RANGES] =
    [Reservation { addr: 0, size: 0 }; MAX_DT_RANGES];

static mut MEMORY_MAP: [MemRegion; MAX_MEM_REGIONS] = [MemRegion {
    start: PhysAddr::new(0),
    len: 0,
    kind: MemRegionKind::Reserved,
}; MAX_MEM_REGIONS];
static mut MEMORY_MAP_LEN: usize = 0;

/// The usable RAM the boot handoff gave the allocator: the EFI memory map's
/// usable ranges, or DT `/memory` on a boot without one, minus every
/// reservation (memblock after `early_init_fdt_scan_reserved_mem`).
/// Empty before `parse_raw` or when it failed.
pub fn usable_memory_map() -> impl Iterator<Item = MemRegion> {
    // SAFETY: written once by `parse_raw` on the single-threaded boot path
    // before any reader runs; only read afterwards.
    let len = unsafe { core::ptr::addr_of!(MEMORY_MAP_LEN).read() }.min(MAX_MEM_REGIONS);
    (0..len)
        .map(|i| {
            // SAFETY: as above; `i < len <= MAX_MEM_REGIONS`.
            unsafe {
                core::ptr::addr_of!(MEMORY_MAP)
                    .cast::<MemRegion>()
                    .add(i)
                    .read()
            }
        })
        .filter(|r| r.kind == MemRegionKind::Usable)
}

/// Backing buffer for the bootloader-supplied command-line. Copied
/// out of the DTB during `parse_raw`, then borrowed as a `&'static
/// str` for the rest of boot.
///
/// Sized to match Linux's `COMMAND_LINE_SIZE` (2048 on arm64) and the
/// x86_64 store, so the full cmdline survives into `/proc/cmdline` —
/// userspace (systemd's `systemd.*` params, etc.) reads its own
/// tokens from there, so any truncation here silently drops them.
/// The test harness's tokens ride the same string: on affected-filter
/// runs cargo narf appends `test_subsystem=<~430-byte list>
/// test_subsystem_exclude=drivers/gpu` (~480 bytes), and the previous
/// 256-byte cap silently ate the exclude token — and the last wanted
/// subsystems — on this arch only (#960).
const CMDLINE_CAP: usize = 2048;
static mut CMDLINE_BYTES: [u8; CMDLINE_CAP] = [0; CMDLINE_CAP];
static mut CMDLINE_LEN: usize = 0;
static mut CMDLINE_TRUNCATED: bool = false;

/// Borrow the DTB-supplied command line as a `&'static str`.
///
/// The bytes come from `/chosen/bootargs`, which is where QEMU's `-append`
/// lands on aarch64 — `parse_raw` already copies them into [`CMDLINE_BYTES`]
/// for `BootInfo::cmdline`. This accessor exists because the crate-level
/// [`crate::cmdline`] had no aarch64 arm and returned `""` unconditionally, so
/// every cmdline-driven feature was silently inert on this architecture even
/// though the parsing worked. The visible symptom was
/// `cargo narf test test --subsystem <name>` filtering nothing on aarch64: cargo narf
/// passes the filter as `test_subsystem=` via `-append`, the kernel read an
/// empty cmdline, and `run_all_and_exit()` was taken every time — quietly, with
/// the run still reporting success.
///
/// Empty before `parse_raw` runs, or when the DTB carried no `bootargs`.
#[must_use]
pub fn cmdline() -> &'static str {
    // SAFETY: written once by `parse_raw` on the single-threaded boot path,
    // immutable afterwards — the same contract the x86_64 arm documents.
    unsafe {
        let len = *core::ptr::addr_of!(CMDLINE_LEN);
        let bytes =
            core::slice::from_raw_parts(core::ptr::addr_of!(CMDLINE_BYTES).cast::<u8>(), len);
        core::str::from_utf8(bytes).unwrap_or("")
    }
}

/// Whether the stored cmdline was truncated by [`store_cmdline`]
/// because the DTB's `bootargs` exceeded the buffer. Recorded on
/// every store, so it always describes the currently stored string.
///
/// Truncation also emits a warning on the boot UART at store time
/// (see [`warn_cmdline_truncated`]); this flag exists so the outcome
/// is observable programmatically — and testable — after the fact.
#[must_use]
pub fn cmdline_truncated() -> bool {
    // SAFETY: same single-writer contract as `cmdline()`.
    unsafe { *core::ptr::addr_of!(CMDLINE_TRUNCATED) }
}

/// Copy a DTB-supplied cmdline byte slice into the static backing
/// buffer. Truncates at `CMDLINE_CAP - 1` bytes, mirroring the
/// x86_64 store's contract.
///
/// Truncation is LOUD, never silent (#960): the store records it in
/// [`cmdline_truncated`] and prints a warning to the boot UART.
/// Because the FDT layer's cap (`narf_firmware_fdt::BOOTARGS_CAP`)
/// equals `CMDLINE_CAP`, a value clipped there arrives here at full
/// width and trips this same warning — one check at the single
/// consumer covers both layers.
///
/// # Safety
/// Single-threaded boot path: caller must invoke before any other
/// thread observes `cmdline()`.
unsafe fn store_cmdline(src: &[u8]) {
    let kept = src.len().min(CMDLINE_CAP - 1);
    let truncated = kept < src.len();
    // SAFETY: single-threaded boot initialization owns the statics.
    unsafe {
        let dst = &mut *core::ptr::addr_of_mut!(CMDLINE_BYTES);
        dst[..kept].copy_from_slice(&src[..kept]);
        core::ptr::addr_of_mut!(CMDLINE_LEN).write(kept);
        core::ptr::addr_of_mut!(CMDLINE_TRUNCATED).write(truncated);
    }
    if truncated {
        warn_cmdline_truncated(src.len(), kept);
    }
}

/// Fixed-capacity `core::fmt::Write` sink for the truncation
/// warning's single line — the boot crate has no allocator-backed
/// formatting path at `parse_raw` time.
#[derive(Debug)]
struct LineBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> LineBuf<N> {
    fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> core::fmt::Write for LineBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let n = bytes.len().min(N - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

/// PL011 flag-register bit: transmit FIFO full.
const PL011_FR_TXFF: u32 = 1 << 5;

/// Mini-UART LSR bit: transmit FIFO empty (the 16550 THRE shape).
const AUX_LSR_TX_EMPTY: u32 = 1 << 5;

/// Write one byte to the boot console UART, polling its TX flag
/// first (PL011 FR.TXFF, mini-UART LSR TX-empty).
///
/// The poll is generously bounded: a draining FIFO clears in a
/// handful of iterations, and the bound exists only so a platform
/// where the UART is not really at the chosen address cannot hang
/// boot forever to deliver a warning — dropping the tail of the
/// warning beats never booting.
fn uart_putc(byte: u8) {
    if CONSOLE_NONE.load(core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    // Reach the UART through the high-VA device window
    // (`KERNEL_PHYS_OFFSET | phys`) — the same alias `parse_raw`
    // publishes as `BootInfo::uart_virt` and the console uses after
    // `remap_to_virtual`. The raw physical address is mapped only
    // while the boot stub's identity TTBR0 is installed; once
    // TTBR0 is swapped for a task's private root, a raw-phys access
    // takes a level-0 translation fault and kills the guest (#990:
    // the truncation warning fired from a kernel-test smoke, long
    // after the swap). The window is installed by boot.S in TTBR1
    // before `parse_raw` runs — `parse_raw` itself relies on
    // `kernel_ptr` for the DTB in the same flow — so this route is
    // valid at store time on the boot path and in every later
    // context that can call `store_cmdline`.
    let uart = PhysAddr::new(console_phys());
    let is_aux = CONSOLE_IS_AUX.load(core::sync::atomic::Ordering::Relaxed);
    // Status register: PL011 FR at +0x18, mini-UART LSR at +0x14.
    // Data register is +0x00 on both.
    let status = uart
        .kernel_ptr::<u32>()
        .wrapping_byte_add(if is_aux { 0x14 } else { 0x18 });
    let dr = uart.kernel_mut_ptr::<u32>().wrapping_byte_add(0x00);
    for _ in 0..100_000 {
        // SAFETY: direct-mapped Device window (see above); the
        // status register is read-only.
        let word = unsafe { status.read_volatile() };
        let ready = if is_aux {
            word & AUX_LSR_TX_EMPTY != 0
        } else {
            word & PL011_FR_TXFF == 0
        };
        if ready {
            break;
        }
    }
    // SAFETY: same mapping contract; DR/IO is the transmit register.
    unsafe { dr.write_volatile(u32::from(byte)) };
}

/// Emit the cmdline-truncation warning straight to the boot UART.
///
/// `narf-boot` cannot reach the console crate (frame owns it; boot
/// is frame's dependency), but frame's Step 1 has already brought
/// the PL011 up by the time `parse_raw` runs, and this module
/// already hard-codes its address for `BootInfo` — so a polled
/// register write is the available channel, and the line lands in
/// the same serial boot log as every other early message, naming
/// the sizes involved. Never silent: silent cmdline scope loss is
/// the failure species #960 exists to retire.
fn warn_cmdline_truncated(received: usize, kept: usize) {
    use core::fmt::Write as _;
    let mut line = LineBuf::<160>::new();
    let _ = core::write!(
        line,
        "boot: WARN: kernel cmdline truncated: bootargs of {received} bytes \
         exceeds the {CMDLINE_CAP}-byte capacity; kept the first {kept} \
         bytes - trailing tokens dropped\r\n"
    );
    for &b in line.as_slice() {
        uart_putc(b);
    }
}

/// Report on the boot UART that no devicetree was found and the memory map
/// is a guess (see [`warn_cmdline_truncated`] for the channel).
fn warn_no_dtb() {
    use core::fmt::Write as _;
    let mut line = LineBuf::<160>::new();
    let _ = core::write!(
        line,
        "boot: WARN: no devicetree found (handoff, {:#x}, or RAM scan); \
         assuming 128 MiB of RAM at 0x40000000\r\n",
        runner_dtb_addr()
    );
    for &b in line.as_slice() {
        uart_putc(b);
    }
}

/// Physical address of the boot devicetree: the bootloader's `x0` when
/// non-null, else the result of scanning low RAM for the FDT magic (the
/// same lookup [`parse_raw`] uses). Exposed so the GIC can be discovered
/// from the devicetree before `parse_raw` runs. The blob's header is not
/// validated here; callers go through `narf_firmware_fdt::discover`.
///
/// # Safety
/// Pre-MMU boot environment: low RAM identity-mapped, as for
/// [`parse_raw`].
pub unsafe fn locate_dtb(raw: &RawBootInfo) -> Option<PhysAddr> {
    if raw.payload.raw() != 0 {
        Some(raw.payload)
    } else {
        // SAFETY: scanning 0x4000_0000 + 0..256 MiB only reads
        // identity-mapped Normal memory in lo_L1[1].
        unsafe { scan_for_dtb() }
    }
}

/// Copy the EFI memory map handed over in `/chosen` into the
/// firmware store and record the EFI system table.
///
/// The UEFI loader writes Linux's `linux,uefi-*` properties; the
/// map buffer lives in firmware memory. Reads go through
/// `PhysAddr::kernel_ptr` (TTBR1 window, PA below
/// `direct_map_phys_end`): a map outside that window is treated
/// as absent — the runtime stays unavailable, exactly as on a
/// device-tree-only boot. Absent properties are not an error, and
/// a malformed map is skipped rather than failing the boot: the
/// runtime is an optional service, not a boot requirement.
fn store_efi_handoff(dtb: &[u8]) {
    use narf_efi::runtime::EfiMemoryDescriptor;
    let Some(params) = narf_firmware_fdt::chosen_efi_params(dtb) else {
        return;
    };
    let desc_size = params.desc_size as usize;
    if desc_size < core::mem::size_of::<EfiMemoryDescriptor>()
        || desc_size > crate::firmware::MAX_EFI_DESCRIPTOR_SIZE
    {
        return;
    }
    if params.mmap_size as usize % desc_size != 0 {
        return;
    }
    let Some(n) = (params.mmap_size as usize)
        .checked_div(desc_size)
        .filter(|&n| n > 0 && n <= crate::firmware::MAX_EFI_MEMORY_DESCRIPTORS)
    else {
        return;
    };
    let Some(map_end) = params.mmap_start.checked_add(params.mmap_size as u64) else {
        return;
    };
    if map_end > narf_memory::direct_map_phys_end() {
        return;
    }
    // SAFETY: single-threaded boot, before any reader runs.
    let storage = unsafe { crate::firmware::efi_memory_map_storage_mut() };
    for (i, slot) in storage.iter_mut().enumerate().take(n) {
        let entry_ptr = PhysAddr::new(params.mmap_start + (i * desc_size) as u64)
            .kernel_ptr::<EfiMemoryDescriptor>();
        // SAFETY: bounds-checked above; only the 40-byte prefix is
        // read, so a wider firmware stride is safe.
        *slot = unsafe { entry_ptr.read_unaligned() };
    }
    // SAFETY: single-threaded boot, before any reader runs.
    let recorded = unsafe { crate::firmware::record_efi_memory_map(n, desc_size, params.desc_ver) };
    if recorded.is_err() {
        return;
    }
    // SAFETY: single-threaded boot, before any reader runs.
    unsafe {
        crate::firmware::store(crate::firmware::FirmwareHandoff {
            efi_system_table: Some(params.system_table),
            ..crate::firmware::FirmwareHandoff::EMPTY
        });
    }
}

/// `EFI_MEMORY_TYPE` values (UEFI 2.10 §7.2) of the regions that are RAM
/// once `ExitBootServices` has run.
const EFI_LOADER_CODE: u32 = 1;
const EFI_LOADER_DATA: u32 = 2;
const EFI_BOOT_SERVICES_CODE: u32 = 3;
const EFI_BOOT_SERVICES_DATA: u32 = 4;
const EFI_CONVENTIONAL_MEMORY: u32 = 7;
const EFI_ACPI_RECLAIM_MEMORY: u32 = 9;
const EFI_PERSISTENT_MEMORY: u32 = 14;

/// `EFI_MEMORY_SP`: memory the firmware wants left to a driver.
const EFI_MEMORY_SP: u64 = 1 << 18;

/// `efi_soft_reserve_enabled`: `EFI_MEMORY_SP` regions are set aside unless
/// the command line has `efi=nosoftreserve` (`parse_efi_cmdline`).
fn efi_soft_reserve(cmdline: &[u8]) -> bool {
    !cmdline
        .split(u8::is_ascii_whitespace)
        .filter_map(|arg| arg.strip_prefix(b"efi="))
        .flat_map(|options| options.split(|&b| b == b','))
        .any(|option| option == b"nosoftreserve")
}

/// Whether the allocator may own the region: `is_usable_memory` without
/// `EFI_ACPI_RECLAIM_MEMORY`, which `reserve_regions` keeps intact.
fn efi_region_is_free(md: &narf_efi::runtime::EfiMemoryDescriptor, soft_reserve: bool) -> bool {
    matches!(
        md.memory_type,
        EFI_LOADER_CODE
            | EFI_LOADER_DATA
            | EFI_BOOT_SERVICES_CODE
            | EFI_BOOT_SERVICES_DATA
            | EFI_CONVENTIONAL_MEMORY
            | EFI_PERSISTENT_MEMORY
    ) && md.attribute & narf_efi::memattr::EFI_MEMORY_WB != 0
        && !(soft_reserve && md.attribute & EFI_MEMORY_SP != 0)
}

/// Collect the EFI memory map's usable RAM into `out`, joined where it
/// touches and in address order; returns how many ranges there are.
///
/// On an EFI boot the firmware's map is the only description of RAM
/// (`reserve_regions` drops what the devicetree's `/memory` said): `/memory`
/// also covers the runtime services and the ACPI tables, which the firmware
/// still uses. A map with more ranges than `out` holds keeps the largest.
fn efi_ram_ranges(
    map: &[narf_efi::runtime::EfiMemoryDescriptor],
    soft_reserve: bool,
    out: &mut [Reservation],
) -> usize {
    let mut len = 0;
    for md in map {
        if !efi_region_is_free(md, soft_reserve) {
            continue;
        }
        let mut start = md.physical_start;
        let Some(mut end) = start.checked_add(md.byte_len()) else {
            continue;
        };
        if start == end {
            continue;
        }
        let mut i = 0;
        while i < len {
            let other_end = out[i].addr + out[i].size;
            if start <= other_end && out[i].addr <= end {
                start = start.min(out[i].addr);
                end = end.max(other_end);
                len -= 1;
                out[i] = out[len];
                // The grown range may reach one already passed.
                i = 0;
            } else {
                i += 1;
            }
        }
        let range = Reservation {
            addr: start,
            size: end - start,
        };
        if len < out.len() {
            out[len] = range;
            len += 1;
        } else if let Some(smallest) = out.iter_mut().min_by_key(|r| r.size) {
            if smallest.size < range.size {
                *smallest = range;
            }
        }
    }
    out[..len].sort_unstable_by_key(|r| r.addr);
    len
}

/// Add the ACPI tables' regions to the map: RAM (`memblock_add`) that no one
/// may allocate (`memblock_reserve`). They only serve the kernel's record of
/// what is RAM, so one that does not fit is left out.
fn append_acpi_reclaim(
    map: &[narf_efi::runtime::EfiMemoryDescriptor],
    out: &mut [MemRegion],
    out_len: &mut usize,
) {
    for md in map {
        if md.memory_type != EFI_ACPI_RECLAIM_MEMORY
            || md.attribute & narf_efi::memattr::EFI_MEMORY_WB == 0
        {
            continue;
        }
        let (start, len) = (md.physical_start, md.byte_len());
        let Some(end) = start.checked_add(len) else {
            continue;
        };
        let taken = out[..*out_len]
            .iter()
            .any(|r| start < r.start.raw() + r.len && r.start.raw() < end);
        if len == 0 || taken || *out_len == out.len() {
            continue;
        }
        out[*out_len] = MemRegion {
            start: PhysAddr::new(start),
            len,
            kind: MemRegionKind::AcpiReclaimable,
        };
        *out_len += 1;
    }
}

/// The page-rounded range of an ESRT the EFI handoff left in boot-services
/// data ([`crate::esrt`]), read through the direct map as
/// [`store_efi_handoff`] reads the EFI memory map.
fn esrt_reservation() -> Option<(u64, u64)> {
    let systab = crate::firmware::firmware_handoff().efi_system_table?;
    let map = crate::firmware::efi_memory_map().unwrap_or(&[]);
    let read = crate::esrt::early_reader(narf_memory::direct_map_phys_end());
    crate::esrt::find(systab, map, &read)?.reservation()
}

/// The Memory Attributes Table the EFI handoff publishes
/// ([`crate::memattr`]), read through the direct map as [`store_efi_handoff`]
/// reads the EFI memory map. Before `frame/`'s `SetVirtualAddressMap`,
/// which converts the system table's `ConfigurationTable` pointer.
fn memattr_handoff() -> Option<Result<crate::memattr::MemAttr, crate::memattr::Refused>> {
    let systab = crate::firmware::firmware_handoff().efi_system_table?;
    // efi_memattr_init runs only with an EFI memory map.
    crate::firmware::efi_memory_map()?;
    let stride = crate::firmware::efi_memory_map_descriptor_size();
    let read = crate::esrt::early_reader(narf_memory::direct_map_phys_end());
    crate::memattr::find(systab, stride, &read)
}

/// Parse a Linux-compatible U-Boot-style FDT handoff.
///
/// Tolerates a null or bogus DTB pointer: when QEMU's `-kernel` path
/// doesn't populate X0 with an FDT address (observed on ELF inputs
/// without an explicit `-dtb`), we synthesise a plausible memory
/// map from the standard QEMU `virt` layout instead of faulting.
/// Real FDT parsing becomes load-bearing only when Stage 3 needs the
/// device tree for peripherals.
///
/// `low_board` is `frame::aarch64::loaded_low`: the loader placed the
/// image below 1 GiB, so boot.S mapped the first GiB Normal and RAM
/// there may be donated (see [`RAM_FLOOR`]). Without it the first GiB
/// is Device-mapped MMIO and `/memory` is clipped to the floor.
///
/// # Safety
/// `raw.payload` may be null; we check before dereferencing.
pub unsafe fn parse_raw(raw: &RawBootInfo, low_board: bool) -> Result<BootInfo, BootError> {
    // Validate DTB magic only if the bootloader gave us a non-null
    // pointer. Null → treat as "no DTB, use defaults."
    if raw.payload.raw() != 0 {
        let magic_ptr = raw.payload.kernel_ptr::<u32>();
        // SAFETY: `raw.payload` is non-null (checked above) and points into
        // identity-mapped RAM the bootloader handed us; an unaligned 4-byte
        // read of the DTB magic is defined on aarch64.
        // SAFETY: Valid memory or trusted environment
        let magic = unsafe { magic_ptr.read_unaligned() }.to_be();
        if magic != DTB_MAGIC_BE {
            // Non-null but bad magic — really wrong, bail.
            return Err(BootError::BadDtbMagic);
        }
    }

    // Locate the DTB. The bootloader-provided pointer is the
    // canonical source, but QEMU's `-kernel <elf>` path doesn't set
    // up x0 = DTB the way the Linux Image format expects, so the
    // pointer is often null/garbage. As a fallback, scan the first
    // few MiB of RAM for the FDT magic at 4-byte-aligned offsets.
    // QEMU loads the DTB just past the kernel image, well within
    // this window.
    // SAFETY: caller contract; magic of a non-null pointer checked above.
    let dtb_phys = unsafe { locate_dtb(raw) };

    // AAVMF's DTB totalsize is 0x205000 (2 MiB plus slack EDK2
    // reserves for fixups), so a 2 MiB cap silently drops the whole
    // devicetree on the UEFI path and boot falls back to a guessed
    // 128 MiB memory map (#2099). Match the UEFI loader's 4 MiB cap.
    const MAX_DTB_SIZE: usize = 4 * 1024 * 1024;
    let dtb = match dtb_phys {
        // SAFETY: U-Boot places the DTB in identity-mapped RAM; the
        // parser caps firmware's totalsize at MAX_DTB_SIZE.
        Some(p) => unsafe { narf_firmware_fdt::discover(p.raw() as usize, MAX_DTB_SIZE) },
        None => None,
    };

    // Preserve the EFI handoff (system table + final memory map)
    // the UEFI loader wrote into `/chosen`, for the
    // SetVirtualAddressMap step. Absent on device-tree-only boots.
    if let Some(blob) = dtb {
        store_efi_handoff(blob);
        // efi_config_parse_tables: record the configuration-table entries
        // later consumers read, before SetVirtualAddressMap converts the
        // ConfigurationTable pointer.
        let read = crate::esrt::early_reader(narf_memory::direct_map_phys_end());
        // SAFETY: single-threaded boot, before any reader runs.
        unsafe { crate::firmware::record_efi_config_tables(&read) };
        // early_init_dt_verify: of_fdt_crc32 over fdt_totalsize bytes.
        if let Some(phys) = dtb_phys {
            crate::dtb_crc::record(phys.raw(), blob);
        }
    }

    let initramfs = dtb
        .and_then(narf_firmware_fdt::chosen_initrd_range)
        .map(|r| MemRegion {
            start: PhysAddr::new(r.addr),
            len: r.size,
            kind: MemRegionKind::Reserved,
        });

    // Bootloader-patched simple-framebuffer (#5675): ABL on
    // panther is expected to describe the scanout it left up
    // this way (the stock DTB has no such node — it is a
    // runtime patch, unverified until hardware). Only a
    // presentable, geometry-valid node becomes the generic
    // framebuffer; anything else is left for the Stage::Device
    // consumer to name. The region is reserved below so the
    // allocator cannot hand the scanout to the buddy.
    let simplefb = dtb
        .and_then(narf_firmware_fdt::simplefb::simple_framebuffer_node)
        .filter(|node| node.format.presentable() && node.geometry_valid());
    let framebuffer = simplefb.map(|node| FramebufferInfo {
        addr: PhysAddr::new(node.base),
        width: node.width,
        height: node.height,
        pitch: node.stride,
        bpp: node.format.bpp(),
    });

    let regions = if let Some(blob) = dtb {
        // Linux-compatible early scan: obtain RAM from the EFI memory map
        // (efi_init → reserve_regions), or from `/memory` on a boot without
        // one, then subtract both reservation mechanisms plus the DTB and
        // initrd.
        let efi_map = crate::firmware::efi_memory_map();
        let bootargs = narf_firmware_fdt::chosen_bootargs(blob);
        // SAFETY: single-threaded boot path; the only reference to the
        // static, and it does not outlive this block.
        let memory = unsafe { &mut *core::ptr::addr_of_mut!(RAM_RANGES) };
        let memory_len = match efi_map {
            Some(map) => {
                let soft_reserve = bootargs
                    .as_ref()
                    .is_none_or(|args| efi_soft_reserve(args.as_bytes()));
                efi_ram_ranges(map, soft_reserve, &mut memory[..MAX_EFI_RAM_RANGES])
            }
            None => narf_firmware_fdt::copy_memory_ranges(blob, &mut memory[..MAX_DT_RANGES]),
        };
        // Low RAM is donated only when every spin-table release word in
        // it can be reserved below; if they do not fit, clip to the
        // floor as before (SD DMA then falls back to PIO) rather than
        // hand a parked CPU's release word to the allocator.
        let mut spin_addrs = [0u64; MAX_DT_RANGES];
        let spin_len = if low_board {
            narf_firmware_fdt::cpus::copy_spin_table_release_addrs(blob, &mut spin_addrs)
        } else {
            Some(0)
        };
        let donate_low = low_board && spin_len.is_some();
        let memory_len = if donate_low {
            memory_len
        } else {
            clip_to_ram_floor(&mut memory[..memory_len])
        };
        let mut reservations = [Reservation::default(); MAX_DT_RANGES * 2];
        let mut reservation_len =
            match narf_firmware_fdt::copy_reservations(blob, &mut reservations) {
                Some(n) => n,
                // An unterminated or out-of-block reserve map is
                // malformed firmware: fail closed instead of booting
                // with phantom reservations (or silently dropped
                // ones) in the memory map.
                None => return Err(BootError::MalformedBootInfo),
            };
        let mut reserved_nodes = [ReservedRegion::default(); MAX_DT_RANGES];
        let reserved_len =
            narf_firmware_fdt::copy_reserved_memory_ranges(blob, &mut reserved_nodes);
        for node in reserved_nodes[..reserved_len].iter() {
            if reservation_len == reservations.len() {
                return Err(BootError::MemoryMapTooLarge);
            }
            reservations[reservation_len] = Reservation {
                addr: node.addr,
                size: node.size,
            };
            reservation_len += 1;
        }
        // The firmware framebuffer (#5683): a bootloader-patched
        // `simple-framebuffer` node may name plain RAM that no
        // `/reserved-memory` carve-out covers. Firmware scans out
        // of that window whether or not the console/simpledrm can
        // present its format, so it leaves the allocator here,
        // before any allocation can hand its pages out. A window
        // already inside a reservation above (the normal
        // carve-out shape) needs no second entry.
        if let Some(fb) = narf_firmware_fdt::simplefb::simple_framebuffer_reservation(blob) {
            let fb_end = fb.addr.saturating_add(fb.size);
            let covered = reservations[..reservation_len]
                .iter()
                .any(|r| r.addr <= fb.addr && fb_end <= r.addr.saturating_add(r.size));
            if !covered {
                if reservation_len == reservations.len() {
                    return Err(BootError::MemoryMapTooLarge);
                }
                reservations[reservation_len] = fb;
                reservation_len += 1;
            }
        }
        if donate_low {
            // The 8-byte release word each parked secondary polls. The
            // buddy page-aligns donated pieces, so reserving the word
            // itself keeps its whole page out.
            for &addr in &spin_addrs[..spin_len.unwrap_or(0)] {
                if reservation_len == reservations.len() {
                    return Err(BootError::MemoryMapTooLarge);
                }
                reservations[reservation_len] = Reservation { addr, size: 8 };
                reservation_len += 1;
            }
        }
        if reservation_len == reservations.len() {
            return Err(BootError::MemoryMapTooLarge);
        }
        reservations[reservation_len] = Reservation {
            addr: dtb_phys.expect("DTB slice requires physical address").raw(),
            size: blob.len() as u64,
        };
        reservation_len += 1;
        if let Some(node) = simplefb {
            if reservation_len == reservations.len() {
                return Err(BootError::MemoryMapTooLarge);
            }
            reservations[reservation_len] = Reservation {
                addr: node.base,
                size: node.size,
            };
            reservation_len += 1;
        }
        // efi_esrt_init → efi_mem_reserve: an ESRT in boot-services data
        // stays out of the allocator. Optional: a full table skips it.
        if let Some((lo, hi)) = esrt_reservation() {
            // Leave the initrd's slot free.
            if reservation_len + usize::from(initramfs.is_some()) < reservations.len() {
                reservations[reservation_len] = Reservation {
                    addr: lo,
                    size: hi - lo,
                };
                reservation_len += 1;
                crate::esrt::record_reserved(lo, hi);
            }
        }
        // efi_bgrt_init → efi_mem_reserve: the boot logo too. Published only
        // when kept (or empty).
        let read = crate::esrt::early_reader(narf_memory::direct_map_phys_end());
        if let Some(bgrt) = crate::bgrt::from_handoff(&read) {
            match bgrt.reservation() {
                None => crate::bgrt::record_accepted(bgrt),
                Some((lo, hi)) => {
                    if reservation_len + usize::from(initramfs.is_some()) < reservations.len() {
                        reservations[reservation_len] = Reservation {
                            addr: lo,
                            size: hi - lo,
                        };
                        reservation_len += 1;
                        crate::bgrt::record_accepted(bgrt);
                    }
                }
            }
        }
        // efi_config_parse_tables + efi_memattr_init: the Memory Attributes
        // Table, kept out of the allocator. Recorded as used only when kept.
        match memattr_handoff() {
            None => {}
            Some(Err(refused)) => crate::memattr::record(Err(refused)),
            Some(Ok(table)) => match table.reservation() {
                Some((lo, hi))
                    if reservation_len + usize::from(initramfs.is_some()) < reservations.len() =>
                {
                    reservations[reservation_len] = Reservation {
                        addr: lo,
                        size: hi - lo,
                    };
                    reservation_len += 1;
                    crate::memattr::record(Ok(table));
                }
                _ => crate::memattr::record(Err(crate::memattr::Refused::NotKept(table))),
            },
        }
        // efi_tpm_eventlog_init: the TPM event logs too. A main log that
        // cannot be kept is not used; a final-events table that cannot be
        // kept is not appended.
        if let Some(tables) = crate::firmware::efi_config_tables() {
            let (log, note) = crate::tpm_eventlog::init(&tables, &read);
            // Leave the initrd's slot free.
            let (cap, initrd_slot) = (reservations.len(), usize::from(initramfs.is_some()));
            let free = |len: usize| len + initrd_slot < cap;
            match log {
                None => crate::tpm_eventlog::record(None, note),
                Some(mut log) => match log.log_reservation() {
                    Some((lo, hi)) if free(reservation_len) => {
                        reservations[reservation_len] = Reservation {
                            addr: lo,
                            size: hi - lo,
                        };
                        reservation_len += 1;
                        let mut note = note;
                        if let Some(f) = log.final_log {
                            match log.final_reservation() {
                                Some((lo, hi)) if free(reservation_len) => {
                                    reservations[reservation_len] = Reservation {
                                        addr: lo,
                                        size: hi - lo,
                                    };
                                    reservation_len += 1;
                                }
                                _ => {
                                    log.final_log = None;
                                    note = Some(crate::tpm_eventlog::Note::FinalNotKept {
                                        phys: f.phys,
                                        size: crate::tpm_eventlog::EFI_TCG2_FINAL_EVENTS_TABLE_SIZE
                                            + f.size,
                                    });
                                }
                            }
                        }
                        crate::tpm_eventlog::record(Some(log), note);
                    }
                    _ => crate::tpm_eventlog::record(
                        None,
                        Some(crate::tpm_eventlog::Note::LogNotKept {
                            phys: log.log,
                            size: log.log_size,
                        }),
                    ),
                },
            }
        }
        if let Some(initrd) = initramfs {
            if reservation_len == reservations.len() {
                return Err(BootError::MemoryMapTooLarge);
            }
            reservations[reservation_len] = Reservation {
                addr: initrd.start.raw(),
                size: initrd.len,
            };
            reservation_len += 1;
        }
        // SAFETY: single-threaded boot path owns the static output.
        unsafe {
            normalize_memory_map(
                &memory[..memory_len],
                &reservations[..reservation_len],
                &mut *core::ptr::addr_of_mut!(MEMORY_MAP),
                &mut *core::ptr::addr_of_mut!(MEMORY_MAP_LEN),
            )?;
        }
        // RAM in the handoff is not sufficient if firmware reservations
        // consume every byte.
        // SAFETY: single-threaded boot initialization owns the static map.
        if memory_len == 0 || unsafe { *core::ptr::addr_of!(MEMORY_MAP_LEN) } == 0 {
            return Err(BootError::NoUsableRam);
        }
        if let Some(map) = efi_map {
            // SAFETY: single-threaded boot path owns the static output.
            unsafe {
                append_acpi_reclaim(
                    map,
                    &mut *core::ptr::addr_of_mut!(MEMORY_MAP),
                    &mut *core::ptr::addr_of_mut!(MEMORY_MAP_LEN),
                );
            }
        }
        if let Some(args) = bootargs {
            // SAFETY: single-threaded boot initialization; the store
            // owns the CMDLINE statics from here on.
            unsafe { store_cmdline(args.as_bytes()) };
        }
        // SAFETY: the static map was initialized immediately above.
        unsafe {
            core::slice::from_raw_parts(
                core::ptr::addr_of!(MEMORY_MAP).cast::<MemRegion>(),
                *core::ptr::addr_of!(MEMORY_MAP_LEN),
            )
        }
    } else {
        // Preserve direct-QEMU fallback for ELF boots that provide no
        // discoverable DTB. Say so: a kernel image larger than the guessed
        // 128 MiB reserves all of it, and boot then dies on its first
        // allocation with nothing pointing back here.
        warn_no_dtb();
        // SAFETY: single-threaded boot owns the static map and the
        // returned slice becomes immutable before secondary CPUs start.
        unsafe {
            core::ptr::addr_of_mut!(MEMORY_MAP)
                .cast::<MemRegion>()
                .write(MemRegion {
                    start: PhysAddr::new(0x4000_0000),
                    len: 0x0800_0000,
                    kind: MemRegionKind::Usable,
                });
            core::ptr::addr_of_mut!(MEMORY_MAP_LEN).write(1);
            core::slice::from_raw_parts(core::ptr::addr_of!(MEMORY_MAP).cast::<MemRegion>(), 1)
        }
    };
    // SAFETY: initialized above and immutable after boot handoff.
    let cmdline = unsafe {
        let bytes = core::slice::from_raw_parts(
            core::ptr::addr_of!(CMDLINE_BYTES).cast::<u8>(),
            *core::ptr::addr_of!(CMDLINE_LEN),
        );
        core::str::from_utf8_unchecked(bytes)
    };

    validate_memory_map(regions)?;

    Ok(BootInfo {
        memory_map: regions,
        cmdline,
        uart_phys: PhysAddr::new(console_phys()),
        // High-VA alias: TTBR1's hi_L1[0] (installed by boot.S)
        // maps PA 0x00000000-0x40000000 → VA 0xFFFFFF80_00000000
        // -0xFFFFFF80_40000000 as Device memory, or on a board the
        // loader put below 1 GiB hi_L1[3] maps 0xc000_0000 up
        // (`select_console` only picks inside whichever applies).
        // After the boot identity TTBR0 is swapped for a user task's
        // private root, the kernel keeps reaching the UART through
        // this high-VA window.
        uart_virt: VirtAddr::new(DEVICE_WINDOW_VIRT | console_phys()),
        uart_clock_hz: console_clock_hz(),
        dtb_phys,
        // ACPI-preferred with DT fallback (#3222): the RSDP address
        // the EFI configuration table published, if any. `None` on
        // DTB-only boots (no EFI handoff) and when firmware published
        // neither ACPI GUID. The DT path is untouched — this only
        // records what the firmware already offered.
        acpi_rsdp_phys: crate::firmware::efi_config_tables()
            .and_then(|tables| tables.acpi_rsdp())
            .map(PhysAddr::new),
        initramfs,
        framebuffer,
    })
}

/// Subtract reserved intervals from the RAM ranges.
///
/// This produces a non-overlapping usable map like Linux memblock,
/// bounded by the boot ABI's fixed region capacity.
fn normalize_memory_map(
    memory: &[Reservation],
    reserved: &[Reservation],
    out: &mut [MemRegion; MAX_MEM_REGIONS],
    out_len: &mut usize,
) -> Result<(), BootError> {
    *out_len = 0;
    for range in memory {
        let mut pieces = [Reservation::default(); MAX_DT_RANGES];
        let mut piece_len = 1;
        pieces[0] = *range;
        for cut in reserved {
            if cut.size == 0 {
                continue;
            }
            let cut_end = cut
                .addr
                .checked_add(cut.size)
                .ok_or(BootError::AddressOverflow)?;
            let mut next = [Reservation::default(); MAX_DT_RANGES];
            let mut next_len = 0;
            for piece in pieces[..piece_len].iter() {
                let end = piece
                    .addr
                    .checked_add(piece.size)
                    .ok_or(BootError::AddressOverflow)?;
                if cut_end <= piece.addr || cut.addr >= end {
                    if next_len == next.len() {
                        return Err(BootError::MemoryMapTooLarge);
                    }
                    next[next_len] = *piece;
                    next_len += 1;
                    continue;
                }
                if cut.addr > piece.addr {
                    if next_len == next.len() {
                        return Err(BootError::MemoryMapTooLarge);
                    }
                    next[next_len] = Reservation {
                        addr: piece.addr,
                        size: cut.addr - piece.addr,
                    };
                    next_len += 1;
                }
                if cut_end < end {
                    if next_len == next.len() {
                        return Err(BootError::MemoryMapTooLarge);
                    }
                    next[next_len] = Reservation {
                        addr: cut_end,
                        size: end - cut_end,
                    };
                    next_len += 1;
                }
            }
            pieces = next;
            piece_len = next_len;
        }
        for piece in pieces[..piece_len].iter() {
            if piece.size != 0 {
                if *out_len == out.len() {
                    return Err(BootError::MemoryMapTooLarge);
                }
                out[*out_len] = MemRegion {
                    start: PhysAddr::new(piece.addr),
                    len: piece.size,
                    kind: MemRegionKind::Usable,
                };
                *out_len += 1;
            }
        }
    }
    Ok(())
}

/// FDT structure-block tokens (Devicetree Specification §5.4.1).
#[allow(dead_code)]
const FDT_BEGIN_NODE: u32 = 0x0000_0001;
#[allow(dead_code)]
const FDT_END_NODE: u32 = 0x0000_0002;
#[allow(dead_code)]
const FDT_PROP: u32 = 0x0000_0003;
#[allow(dead_code)]
const FDT_NOP: u32 = 0x0000_0004;
#[allow(dead_code)]
const FDT_END: u32 = 0x0000_0009;

/// Find the `/chosen` node in the DTB at `dtb_phys`, read
/// `linux,initrd-start` and `linux,initrd-end`, return the
/// covered phys range. Properties are u32 OR u64 — the FDT spec
/// allows either; we accept both.
///
/// # Safety
/// `dtb_phys` must point at a 4-byte-aligned valid Devicetree
/// blob whose `totalsize` covers the structure + strings blocks.
#[allow(dead_code)]
unsafe fn scan_initramfs_chosen(dtb_phys: u64) -> Option<MemRegion> {
    // Read header fields (all big-endian u32).
    let read_be32 = |off: u64| -> u32 {
        // SAFETY: per this fn's contract `dtb_phys` is a 4-byte-aligned,
        // identity-mapped Normal-memory DTB; `off` indexes within its
        // `totalsize`, so the u32 read is in-bounds and aligned.
        // SAFETY: Valid memory or trusted environment
        unsafe { core::ptr::read_volatile((dtb_phys + off) as *const u32) }.to_be()
    };
    if read_be32(0) != 0xd00d_feed {
        return None;
    }
    let off_dt_struct = read_be32(8) as u64;
    let off_dt_strings = read_be32(12) as u64;
    let size_dt_struct = read_be32(36) as u64;

    let strings_base = dtb_phys + off_dt_strings;
    let mut p = dtb_phys + off_dt_struct;
    let end = p + size_dt_struct;

    // Track whether we're inside `/chosen`. The DTB always starts
    // with a single root node (`""`); we walk the immediate
    // children looking for "chosen".
    let mut depth = 0i32;
    let mut in_chosen = false;
    let mut chosen_depth = -1i32;
    let mut start: Option<u64> = None;
    let mut end_addr: Option<u64> = None;

    while p + 4 <= end {
        // SAFETY: identity-mapped DTB; bounds-checked above.
        let tok = unsafe { core::ptr::read_volatile(p as *const u32) }.to_be();
        p += 4;
        match tok {
            FDT_BEGIN_NODE => {
                depth += 1;
                // Name: NUL-terminated, 4-byte aligned.
                let name_start = p;
                let mut len = 0;
                while p < end {
                    // SAFETY: bounds-checked.
                    let b = unsafe { core::ptr::read_volatile(p as *const u8) };
                    p += 1;
                    if b == 0 {
                        break;
                    }
                    len += 1;
                }
                // Round up to 4-byte boundary.
                let consumed = p - name_start;
                let pad = (4 - (consumed & 3)) & 3;
                p += pad;
                // SAFETY: name spans `len` bytes from name_start.
                let name = unsafe { core::slice::from_raw_parts(name_start as *const u8, len) };
                if depth == 2 && name.starts_with(b"chosen") {
                    in_chosen = true;
                    chosen_depth = depth;
                }
            }
            FDT_END_NODE => {
                if depth == chosen_depth {
                    in_chosen = false;
                    chosen_depth = -1;
                }
                depth -= 1;
            }
            FDT_PROP => {
                if p + 8 > end {
                    return None;
                }
                let plen = read_be32(p - dtb_phys) as u64;
                let nameoff = read_be32(p - dtb_phys + 4) as u64;
                p += 8;
                if p + plen > end {
                    return None;
                }
                if in_chosen {
                    // Read property name from strings block.
                    let mut nlen = 0;
                    while nlen < 64 {
                        // SAFETY: strings block is bounded by
                        // size_dt_strings; cap at 64 for safety.
                        // SAFETY: Valid memory or trusted environment
                        let b = unsafe {
                            core::ptr::read_volatile((strings_base + nameoff + nlen) as *const u8)
                        };
                        if b == 0 {
                            break;
                        }
                        nlen += 1;
                    }
                    // SAFETY: name spans nlen bytes.
                    let name = unsafe {
                        core::slice::from_raw_parts(
                            (strings_base + nameoff) as *const u8,
                            nlen as usize,
                        )
                    };
                    let val = if plen == 4 {
                        Some(read_be32(p - dtb_phys) as u64)
                    } else if plen == 8 {
                        let hi = read_be32(p - dtb_phys) as u64;
                        let lo = read_be32(p - dtb_phys + 4) as u64;
                        Some((hi << 32) | lo)
                    } else {
                        None
                    };
                    if let Some(v) = val {
                        if name == b"linux,initrd-start" {
                            start = Some(v);
                        } else if name == b"linux,initrd-end" {
                            end_addr = Some(v);
                        }
                    }
                }
                p += plen;
                // 4-byte align.
                let pad = (4 - (plen & 3)) & 3;
                p += pad;
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => return None, // Bad token; bail out.
        }
    }

    match (start, end_addr) {
        (Some(s), Some(e)) if e > s => Some(MemRegion {
            start: PhysAddr::new(s),
            len: e - s,
            kind: MemRegionKind::Reserved,
        }),
        _ => None,
    }
}

/// Physical address cargo narf's QEMU runner loads the DTB at for a raw-ELF boot:
/// the image's link-time physical end, raised to 0x4800_0000 and rounded up
/// to 1 MiB — `dtb_load_addr` in build/cargo-narf/src/aarch64_initrd.rs, from the
/// same ELF extents. The boot stub's `.Lfdt_pick` probes the same address.
fn runner_dtb_addr() -> u64 {
    const FLOOR: u64 = 0x4800_0000;
    const ALIGN: u64 = 1024 * 1024;
    unsafe extern "C" {
        static __kernel_phys_bounds: [u64; 2];
    }
    // SAFETY: two linker-populated words inside the image, read-only (see
    // `.kernel_bounds` in build/linker/aarch64.ld). The end is the link-time
    // value, which is what the runner computed the address from.
    let end = unsafe { core::ptr::addr_of!(__kernel_phys_bounds).read() }[1];
    end.max(FLOOR).saturating_add(ALIGN - 1) & !(ALIGN - 1)
}

/// Search low RAM for the FDT magic (`0xd00dfeed` big-endian). QEMU
/// loads the DTB at an address determined by kernel size, so the
/// exact offset isn't predictable from outside; scanning is the
/// reliable fallback when the bootloader-provided pointer is absent.
///
/// Checks the historical fixed address, then where cargo narf's runner loads
/// it ([`runner_dtb_addr`]), then walks 4-byte-aligned positions in the
/// first 256 MiB of the virt RAM region. Returns the first match.
///
/// # Safety
/// The scanned range is identity-mapped Normal memory by the boot
/// stub (lo_L1[1] = 1 GiB block at PA 0x4000_0000).
unsafe fn scan_for_dtb() -> Option<PhysAddr> {
    // First, fast-path: a loader may still place the QEMU virt DTB at
    // the historical fixed address via `-device loader`, so a single
    // direct check usually wins. cargo narf now places the DTB dynamically
    // above the kernel image (`dtb_load_addr`), so this usually misses
    // and the runner address below is the operative path.
    const DTB_LOAD_ADDR: u64 = 0x4F00_0000;
    // SAFETY: address is inside the lo_L1[1] Normal-mapped block.
    let v = unsafe { core::ptr::read_volatile(DTB_LOAD_ADDR as *const u32) }.to_be();
    if v == 0xd00d_feed {
        return Some(PhysAddr::new(DTB_LOAD_ADDR));
    }

    // Where cargo narf's QEMU runner loads it for a raw-ELF boot (`dtb_load_addr`
    // in build/cargo-narf/src/aarch64_initrd.rs): the first 1 MiB boundary at or
    // above both the image's physical end and 0x4800_0000. Once the image
    // reaches past the scan window below, this is the only step that finds
    // it. Probed only inside the identity-mapped 1 GiB block.
    let runner = runner_dtb_addr();
    if runner < 0x8000_0000 {
        // SAFETY: inside the lo_L1[1] Normal-mapped block; aligned read.
        let v = unsafe { core::ptr::read_volatile(runner as *const u32) }.to_be();
        if v == 0xd00d_feed {
            return Some(PhysAddr::new(runner));
        }
    }

    // Fallback: scan low RAM in case some other loader placed the
    // DTB elsewhere. virt has 256 MiB by default; the DTB is
    // typically near the top of RAM. Scan the full window in
    // 4-byte strides — bounded.
    const RAM_BASE: u64 = 0x4000_0000;
    const SCAN_LIMIT: u64 = 256 * 1024 * 1024;
    let mut p = RAM_BASE;
    let end = RAM_BASE + SCAN_LIMIT;
    while p + 4 <= end {
        // SAFETY: identity-mapped RAM; 4-byte read is aligned.
        let v = unsafe { core::ptr::read_volatile(p as *const u32) }.to_be();
        if v == 0xd00d_feed {
            return Some(PhysAddr::new(p));
        }
        p += 4;
    }
    None
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The guest cmdline cargo narf builds on an affected-filter test
    /// run (#960): a ~430-byte `test_subsystem=` include list
    /// followed by the `test_subsystem_exclude=` token, ~480 bytes
    /// total — past both old 256-byte caps, well inside the new one.
    const AFFECTED_FILTER_APPEND: &str = concat!(
        "test_subsystem=",
        "aarch64,audio,bluetooth,drivers/gpu,drivers/graphics,drivers/input,",
        "drivers/sound,drivers/usb,drivers/virtio,drivers/wireless/ath10k,",
        "drivers/wireless/ath11k,drivers/wireless/ath9k,drivers/wireless/brcmfmac,",
        "drivers/wireless/cyw43439,drivers/wireless/e2e,drivers/wireless/iwlwifi,",
        "drivers/wireless/qualcomm,drivers/wireless/rtl8xxxu,drivers/wireless/rtlwifi,",
        "drivers/wireless/rtw88,drivers/wireless/rtw89,fb,frame,verification,wireless",
        " test_subsystem_exclude=drivers/gpu",
    );

    /// Transport-layer regression for #960: a long bootargs must
    /// survive the boot store whole — including the trailing
    /// exclude token the 256-byte cap used to eat — and an oversized
    /// one must trip the (loud) truncation path instead of losing
    /// its tail silently.
    fn smoke_aarch64_cmdline_store_keeps_long_bootargs() -> TestResult {
        // The statics are global boot state; save the guest's real
        // cmdline and restore it before returning so later smokes
        // still observe the boot-provided string.
        let mut saved = [0u8; CMDLINE_CAP];
        let saved_str = cmdline();
        saved[..saved_str.len()].copy_from_slice(saved_str.as_bytes());
        let saved_len = saved_str.len();

        // SAFETY: kernel-test smokes run single-threaded on the BSP
        // before any secondary CPU or cmdline consumer races us; the
        // save/restore brackets every mutation.
        let result = unsafe {
            store_cmdline(AFFECTED_FILTER_APPEND.as_bytes());
            let kept_whole = cmdline() == AFFECTED_FILTER_APPEND && !cmdline_truncated();

            let oversized = [b'a'; CMDLINE_CAP + 64];
            store_cmdline(&oversized);
            let capped_loudly = cmdline().len() == CMDLINE_CAP - 1 && cmdline_truncated();

            store_cmdline(&saved[..saved_len]);
            kept_whole && capped_loudly
        };
        if !result {
            return TestResult::Fail(
                "long bootargs truncated by the boot store, or oversized one not flagged",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "boot/aarch64",
        smoke_aarch64_cmdline_store_keeps_long_bootargs
    );

    /// `/memory` below `RAM_FLOOR` stays out of the allocator: a Pi 4's
    /// first bank is cut to its part above the floor, a range wholly below
    /// it goes, and QEMU virt's RAM is untouched.
    fn smoke_aarch64_memory_clipped_to_ram_floor() -> TestResult {
        let r = |addr, size| Reservation { addr, size };
        let mut pi = [
            r(0, 0x8000_0000),
            r(0, 0x3b40_0000),
            r(0x1_0000_0000, 0x1000),
        ];
        let n = clip_to_ram_floor(&mut pi);
        if n != 2 || pi[0] != r(0x4000_0000, 0x4000_0000) || pi[1] != r(0x1_0000_0000, 0x1000) {
            return TestResult::Fail("low bank not clipped to the floor");
        }
        let mut virt = [r(0x4000_0000, 0x4000_0000)];
        if clip_to_ram_floor(&mut virt) != 1 || virt[0] != r(0x4000_0000, 0x4000_0000) {
            return TestResult::Fail("RAM at the floor was changed");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/aarch64", smoke_aarch64_memory_clipped_to_ram_floor);

    /// A low-loaded board's first bank survives `normalize_memory_map`
    /// with the firmware reservations cut out — DTB, a reserved-memory
    /// carveout and a spin-table release word — leaving sub-1 GiB
    /// pieces the allocator can serve masked DMA from. This is the
    /// Pi 4 shape that used to be clipped whole, forcing SD PIO.
    fn smoke_aarch64_low_memory_donated_around_reservations() -> TestResult {
        let r = |addr, size| Reservation { addr, size };
        // Pi 4-like: low bank to the VideoCore carveout, then RAM above
        // the floor; reservations as parse_raw collects them.
        let memory = [r(0, 0x3b40_0000), r(0x4000_0000, 0x4000_0000)];
        let reserved = [
            r(0x3b40_0000 - 0x1000, 0x1000), // DTB at the bank's tail
            r(0x1000_0000, 0x1000_0000),     // reserved-memory carveout
            r(0xd8, 8),                      // spin-table release word
        ];
        let mut out = [MemRegion {
            start: PhysAddr::new(0),
            len: 0,
            kind: MemRegionKind::Reserved,
        }; MAX_MEM_REGIONS];
        let mut out_len = 0;
        if normalize_memory_map(&memory, &reserved, &mut out, &mut out_len).is_err() {
            return TestResult::Fail("low memory map did not normalize");
        }
        let pieces = &out[..out_len];
        let low_bytes: u64 = pieces
            .iter()
            .filter(|p| p.start.raw() < RAM_FLOOR)
            .map(|p| p.len.min(RAM_FLOOR - p.start.raw()))
            .sum();
        // 0x3b40_0000 bank minus carveout, DTB page and the release
        // word's piece boundary: still hundreds of MiB below 1 GiB.
        if low_bytes < 0x2000_0000 {
            return TestResult::Fail("sub-1 GiB RAM was not donated");
        }
        for p in pieces {
            let (lo, hi) = (p.start.raw(), p.start.raw() + p.len);
            for cut in reserved {
                if lo < cut.addr + cut.size && cut.addr < hi {
                    return TestResult::Fail("a reservation survived into the usable map");
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "boot/aarch64",
        smoke_aarch64_low_memory_donated_around_reservations
    );

    fn efi(kind: u32, start: u64, pages: u64) -> narf_efi::runtime::EfiMemoryDescriptor {
        let runtime = matches!(
            kind,
            narf_efi::runtime::MEMORY_TYPE_RUNTIME_SERVICES_CODE
                | narf_efi::runtime::MEMORY_TYPE_RUNTIME_SERVICES_DATA
        );
        narf_efi::runtime::EfiMemoryDescriptor {
            memory_type: kind,
            physical_start: start,
            virtual_start: 0,
            number_of_pages: pages,
            attribute: narf_efi::memattr::EFI_MEMORY_WB
                | if runtime {
                    narf_efi::runtime::EfiMemoryDescriptor::ATTRIBUTE_RUNTIME
                } else {
                    0
                },
        }
    }

    /// The EFI memory map decides what RAM is: free regions join, in address
    /// order; the runtime services, the ACPI tables, uncached and
    /// special-purpose memory stay out.
    fn smoke_aarch64_efi_map_is_the_ram() -> TestResult {
        let r = |addr, size| Reservation { addr, size };
        let mut uncached = efi(EFI_CONVENTIONAL_MEMORY, 0x7000_0000, 16);
        uncached.attribute = 0;
        let mut special = efi(EFI_CONVENTIONAL_MEMORY, 0x7100_0000, 16);
        special.attribute |= EFI_MEMORY_SP;
        let map = [
            efi(EFI_BOOT_SERVICES_DATA, 0x4801_0000, 16),
            efi(
                narf_efi::runtime::MEMORY_TYPE_RUNTIME_SERVICES_CODE,
                0x4802_0000,
                16,
            ),
            efi(EFI_LOADER_DATA, 0x4803_0000, 16),
            efi(EFI_ACPI_RECLAIM_MEMORY, 0x4804_0000, 16),
            efi(EFI_CONVENTIONAL_MEMORY, 0x4000_0000, 0x8000),
            uncached,
            special,
            // Joins the first and the fifth.
            efi(EFI_LOADER_CODE, 0x4800_0000, 16),
        ];
        let mut out = [Reservation::default(); 8];
        let n = efi_ram_ranges(&map, true, &mut out);
        if out[..n] != [r(0x4000_0000, 0x802_0000), r(0x4803_0000, 0x1_0000)] {
            return TestResult::Fail("the ranges are not the map's free regions");
        }
        let n = efi_ram_ranges(&map, false, &mut out);
        if n != 3 || out[2] != r(0x7100_0000, 0x1_0000) {
            return TestResult::Fail("special-purpose memory missing without soft reserve");
        }
        // Too many ranges: the largest stay.
        let split = [
            efi(EFI_CONVENTIONAL_MEMORY, 0x4000_0000, 1),
            efi(EFI_CONVENTIONAL_MEMORY, 0x5000_0000, 3),
            efi(EFI_CONVENTIONAL_MEMORY, 0x6000_0000, 2),
        ];
        let n = efi_ram_ranges(&split, true, &mut out[..2]);
        if out[..n] != [r(0x5000_0000, 0x3000), r(0x6000_0000, 0x2000)] {
            return TestResult::Fail("a full list did not keep the largest ranges");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/aarch64", smoke_aarch64_efi_map_is_the_ram);

    /// The ACPI tables are recorded as RAM that no one may allocate.
    fn smoke_aarch64_efi_acpi_tables_recorded() -> TestResult {
        let map = [
            efi(EFI_CONVENTIONAL_MEMORY, 0x4000_0000, 16),
            efi(EFI_ACPI_RECLAIM_MEMORY, 0x4001_0000, 4),
        ];
        let mut out = [MemRegion {
            start: PhysAddr::new(0x4000_0000),
            len: 0x1_0000,
            kind: MemRegionKind::Usable,
        }; 3];
        let mut len = 1;
        append_acpi_reclaim(&map, &mut out, &mut len);
        if len != 2
            || out[1].kind != MemRegionKind::AcpiReclaimable
            || out[1].start.raw() != 0x4001_0000
            || out[1].len != 0x4000
        {
            return TestResult::Fail("ACPI tables not recorded");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/aarch64", smoke_aarch64_efi_acpi_tables_recorded);

    /// `efi=nosoftreserve` is found among other options only.
    fn smoke_aarch64_efi_soft_reserve_option() -> TestResult {
        if !efi_soft_reserve(b"console=ttyAMA0 efi=debug xefi=nosoftreserve")
            || efi_soft_reserve(b"quiet efi=debug,nosoftreserve panic=1")
        {
            return TestResult::Fail("efi=nosoftreserve misread");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/aarch64", smoke_aarch64_efi_soft_reserve_option);

    /// On this boot no runtime-services region is in the allocator's RAM.
    fn smoke_aarch64_efi_runtime_not_allocatable() -> TestResult {
        let Some(map) = crate::firmware::efi_memory_map() else {
            return TestResult::Skip("not an EFI boot");
        };
        for md in map.iter().filter(|md| md.is_runtime()) {
            let (start, end) = (md.physical_start, md.physical_start + md.byte_len());
            if usable_memory_map().any(|r| start < r.start.raw() + r.len && r.start.raw() < end) {
                return TestResult::Fail("the allocator owns a runtime-services region");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/aarch64", smoke_aarch64_efi_runtime_not_allocatable);

    /// The early console stays inside the Device window the boot page
    /// tables map for the board's layout.
    fn smoke_aarch64_console_window() -> TestResult {
        let ok = boot_device_window(PL011_QEMU_VIRT, false)
            && !boot_device_window(0xfe20_1000, false)
            && boot_device_window(0xfe20_1000, true)
            && !boot_device_window(PL011_QEMU_VIRT, true)
            && !boot_device_window(0x4000_0000, false);
        if !ok {
            return TestResult::Fail("console address accepted outside the Device window");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/aarch64", smoke_aarch64_console_window);
}

// ── ARM64 Image header parse (#1049) ─────────────────────────────

/// Linux ARM64 Image header (Documentation/arch/arm64/booting.rst):
/// `text_offset` at 8, `image_size` at 16, `flags` at 24, magic
/// `0x644d5241` ("ARM\x64") at 56. Parsing it is what lets a
/// U-Boot `booti`-style handoff be recognised and validated
/// instead of jumped into blind.
pub const ARM64_IMAGE_MAGIC: u32 = 0x644d_5241;
pub const ARM64_IMAGE_HEADER_LEN: usize = 64;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Arm64ImageHeader {
    pub text_offset: u64,
    pub image_size: u64,
    pub flags: u64,
}

pub fn parse_arm64_image_header(buf: &[u8]) -> Option<Arm64ImageHeader> {
    if buf.len() < ARM64_IMAGE_HEADER_LEN {
        return None;
    }
    let word = |off: usize| {
        u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ])
    };
    let magic = u32::from_le_bytes([buf[56], buf[57], buf[58], buf[59]]);
    if magic != ARM64_IMAGE_MAGIC {
        return None;
    }
    let header = Arm64ImageHeader {
        text_offset: word(8),
        image_size: word(16),
        flags: word(24),
    };
    // image_size 0 means "unknown, assume 2 MiB" in old images;
    // a nonzero size smaller than the header is corrupt.
    if header.image_size != 0 && header.image_size < ARM64_IMAGE_HEADER_LEN as u64 {
        return None;
    }
    Some(header)
}

#[cfg(any(test, feature = "kernel-test"))]
mod arm64_image_header_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_arm64_image_header_parse() -> TestResult {
        let mut buf = [0u8; ARM64_IMAGE_HEADER_LEN];
        buf[8..16].copy_from_slice(&0x80000u64.to_le_bytes());
        buf[16..24].copy_from_slice(&0x10_0000u64.to_le_bytes());
        buf[56..60].copy_from_slice(&ARM64_IMAGE_MAGIC.to_le_bytes());
        let Some(header) = parse_arm64_image_header(&buf) else {
            return TestResult::Fail("arm64 image header refused");
        };
        if header.text_offset != 0x80000 || header.image_size != 0x10_0000 {
            return TestResult::Fail("arm64 image header fields drift");
        }
        buf[56] = 0;
        if parse_arm64_image_header(&buf).is_some()
            || parse_arm64_image_header(&buf[..32]).is_some()
        {
            return TestResult::Fail("arm64 bad magic/short header accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/aarch64", smoke_arm64_image_header_parse);
}

// ── ACPI boot-arm consumer remainder (#3222) ────────────────────────
// ACPI-preferred with DT fallback (Daniel, 2026-12-10): the boot arm
// consumes ACPI only when RSDP + MADT validate and the GICC count is
// within the landing cap; any failure falls back to DT wholesale —
// never a mix of ACPI CPUs with DT interrupt routing.
pub mod acpi_consumer {
    pub const MAX_ACPI_CPUS: usize = 64;

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum BootSource {
        Acpi,
        DeviceTree,
    }

    pub fn boot_source(
        rsdp_valid: bool,
        madt_valid: bool,
        gicc_count: usize,
        dt_present: bool,
    ) -> Option<BootSource> {
        if rsdp_valid && madt_valid && gicc_count > 0 && gicc_count <= MAX_ACPI_CPUS {
            Some(BootSource::Acpi)
        } else if dt_present {
            Some(BootSource::DeviceTree)
        } else {
            None
        }
    }

    /// SPCR console is taken only on the ACPI path with a recognised
    /// interface type (16550=0, PL011=3 per ACPI SPCR); DT path keeps
    /// its DT-described UART.
    pub fn spcr_console_admissible(source: BootSource, interface_type: u8) -> bool {
        source == BootSource::Acpi && matches!(interface_type, 0 | 3)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn acpi_preferred_dt_fallback() {
            assert_eq!(boot_source(true, true, 8, true), Some(BootSource::Acpi));
            assert_eq!(
                boot_source(true, false, 8, true),
                Some(BootSource::DeviceTree)
            );
            assert_eq!(
                boot_source(true, true, 65, true),
                Some(BootSource::DeviceTree)
            );
            assert_eq!(boot_source(false, false, 0, false), None);
            assert!(spcr_console_admissible(BootSource::Acpi, 3));
            assert!(!spcr_console_admissible(BootSource::DeviceTree, 3));
        }
    }
}
