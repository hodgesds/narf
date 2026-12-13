// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ARM PrimeCell UART (PL011) Driver.
//!
//! Provides serial console and TTY support for the standard UART
//! block found on most ARM SoCs, including the Raspberry Pi.
//!
//! References: `linux/drivers/tty/serial/amba-pl011.c`
//!
//! ## Register layout
//!
//! Offsets from the MMIO base (ARM PrimeCell UART (PL011) Technical
//! Reference Manual, register summary; the same offsets the early
//! console backend uses in `console::aarch64`):
//!   0x000: UARTDR   — data (bits 7:0 RX/TX byte)
//!   0x018: UARTFR   — flag (bit 4 RXFE, bit 5 TXFF)
//!   0x024: UARTIBRD — integer baud divisor
//!   0x028: UARTFBRD — fractional baud divisor
//!   0x02C: UARTLCR_H — line control (bit 4 FEN, bits 6:5 WLEN = 8 bits)
//!   0x030: UARTCR   — control (bit 0 UARTEN, bit 8 TXE, bit 9 RXE)
//!
//! The handle below only touches DR and FR: the probe / early console
//! already programmed baud, FIFO and line control, so a byte port is
//! a polled pipe over an already-programmed UART — the same shape as
//! `Uart8250BytePort` over the 8250.

extern crate alloc;

use core::fmt::Write;
use narf_console::Writer;
#[cfg(any(target_arch = "aarch64", feature = "kernel-test", test))]
use narf_memory::PhysAddr;

#[cfg(any(target_arch = "aarch64", feature = "kernel-test", test))]
use crate::uart_8250::UartBase;

// ── Register offsets ────────────────────────────────────────────────

/// Data register — offset +0x000. Bits 7:0 carry the RX/TX byte.
pub const REG_DR: usize = 0x000;
/// Flag register — offset +0x018.
pub const REG_FR: usize = 0x018;
/// Interrupt mask set/clear — offset +0x038 (PL011 TRM register
/// summary; Linux `UART011_IMSC` in amba-pl011.c).
pub const REG_IMSC: usize = 0x038;
/// Masked interrupt status — offset +0x040 (`UART011_MIS`).
pub const REG_MIS: usize = 0x040;
/// Interrupt clear — offset +0x044 (`UART011_ICR`).
pub const REG_ICR: usize = 0x044;

// ── Register bit fields ─────────────────────────────────────────────

/// FR: RX FIFO empty — no byte to read.
pub const FR_RXFE: u32 = 1 << 4;
/// FR: TX FIFO full — must wait before writing DR.
pub const FR_TXFF: u32 = 1 << 5;

/// Bytes mapped for a PL011 register window. The registers live in
/// the first 0x34 bytes; one page covers the block and is the
/// ioremap granularity. Only used where a PL011 is registered
/// (aarch64).
#[cfg(target_arch = "aarch64")]
const PL011_MAP_LEN: u64 = 0x1000;

// ── UART device ─────────────────────────────────────────────────────

/// A PL011 UART port.
///
/// The handle is stateless apart from its register-block VA and IRQ:
/// the probe / early console already programmed baud, FIFO and line
/// control, so the handle may be dropped and rebuilt from the
/// registry entry, as the PCI and LPSS 8250 probes already do for
/// their ports.
///
/// The VA is the registry entry's `virt` (an `ioremap` Device
/// mapping installed by the probe): the kernel does not
/// identity-map MMIO, so the physical base is never dereferenced
/// directly (see `virtio`'s probe for the same rule).
#[derive(Debug)]
pub struct Pl011 {
    /// Kernel VA of the register block (ioremap Device mapping).
    base: u64,
    /// IRQ line, if assigned.
    pub irq: Option<u8>,
}

impl Pl011 {
    /// Wrap a mapped register window.
    ///
    /// # Safety
    /// `va` must be a live mapping covering the PL011 register block
    /// (Device memory for real hardware — the registry entry's
    /// `virt`, installed by the probe; RAM for a test's fake
    /// register block) for the lifetime of the handle.
    pub const unsafe fn from_va(va: u64, irq: Option<u8>) -> Self {
        Self { base: va, irq }
    }

    /// Write a single byte, blocking until the TX FIFO accepts it
    /// (spins on FR.TXFF, like the console PL011 backend).
    pub fn write_byte(&self, byte: u8) {
        // SAFETY: `base` is a live PL011 mapping (see `from_va`).
        unsafe {
            while narf_arch::mmio::read32(self.base + REG_FR as u64) & FR_TXFF != 0 {
                core::hint::spin_loop();
            }
            narf_arch::mmio::write32(self.base + REG_DR as u64, byte as u32);
        }
    }

    /// Read a received byte if one is available.
    pub fn read_byte(&self) -> Option<u8> {
        // SAFETY: `base` is a live PL011 mapping (see `from_va`).
        unsafe {
            let fr = narf_arch::mmio::read32(self.base + REG_FR as u64);
            if fr & FR_RXFE != 0 {
                return None;
            }
            Some(narf_arch::mmio::read32(self.base + REG_DR as u64) as u8)
        }
    }
}

/// QEMU `virt` PL011 UART0 MMIO base — the machine's only PL011, and
/// the fallback when the devicetree enumerates none (a DTB-less boot).
/// Same address the early console falls back to
/// (`boot::aarch64::PL011_QEMU_VIRT`).
#[cfg(target_arch = "aarch64")]
pub const QEMU_VIRT_PL011_BASE: u64 = 0x0900_0000;

/// QEMU `virt` UARTCLK, for the fallback registration.
#[cfg(target_arch = "aarch64")]
const QEMU_VIRT_PL011_CLOCK_HZ: u32 = 24_000_000;

/// Registry names for enumerated PL011s, in devicetree order. The
/// first is the name H5's `bt-h5=PL011-0` has always bound.
pub const PL011_NAMES: [&str; 8] = [
    "PL011-0", "PL011-1", "PL011-2", "PL011-3", "PL011-4", "PL011-5", "PL011-6", "PL011-7",
];

/// Registry name for the first PL011.
pub const PL011_NAME: &str = PL011_NAMES[0];

/// Register the PL011 platform driver.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Subsys, "pl011", || {
        #[cfg(target_arch = "aarch64")]
        register_pl011s();
        let _ = writeln!(
            Writer,
            "  serial: ARM PrimeCell PL011 UART driver registered"
        );
        InitResult::Ok
    });
}

/// Publish every PL011 the devicetree enumerates
/// (`narf_firmware_fdt::console::pl011_nodes`: enabled `arm,pl011`
/// nodes, `reg` translated through parent `ranges` — the Pi 4's
/// uart0 at 0xfe20_1000, not its 0x7e20_1000 bus address) in the
/// serial registry, so H5 (`bt-h5=PL011-0`) and other registry
/// consumers can find them. A tree that enumerates none — or no
/// tree at all — keeps the QEMU `virt` registration this replaced.
///
/// Registration does not steal a port: the console UART keeps its
/// firmware/console line settings and only an explicit `bt-h5=`
/// opt-in binds a registry entry. A base already registered is
/// skipped so one physical port never gets two entries.
///
/// The clock is the rate the tree states, or 0 when it states none
/// (the Pi 4): no rate is invented for a port whose divisors nobody
/// here programs. Baud is 115200 only for the console UART, whose
/// line the firmware or the early console set; other ports report
/// 0 (unknown) rather than a rate nobody programmed.
///
/// Each register window is mapped here (the probe owns the mapping)
/// and the VA published in the entry: consumers rebuild their
/// handles from `virt`, never from the physical base.
#[cfg(target_arch = "aarch64")]
fn register_pl011s() {
    const MAX_DTB_SIZE: usize = 4 * 1024 * 1024;
    let blob = narf_bus::boot_dtb().and_then(|phys| {
        // SAFETY: the boot path reserved the DTB in RAM the direct
        // map covers; `discover` checks the header and bounds the
        // slice by `totalsize`.
        unsafe { narf_firmware_fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) }
    });
    let mut registered = 0usize;
    if let Some(blob) = blob {
        // Clock framework (#1052): register the tree's fixed
        // clocks so each PL011's `uartclk` resolves through the
        // framework. On the Pi 4 the provider is the CPRMAN,
        // which has no provider yet, so resolution defers and
        // the port keeps the firmware's line settings with no
        // stated rate — never an invented UARTCLK.
        narf_clk::register_dt_fixed_clocks(blob);
        let console = narf_firmware_fdt::console::stdout_pl011(blob);
        let blank = narf_firmware_fdt::console::Pl011Node {
            base: 0,
            size: 0,
            clock_hz: None,
            clock: None,
        };
        let mut nodes = [blank; PL011_NAMES.len()];
        let n = narf_firmware_fdt::console::pl011_nodes(blob, &mut nodes);
        for (index, node) in nodes[..n].iter().enumerate() {
            let baud = if Some(node.base) == console {
                115_200
            } else {
                0
            };
            if register_pl011(node.base, uartclk_hz(node), baud, PL011_NAMES[index]) {
                registered += 1;
                bind_pl011_irq(blob, node.base);
            }
        }
    }
    if registered == 0 {
        register_pl011(
            QEMU_VIRT_PL011_BASE,
            QEMU_VIRT_PL011_CLOCK_HZ,
            115_200,
            PL011_NAME,
        );
    }
}

/// Bound PL011 lines, kept for the kernel's lifetime.
#[cfg(target_arch = "aarch64")]
static IRQ_LINES: narf_lib::sync::IrqSafeSpinLock<
    alloc::vec::Vec<narf_interrupts::shared_intx::SharedLine>,
> = narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// PL011 IRQ action: clear whatever masked status asserted
/// (`pl011_int`'s ICR write). The port is polled and `IMSC` is
/// masked at bind, so this only fires if a later slice unmasks a
/// source; clearing keeps the level line from storming meanwhile.
#[cfg(target_arch = "aarch64")]
fn pl011_irq(cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    // SAFETY: cookie is the probe's ioremapped PL011 window, live
    // for the kernel's lifetime.
    let mis = unsafe { narf_arch::mmio::read32(cookie + REG_MIS as u64) };
    if mis == 0 {
        return narf_interrupts::dispatch::IrqStatus::None;
    }
    // SAFETY: as above; ICR is write-1-to-clear.
    unsafe { narf_arch::mmio::write32(cookie + REG_ICR as u64, mis) };
    narf_interrupts::dispatch::IrqStatus::Handled
}

/// Resolve the PL011 at `base` in `blob` through its
/// interrupt-parent chain and bind its GIC SPI (Linux
/// `irq_of_parse_and_map` + `request_irq`). `IMSC` is masked
/// first — the byte port is polled — so unmasking the GIC line
/// cannot storm; an IRQ-driven RX slice unmasks sources in `IMSC`
/// when it lands. Failure is logged, not fatal.
#[cfg(target_arch = "aarch64")]
fn bind_pl011_irq(blob: &[u8], base: u64) {
    let mut path = None;
    narf_firmware_fdt::walk_with_translation(blob, |node_path, props, cells, tr| {
        if path.is_some()
            || narf_firmware_fdt::node_status(props) != narf_firmware_fdt::Status::Okay
        {
            return;
        }
        let mut ours = false;
        let mut reg = None;
        for (name, value) in props {
            match name {
                "compatible" => {
                    ours = narf_firmware_fdt::compatible_matches(
                        value,
                        narf_firmware_fdt::console::PL011_COMPATIBLE,
                    );
                }
                "reg" => reg = tr.translate_reg(cells, value, 0),
                _ => {}
            }
        }
        if ours && reg.is_some_and(|(addr, _)| addr == base) {
            let mut full = alloc::string::String::new();
            for i in 0..node_path.depth() as usize {
                full.push('/');
                full.push_str(node_path.segment(i).unwrap_or(""));
            }
            path = Some(full);
        }
    });
    let Some(path) = path else { return };
    let Some(va) = crate::registry::uarts()
        .into_iter()
        .find(|u| u.base == crate::uart_8250::UartBase::Mmio(PhysAddr::new(base)))
        .and_then(|u| u.virt)
    else {
        return;
    };
    // SAFETY: `va` is the registry's live ioremap of this PL011;
    // masking IMSC is the polled port's own source control.
    unsafe { narf_arch::mmio::write32(va + REG_IMSC as u64, 0) };
    // SAFETY: GIC init precedes the Subsys-stage serial initcall;
    // cookie is the live mapping above and the handler clears ICR.
    match unsafe {
        narf_interrupts::of_irq::request_of_gic_spi(blob, &path, 0, "pl011", va, pl011_irq, false)
    } {
        Ok(line) => IRQ_LINES.lock().push(line),
        Err(e) => {
            let _ = writeln!(Writer, "  serial-pl011: IRQ not bound: {e:?}");
        }
    }
}

/// The PL011's UARTCLK through the clock framework: resolve the
/// node's recorded `uartclk` specifier, prepare/enable it for
/// the life of the registered port (the registry entry has no
/// teardown, so the reference is deliberately held), and report
/// the provider's rate. A deferred or rate-unknown clock falls
/// back to the rate the tree stated directly, or 0 when it
/// stated none (the Pi 4) — no rate is invented either way.
#[cfg(target_arch = "aarch64")]
fn uartclk_hz(node: &narf_firmware_fdt::console::Pl011Node) -> u32 {
    if let Some((phandle, specifier)) = node.clock {
        if let Ok(clock) = narf_clk::lookup_recorded(phandle, specifier) {
            if clock.prepare_enable().is_ok() {
                if let Ok(rate_hz) = clock.rate() {
                    if rate_hz != 0 && rate_hz <= u64::from(u32::MAX) {
                        return rate_hz as u32;
                    }
                }
            }
        }
    }
    node.clock_hz.unwrap_or(0)
}

/// Map and register one PL011. `false` when its base is already
/// registered or the window cannot be mapped.
#[cfg(target_arch = "aarch64")]
fn register_pl011(base_raw: u64, clock_hz: u32, baud: u32, name: &'static str) -> bool {
    use crate::registry::UartFamily;
    let base = PhysAddr::new(base_raw);
    if crate::registry::uarts()
        .iter()
        .any(|u| u.base == UartBase::Mmio(base))
    {
        return false;
    }
    // SAFETY: the base is a PL011 register window the devicetree (or
    // the QEMU virt fallback) describes; len covers the register
    // block. Ioremap mappings persist until explicit iounmap, so
    // the published VA stays valid.
    let mapping = match unsafe {
        narf_memory::ioremap::ioremap(
            base.raw(),
            PL011_MAP_LEN,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    } {
        Ok(m) => m,
        Err(_) => {
            let _ = writeln!(
                Writer,
                "  serial-pl011: ioremap of PL011 at {base_raw:#x} failed; not registered"
            );
            return false;
        }
    };
    crate::registry::register(crate::registry::UartInfo {
        base: UartBase::Mmio(base),
        // PL011 offsets are absolute byte offsets; the stride is an
        // 8250 concept and unused by the PL011 handle.
        reg_shift: 0,
        clock_hz,
        // The PL011 IRQ is a GIC SPI, not an ISA-style line; it is
        // bound separately (see `bind_pl011_irq`), not through this
        // ISA-shaped field. The byte port is polled.
        irq: None,
        name,
        baud,
        kind: UartFamily::Pl011,
        virt: Some(mapping.va()),
    });
    true
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Register offsets match the PL011 layout the console backend
    /// uses (`console::aarch64`): DR 0x000, FR 0x018, RXFE bit 4,
    /// TXFF bit 5.
    fn smoke_pl011_register_offsets() -> TestResult {
        if REG_DR != 0x000 || REG_FR != 0x018 {
            return TestResult::Fail("PL011 DR/FR offsets wrong");
        }
        if FR_RXFE != (1 << 4) || FR_TXFF != (1 << 5) {
            return TestResult::Fail("PL011 FR bits wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/serial/pl011", smoke_pl011_register_offsets);

    /// Fake PL011 register block: 16 u32 cells (64 bytes) covering
    /// DR (cell 0) and FR (cell 6, offset 0x18). Leaked-box shape,
    /// as `drivers/gpio`'s `make_synthetic_mmio`: the block stays
    /// live for the whole test and the handle's volatile accesses
    /// are observable without hardware.
    fn make_fake_regs() -> &'static mut [u32; 16] {
        let buf: alloc::boxed::Box<[u32; 16]> = alloc::boxed::Box::new([0u32; 16]);
        alloc::boxed::Box::leak(buf)
    }

    fn smoke_pl011_byte_read_write_against_fake_uart() -> TestResult {
        let regs = make_fake_regs();
        let base = regs.as_mut_ptr();
        // SAFETY: `regs` is a live RAM-backed register block for the
        // duration of this test; every index below is in-bounds
        // (< 16). Manipulation uses volatile ops, as
        // `drivers/gpio`'s synthetic-MMIO fixtures do, so the
        // handle's volatile accesses observe them in order.
        unsafe {
            // RX FIFO empty: no byte to read.
            core::ptr::write_volatile(base.add(REG_FR / 4), FR_RXFE);
            let uart = Pl011::from_va(base as u64, None);
            if uart.read_byte().is_some() {
                return TestResult::Fail("read_byte must be None when FR.RXFE is set");
            }
            // A byte arrives: DR holds it, RXFE clears.
            core::ptr::write_volatile(base.add(REG_DR / 4), 0x42);
            core::ptr::write_volatile(base.add(REG_FR / 4), 0);
            match uart.read_byte() {
                Some(0x42) => {}
                _ => {
                    return TestResult::Fail(
                        "read_byte must return the DR byte when RXFE is clear",
                    );
                }
            }
            // TX: FIFO not full, so a write lands in DR as a full u32
            // (PL011 DR is a 32-bit register; the byte is its low 8
            // bits). Pre-filling with a sentinel proves the write is
            // 32-bit, not an 8-bit store.
            core::ptr::write_volatile(base.add(REG_DR / 4), 0xDEAD_BEEF);
            core::ptr::write_volatile(base.add(REG_FR / 4), 0);
            uart.write_byte(0x41);
            if core::ptr::read_volatile(base.add(REG_DR / 4)) != 0x41 {
                return TestResult::Fail("write_byte must store the byte in DR (32-bit write)");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/serial/pl011",
        smoke_pl011_byte_read_write_against_fake_uart
    );

    /// A PL011 registry entry round-trips its kind, base and VA:
    /// the fields `H5Transport::from_uart_info` dispatches on.
    fn smoke_pl011_registry_entry_round_trips_kind() -> TestResult {
        use crate::registry::{self, UartFamily};
        let phys = PhysAddr::new(0x0900_0000);
        let regs = make_fake_regs();
        registry::register(registry::UartInfo {
            base: UartBase::Mmio(phys),
            reg_shift: 0,
            clock_hz: 24_000_000,
            irq: None,
            name: "test-PL011-0",
            baud: 115_200,
            kind: UartFamily::Pl011,
            virt: Some(regs.as_ptr() as u64),
        });
        let Some(u) = registry::uarts()
            .into_iter()
            .find(|u| u.name == "test-PL011-0")
        else {
            return TestResult::Fail("PL011 registry entry not found in snapshot");
        };
        if u.kind != UartFamily::Pl011 {
            return TestResult::Fail("PL011 kind did not round-trip");
        }
        if u.base != UartBase::Mmio(phys) {
            return TestResult::Fail("PL011 base did not round-trip");
        }
        if u.virt != Some(regs.as_ptr() as u64) {
            return TestResult::Fail("PL011 virt did not round-trip");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/serial/pl011",
        smoke_pl011_registry_entry_round_trips_kind
    );

    /// Enumerated PL011s get distinct registry names in devicetree
    /// order, and the first keeps the historical `PL011-0` that
    /// `bt-h5=` binds.
    fn smoke_pl011_registry_names_are_distinct() -> TestResult {
        if PL011_NAME != "PL011-0" || PL011_NAMES[0] != PL011_NAME {
            return TestResult::Fail("first PL011 must keep the PL011-0 name");
        }
        for (i, name) in PL011_NAMES.iter().enumerate() {
            if PL011_NAMES[..i].contains(name) {
                return TestResult::Fail("PL011 registry names must be distinct");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/serial/pl011",
        smoke_pl011_registry_names_are_distinct
    );
}
