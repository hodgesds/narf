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
//! Byte I/O touches DR and FR. Baud programming
//! ([`Pl011::program_baud_8n1`]) is explicit and caller-driven: it
//! needs the registry entry's clock, and refuses an unknown clock
//! rather than guessing a divisor that would garble the line.
//!
//! ## Interrupt-driven RX
//!
//! The console PL011 (the one `stdout_console_node` selects as a
//! PL011; when `stdout-path` names the mini-UART there is none and
//! every PL011 here is a non-console port) is IRQ-fed,
//! mirroring Linux `pl011_startup` / `pl011_int` and NARF's x86 IRQ 4
//! path: `IFLS` gets the ARM vendor trigger levels, `IMSC` unmasks
//! RX + receive-timeout, and the handler drains the FIFO into
//! `narf_input`'s byte ring (the `ttyS0` input ring) with the same
//! throttle contract as the 8250 handler — bytes the ring cannot hold
//! stay in the FIFO, RX sources are masked while throttled, and the
//! reader's refill unthrottles ([`rx_unthrottle`]).
//!
//! Non-console PL011s keep `IMSC` masked: NARF has no per-port tty
//! for them yet (see `filesystem::console_tty`), and draining one
//! into the console ring would steal bytes from its polled consumer
//! (e.g. H5 Bluetooth). TX stays polled: Linux unmasks `TXIM` only
//! from `pl011_start_tx` when a TX queue exists, and NARF's console
//! TX is a blocking FIFO write with no queue to feed.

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
/// Integer baud divisor — offset +0x024 (PL011 TRM register summary).
pub const REG_IBRD: usize = 0x024;
/// Fractional baud divisor — offset +0x028.
pub const REG_FBRD: usize = 0x028;
/// Line control — offset +0x02C (FEN bit 4, WLEN bits 6:5).
pub const REG_LCRH: usize = 0x02C;
/// Control — offset +0x030 (UARTEN bit 0, TXE bit 8, RXE bit 9).
pub const REG_CR: usize = 0x030;
/// Interrupt FIFO level select — offset +0x034 (Linux
/// `UART011_IFLS` in `linux/amba/serial.h`).
pub const REG_IFLS: usize = 0x034;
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

/// IMSC/MIS/ICR share bit positions (Linux `UART011_RXIM` /
/// `UART011_RXIS` / `UART011_RXIC` and siblings in
/// `linux/amba/serial.h`): receive.
pub const IRQ_RX: u32 = 1 << 4;
/// Transmit (masked here — see the module notes on polled TX).
pub const IRQ_TX: u32 = 1 << 5;
/// Receive timeout: FIFO non-empty but below the RX trigger with no
/// activity — what delivers single typed bytes under a half-full
/// trigger level.
pub const IRQ_RT: u32 = 1 << 6;

/// Sources unmasked for interrupt-driven RX: Linux
/// `pl011_enable_interrupts` sets `im = UART011_RTIM | UART011_RXIM`
/// when RX DMA is not running. Error sources (FE/PE/BE/OE) stay
/// masked: the byte ring carries no per-byte error flags for them to
/// report through, and errored bytes still arrive via RX.
pub const RX_IRQ_MASK: u32 = IRQ_RX | IRQ_RT;

/// IFLS RX trigger, half full (Linux `UART011_IFLS_RX4_8`, the ARM
/// vendor value in amba-pl011.c's `vendor_arm`).
pub const IFLS_RX4_8: u32 = 2 << 3;
/// IFLS TX trigger, half full (Linux `UART011_IFLS_TX4_8`). Written
/// with the RX level as Linux writes both, though TXIM stays masked.
pub const IFLS_TX4_8: u32 = 2;

/// Bytes one RX interrupt may drain into the byte ring: Linux
/// `AMBA_ISR_PASS_LIMIT`, and the same 256 budget NARF's x86 serial
/// ISR passes `fill_byte_ring`.
pub const ISR_RX_BUDGET: usize = 256;

/// ICR value for a MIS snapshot, as Linux `pl011_int` writes it:
/// everything except TX/RT/RX. Those three are level conditions
/// cleared by servicing the FIFO, not by ICR; the rest (error and
/// modem sources) are latched and clear here.
pub const fn icr_clear_mask(mis: u32) -> u32 {
    mis & !(IRQ_TX | IRQ_RT | IRQ_RX)
}

/// Whether the console handler re-unmasks RX sources after a drain:
/// only when it serviced an RX/RT interrupt and the FIFO is empty.
/// A non-empty FIFO means the ring throttled (or the budget ran
/// out); the sources stay masked until the reader refills and calls
/// [`rx_unthrottle`], so the level line cannot storm.
pub const fn rx_rearm_after_drain(mis: u32, rx_fifo_empty: bool) -> bool {
    mis & RX_IRQ_MASK != 0 && rx_fifo_empty
}

/// Bytes claimed for a PL011 whose description gives no length: an Arm
/// PrimeCell occupies one page. Only used where a PL011 is registered
/// (aarch64).
#[cfg(target_arch = "aarch64")]
pub(crate) const PL011_MAP_LEN: u64 = 0x1000;
/// The registers of a PL011 end here (`UARTDMACR` at 0x48 is the last). A
/// described window is at least this long; the Raspberry Pi 4 has a port
/// every 0x200 bytes.
#[cfg(target_arch = "aarch64")]
const PL011_MIN_LEN: u64 = 0x4c;

// ── UART device ─────────────────────────────────────────────────────

/// A PL011 UART port.
///
/// The handle is stateless apart from its register-block VA and IRQ:
/// the probe / early console already programmed baud, FIFO and line
/// control, so the handle may be dropped and rebuilt from the
/// registry entry, as the PCI and LPSS 8250 probes already do for
/// their ports.
///
/// The VA is that of the registry entry's `regs` (the Device
/// window the probe claimed): the kernel does not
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
    /// `regs`, claimed by the probe; RAM for a test's fake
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

    /// Masked interrupt status (MIS).
    pub fn mis(&self) -> u32 {
        // SAFETY: `base` is a live PL011 mapping (see `from_va`).
        unsafe { narf_arch::mmio::read32(self.base + REG_MIS as u64) }
    }

    /// Whether the RX FIFO is empty (FR.RXFE).
    pub fn rx_fifo_empty(&self) -> bool {
        // SAFETY: `base` is a live PL011 mapping (see `from_va`).
        unsafe { narf_arch::mmio::read32(self.base + REG_FR as u64) & FR_RXFE != 0 }
    }

    /// Clear the latched sources in a MIS snapshot (see
    /// [`icr_clear_mask`]); a no-op when nothing latched asserted.
    pub fn clear_irq(&self, mis: u32) {
        let clear = icr_clear_mask(mis);
        if clear != 0 {
            // SAFETY: `base` is a live PL011 mapping; ICR is
            // write-1-to-clear.
            unsafe { narf_arch::mmio::write32(self.base + REG_ICR as u64, clear) };
        }
    }

    /// Mask the RX/RT sources, preserving any other IMSC bits
    /// (Linux `pl011_stop_rx`'s RX half, as a read-modify-write of
    /// the shadow Linux keeps in `uap->im`).
    pub fn mask_rx_irq(&self) {
        // SAFETY: `base` is a live PL011 mapping (see `from_va`).
        unsafe {
            let imsc = narf_arch::mmio::read32(self.base + REG_IMSC as u64);
            narf_arch::mmio::write32(self.base + REG_IMSC as u64, imsc & !RX_IRQ_MASK);
        }
    }

    /// Unmask the RX/RT sources, preserving any other IMSC bits.
    /// The unthrottle half of the pair; see [`rx_unthrottle`].
    pub fn unmask_rx_irq(&self) {
        // SAFETY: `base` is a live PL011 mapping (see `from_va`).
        unsafe {
            let imsc = narf_arch::mmio::read32(self.base + REG_IMSC as u64);
            narf_arch::mmio::write32(self.base + REG_IMSC as u64, imsc | RX_IRQ_MASK);
        }
    }

    /// PL011 baud divisors for `clock_hz` / `baud` (TRM: baud =
    /// UARTCLK / (16 * (IBRD + FBRD/64))). `None` for a zero clock
    /// or baud, or a divisor outside IBRD's 1..=65535 range — a
    /// consumer must refuse rather than program a garbled rate.
    pub const fn baud_divisors(clock_hz: u32, baud: u32) -> Option<(u32, u32)> {
        if clock_hz == 0 || baud == 0 {
            return None;
        }
        // Divisor scaled by 64: clock*4/baud, rounded.
        let scaled = (clock_hz as u64 * 4 + baud as u64 / 2) / baud as u64;
        let ibrd = scaled / 64;
        let fbrd = scaled % 64;
        if ibrd == 0 || ibrd > 0xFFFF {
            return None;
        }
        Some((ibrd as u32, fbrd as u32))
    }

    /// Program 8N1 at `baud` from `clock_hz`, in Linux
    /// `pl011_set_termios` order: disable, divisors, LCR_H (FIFO
    /// on, 8-bit words; the LCR_H write latches the divisors),
    /// enable TX+RX. `false` (nothing written) when the divisors
    /// cannot be computed — see [`Self::baud_divisors`].
    pub fn program_baud_8n1(&self, clock_hz: u32, baud: u32) -> bool {
        let Some((ibrd, fbrd)) = Self::baud_divisors(clock_hz, baud) else {
            return false;
        };
        // SAFETY: `base` is a live PL011 mapping (see `from_va`).
        unsafe {
            narf_arch::mmio::write32(self.base + REG_CR as u64, 0);
            narf_arch::mmio::write32(self.base + REG_IBRD as u64, ibrd);
            narf_arch::mmio::write32(self.base + REG_FBRD as u64, fbrd);
            // FEN (bit 4) | WLEN 8 bits (0b11 << 5).
            narf_arch::mmio::write32(self.base + REG_LCRH as u64, (1 << 4) | (0b11 << 5));
            // UARTEN | TXE | RXE.
            narf_arch::mmio::write32(self.base + REG_CR as u64, 1 | (1 << 8) | (1 << 9));
        }
        true
    }

    /// Arm interrupt-driven RX, in Linux's order: trigger levels
    /// (`pl011_startup` writes the vendor IFLS), clear any spurious
    /// RX/RT status, then unmask RX + RT
    /// (`pl011_enable_interrupts`). Call only once the GIC line is
    /// bound, so an asserted level always has a handler.
    pub fn arm_rx_irq(&self) {
        // SAFETY: `base` is a live PL011 mapping (see `from_va`).
        unsafe {
            narf_arch::mmio::write32(self.base + REG_IFLS as u64, IFLS_RX4_8 | IFLS_TX4_8);
            narf_arch::mmio::write32(self.base + REG_ICR as u64, RX_IRQ_MASK);
        }
        self.unmask_rx_irq();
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
        // Only a PL011 console arms console RX here: when
        // stdout-path names the mini-UART, the PL011 is some other
        // consumer's port (Bluetooth H5 on the Pi) and draining it
        // into the console ring would steal its bytes.
        let console = narf_firmware_fdt::console::stdout_console_node(blob)
            .filter(|node| node.kind == narf_firmware_fdt::console::ConsoleKind::Pl011)
            .map(|node| node.base);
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
            if register_pl011(
                node.base,
                node.size,
                uartclk_hz(node),
                baud,
                PL011_NAMES[index],
            ) {
                registered += 1;
                bind_pl011_irq(blob, node.base, Some(node.base) == console);
            }
            if Some(node.base) != console {
                if let Some(path) = pl011_path(blob, node.base) {
                    crate::serdev::controller_add(
                        UartBase::Mmio(PhysAddr::new(node.base)),
                        crate::serdev::ControllerNode::Of(narf_bus::of_bus::OfNode { blob, path }),
                    );
                }
            }
        }
    }
    if registered == 0 {
        register_pl011(
            QEMU_VIRT_PL011_BASE,
            PL011_MAP_LEN,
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

/// VA of the console PL011 whose RX IRQ is armed, or 0. Recorded at
/// bind so [`rx_unthrottle`] can find the port from the tty refill
/// path, which knows only the console byte ring.
#[cfg(target_arch = "aarch64")]
static CONSOLE_RX_VA: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Unthrottle console PL011 RX after the reader refilled the byte
/// ring: re-unmask RX/RT so bytes still in the FIFO (or arriving
/// later) interrupt again. The counterpart of the handler leaving
/// the sources masked when the ring could not hold the FIFO; called
/// from `filesystem::console_tty`'s refill, the same place the x86
/// path pulls throttled bytes in. A no-op when no console PL011 RX
/// IRQ is armed (x86_64, or a DT that bound none).
pub fn rx_unthrottle() {
    #[cfg(target_arch = "aarch64")]
    {
        let va = CONSOLE_RX_VA.load(core::sync::atomic::Ordering::Acquire);
        if va != 0 {
            // SAFETY: the VA is the registry's ioremap of the
            // console PL011, live for the kernel's lifetime.
            unsafe { Pl011::from_va(va, None) }.unmask_rx_irq();
        }
    }
}

/// PL011 IRQ action for a non-console port: clear whatever latched
/// status asserted (`pl011_int`'s ICR write). `IMSC` stays masked
/// for these ports (see the module notes), so this only fires if a
/// later slice unmasks a source; clearing keeps the level line from
/// storming meanwhile.
#[cfg(target_arch = "aarch64")]
fn pl011_irq(cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    // SAFETY: cookie is the probe's ioremapped PL011 window, live
    // for the kernel's lifetime.
    let uart = unsafe { Pl011::from_va(cookie, None) };
    let mis = uart.mis();
    if mis == 0 {
        return narf_interrupts::dispatch::IrqStatus::None;
    }
    uart.clear_irq(mis);
    narf_interrupts::dispatch::IrqStatus::Handled
}

/// Console PL011 IRQ action (Linux `pl011_int` + `pl011_rx_chars`,
/// shaped like NARF's x86 serial ISR): drain the RX FIFO into the
/// console byte ring, up to [`ISR_RX_BUDGET`] bytes.
///
/// The RX sources are masked before the drain and re-unmasked only
/// if the FIFO emptied ([`rx_rearm_after_drain`]). Masking first is
/// what makes the throttle race-free against the reader's refill on
/// another CPU: a refill that unmasks mid-handler can only cause a
/// level re-fire that re-enters here and re-masks, never a masked
/// port with bytes stranded and no wake. When the ring is full,
/// `fill_byte_ring` stops pulling and the bytes stay in the FIFO
/// until refill + [`rx_unthrottle`].
#[cfg(target_arch = "aarch64")]
fn pl011_console_irq(cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    // SAFETY: cookie is the probe's ioremapped PL011 window, live
    // for the kernel's lifetime.
    let uart = unsafe { Pl011::from_va(cookie, None) };
    let mis = uart.mis();
    if mis == 0 {
        return narf_interrupts::dispatch::IrqStatus::None;
    }
    if mis & RX_IRQ_MASK != 0 {
        uart.mask_rx_irq();
        narf_input::fill_byte_ring(|| uart.read_byte(), ISR_RX_BUDGET);
        if rx_rearm_after_drain(mis, uart.rx_fifo_empty()) {
            uart.unmask_rx_irq();
        }
    }
    uart.clear_irq(mis);
    narf_interrupts::dispatch::IrqStatus::Handled
}

/// The full path of the enabled PL011 node whose translated `reg` is
/// `base`.
#[cfg(target_arch = "aarch64")]
fn pl011_path(blob: &[u8], base: u64) -> Option<alloc::string::String> {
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
    path
}

/// Resolve the PL011 at `base` in `blob` through its
/// interrupt-parent chain and bind its GIC SPI (Linux
/// `irq_of_parse_and_map` + `request_irq`). `IMSC` is masked
/// first, so unmasking the GIC line cannot storm before a handler
/// exists. The console port then arms RX/RT in `IMSC`
/// ([`Pl011::arm_rx_irq`]); other ports stay masked (see the module
/// notes). Failure is logged, not fatal: the console keeps its
/// polled refill path, just without IRQ delivery.
#[cfg(target_arch = "aarch64")]
fn bind_pl011_irq(blob: &[u8], base: u64, is_console: bool) {
    let Some(path) = pl011_path(blob, base) else {
        return;
    };
    let Some(va) = crate::registry::uarts()
        .into_iter()
        .find(|u| u.base == crate::uart_8250::UartBase::Mmio(PhysAddr::new(base)))
        .and_then(|u| u.regs)
        .map(|regs| regs.virt)
    else {
        return;
    };
    // SAFETY: `va` is the registry's live ioremap of this PL011;
    // masking IMSC is the port's own source control.
    unsafe { narf_arch::mmio::write32(va + REG_IMSC as u64, 0) };
    let handler = if is_console {
        pl011_console_irq
    } else {
        pl011_irq
    };
    // SAFETY: GIC init precedes the Subsys-stage serial initcall;
    // cookie is the live mapping above and the handler services it.
    match unsafe {
        narf_interrupts::of_irq::request_of_gic_spi(
            blob,
            &path,
            0,
            narf_interrupts::IrqAction {
                name: "pl011",
                cookie: va,
                handler,
                domain: narf_lib::id::DomainId::DRIVER_3,
            },
            false,
        )
    } {
        Ok(line) => {
            IRQ_LINES.lock().push(line);
            if is_console {
                // Publish for `rx_unthrottle` before unmasking, so
                // a throttle in the very first interrupt already
                // has its unthrottle path.
                CONSOLE_RX_VA.store(va, core::sync::atomic::Ordering::Release);
                // SAFETY: `va` is the registry's live ioremap of
                // the console PL011, and its GIC line is now bound.
                unsafe { Pl011::from_va(va, None) }.arm_rx_irq();
                let _ = writeln!(Writer, "  serial-pl011: console RX IRQ armed (RX+RT)");
            }
        }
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

/// Claim and register one PL011 of `len` bytes. `false` when its base is
/// already registered or the window cannot be claimed. A description that
/// gives no usable length gets the page an Arm PrimeCell occupies, and never
/// more than it gives: on some chips the next port follows within the page.
#[cfg(target_arch = "aarch64")]
pub(crate) fn register_pl011(
    base_raw: u64,
    len: u64,
    clock_hz: u32,
    baud: u32,
    name: &'static str,
) -> bool {
    use crate::registry::UartFamily;
    let base = PhysAddr::new(base_raw);
    if crate::registry::uarts()
        .iter()
        .any(|u| u.base == UartBase::Mmio(base))
    {
        return false;
    }
    let len = if len < PL011_MIN_LEN {
        PL011_MAP_LEN
    } else {
        len
    };
    // SAFETY: the base is a PL011 register window the devicetree (or
    // the QEMU virt fallback) describes; len covers the register
    // block. Ioremap mappings persist until explicit iounmap, so
    // the published VA stays valid.
    let mapping = match unsafe { narf_bus::claim_mmio(base.raw(), len, name) } {
        Ok(claim) => claim.keep(),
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
        // ISA-shaped field.
        irq: None,
        name,
        baud,
        kind: UartFamily::Pl011,
        regs: Some(mapping),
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

    /// Fake PL011 register block: 32 u32 cells (128 bytes) covering
    /// DR (cell 0) through ICR (cell 17, offset 0x44). Leaked-box
    /// shape, as `drivers/gpio`'s `make_synthetic_mmio`: the block
    /// stays live for the whole test and the handle's volatile
    /// accesses are observable without hardware.
    fn make_fake_regs() -> &'static mut [u32; 32] {
        let buf: alloc::boxed::Box<[u32; 32]> = alloc::boxed::Box::new([0u32; 32]);
        alloc::boxed::Box::leak(buf)
    }

    fn smoke_pl011_byte_read_write_against_fake_uart() -> TestResult {
        let regs = make_fake_regs();
        let base = regs.as_mut_ptr();
        // SAFETY: `regs` is a live RAM-backed register block for the
        // duration of this test; every index below is in-bounds
        // (< 32). Manipulation uses volatile ops, as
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
        let window = narf_bus::MmioRegion::over_memory(
            regs.as_ptr() as u64,
            core::mem::size_of_val(regs) as u64,
        );
        registry::register(registry::UartInfo {
            base: UartBase::Mmio(phys),
            reg_shift: 0,
            clock_hz: 24_000_000,
            irq: None,
            name: "test-PL011-0",
            baud: 115_200,
            kind: UartFamily::Pl011,
            regs: Some(window),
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
        if u.regs != Some(window) {
            return TestResult::Fail("PL011 window did not round-trip");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/serial/pl011",
        smoke_pl011_registry_entry_round_trips_kind
    );

    fn smoke_pl011_baud_divisors_and_program() -> TestResult {
        // QEMU virt UARTCLK 24 MHz at 115200: divisor 13.0208...
        if Pl011::baud_divisors(24_000_000, 115_200) != Some((13, 1)) {
            return TestResult::Fail("PL011 divisors for 24MHz/115200 wrong");
        }
        if Pl011::baud_divisors(0, 115_200).is_some()
            || Pl011::baud_divisors(24_000_000, 0).is_some()
            || Pl011::baud_divisors(24_000_000, 10_000_000).is_some()
        {
            return TestResult::Fail("PL011 divisors must refuse zero/out-of-range");
        }
        let regs = make_fake_regs();
        let base = regs.as_mut_ptr();
        // SAFETY: live RAM-backed register block, in-bounds cells.
        unsafe {
            let uart = Pl011::from_va(base as u64, None);
            if !uart.program_baud_8n1(24_000_000, 115_200) {
                return TestResult::Fail("program_baud_8n1 refused a valid rate");
            }
            if core::ptr::read_volatile(base.add(REG_IBRD / 4)) != 13
                || core::ptr::read_volatile(base.add(REG_FBRD / 4)) != 1
                || core::ptr::read_volatile(base.add(REG_LCRH / 4)) != ((1 << 4) | (0b11 << 5))
                || core::ptr::read_volatile(base.add(REG_CR / 4)) != (1 | (1 << 8) | (1 << 9))
            {
                return TestResult::Fail("program_baud_8n1 register writes wrong");
            }
            if uart.program_baud_8n1(0, 115_200) {
                return TestResult::Fail("program_baud_8n1 must refuse unknown clock");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/serial/pl011",
        smoke_pl011_baud_divisors_and_program
    );

    /// IRQ register offsets and source bits match Linux
    /// `linux/amba/serial.h`: IFLS 0x34, IMSC 0x38, MIS 0x40, ICR
    /// 0x44; RX bit 4, TX bit 5, RT bit 6; the ARM vendor trigger
    /// levels are RX4_8 (2<<3) and TX4_8 (2). The armed mask is
    /// RX+RT only — TX stays masked while TX is polled.
    fn smoke_pl011_irq_constants() -> TestResult {
        if REG_IFLS != 0x034 || REG_IMSC != 0x038 || REG_MIS != 0x040 || REG_ICR != 0x044 {
            return TestResult::Fail("PL011 IRQ register offsets wrong");
        }
        if IRQ_RX != (1 << 4) || IRQ_TX != (1 << 5) || IRQ_RT != (1 << 6) {
            return TestResult::Fail("PL011 IRQ source bits wrong");
        }
        if IFLS_RX4_8 != (2 << 3) || IFLS_TX4_8 != 2 {
            return TestResult::Fail("PL011 IFLS trigger levels wrong");
        }
        if RX_IRQ_MASK != IRQ_RX | IRQ_RT || RX_IRQ_MASK & IRQ_TX != 0 {
            return TestResult::Fail("armed RX mask must be RX+RT, never TX");
        }
        if ISR_RX_BUDGET != 256 {
            return TestResult::Fail("ISR RX budget must match the x86 serial ISR");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/serial/pl011", smoke_pl011_irq_constants);

    /// Arming RX against a fake register block writes the trigger
    /// levels, clears spurious RX/RT status, and unmasks RX+RT
    /// while preserving an unrelated IMSC bit; mask/unmask (the
    /// throttle pair) toggles exactly RX+RT.
    fn smoke_pl011_arm_mask_unmask_rx_irq() -> TestResult {
        let regs = make_fake_regs();
        let base = regs.as_mut_ptr();
        // SAFETY: `regs` is a live RAM-backed register block for the
        // duration of this test; every index below is in-bounds
        // (< 32), manipulated with volatile ops as in the byte
        // fixture above.
        unsafe {
            // A pre-existing unrelated mask bit (TX) must survive
            // every RX operation.
            core::ptr::write_volatile(base.add(REG_IMSC / 4), IRQ_TX);
            let uart = Pl011::from_va(base as u64, None);
            uart.arm_rx_irq();
            if core::ptr::read_volatile(base.add(REG_IFLS / 4)) != IFLS_RX4_8 | IFLS_TX4_8 {
                return TestResult::Fail("arm must write RX4_8|TX4_8 trigger levels");
            }
            if core::ptr::read_volatile(base.add(REG_ICR / 4)) != RX_IRQ_MASK {
                return TestResult::Fail("arm must clear spurious RX/RT status");
            }
            if core::ptr::read_volatile(base.add(REG_IMSC / 4)) != IRQ_TX | RX_IRQ_MASK {
                return TestResult::Fail("arm must unmask RX+RT and preserve TX");
            }
            uart.mask_rx_irq();
            if core::ptr::read_volatile(base.add(REG_IMSC / 4)) != IRQ_TX {
                return TestResult::Fail("throttle mask must clear only RX+RT");
            }
            uart.unmask_rx_irq();
            if core::ptr::read_volatile(base.add(REG_IMSC / 4)) != IRQ_TX | RX_IRQ_MASK {
                return TestResult::Fail("unthrottle must restore RX+RT and preserve TX");
            }
            // MIS/FR views the handler decides on.
            core::ptr::write_volatile(base.add(REG_MIS / 4), IRQ_RT);
            core::ptr::write_volatile(base.add(REG_FR / 4), FR_RXFE);
            if uart.mis() != IRQ_RT || !uart.rx_fifo_empty() {
                return TestResult::Fail("mis/rx_fifo_empty must read MIS and FR.RXFE");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/serial/pl011", smoke_pl011_arm_mask_unmask_rx_irq);

    /// The handler's two pure decisions: ICR clears latched
    /// error/modem sources but never the level TX/RT/RX conditions
    /// (Linux `pl011_int`), and RX sources re-arm after a drain
    /// only when an RX/RT interrupt was serviced and the FIFO
    /// emptied — a throttled FIFO stays masked for refill.
    fn smoke_pl011_irq_clear_and_rearm_decisions() -> TestResult {
        // FE (bit 7) and OE (bit 10) are latched error sources.
        let mis = IRQ_RX | IRQ_TX | IRQ_RT | (1 << 7) | (1 << 10);
        if icr_clear_mask(mis) != (1 << 7) | (1 << 10) {
            return TestResult::Fail("ICR must clear only latched sources");
        }
        if icr_clear_mask(IRQ_RX | IRQ_RT) != 0 {
            return TestResult::Fail("ICR must not clear RX/RT level conditions");
        }
        if !rx_rearm_after_drain(IRQ_RX, true) || !rx_rearm_after_drain(IRQ_RT, true) {
            return TestResult::Fail("drained RX/RT interrupt must re-arm");
        }
        if rx_rearm_after_drain(IRQ_RX, false) || rx_rearm_after_drain(IRQ_RT, false) {
            return TestResult::Fail("throttled FIFO must stay masked until refill");
        }
        if rx_rearm_after_drain(IRQ_TX, true) || rx_rearm_after_drain(0, true) {
            return TestResult::Fail("non-RX interrupt must not touch the RX mask");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/serial/pl011",
        smoke_pl011_irq_clear_and_rearm_decisions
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
