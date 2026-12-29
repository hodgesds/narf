// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/net/can/m_can/m_can.c, m_can.h (GPL-2.0-or-later):
//   register map, message-RAM configuration, TX/RX FIFO
//   operation, bus-off handling.
// - drivers/net/can/m_can/m_can_classic.c (GPL-2.0-or-later):
//   the platform/DT probe shape and clock handling.
// - Documentation/devicetree/bindings/net/can/bosch,m_can.yaml
//   (GPL-2.0-or-later): compatible, clocks, bosch,mram-cfg.
// Modified for NARF. Attribution updated 2026-12-19.
// Linux kernel credits: see LICENSES.md.

//! Bosch M_CAN controller driver (issue #1060).
//!
//! The live half over the landed pure modules
//! (`can_bittiming` solver, `can_mcan` NBTP codec,
//! `can_mcan_host` message-RAM plan / TX element / filter /
//! bus-off recovery): DT probe claims the enabled
//! `bosch,m_can` node (plus the TI variants Linux's
//! `m_can_classic` matches with the same register model),
//! maps `reg`, verifies the `ENDN` signature before
//! programming anything, resolves and holds the declared
//! CAN clock through the clock framework (#1052) — a node
//! with no resolvable clock rate is refused rather than
//! timed by invention — and registers a `can%d` netdev with
//! the CAN framework ([`narf_net::can`]).
//!
//! Opening the netdev programs nominal (and FD data-phase)
//! bit timing from the clock rate, lays out message RAM
//! (standard/extended filters, RX FIFO 0, TX event FIFO, TX
//! FIFO), accepts non-matching frames into RX FIFO 0, and
//! leaves INIT. Transmit writes a TX FIFO element and rings
//! `TXBAR`; a pump task drains RX FIFO 0 into the framework
//! and watches protocol status for error-passive / bus-off
//! transitions, driving the bounded restart machine. The DT
//! interrupt, when it resolves to a GIC SPI, is bound and
//! cleared in the handler; the pump's 1 ms cadence is the
//! delivery path either way, so an unbound line degrades
//! latency, not correctness (the GENET pattern).

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::can::{self, CanDevice, CanFrame, CanState};
use narf_net::iface::DevUid;

use crate::can_bittiming::solve_bit_timing;
use crate::can_mcan::McanNbtp;
use crate::can_mcan_host::{
    buffer_element_bytes, plan_ram, BusOffRecovery, PlacedSection, RamConfig, RamSection,
    StandardFilter, TxElementHeader,
};

/// Devicetree compatibles this driver claims: the generic
/// Bosch binding and the TI SoC variants Linux matches to
/// the same classic register model.
pub const COMPATIBLES: &[&str] = &["bosch,m_can", "ti,am64-mcan", "ti,j721e-mcan"];

/// Message RAM offset within the register window (Bosch
/// M_CAN memory map; Linux `MRAM_OFFSET`).
pub const MRAM_OFFSET: usize = 0x800;

/// Register offsets (Bosch M_CAN user manual; Linux
/// `drivers/net/can/m_can/m_can.h`).
pub mod regs {
    pub const CREL: usize = 0x00;
    pub const ENDN: usize = 0x04;
    pub const DBTP: usize = 0x0c;
    pub const CCCR: usize = 0x18;
    pub const NBTP: usize = 0x1c;
    pub const ECR: usize = 0x40;
    pub const PSR: usize = 0x44;
    pub const IR: usize = 0x50;
    pub const IE: usize = 0x54;
    pub const ILS: usize = 0x58;
    pub const ILE: usize = 0x5c;
    pub const GFC: usize = 0x80;
    pub const SIDFC: usize = 0x84;
    pub const XIDFC: usize = 0x88;
    pub const XIDAM: usize = 0x8c;
    pub const RXF0C: usize = 0x9c;
    pub const RXF0S: usize = 0xa0;
    pub const RXF0A: usize = 0xa4;
    pub const RXBC: usize = 0xa8;
    pub const RXF1C: usize = 0xac;
    pub const RXESC: usize = 0xb8;
    pub const TXBC: usize = 0xbc;
    pub const TXFQS: usize = 0xc0;
    pub const TXESC: usize = 0xc4;
    pub const TXBAR: usize = 0xcc;
    pub const TXEFC: usize = 0xe4;
}

/// `ENDN` signature: the byte-order test word.
pub const ENDN_SIGNATURE: u32 = 0x8765_4321;

/// CCCR bits.
mod cccr {
    pub const INIT: u32 = 1 << 0;
    pub const CCE: u32 = 1 << 1;
    pub const MON: u32 = 1 << 5;
    pub const DAR: u32 = 1 << 6;
    pub const FDOE: u32 = 1 << 8;
    pub const BRSE: u32 = 1 << 9;
}

/// PSR bits.
mod psr {
    pub const EP: u32 = 1 << 5;
    pub const BO: u32 = 1 << 7;
}

/// IR/IE bits this driver arms.
mod ir {
    pub const RF0N: u32 = 1 << 0;
    pub const RF0L: u32 = 1 << 3;
    pub const TC: u32 = 1 << 9;
    pub const BEC: u32 = 1 << 20;
    pub const BEU: u32 = 1 << 21;
    pub const ELO: u32 = 1 << 22;
    pub const EP: u32 = 1 << 23;
    pub const EW: u32 = 1 << 24;
    pub const BO: u32 = 1 << 25;
    pub const PEA: u32 = 1 << 27;
    pub const PED: u32 = 1 << 28;
    pub const ARA: u32 = 1 << 29;
    pub const ARMED: u32 = RF0N | RF0L | TC | BEC | BEU | ELO | EP | EW | BO | PEA | PED | ARA;
}

/// Register access: live MMIO or the fixture model.
pub trait McanIo: Send + Sync + core::fmt::Debug {
    fn read32(&self, offset: usize) -> u32;
    fn write32(&self, offset: usize, value: u32);
}

/// Live MMIO window.
#[derive(Copy, Clone, Debug)]
pub struct MmioIo {
    va: usize,
}

impl McanIo for MmioIo {
    fn read32(&self, offset: usize) -> u32 {
        // SAFETY: offsets are this module's register map and
        // message-RAM plan, inside the DT window the probe
        // length-checked, 4-byte aligned; the window is an
        // ioremapped device region owned by this driver.
        unsafe { core::ptr::read_volatile((self.va + offset) as *const u32) }
    }
    fn write32(&self, offset: usize, value: u32) {
        // SAFETY: as `read32`.
        unsafe { core::ptr::write_volatile((self.va + offset) as *mut u32, value) }
    }
}

struct Inner {
    up: bool,
    fd_capable: bool,
    config: RamConfig,
    sections: [PlacedSection; 7],
    recovery: BusOffRecovery,
    last_state: CanState,
}

/// One M_CAN controller.
pub struct Controller<I: McanIo> {
    io: I,
    clock_hz: u32,
    ram_bytes: usize,
    inner: IrqSafeSpinLock<Inner>,
    /// The netdev ([`DevUid::raw`]), set after framework registration.
    dev: AtomicU32,
}

impl<I: McanIo> core::fmt::Debug for Controller<I> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("McanController")
            .field("clock_hz", &self.clock_hz)
            .field("dev", &self.dev.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// Why bring-up was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum McanError {
    /// `ENDN` did not read the signature: not an M_CAN, or
    /// the window is not the register block.
    NotMcan,
    /// Window too small for registers + message RAM layout.
    WindowTooSmall,
    /// The clock cannot represent the requested bitrate.
    BadBitrate,
    /// INIT did not take/clear within the bounded poll.
    InitTimeout,
}

impl From<McanError> for i32 {
    fn from(e: McanError) -> i32 {
        match e {
            McanError::BadBitrate => can::errno::EINVAL,
            _ => can::errno::ENODEV,
        }
    }
}

/// Default message-RAM element counts when the tree states
/// no `bosch,mram-cfg`: 8 of each used section, RX FIFO 1
/// and dedicated RX buffers unused (Linux's defaults are the
/// same shape).
pub fn default_ram_config(fd_capable: bool) -> RamConfig {
    RamConfig {
        standard_filters: 8,
        extended_filters: 8,
        rx_fifo0_elements: 8,
        rx_fifo1_elements: 0,
        rx_buffers: 0,
        tx_event_elements: 8,
        tx_buffers: 8,
        element_size_code: if fd_capable { 7 } else { 0 },
    }
}

impl<I: McanIo> Controller<I> {
    /// Identify the core and learn FD capability. Leaves the
    /// controller in INIT (stopped), as Linux probe does.
    pub fn probe(io: I, clock_hz: u32, window_bytes: usize) -> Result<Self, McanError> {
        if window_bytes <= MRAM_OFFSET {
            return Err(McanError::WindowTooSmall);
        }
        if io.read32(regs::ENDN) != ENDN_SIGNATURE {
            return Err(McanError::NotMcan);
        }
        // Enter INIT + configuration-change enable, then test
        // whether FDOE/BRSE stick: a classic-only variant
        // reads them back clear.
        let mut cccr = io.read32(regs::CCCR);
        cccr |= cccr::INIT;
        io.write32(regs::CCCR, cccr);
        if !poll_until(|| io.read32(regs::CCCR) & cccr::INIT != 0) {
            return Err(McanError::InitTimeout);
        }
        cccr = io.read32(regs::CCCR) | cccr::CCE | cccr::FDOE | cccr::BRSE;
        io.write32(regs::CCCR, cccr);
        let readback = io.read32(regs::CCCR);
        let fd_capable = readback & cccr::FDOE != 0 && readback & cccr::BRSE != 0;
        Ok(Self {
            io,
            clock_hz,
            ram_bytes: window_bytes - MRAM_OFFSET,
            inner: IrqSafeSpinLock::new(Inner {
                up: false,
                fd_capable,
                config: default_ram_config(fd_capable),
                sections: [PlacedSection {
                    section: RamSection::StandardFilters,
                    offset: 0,
                    bytes: 0,
                }; 7],
                recovery: BusOffRecovery::Active,
                last_state: CanState::Stopped,
            }),
            dev: AtomicU32::new(DevUid::NONE.raw()),
        })
    }

    pub fn fd_capable(&self) -> bool {
        self.inner.lock().fd_capable
    }

    pub fn core_release(&self) -> u32 {
        self.io.read32(regs::CREL)
    }

    /// Adopt the tree's `bosch,mram-cfg` element counts.
    pub fn set_ram_counts(&self, counts: [usize; 7]) {
        let mut inner = self.inner.lock();
        inner.config.standard_filters = counts[0];
        inner.config.extended_filters = counts[1];
        inner.config.rx_fifo0_elements = counts[2];
        inner.config.rx_fifo1_elements = counts[3];
        inner.config.rx_buffers = counts[4];
        inner.config.tx_event_elements = counts[5];
        inner.config.tx_buffers = counts[6];
    }

    #[cfg(test)]
    fn section(&self, inner: &Inner, want: RamSection) -> PlacedSection {
        Self::section_in(&inner.sections, want)
    }

    fn section_in(sections: &[PlacedSection; 7], want: RamSection) -> PlacedSection {
        sections
            .iter()
            .find(|s| s.section == want)
            .copied()
            .unwrap_or(PlacedSection {
                section: want,
                offset: 0,
                bytes: 0,
            })
    }

    /// Program bit timing + message RAM and leave INIT.
    /// Caller holds no lock; state transitions under `inner`.
    fn start(&self, bitrate: u32, data_bitrate: u32) -> Result<(), McanError> {
        let (fd_capable, config) = {
            let inner = self.inner.lock();
            (inner.fd_capable, inner.config)
        };
        let nominal = solve_bit_timing(self.clock_hz, bitrate, 800).ok_or(McanError::BadBitrate)?;
        let nbtp = McanNbtp {
            ntseg2_field: nominal.tseg2 - 1,
            ntseg1_field: nominal.tseg1 - 1,
            nbrp_field: nominal.prescaler - 1,
            nsjw_field: nominal.sjw - 1,
        };
        let nbtp_word = nbtp.encode().ok_or(McanError::BadBitrate)?;
        nbtp.validate().map_err(|_| McanError::BadBitrate)?;
        let data_word = if fd_capable && data_bitrate != 0 {
            let data =
                solve_bit_timing(self.clock_hz, data_bitrate, 800).ok_or(McanError::BadBitrate)?;
            // DBTP: DTSEG2 3:0, DTSEG1 12:8, DBRP 20:16,
            // DSJW 27:24, fields stored minus one.
            if data.tseg2 > 16 || data.tseg1 > 32 || data.prescaler > 32 || data.sjw > 16 {
                return Err(McanError::BadBitrate);
            }
            Some(
                (data.tseg2 - 1)
                    | ((data.tseg1 - 1) << 8)
                    | ((data.prescaler - 1) << 16)
                    | ((data.sjw - 1) << 24),
            )
        } else {
            None
        };
        let mut sections = [PlacedSection {
            section: RamSection::StandardFilters,
            offset: 0,
            bytes: 0,
        }; 7];
        plan_ram(config, self.ram_bytes, fd_capable, &mut sections)
            .map_err(|_| McanError::WindowTooSmall)?;
        if config.tx_buffers == 0 || config.rx_fifo0_elements == 0 {
            return Err(McanError::WindowTooSmall);
        }

        // INIT + CCE before any configuration register moves.
        let mut cccr = self.io.read32(regs::CCCR) | cccr::INIT;
        self.io.write32(regs::CCCR, cccr);
        if !poll_until(|| self.io.read32(regs::CCCR) & cccr::INIT != 0) {
            return Err(McanError::InitTimeout);
        }
        cccr = self.io.read32(regs::CCCR) | cccr::CCE;
        cccr &= !(cccr::MON | cccr::DAR);
        if fd_capable {
            cccr |= cccr::FDOE | cccr::BRSE;
        } else {
            cccr &= !(cccr::FDOE | cccr::BRSE);
        }
        self.io.write32(regs::CCCR, cccr);

        self.io.write32(regs::NBTP, nbtp_word);
        if let Some(word) = data_word {
            self.io.write32(regs::DBTP, word);
        }
        // Section start addresses are byte offsets with the
        // low two bits implicit; counts sit in the high field.
        let at = |want: RamSection| {
            sections
                .iter()
                .find(|s| s.section == want)
                .map_or(0, |s| s.offset as u32)
        };
        self.io.write32(
            regs::SIDFC,
            at(RamSection::StandardFilters) | ((config.standard_filters as u32) << 16),
        );
        self.io.write32(
            regs::XIDFC,
            at(RamSection::ExtendedFilters) | ((config.extended_filters as u32) << 16),
        );
        self.io.write32(
            regs::RXF0C,
            at(RamSection::RxFifo0) | ((config.rx_fifo0_elements as u32) << 16),
        );
        self.io.write32(
            regs::RXF1C,
            at(RamSection::RxFifo1) | ((config.rx_fifo1_elements as u32) << 16),
        );
        self.io.write32(regs::RXBC, at(RamSection::RxBuffers));
        self.io.write32(
            regs::TXEFC,
            at(RamSection::TxEventFifo) | ((config.tx_event_elements as u32) << 16),
        );
        // TXBC: no dedicated buffers, TFQS = TX FIFO size,
        // TFQM = 0 (FIFO mode).
        self.io.write32(
            regs::TXBC,
            at(RamSection::TxBuffers) | ((config.tx_buffers as u32) << 24),
        );
        let size_code = config.element_size_code;
        self.io
            .write32(regs::RXESC, size_code | (size_code << 4) | (size_code << 8));
        self.io.write32(regs::TXESC, size_code);
        // Accept non-matching standard/extended frames into
        // RX FIFO 0 (GFC ANFS/ANFE = 0); socket filters do
        // the selection, as in Linux. XIDAM accepts all
        // extended identifier bits.
        self.io.write32(regs::GFC, 0);
        self.io.write32(regs::XIDAM, can::CAN_EFF_MASK);
        // One accept-all classic filter each way, so a GFC
        // variant that rejects non-matching still delivers.
        if config.standard_filters > 0 {
            let word = StandardFilter {
                filter_type: 2,
                action: 1,
                id1: 0,
                id2: 0,
            }
            .encode()
            .unwrap_or(0);
            self.io
                .write32(MRAM_OFFSET + at(RamSection::StandardFilters) as usize, word);
        }
        if config.extended_filters > 0 {
            let base = MRAM_OFFSET + at(RamSection::ExtendedFilters) as usize;
            // EFT=classic (2), EFID1=0; EFEC=store FIFO0 (1), EFID2=0.
            self.io.write32(base, 2 << 30);
            self.io.write32(base + 4, 1 << 29);
        }
        // Interrupts on line 0; the pump polls regardless.
        self.io.write32(regs::ILS, 0);
        self.io.write32(regs::ILE, 1);
        self.io.write32(regs::IE, ir::ARMED);
        self.io.write32(regs::IR, u32::MAX);

        {
            let mut inner = self.inner.lock();
            inner.sections = sections;
            inner.up = true;
            inner.recovery = BusOffRecovery::Active;
            inner.last_state = CanState::ErrorActive;
        }
        // Leave INIT (CCE clears with it in hardware; clear
        // both explicitly).
        cccr = self.io.read32(regs::CCCR) & !(cccr::INIT | cccr::CCE);
        self.io.write32(regs::CCCR, cccr);
        if !poll_until(|| self.io.read32(regs::CCCR) & cccr::INIT == 0) {
            self.inner.lock().up = false;
            return Err(McanError::InitTimeout);
        }
        Ok(())
    }

    fn stop(&self) {
        self.io.write32(regs::IE, 0);
        let cccr = self.io.read32(regs::CCCR) | cccr::INIT;
        self.io.write32(regs::CCCR, cccr);
        let _ = poll_until(|| self.io.read32(regs::CCCR) & cccr::INIT != 0);
        let mut inner = self.inner.lock();
        inner.up = false;
        inner.last_state = CanState::Stopped;
    }

    /// Drain RX FIFO 0: every queued element decoded to a
    /// frame, acknowledged in order.
    pub fn poll_rx(&self) -> Vec<CanFrame> {
        let mut frames = Vec::new();
        let (config, sections) = {
            let inner = self.inner.lock();
            if !inner.up {
                return frames;
            }
            (inner.config, inner.sections)
        };
        let elem_bytes = buffer_element_bytes(config.element_size_code).unwrap_or(16);
        let fifo = sections
            .iter()
            .find(|s| s.section == RamSection::RxFifo0)
            .copied()
            .unwrap_or(PlacedSection {
                section: RamSection::RxFifo0,
                offset: 0,
                bytes: 0,
            });
        loop {
            let status = self.io.read32(regs::RXF0S);
            let fill = status & 0x7f;
            if fill == 0 {
                break;
            }
            let index = ((status >> 8) & 0x3f) as usize;
            let base = MRAM_OFFSET + fifo.offset + index * elem_bytes;
            let r0 = self.io.read32(base);
            let r1 = self.io.read32(base + 4);
            let extended = r0 & (1 << 30) != 0;
            let mut can_id = if extended {
                (r0 & can::CAN_EFF_MASK) | can::CAN_EFF_FLAG
            } else {
                (r0 >> 18) & can::CAN_SFF_MASK
            };
            if r0 & (1 << 29) != 0 {
                can_id |= can::CAN_RTR_FLAG;
            }
            let fd = r1 & (1 << 21) != 0;
            let dlc = ((r1 >> 16) & 0xf) as u8;
            let len = crate::can::dlc_to_len(dlc).min(if fd {
                can::CANFD_MAX_DLEN
            } else {
                can::CAN_MAX_DLEN
            });
            let mut data = [0u8; can::CANFD_MAX_DLEN];
            for word in 0..len.div_ceil(4) {
                let bytes = self.io.read32(base + 8 + word * 4).to_le_bytes();
                let take = (len - word * 4).min(4);
                data[word * 4..word * 4 + take].copy_from_slice(&bytes[..take]);
            }
            let mut flags = 0u8;
            if fd {
                flags |= can::CANFD_FDF;
                if r1 & (1 << 20) != 0 {
                    flags |= can::CANFD_BRS;
                }
                if r0 & (1 << 31) != 0 {
                    flags |= can::CANFD_ESI;
                }
            }
            frames.push(CanFrame {
                can_id,
                len: len as u8,
                flags,
                data,
            });
            // Acknowledge: hardware advances the get index.
            self.io.write32(regs::RXF0A, index as u32);
            if frames.len() >= config.rx_fifo0_elements.max(1) * 2 {
                break;
            }
        }
        frames
    }

    /// Protocol-status watch: returns the new state on a
    /// transition (error-active / error-passive / bus-off),
    /// driving the bounded bus-off restart machine. Bus-off
    /// sets INIT in hardware; clearing it starts the
    /// recessive-bit recovery sequence, and exhausting the
    /// restart budget parks the interface down until the
    /// next explicit open.
    pub fn poll_events(&self) -> Option<CanState> {
        let status = self.io.read32(regs::PSR);
        let ir_word = self.io.read32(regs::IR);
        if ir_word != 0 {
            self.io.write32(regs::IR, ir_word);
        }
        let mut inner = self.inner.lock();
        if !inner.up {
            return None;
        }
        let state = if status & psr::BO != 0 {
            CanState::BusOff
        } else if status & psr::EP != 0 {
            CanState::ErrorPassive
        } else {
            CanState::ErrorActive
        };
        if state == inner.last_state {
            return None;
        }
        inner.last_state = state;
        match state {
            CanState::BusOff => {
                inner.recovery = inner.recovery.on_bus_off().request_restart();
                if matches!(inner.recovery, BusOffRecovery::Recovering { .. }) {
                    drop(inner);
                    // Clear INIT to start recovery; CCE stays
                    // clear, configuration is retained.
                    let cccr = self.io.read32(regs::CCCR) & !cccr::INIT;
                    self.io.write32(regs::CCCR, cccr);
                }
            }
            CanState::ErrorActive => {
                inner.recovery = inner.recovery.on_error_active();
            }
            _ => {}
        }
        Some(state)
    }

    /// One pump step for the live driver: RX frames to the
    /// framework, state transitions to its reporter.
    pub fn poll(&self) {
        let dev = DevUid::from_raw(self.dev.load(Ordering::Relaxed));
        if dev == DevUid::NONE {
            return;
        }
        for frame in self.poll_rx() {
            can::deliver_rx(dev, &frame);
        }
        if let Some(state) = self.poll_events() {
            can::report_state(dev, state);
        }
    }
}

fn poll_until(mut done: impl FnMut() -> bool) -> bool {
    // Bounded spin: INIT transitions complete in a handful of
    // CAN clocks; a controller that never answers must not
    // hang probe/open.
    for _ in 0..100_000 {
        if done() {
            return true;
        }
        core::hint::spin_loop();
    }
    done()
}

impl<I: McanIo> CanDevice for Controller<I> {
    fn transmit(&self, frame: &CanFrame) -> Result<(), i32> {
        let (config, sections, up, recovery) = {
            let inner = self.inner.lock();
            (inner.config, inner.sections, inner.up, inner.recovery)
        };
        if !up || !recovery.is_up() {
            return Err(can::errno::ENETDOWN);
        }
        if self.io.read32(regs::PSR) & psr::BO != 0 {
            return Err(can::errno::ENETDOWN);
        }
        let status = self.io.read32(regs::TXFQS);
        if status & (1 << 21) != 0 {
            return Err(can::errno::ENOBUFS); // TFQF: TX FIFO full
        }
        let index = ((status >> 16) & 0x1f) as usize;
        if index >= config.tx_buffers {
            return Err(can::errno::ENOBUFS);
        }
        let elem_bytes = buffer_element_bytes(config.element_size_code).unwrap_or(16);
        let tx = Self::section_in(&sections, RamSection::TxBuffers);
        let base = MRAM_OFFSET + tx.offset + index * elem_bytes;
        let dlc = crate::can::len_to_dlc(frame.len as usize).ok_or(can::errno::EINVAL)?;
        let header = TxElementHeader {
            identifier: frame.id(),
            extended: frame.is_extended(),
            remote_request: frame.is_rtr(),
            error_state_indicator: frame.flags & can::CANFD_ESI != 0,
            marker: index as u8,
            store_tx_event: true,
            fd_format: frame.is_fd(),
            bit_rate_switch: frame.flags & can::CANFD_BRS != 0,
            dlc,
        };
        let (t0, t1) = header.encode().ok_or(can::errno::EINVAL)?;
        // Data first, header second, TXBAR last: the element
        // is only visible to hardware once requested.
        for word in 0..(frame.len as usize).div_ceil(4) {
            let mut bytes = [0u8; 4];
            let take = (frame.len as usize - word * 4).min(4);
            bytes[..take].copy_from_slice(&frame.data[word * 4..word * 4 + take]);
            self.io
                .write32(base + 8 + word * 4, u32::from_le_bytes(bytes));
        }
        self.io.write32(base, t0);
        self.io.write32(base + 4, t1);
        self.io.write32(regs::TXBAR, 1u32 << index);
        Ok(())
    }

    fn set_up(&self, up: bool, bitrate: u32, data_bitrate: u32) -> Result<(), i32> {
        if up {
            self.start(bitrate, data_bitrate).map_err(i32::from)
        } else {
            self.stop();
            Ok(())
        }
    }

    fn state(&self) -> CanState {
        let inner = self.inner.lock();
        if !inner.up {
            return CanState::Stopped;
        }
        inner.last_state
    }

    fn restart(&self) -> Result<(), i32> {
        let mut inner = self.inner.lock();
        if !inner.up {
            return Err(can::errno::ENETDOWN);
        }
        inner.recovery = BusOffRecovery::Active.on_bus_off().request_restart();
        inner.last_state = CanState::BusOff;
        drop(inner);
        let cccr = self.io.read32(regs::CCCR) & !cccr::INIT;
        self.io.write32(regs::CCCR, cccr);
        Ok(())
    }
}

// ── DT probe ─────────────────────────────────────────────────────

struct DtNode {
    path: String,
    reg: u64,
    reg_size: u64,
    clocks: Option<Vec<u8>>,
    clock_names: Option<Vec<u8>>,
    mram_cfg: Option<[usize; 7]>,
}

fn find_dt(blob: &[u8], want_path: &str) -> Option<DtNode> {
    let mut found = None;
    fdt::walk_with_translation(blob, |path, props, cells, translator| {
        if found.is_some() || fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let mut full = String::new();
        for i in 0..path.depth() as usize {
            full.push('/');
            full.push_str(path.segment(i).unwrap_or(""));
        }
        if full != want_path {
            return;
        }
        let mut matched = false;
        let mut reg = None;
        let mut clocks = None;
        let mut clock_names = None;
        let mut mram_cfg = None;
        for (name, value) in props {
            match name {
                "compatible" => {
                    matched = COMPATIBLES
                        .iter()
                        .any(|compat| fdt::compatible_matches(value, compat));
                }
                "reg" => reg = translator.translate_reg(cells, value, 0),
                "clocks" => clocks = Some(Vec::from(value)),
                "clock-names" => clock_names = Some(Vec::from(value)),
                "bosch,mram-cfg" => {
                    let mut counts = [0usize; 7];
                    let mut ok = value.len() >= 28;
                    for (i, count) in counts.iter_mut().enumerate() {
                        match value.get(i * 4..i * 4 + 4) {
                            Some(bytes) => {
                                *count =
                                    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
                                        as usize;
                            }
                            None => ok = false,
                        }
                    }
                    if ok {
                        mram_cfg = Some(counts);
                    }
                }
                _ => {}
            }
        }
        if !matched {
            return;
        }
        let Some((reg, reg_size)) = reg else {
            return;
        };
        found = Some(DtNode {
            path: full,
            reg,
            reg_size,
            clocks,
            clock_names,
            mram_cfg,
        });
    });
    found
}

/// Resolve and enable the declared CAN clock. A node with
/// no `clocks`, or a clock that cannot resolve or state its
/// rate, fails the probe: bit timing cannot be invented.
fn resolve_clock(blob: &[u8], node: &DtNode) -> Result<(narf_clk::Clock, u32), ()> {
    let clocks = node.clocks.as_deref().ok_or(())?;
    narf_clk::register_dt_fixed_clocks(blob);
    let specs = narf_clk::parse_dt_clocks(clocks, node.clock_names.as_deref(), |phandle| {
        narf_clk::dt_provider_cells(blob, phandle)
    })
    .map_err(|_| ())?;
    let clock = ["cclk", "can", "fck"]
        .iter()
        .find_map(|name| narf_clk::resolve_dt_clock_by_name(&specs, name).ok())
        .or_else(|| narf_clk::resolve_dt_clock_index(&specs, 0).ok())
        .ok_or(())?;
    clock.prepare_enable().map_err(|_| ())?;
    let rate = clock.rate().map_err(|_| ())?;
    if rate == 0 || rate > u64::from(u32::MAX) {
        return Err(());
    }
    Ok((clock, rate as u32))
}

static CONTROLLERS: IrqSafeSpinLock<Vec<Arc<Controller<MmioIo>>>> =
    IrqSafeSpinLock::new(Vec::new());
static CLOCKS: IrqSafeSpinLock<Vec<narf_clk::Clock>> = IrqSafeSpinLock::new(Vec::new());
static IRQ_LINES: IrqSafeSpinLock<Vec<narf_interrupts::shared_intx::SharedLine>> =
    IrqSafeSpinLock::new(Vec::new());

/// Hard-IRQ handler: clear the latched interrupt word so the
/// line deasserts; the pump task does the work. Cookie is
/// the controller index.
fn m_can_irq(cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    use narf_interrupts::dispatch::IrqStatus;
    let controller = {
        let controllers = CONTROLLERS.lock();
        controllers.get(cookie as usize).cloned()
    };
    let Some(controller) = controller else {
        return IrqStatus::None;
    };
    let ir_word = controller.io.read32(regs::IR);
    if ir_word == 0 {
        return IrqStatus::None;
    }
    controller.io.write32(regs::IR, ir_word);
    IrqStatus::Handled
}

/// Register the DT match. Called from the facade's
/// `register_initcalls` (registration of a match is not
/// itself an initcall; the Stage::Device `probe_all_dt`
/// walk binds enabled nodes, and a tree without one binds
/// nothing).
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "m_can",
        compatible: COMPATIBLES,
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = find_dt(blob, path).ok_or(narf_bus::ProbeError::NotForThisDriver)?;
    let (clock, clock_hz) =
        resolve_clock(blob, &node).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // SAFETY: the DT node is this driver's exclusive claim
    // (the bus DT-match registry binds a node at most once)
    // and `reg` is the firmware-described register window.
    let claim = unsafe { narf_bus::claim_mmio(node.reg, node.reg_size, path) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let region = claim.region();
    let io = MmioIo {
        va: region.virt as usize,
    };
    let controller = Controller::probe(io, clock_hz, node.reg_size as usize)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    if let Some(counts) = node.mram_cfg {
        controller.set_ram_counts(counts);
    }
    let fd_capable = controller.fd_capable();
    let crel = controller.core_release();
    let controller = Arc::new(controller);
    let (name, _) = can::register_device("can%d", "m_can", fd_capable, controller.clone())
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    claim.keep();
    let dev = narf_net::iface::uid_of(&name).unwrap_or(DevUid::NONE);
    controller.dev.store(dev.raw(), Ordering::Relaxed);
    let cookie = {
        let mut controllers = CONTROLLERS.lock();
        controllers.push(controller.clone());
        (controllers.len() - 1) as u64
    };
    CLOCKS.lock().push(clock);
    // Bind the DT interrupt when it resolves; failure is
    // logged, not fatal — the pump polls either way.
    // SAFETY: GIC init precedes Device-stage DT probes; the
    // handler quiesces the controller's interrupt word
    // before returning Handled, and the line is kept for
    // the kernel's lifetime.
    match unsafe {
        narf_interrupts::of_irq::request_of_gic_spi(
            blob,
            path,
            0,
            narf_interrupts::IrqAction {
                name: "m_can",
                cookie,
                handler: m_can_irq,
                domain: narf_lib::id::DomainId::DRIVER_0,
            },
            false,
        )
    } {
        Ok(line) => IRQ_LINES.lock().push(line),
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  m_can {name}: IRQ not bound: {e:?} (polling)"
            );
        }
    }
    // Pump: RX drain + protocol-status watch at 1 ms, on one CPU like
    // every receive pump that polls.
    let pump = controller.clone();
    narf_scheduler::spawn_with_spec(
        async move {
            loop {
                pump.poll();
                narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await;
            }
        },
        narf_net::napi::polled_pump_spec(),
    );
    let _ = writeln!(
        narf_console::Writer,
        "  m_can {name}: bound {} at {:#x}, CREL {:#010x}, clock {} Hz, FD {}",
        node.path,
        node.reg,
        crel,
        clock_hz,
        fd_capable,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    /// Register-level M_CAN model: CCCR INIT takes
    /// immediately, TXBAR captures the element and advances
    /// the TX FIFO put index, RX FIFO 0 serves injected
    /// elements and advances on acknowledge.
    #[derive(Debug)]
    struct Model {
        inner: IrqSafeSpinLock<ModelInner>,
    }

    #[derive(Debug)]
    struct ModelInner {
        regs: [u32; 0x100],
        ram: Vec<u32>,
        tx_put: usize,
        tx_sent: Vec<(u32, u32, Vec<u8>)>,
        rx: VecDeque<(u32, u32, Vec<u8>)>,
    }

    impl Model {
        fn new(fd_capable: bool) -> Self {
            let mut regs = [0u32; 0x100];
            regs[regs::ENDN / 4] = ENDN_SIGNATURE;
            regs[regs::CREL / 4] = 0x3210_0505;
            regs[regs::CCCR / 4] = cccr::INIT;
            if !fd_capable {
                // FDOE/BRSE writes are dropped by the model
                // write path below via this marker in CUST.
                regs[0x08 / 4] = 1;
            }
            Self {
                inner: IrqSafeSpinLock::new(ModelInner {
                    regs,
                    ram: alloc::vec![0; 0x400],
                    tx_put: 0,
                    tx_sent: Vec::new(),
                    rx: VecDeque::new(),
                }),
            }
        }

        fn inject_rx(&self, r0: u32, r1: u32, data: &[u8]) {
            self.inner.lock().rx.push_back((r0, r1, Vec::from(data)));
        }
    }

    impl McanIo for Model {
        fn read32(&self, offset: usize) -> u32 {
            let inner = self.inner.lock();
            if offset >= MRAM_OFFSET {
                let index = (offset - MRAM_OFFSET) / 4;
                // RX FIFO 0 element reads serve the injected
                // head element: the FIFO section follows the
                // filter sections in the default layout.
                return inner.ram.get(index).copied().unwrap_or(0);
            }
            match offset {
                regs::RXF0S => inner.rx.len() as u32 & 0x7f,
                regs::TXFQS => (inner.tx_put as u32 & 0x1f) << 16,
                _ => inner.regs[offset / 4],
            }
        }
        fn write32(&self, offset: usize, value: u32) {
            let mut inner = self.inner.lock();
            if offset >= MRAM_OFFSET {
                let index = (offset - MRAM_OFFSET) / 4;
                if let Some(word) = inner.ram.get_mut(index) {
                    *word = value;
                }
                return;
            }
            match offset {
                regs::CCCR => {
                    let mut value = value;
                    if inner.regs[0x08 / 4] == 1 {
                        value &= !(cccr::FDOE | cccr::BRSE);
                    }
                    inner.regs[offset / 4] = value;
                }
                regs::TXBAR => {
                    // Capture the element the put index names:
                    // TX buffers are the last RAM section; find
                    // it from TXBC's start address.
                    let tx_base = (inner.regs[regs::TXBC / 4] & 0xffff) as usize;
                    let elem =
                        buffer_element_bytes(inner.regs[regs::TXESC / 4] & 0x7).unwrap_or(16);
                    let base = tx_base + inner.tx_put * elem;
                    let t0 = inner.ram[base / 4];
                    let t1 = inner.ram[base / 4 + 1];
                    let dlc = ((t1 >> 16) & 0xf) as u8;
                    let len = crate::can::dlc_to_len(dlc);
                    let mut data = Vec::new();
                    for word in 0..len.div_ceil(4) {
                        data.extend_from_slice(&inner.ram[base / 4 + 2 + word].to_le_bytes());
                    }
                    data.truncate(len);
                    inner.tx_sent.push((t0, t1, data));
                    inner.tx_put = (inner.tx_put + 1) % 8;
                    inner.regs[regs::IR / 4] |= ir::TC;
                }
                regs::RXF0A => {
                    inner.rx.pop_front();
                }
                regs::IR => {
                    inner.regs[offset / 4] &= !value;
                }
                _ => inner.regs[offset / 4] = value,
            }
        }
    }

    fn frame(id: u32, data: &[u8]) -> CanFrame {
        let mut frame = CanFrame {
            can_id: id,
            len: data.len() as u8,
            flags: 0,
            data: [0; can::CANFD_MAX_DLEN],
        };
        frame.data[..data.len()].copy_from_slice(data);
        frame
    }

    #[test]
    fn probe_start_tx_rx_and_bus_off() {
        // 80 MHz clock, FD-capable core, 4 KiB window.
        let model = Model::new(true);
        let controller = Controller::probe(model, 80_000_000, 0x1000).expect("probe");
        assert!(controller.fd_capable());
        // Transmit before open refuses.
        assert_eq!(
            controller.transmit(&frame(0x123, &[1])),
            Err(can::errno::ENETDOWN)
        );
        controller
            .set_up(true, 500_000, 2_000_000)
            .expect("open 500k/2M");
        // NBTP programmed for 500 kbit/s from 80 MHz.
        let nbtp = McanNbtp::decode(controller.io.read32(regs::NBTP));
        assert_eq!(nbtp.baud_hz(80_000_000), 500_000);
        assert_eq!(controller.io.read32(regs::CCCR) & cccr::INIT, 0);
        assert_eq!(controller.io.read32(regs::GFC), 0);
        assert_eq!(controller.io.read32(regs::XIDAM), can::CAN_EFF_MASK);

        // TX: element captured by the model decodes back.
        controller
            .transmit(&frame(0x123, &[1, 2, 3]))
            .expect("tx classic");
        let mut fd = frame(0x42, &[0x5a; 20]);
        fd.flags = can::CANFD_FDF | can::CANFD_BRS;
        controller.transmit(&fd).expect("tx fd");
        {
            let inner = controller.io.inner.lock();
            assert_eq!(inner.tx_sent.len(), 2);
            let (t0, t1, data) = &inner.tx_sent[0];
            let header = TxElementHeader::decode(*t0, *t1);
            assert_eq!(header.identifier, 0x123);
            assert_eq!(header.dlc, 3);
            assert_eq!(data, &[1, 2, 3]);
            let (t0, t1, data) = &inner.tx_sent[1];
            let header = TxElementHeader::decode(*t0, *t1);
            assert!(header.fd_format && header.bit_rate_switch);
            assert_eq!(header.dlc, 10); // 20 bytes
            assert_eq!(data.len(), 20);
        }

        // RX: inject a standard frame into FIFO 0's first
        // element (model RAM at the section offset) and a
        // second via the queue count.
        let fifo_offset = {
            let inner = controller.inner.lock();
            controller.section(&inner, RamSection::RxFifo0).offset
        };
        // R0: standard id 0x321 at bits 28:18; R1: DLC 2.
        controller
            .io
            .write32(MRAM_OFFSET + fifo_offset, 0x321 << 18);
        controller
            .io
            .write32(MRAM_OFFSET + fifo_offset + 4, 2 << 16);
        controller.io.write32(
            MRAM_OFFSET + fifo_offset + 8,
            u32::from_le_bytes([0xaa, 0xbb, 0, 0]),
        );
        controller.io.inject_rx(0x321 << 18, 2 << 16, &[0xaa, 0xbb]);
        let frames = controller.poll_rx();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].id(), 0x321);
        assert_eq!(frames[0].payload(), &[0xaa, 0xbb]);

        // Bus-off: PSR.BO set + INIT set by hardware; the
        // event watch reports it and clears INIT to start
        // the bounded recovery.
        controller.io.write32(regs::PSR, psr::BO);
        let cccr = controller.io.read32(regs::CCCR) | cccr::INIT;
        controller.io.write32(regs::CCCR, cccr);
        assert_eq!(controller.poll_events(), Some(CanState::BusOff));
        assert_eq!(controller.io.read32(regs::CCCR) & cccr::INIT, 0);
        assert_eq!(
            controller.transmit(&frame(0x123, &[1])),
            Err(can::errno::ENETDOWN)
        );
        // Recovery completes: error-active again.
        controller.io.write32(regs::PSR, 0);
        assert_eq!(controller.poll_events(), Some(CanState::ErrorActive));
        controller
            .transmit(&frame(0x123, &[1]))
            .expect("tx after recovery");

        controller.set_up(false, 0, 0).expect("close");
        assert_eq!(controller.state(), CanState::Stopped);
        assert_ne!(controller.io.read32(regs::CCCR) & cccr::INIT, 0);
    }

    #[test]
    fn classic_only_core_and_bad_signature() {
        let model = Model::new(false);
        let controller = Controller::probe(model, 40_000_000, 0x1000).expect("probe");
        assert!(!controller.fd_capable());
        controller.set_up(true, 125_000, 0).expect("open 125k");
        let nbtp = McanNbtp::decode(controller.io.read32(regs::NBTP));
        assert_eq!(nbtp.baud_hz(40_000_000), 125_000);

        let bad = Model::new(true);
        bad.inner.lock().regs[regs::ENDN / 4] = 0;
        assert!(matches!(
            Controller::probe(bad, 80_000_000, 0x1000),
            Err(McanError::NotMcan)
        ));
        // Unrepresentable bitrate refuses at open.
        let model = Model::new(true);
        let controller = Controller::probe(model, 80_000_000, 0x1000).expect("probe");
        assert_eq!(
            controller.set_up(true, 20_000_000, 0),
            Err(can::errno::EINVAL)
        );
    }
}
