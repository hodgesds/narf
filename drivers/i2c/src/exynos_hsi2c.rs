// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/i2c/busses/i2c-exynos5.c (GPL-2.0-only)
//   HSI2C register offsets, bit definitions, auto-mode message
//   start sequence and timing calculation mirror that driver.
// - Documentation/devicetree/bindings/i2c/i2c-exynos5.yaml
//   (GPL-2.0-only OR BSD-2-Clause) Compatible strings and the
//   `clock-frequency` / `clocks` node shape.
// Modified for NARF.

//! Samsung Exynos High-Speed I2C (HSI2C) master, the GS201
//! (Pixel 7 `panther`) I2C host (tracker #5676, D4 #5694).
//!
//! Evidence: the stock panther DTBO describes consumers on
//! `hsi2c_8` (`/hsi2c@10970000`, `samsung,exynos5-hsi2c`) —
//! CS40L26A haptics at 0x43 (#5738) — and the ST21NFC NFCC at
//! 0x08 (#5728) and MAX77759 (#5686) likewise sit behind an
//! HSI2C host. No Exynos HSI2C driver existed in tree; the
//! consumer models carry abstract bus seams waiting on this
//! controller. Mainline binds `google,gs101-hsi2c` (GS101,
//! the GS201 predecessor) to the same `i2c-exynos5` driver,
//! so both compatibles are claimed here.
//!
//! This slice is a polled PIO master in the controller's
//! auto mode over a fixture-testable register seam, mirroring
//! the Linux message-start sequence: slave address into
//! `ADDR[19:10]`, FIFO enable + trigger level, RX/TX channel
//! on, then `AUTO_CONF` = length | read/write | stop |
//! master-run, feeding/draining the FIFO on `FIFO_STATUS`
//! levels and completing on `TRANS_STATUS` done/error bits.
//! Repeated START between ops is the auto-mode shape: every
//! op but the last runs without `STOP_AFTER_TRANS`.
//!
//! Honest limits:
//! - FIFO depth is variant data in Linux (64 on Exynos5250,
//!   16 on Exynos5260) and unevidenced for GS201, so the TX
//!   feed caps the in-flight level at 16, safe for both known
//!   variants; a deeper GS201 FIFO is simply under-filled.
//! - Timing registers are programmed only when the probe
//!   resolves both the operating clock rate and the node's
//!   `clock-frequency`; otherwise firmware timing stands and
//!   no rate is invented (the bcm2835 posture).
//! - Interrupts are parsed and recorded, not bound; transfers
//!   poll with a bounded budget. DMA, slave mode, 10-bit
//!   addressing and SMBus-quick are refused/absent.
//! - Silicon UNRUN: no device interaction has validated the
//!   GS201 variant bits (exynos5-variant `TRANS_STATUS`
//!   encoding is assumed from the compatible string).

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

use crate::{I2cBus, I2cError, I2cOp};

/// `of_match_table` rows this driver claims.
pub const DT_COMPATIBLE: [&str; 2] = ["samsung,exynos5-hsi2c", "google,gs101-hsi2c"];

// HSI2C register offsets (`i2c-exynos5.c`).
const REG_CTL: u64 = 0x00;
const REG_FIFO_CTL: u64 = 0x04;
const REG_TRAILING_CTL: u64 = 0x08;
#[allow(dead_code)]
const REG_CLK_CTL: u64 = 0x0c;
#[allow(dead_code)]
const REG_CLK_SLOT: u64 = 0x10;
const REG_INT_ENABLE: u64 = 0x20;
const REG_INT_STATUS: u64 = 0x24;
#[allow(dead_code)]
const REG_ERR_STATUS: u64 = 0x2c;
const REG_FIFO_STATUS: u64 = 0x30;
const REG_TX_DATA: u64 = 0x34;
const REG_RX_DATA: u64 = 0x38;
const REG_CONF: u64 = 0x40;
const REG_AUTO_CONF: u64 = 0x44;
const REG_TIMEOUT: u64 = 0x48;
#[allow(dead_code)]
const REG_MANUAL_CMD: u64 = 0x4c;
const REG_TRANS_STATUS: u64 = 0x50;
const REG_TIMING_HS1: u64 = 0x54;
const REG_TIMING_HS2: u64 = 0x58;
const REG_TIMING_HS3: u64 = 0x5c;
const REG_TIMING_FS1: u64 = 0x60;
const REG_TIMING_FS2: u64 = 0x64;
const REG_TIMING_FS3: u64 = 0x68;
const REG_TIMING_SLA: u64 = 0x6c;
const REG_ADDR: u64 = 0x70;

// CTL bits.
const CTL_FUNC_MODE_I2C: u32 = 1 << 0;
const CTL_MASTER: u32 = 1 << 3;
const CTL_RXCHON: u32 = 1 << 6;
const CTL_TXCHON: u32 = 1 << 7;
#[allow(dead_code)]
const CTL_SW_RST: u32 = 1 << 31;

// FIFO_CTL bits.
const FIFO_RX_EN: u32 = 1 << 0;
const FIFO_TX_EN: u32 = 1 << 1;
const fn fifo_rx_trigger(level: u32) -> u32 {
    level << 4
}
const fn fifo_tx_trigger(level: u32) -> u32 {
    level << 16
}

// CONF bits.
const CONF_AUTO_MODE: u32 = 1 << 31;
#[allow(dead_code)]
const CONF_10BIT_ADDR: u32 = 1 << 30;
const CONF_HS_MODE: u32 = 1 << 29;

// AUTO_CONF bits; the low 16 bits carry the message length.
const AUTO_READ_WRITE: u32 = 1 << 16;
const AUTO_STOP_AFTER_TRANS: u32 = 1 << 17;
const AUTO_MASTER_RUN: u32 = 1 << 31;

// TIMEOUT bits.
const TIMEOUT_EN: u32 = 1 << 31;

// TRANS_STATUS bits (exynos5 variant encoding).
const TRANS_MASTER_BUSY: u32 = 1 << 17;
#[allow(dead_code)]
const TRANS_SLAVE_BUSY: u32 = 1 << 16;
const TRANS_TIMEOUT_AUTO: u32 = 1 << 4;
const TRANS_NO_DEV: u32 = 1 << 3;
const TRANS_NO_DEV_ACK: u32 = 1 << 2;
const TRANS_ABORT: u32 = 1 << 1;
const TRANS_DONE: u32 = 1 << 0;
const TRANS_ERRORS: u32 = TRANS_TIMEOUT_AUTO | TRANS_NO_DEV | TRANS_NO_DEV_ACK | TRANS_ABORT;

// FIFO_STATUS level fields.
fn rx_fifo_level(status: u32) -> u32 {
    (status >> 16) & 0x7f
}
fn tx_fifo_level(status: u32) -> u32 {
    status & 0x7f
}

/// Conservative TX in-flight cap (module docs): the smallest
/// FIFO depth among the Linux variants.
const TX_LEVEL_CAP: u32 = 16;
/// Poll budget per wait, matching the other polled drivers.
const POLL_BUDGET: u32 = 1_000_000;
/// `clock-frequency` at/above which Linux selects HS mode.
pub const HS_THRESHOLD_HZ: u32 = 1_000_000;
/// Fast-mode operating clock Linux programs timing against.
const FS_TX_CLOCK: u32 = 100_000;

/// Register-level access to one HSI2C window.
pub trait Hsi2cRegs: Send + Sync + core::fmt::Debug {
    fn read32(&self, off: u64) -> u32;
    fn write32(&self, off: u64, val: u32);
}

/// Production [`Hsi2cRegs`] over an ioremapped window.
#[derive(Debug)]
pub struct MmioRegs {
    va: u64,
}

impl MmioRegs {
    /// # Safety
    /// `va` must be a live kernel mapping of at least `0x74`
    /// bytes of this HSI2C block, owned exclusively by the
    /// constructed controller. GS201 USI blocks allow only
    /// 32-bit accesses, which is all this driver issues.
    pub unsafe fn new(va: u64) -> Self {
        Self { va }
    }
}

impl Hsi2cRegs for MmioRegs {
    fn read32(&self, off: u64) -> u32 {
        // SAFETY: constructor contract; offsets are the block's
        // 4-byte-aligned registers below 0x74.
        unsafe { narf_arch::mmio::read32(self.va + off) }
    }
    fn write32(&self, off: u64, val: u32) {
        // SAFETY: constructor contract, as read32.
        unsafe { narf_arch::mmio::write32(self.va + off, val) }
    }
}

/// One parsed DT node, `reg` already translated to a CPU
/// physical address through ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtNode {
    pub reg: u64,
    pub reg_size: u64,
    /// Raw `interrupts` specifier cells.
    pub interrupts: Vec<u32>,
    /// `clocks` provider phandle + first specifier cell (the
    /// `hsi2c` operating clock), when declared.
    pub clock: Option<(u32, u32)>,
    /// `clock-frequency`: the requested bus rate, when declared.
    pub clock_frequency: Option<u32>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    NotOurs,
    BadReg,
}

fn cells_of(value: &[u8]) -> impl Iterator<Item = u32> + '_ {
    value
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

fn full_path(path: &fdt::Path<'_>) -> String {
    let mut full = String::new();
    for i in 0..path.depth() as usize {
        full.push('/');
        full.push_str(path.segment(i).unwrap_or(""));
    }
    if full.is_empty() {
        full.push('/');
    }
    full
}

/// Parse the HSI2C node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtNode, DtError> {
    let mut found: Option<Result<DtNode, DtError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() || full_path(node_path) != path {
            return;
        }
        found = Some(parse_props(blob, props, cells, translator));
    });
    found.unwrap_or(Err(DtError::NotOurs))
}

fn parse_props(
    blob: &[u8],
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
    translator: &fdt::Translator<'_>,
) -> Result<DtNode, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut ours = false;
    let mut reg = None;
    let mut interrupts = Vec::new();
    let mut clocks = None;
    let mut clock_frequency = None;
    for (name, value) in props {
        match name {
            "compatible" => {
                if DT_COMPATIBLE
                    .iter()
                    .any(|c| fdt::compatible_matches(value, c))
                {
                    ours = true;
                }
            }
            "reg" => reg = translator.translate_reg(cells, value, 0),
            "interrupts" => interrupts = cells_of(value).collect(),
            "clocks" => clocks = Some(value),
            "clock-frequency" if value.len() >= 4 => {
                clock_frequency =
                    Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            }
            _ => {}
        }
    }
    if !ours {
        return Err(DtError::NotOurs);
    }
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= 0x74)
        .ok_or(DtError::BadReg)?;
    let clock = clocks.and_then(|raw| {
        let mut iter = cells_of(raw);
        let phandle = iter.next()?;
        let mut provider_cells = None;
        fdt::for_phandle(blob, phandle, |_, props, _| {
            provider_cells = fdt::prop_u32(props, "#clock-cells");
        });
        let specifier = match provider_cells {
            Some(0) => 0,
            Some(_) => iter.next()?,
            None => return None,
        };
        Some((phandle, specifier))
    });
    Ok(DtNode {
        reg,
        reg_size,
        interrupts,
        clock,
        clock_frequency,
    })
}

/// Timing register values for one speed mode, computed with
/// the Linux `exynos5_i2c_set_timing` formula. `None` when
/// the cycle length cannot be represented (input clock too
/// slow for the requested bus rate).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Timing {
    pub s1: u32,
    pub s2: u32,
    pub s3: u32,
    pub sla: u32,
}

pub fn timing_for(core_hz: u32, bus_hz: u32, conf: u32) -> Option<Timing> {
    if core_hz == 0 || bus_hz == 0 {
        return None;
    }
    let t_ftl_cycle = (conf >> 16) & 0x7;
    let utemp0 = (core_hz / bus_hz).checked_sub(8 + 2 * t_ftl_cycle)?;
    let mut clk_cycle = None;
    for div in 0..256u32 {
        let utemp1 = utemp0 / (div + 1);
        if utemp1 < 512 && utemp1 > 4 {
            clk_cycle = Some((div, utemp1 - 2));
            break;
        }
    }
    let (div, clk_cycle) = clk_cycle?;
    let t_scl_l = clk_cycle / 2;
    let t_scl_h = clk_cycle / 2;
    let t_start_su = t_scl_l;
    let t_start_hd = t_scl_l;
    let t_stop_su = t_scl_l;
    let t_data_su = t_scl_l / 2;
    let t_data_hd = t_scl_l / 2;
    Some(Timing {
        s1: (t_start_su << 24) | (t_start_hd << 16) | (t_stop_su << 8),
        s2: (t_data_su << 24) | (t_scl_l << 8) | t_scl_h,
        s3: (div << 16) | clk_cycle,
        sla: t_data_hd,
    })
}

/// The HSI2C master.
#[derive(Debug)]
pub struct ExynosHsi2c<R: Hsi2cRegs> {
    name: String,
    regs: R,
    /// The resolved operating clock, held prepared/enabled for
    /// the life of the adapter; `None` when resolution
    /// deferred and firmware timing stands.
    clock: Option<narf_clk::Clock>,
    /// Serialises transfers; held only across polled register
    /// work, never across an await.
    lock: IrqSafeSpinLock<()>,
}

impl<R: Hsi2cRegs> ExynosHsi2c<R> {
    pub fn new(name: String, regs: R) -> Self {
        let bus = Self {
            name,
            regs,
            clock: None,
            lock: IrqSafeSpinLock::new(()),
        };
        bus.init(false);
        bus
    }

    /// Construct with a known operating clock: program FS
    /// timing for `bus_hz` (and HS timing + `HS_MODE` when
    /// `bus_hz` reaches the HS threshold, exactly the Linux
    /// speed-mode selection). `None` when the timing cannot
    /// be represented.
    pub fn with_core_clock(name: String, regs: R, core_hz: u32, bus_hz: u32) -> Option<Self> {
        let conf = regs.read32(REG_CONF);
        let hs = bus_hz >= HS_THRESHOLD_HZ;
        let fs = timing_for(core_hz, if hs { FS_TX_CLOCK } else { bus_hz }, conf)?;
        let hs_timing = if hs {
            Some(timing_for(core_hz, bus_hz, conf)?)
        } else {
            None
        };
        let bus = Self {
            name,
            regs,
            clock: None,
            lock: IrqSafeSpinLock::new(()),
        };
        bus.regs.write32(REG_TIMING_FS1, fs.s1);
        bus.regs.write32(REG_TIMING_FS2, fs.s2);
        bus.regs.write32(REG_TIMING_FS3, fs.s3);
        if let Some(hs) = hs_timing {
            bus.regs.write32(REG_TIMING_HS1, hs.s1);
            bus.regs.write32(REG_TIMING_HS2, hs.s2);
            bus.regs.write32(REG_TIMING_HS3, hs.s3);
            // Master ID for HS mode; adapter index 0 gives
            // MASTER_ID(0) = 0x08 in the Linux encoding.
            bus.regs.write32(REG_ADDR, 0x08 << 24);
        }
        bus.regs.write32(REG_TIMING_SLA, fs.sla);
        bus.init(hs);
        Some(bus)
    }

    /// The resolved operating clock held by this adapter.
    pub fn clock(&self) -> Option<&narf_clk::Clock> {
        self.clock.as_ref()
    }

    /// Linux `exynos5_i2c_init`: timeout off, I2C master
    /// function, trailing count, auto mode. Interrupts stay
    /// masked — this driver polls.
    fn init(&self, hs: bool) {
        let timeout = self.regs.read32(REG_TIMEOUT) & !TIMEOUT_EN;
        self.regs.write32(REG_TIMEOUT, timeout);
        self.regs.write32(REG_CTL, CTL_FUNC_MODE_I2C | CTL_MASTER);
        self.regs.write32(REG_TRAILING_CTL, 0xf);
        let mut conf = self.regs.read32(REG_CONF) | CONF_AUTO_MODE;
        if hs {
            conf |= CONF_HS_MODE;
        }
        self.regs.write32(REG_CONF, conf);
        self.regs.write32(REG_INT_ENABLE, 0);
        // Clear any pending interrupt status from firmware.
        let pending = self.regs.read32(REG_INT_STATUS);
        self.regs.write32(REG_INT_STATUS, pending);
    }

    fn trans_error(status: u32) -> Option<I2cError> {
        if status & TRANS_ERRORS == 0 {
            None
        } else if status & (TRANS_NO_DEV | TRANS_NO_DEV_ACK) != 0 {
            Some(I2cError::Nack)
        } else if status & TRANS_ABORT != 0 {
            Some(I2cError::ArbLost)
        } else if status & TRANS_TIMEOUT_AUTO != 0 {
            Some(I2cError::Timeout)
        } else {
            None
        }
    }

    fn wait_bus_idle(&self) -> Result<(), I2cError> {
        for _ in 0..POLL_BUDGET {
            if self.regs.read32(REG_TRANS_STATUS) & TRANS_MASTER_BUSY == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(I2cError::Busy)
    }

    /// One auto-mode message: `write` bytes out or `read`
    /// bytes in, STOP after it iff `stop`.
    fn transfer_one(
        &self,
        addr: u8,
        write: Option<&[u8]>,
        read: Option<&mut [u8]>,
        stop: bool,
    ) -> Result<(), I2cError> {
        let len = write.map_or_else(|| read.as_ref().map_or(0, |r| r.len()), |w| w.len());
        if len == 0 || len > 0xffff {
            return Err(I2cError::InvalidArgs);
        }
        self.wait_bus_idle()?;
        let is_read = read.is_some();
        let mut ctl = self.regs.read32(REG_CTL) & !(CTL_TXCHON | CTL_RXCHON);
        let mut fifo_ctl = FIFO_RX_EN | FIFO_TX_EN;
        let mut auto_conf = len as u32 | AUTO_MASTER_RUN;
        if stop {
            auto_conf |= AUTO_STOP_AFTER_TRANS;
        }
        if is_read {
            ctl |= CTL_RXCHON;
            auto_conf |= AUTO_READ_WRITE;
            let trig = core::cmp::min(len as u32, TX_LEVEL_CAP);
            fifo_ctl |= fifo_rx_trigger(trig);
        } else {
            ctl |= CTL_TXCHON;
            let trig = core::cmp::min(len as u32, TX_LEVEL_CAP / 4);
            fifo_ctl |= fifo_tx_trigger(trig);
        }
        // Slave address in ADDR[19:10] (HSI2C_SLV_ADDR_MAS).
        self.regs.write32(REG_ADDR, u32::from(addr) << 10);
        self.regs.write32(REG_FIFO_CTL, fifo_ctl);
        self.regs.write32(REG_CTL, ctl);
        self.regs.write32(REG_AUTO_CONF, auto_conf);

        let mut sent = 0usize;
        let mut received = 0usize;
        let mut write = write;
        let mut read = read;
        for _ in 0..POLL_BUDGET {
            let trans = self.regs.read32(REG_TRANS_STATUS);
            if let Some(err) = Self::trans_error(trans) {
                return Err(err);
            }
            let fifo = self.regs.read32(REG_FIFO_STATUS);
            if let Some(bytes) = write {
                while sent < bytes.len()
                    && tx_fifo_level(self.regs.read32(REG_FIFO_STATUS)) < TX_LEVEL_CAP
                {
                    self.regs.write32(REG_TX_DATA, u32::from(bytes[sent]));
                    sent += 1;
                }
                if sent == bytes.len() {
                    write = None;
                }
            }
            if let Some(buf) = read.as_deref_mut() {
                let avail = core::cmp::min(rx_fifo_level(fifo) as usize, buf.len() - received);
                for _ in 0..avail {
                    buf[received] = self.regs.read32(REG_RX_DATA) as u8;
                    received += 1;
                }
                if received == buf.len() {
                    read = None;
                }
            }
            let moved = if is_read { received } else { sent };
            if trans & TRANS_DONE != 0 && moved == len {
                if stop {
                    self.wait_bus_idle()?;
                }
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(I2cError::Timeout)
    }

    fn transfer_sync(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        if addr > 0x7f {
            return Err(I2cError::InvalidArgs);
        }
        if ops.is_empty() {
            return Err(I2cError::InvalidArgs);
        }
        let _guard = self.lock.lock();
        let last = ops.len() - 1;
        for (i, op) in ops.iter_mut().enumerate() {
            match op {
                I2cOp::Write(bytes) => self.transfer_one(addr, Some(bytes), None, i == last)?,
                I2cOp::Read(buf) => self.transfer_one(addr, None, Some(buf), i == last)?,
            }
        }
        Ok(())
    }
}

#[async_trait]
impl<R: Hsi2cRegs> I2cBus for ExynosHsi2c<R> {
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        // Polled PIO: no await points, so the spinlock inside
        // is never held across a suspension.
        self.transfer_sync(addr, ops)
    }

    fn name(&self) -> &str {
        &self.name
    }

    /// Named after its Devicetree node; its available children
    /// become clients at registration (`of_i2c_register_devices`).
    fn of_node(&self) -> Option<alloc::string::String> {
        Some(self.name.clone())
    }
}

/// Register the DT match. The Stage::Device `probe_all_dt`
/// walk binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "exynos-hsi2c",
        compatible: &DT_COMPATIBLE,
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        DtError::BadReg => narf_bus::ProbeError::BadDevice,
    })?;
    if crate::registry::find(path).is_some() {
        return Ok(());
    }
    // SAFETY: the DT node is this driver's exclusive claim
    // (the bus DT-match registry binds a node at most once)
    // and `reg` is the firmware-described register window.
    let region = unsafe { narf_bus::claim_mmio(node.reg, node.reg_size, path) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?
        .keep();
    // SAFETY: region.virt is the live mapping just made; the
    // mapping is cache-owned and outlives the registered bus.
    let regs = unsafe { MmioRegs::new(region.virt) };
    // Clock framework: resolve the operating clock. Deferred
    // resolution (no GS201 CMU provider for this clock yet)
    // leaves firmware timing in place; the adapter still
    // registers so consumers can bind.
    narf_clk::register_dt_fixed_clocks(blob);
    let clock = node.clock.and_then(|(phandle, specifier)| {
        let clock = narf_clk::lookup_recorded(phandle, specifier).ok()?;
        clock.prepare_enable().ok()?;
        Some(clock)
    });
    let core_hz = clock
        .as_ref()
        .and_then(|clock| clock.rate().ok())
        .filter(|&rate| rate != 0 && rate <= u64::from(u32::MAX))
        .map(|rate| rate as u32);
    let mut bus = match (core_hz, node.clock_frequency) {
        (Some(core_hz), Some(bus_hz)) => {
            match ExynosHsi2c::with_core_clock(String::from(path), regs, core_hz, bus_hz) {
                Some(bus) => bus,
                None => return Err(narf_bus::ProbeError::BadDevice),
            }
        }
        _ => ExynosHsi2c::new(String::from(path), regs),
    };
    bus.clock = clock;
    crate::registry::register_unique(Arc::new(bus));
    Ok(())
}

#[cfg(test)]
#[path = "exynos_hsi2c_tests.rs"]
mod tests;
