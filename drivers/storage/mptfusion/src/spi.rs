// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 1999-2008 LSI Corporation
// Copyright (c) 2003 Silicon Graphics, Inc.  All rights reserved.
// Copyright (c) 2004, 2005 James Bottomley <James.Bottomley@SteelEye.com>
// Linux sources for this file:
// - drivers/message/fusion/mptspi.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptspi.c
// - drivers/message/fusion/mptbase.c (mpt_GetScsiPortSettings) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptbase.c
// - drivers/scsi/scsi_transport_spi.c (spi_dv_device and what it uses)
//   (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/scsi_transport_spi.c
// Modified 2026-12-24: rewritten in Rust for NARF; the parameters of a step
// are written at once, and a validation that a reset interrupts starts over.
// Linux kernel credits: see LICENSES.md.

//! The parallel bus: what the adapter and each target can do, and domain
//! validation, which finds out what the cable between them can.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_block::scsi as t10;
use narf_drivers_storage_core::req_gate::KeepCpu;
use narf_drivers_storage_core::scsi_cmd::{DataDir, HostStatus, ScsiCmd, ScsiResult};
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::adapter::{Adapter, Lost, Pass, MEMBER};
use crate::config::Found;
use crate::mpi::{event, Event, Fields, Page, PageAction, PageHeader, Task};
use crate::units::{LongInquiry, DEPTH_HIGH, WORK};

/// Synchronous transfer periods as the bus names them.
const U320: u8 = 0x08;
const U160: u8 = 0x09;
const U2: u8 = 0x0A;
const ULTRA: u8 = 0x0C;
const ASYNC: u8 = 0xFF;

/// Commands per logical unit where fewer are better (Linux
/// `MPT_SCSI_CMD_PER_DEV_LOW`).
const DEPTH_LOW: u16 = 32;
/// Passes of each validation test (Linux `DV_LOOPS`).
const LOOPS: usize = 3;
/// Linux `DV_TIMEOUT`.
const DV_MS: u64 = 10_000;
/// The most of an echo buffer that is used.
const ECHO: usize = 4096;
/// How long a target may take to finish its commands before a validation.
const IDLE_MS: u64 = 30_000;

/// Transfer parameters, as the SCSI device pages hold them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Agreement(pub u32);

impl Agreement {
    /// Information units.
    pub const IU: u32 = 1;
    /// Double transition clocking.
    pub const DT: u32 = 1 << 1;
    /// Quick arbitration and selection.
    pub const QAS: u32 = 1 << 2;
    const WR_FLOW: u32 = 1 << 4;
    const RD_STRM: u32 = 1 << 5;
    const RTI: u32 = 1 << 6;
    const PCOMP: u32 = 1 << 7;
    /// Pads odd transfers of tapes.
    pub const IDP: u32 = 1 << 27;
    pub const WIDE: u32 = 1 << 29;
    /// Eight bits, asynchronous.
    const SLOW: Self = Self((ASYNC as u32) << 8);

    pub fn has(self, bits: u32) -> bool {
        self.0 & bits == bits
    }
    fn put(&mut self, bits: u32, on: bool) {
        if on {
            self.0 |= bits;
        } else {
            self.0 &= !bits;
        }
    }
    pub fn period(self) -> u8 {
        (self.0 >> 8) as u8
    }
    pub fn offset(self) -> u8 {
        (self.0 >> 16) as u8
    }
    fn set_offset(&mut self, v: u8) {
        self.0 = self.0 & !0x00FF_0000 | u32::from(v) << 16;
    }
    fn at_least(&mut self, period: u8) {
        if self.period() < period {
            self.0 = self.0 & !0xFF00 | u32::from(period) << 8;
        }
    }
    /// The fastest periods need more than a clock.
    fn set_period(&mut self, v: u8) {
        self.0 &= !0xFF00;
        self.at_least(v.max(U320));
        match self.period() {
            U320 => self.put(Self::IU | Self::DT, true),
            U160 => self.put(Self::DT, true),
            _ => {}
        }
    }
    fn set_dt(&mut self, on: bool) {
        if !on {
            self.at_least(U2);
        }
        self.put(Self::DT, on);
    }
    fn set_iu(&mut self, on: bool) {
        if !on {
            self.at_least(U160);
        }
        self.put(Self::IU, on);
    }
    fn set_wide(&mut self, on: bool) {
        if !on {
            self.set_dt(false);
        }
        self.put(Self::WIDE, on);
    }

    /// Kilobytes per second.
    pub fn rate(self) -> u32 {
        let ps: u32 = match self.period() {
            _ if self.offset() == 0 => return 3_300,
            U320 => 6_250,
            U160 => 12_500,
            U2 => 25_000,
            0x0B => 30_300,
            ULTRA => 50_000,
            p => u32::from(p) * 4_000,
        };
        let khz = 1_000_000_000 / ps;
        if self.has(Self::WIDE) {
            khz * 2
        } else {
            khz
        }
    }
}

/// What the adapter's side of the bus can do, and the board's settings.
#[derive(Clone, Debug)]
struct Port {
    min_period: u8,
    max_offset: u8,
    wide: bool,
    /// Single-ended or high-voltage: no double transition clocking.
    old_signals: bool,
    no_qas: bool,
    avoid_reset: bool,
    /// For each id: timeout, period, and flags in the upper half.
    nvram: Vec<u32>,
    /// The device pages by which parameters are read and set. Without them
    /// the firmware does all that by itself.
    device_0: Option<PageHeader>,
    device_1: Option<PageHeader>,
}

/// `DeviceFlags` as [`Port::nvram`] has them.
const NVRAM_WIDE_DISABLE: u32 = 0x10 << 16;

impl Port {
    const UNKNOWN: Self = Self {
        min_period: ASYNC,
        max_offset: 0,
        wide: false,
        old_signals: false,
        no_qas: true,
        avoid_reset: true,
        nvram: Vec::new(),
        device_0: None,
        device_1: None,
    };

    /// SCSI port page 0.
    fn read_port_0(&mut self, b: &[u8]) {
        let caps = b.word(4);
        self.no_qas = caps & 4 == 0;
        self.wide = caps & 1 << 29 != 0;
        self.max_offset = (caps >> 16) as u8;
        self.min_period = if self.max_offset != 0 {
            (caps >> 8) as u8
        } else {
            ASYNC
        };
        // HVD or SE.
        self.old_signals = matches!(b.word(8) & 3, 1 | 2);
        if self.old_signals {
            self.min_period = self.min_period.max(ULTRA);
        }
    }

    /// SCSI port page 2. ATTO's boards have a layout of their own.
    fn read_port_2(&mut self, b: &[u8], atto: bool) {
        if !atto {
            self.avoid_reset = b.word(4) & 4 != 0;
        }
        self.nvram = (0..16)
            .map(|i| b.word(12 + 4 * i))
            .map(|v| if atto { from_atto(v) } else { v })
            .collect();
    }
}

/// `ATTODeviceInfo_t`: offset, period, and flags in the upper half.
fn from_atto(v: u32) -> u32 {
    const WIDE: u32 = 0x08;
    let wide_off = if v >> 16 & WIDE == 0 {
        NVRAM_WIDE_DISABLE
    } else {
        0
    };
    wide_off | v & 0xFF00
}

/// A target on the bus.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct SpiTarget {
    /// Its id; for a member of a volume not the number commands go by.
    id: u8,
    min_period: u8,
    max_offset: u8,
    wide: bool,
    dt: bool,
    ius: bool,
    qas: bool,
    tape: bool,
    inquiry_len: u8,
    now: Agreement,
}

impl SpiTarget {
    /// The best that adapter, board settings and target allow
    /// (`mptspi_setTargetNegoParms`).
    fn new(p: &Port, id: u8, i: &LongInquiry) -> Self {
        let mut wide = p.wide;
        let mut max_offset = p.max_offset;
        let mut period = U2;
        let modern = i.version() >= 2;
        if !modern {
            wide = false;
            if !i.sync() && !i.dt() {
                max_offset = 0;
            }
        } else {
            wide &= i.wide();
            if !i.sync() {
                max_offset = 0;
            } else if i.dt() {
                period = if i.ius() || i.qas() { U320 } else { U160 };
            }
        }
        if let Some(v) = p.nvram.get(usize::from(id)) {
            wide &= v & NVRAM_WIDE_DISABLE == 0;
            match (v >> 8) as u8 {
                0 | ASYNC => max_offset = 0,
                n => period = period.max(n),
            }
        }
        period = period.max(p.min_period);
        if !wide {
            period = period.max(U2);
        }
        if period == ASYNC {
            max_offset = 0;
        }
        if max_offset == 0 {
            period = ASYNC;
        }
        Self {
            id,
            min_period: period,
            max_offset,
            wide,
            dt: modern && i.dt() && !p.old_signals,
            ius: i.ius(),
            qas: i.qas() && !p.no_qas,
            tape: i.kind() == t10::PDT_SEQUENTIAL_ACCESS,
            inquiry_len: i.0.len() as u8,
            now: Agreement::SLOW,
        }
    }
}

#[derive(Debug)]
pub(crate) struct State {
    port: IrqSafeSpinLock<Port>,
    /// By target number.
    targets: IrqSafeSpinLock<BTreeMap<u32, SpiTarget>>,
    /// All agreements are void.
    renegotiate: AtomicBool,
    /// IOC page 4: the enclosure processors that the firmware tells about its
    /// volumes.
    enclosures: IrqSafeSpinLock<Option<Found>>,
    idle_ms: AtomicU64,
}

impl Default for State {
    fn default() -> Self {
        Self {
            port: IrqSafeSpinLock::new(Port::UNKNOWN),
            targets: IrqSafeSpinLock::new(BTreeMap::new()),
            renegotiate: AtomicBool::new(false),
            enclosures: IrqSafeSpinLock::new(None),
            idle_ms: AtomicU64::new(IDLE_MS),
        }
    }
}

impl State {
    /// The next round of the monitor negotiates anew.
    pub fn bus_was_reset(&self) {
        self.renegotiate.store(true, Ordering::Release);
    }
}

/// How a validation test went.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Check {
    Good,
    Bad,
    /// The target cannot be tested that way.
    Skip,
}

/// The adapter was reset or suspended: whatever was found out is void.
#[derive(Debug)]
struct Interrupted;

/// A validation under way.
struct Validation<'a> {
    a: &'a Adapter,
    target: u32,
    t: SpiTarget,
    /// [`ECHO`] bytes.
    buf: Arc<DmaBuffer>,
    resets: u64,
}

impl Validation<'_> {
    /// Make `t.now` what the adapter asks the target for.
    fn agree(&self) {
        self.a.write_agreement(&self.t);
    }

    /// What adapter and target came to.
    fn look(&mut self) {
        if let Some(now) = self.a.read_agreement(self.t.id) {
            self.t.now = now;
        }
    }

    fn run(&self, cdb: &[u8], dir: DataDir, len: usize) -> Result<ScsiResult, Interrupted> {
        let mut c = ScsiCmd::new(self.target, 0, cdb, DV_MS);
        if len != 0 {
            c = c.with_buffer(dir, &self.buf, len);
        }
        let mut r = ScsiResult::host(HostStatus::Error);
        for _ in 0..3 {
            r = self.a.execute_inner(&c, Pass::Validation);
            if r.host == HostStatus::Offline || self.a.resets.load(Ordering::Acquire) != self.resets
            {
                return Err(Interrupted);
            }
            if r.sense
                .is_none_or(|s| s.key != t10::SENSE_KEY_UNIT_ATTENTION)
            {
                break;
            }
        }
        Ok(r)
    }

    /// What `cdb` reads, if that goes well.
    fn read(&self, cdb: &[u8], len: usize) -> Result<Option<Vec<u8>>, Interrupted> {
        // SAFETY: no command is under way with the buffer; `len` is within.
        unsafe { core::ptr::write_bytes(self.buf.cpu_mut_ptr::<u8>(), 0, len) };
        let r = self.run(cdb, DataDir::In, len)?;
        let good = r.host == HostStatus::Ok && r.status == t10::STATUS_GOOD;
        Ok(good.then(|| crate::units::copy_out(&self.buf, len)))
    }

    /// Read INQUIRY data `n` times and compare them with `with`, or with the
    /// first of them (`spi_dv_device_compare_inquiry`).
    fn inquiry(&self, with: &mut Option<Vec<u8>>, n: usize) -> Result<Check, Interrupted> {
        let len = usize::from(self.t.inquiry_len);
        let cdb = t10::inquiry(false, 0, len as u16);
        for _ in 0..n {
            let Some(b) = self.read(&cdb, len)? else {
                return Ok(Check::Bad);
            };
            if *with.get_or_insert_with(|| b.clone()) != b {
                return Ok(Check::Bad);
            }
        }
        Ok(Check::Good)
    }

    /// How large the target's echo buffer is; 0 for none.
    fn echo_size(&self) -> Result<usize, Interrupted> {
        // Unit attentions would spoil the test. A target that is not ready
        // lets nobody write to its buffer.
        let mut tries = 0;
        loop {
            let r = self.run(&[t10::OP_TEST_UNIT_READY, 0, 0, 0, 0, 0], DataDir::None, 0)?;
            if r.host == HostStatus::Ok && r.status == t10::STATUS_GOOD {
                break;
            }
            tries += 1;
            if tries > 3 {
                return Ok(0);
            }
        }
        Ok(self
            .read(&read_buffer(0x0B, 4), 4)?
            .map_or(0, |b| usize::from(b[3]) | usize::from(b[2] & 0x1F) << 8))
    }

    /// Write patterns to the echo buffer and read them back
    /// (`spi_dv_device_echo_buffer`).
    fn echo(&self, pattern: &[u8]) -> Result<Check, Interrupted> {
        let len = pattern.len();
        let mut write = read_buffer(0x0A, len);
        write[0] = 0x3B;
        for _ in 0..LOOPS {
            // SAFETY: no command is under way with the buffer, which is
            // larger than any pattern.
            unsafe {
                core::ptr::copy_nonoverlapping(pattern.as_ptr(), self.buf.cpu_mut_ptr::<u8>(), len);
            }
            let r = self.run(&write, DataDir::Out, len)?;
            if r.host != HostStatus::Ok || r.status != t10::STATUS_GOOD {
                // Some disks claim to have such a buffer and do not.
                let none = r.sense.is_some_and(|s| {
                    s.key == t10::SENSE_KEY_ILLEGAL_REQUEST && (s.asc, s.ascq) == (0x24, 0)
                });
                return Ok(if none { Check::Skip } else { Check::Bad });
            }
            if self.read(&read_buffer(0x0A, len), len)?.as_deref() != Some(pattern) {
                return Ok(Check::Bad);
            }
        }
        Ok(Check::Good)
    }

    /// Repeat `test`, slower each time that it fails (`spi_dv_retrain`).
    fn retrain(
        &mut self,
        test: &mut dyn FnMut(&Self) -> Result<Check, Interrupted>,
    ) -> Result<Check, Interrupted> {
        let (mut period, mut last) = (0u8, 0u8);
        loop {
            match test(self)? {
                Check::Bad => {}
                done => return Ok(done),
            }
            self.look();
            let now = &mut self.t.now;
            if now.offset() == 0 {
                // Nothing is slower than that.
                return Ok(Check::Bad);
            } else if now.has(Agreement::IU) {
                now.set_iu(false);
            } else if now.has(Agreement::QAS) {
                now.put(Agreement::QAS, false);
            } else {
                period = period.max(now.period());
                let slower = if period < 0x0D {
                    u16::from(period) + 1
                } else {
                    u16::from(period) + u16::from(period >> 1)
                };
                match u8::try_from(slower) {
                    Ok(p) if p != last => {
                        period = p;
                        last = p;
                        now.set_period(p);
                    }
                    _ => {
                        now.set_offset(0);
                        self.agree();
                        return Ok(Check::Bad);
                    }
                }
            }
            self.agree();
        }
    }

    /// `spi_dv_device_internal`.
    fn validate(&mut self) -> Result<(), Interrupted> {
        self.t.now = Agreement::SLOW;
        self.agree();
        let mut inquiry = None;
        if self.inquiry(&mut inquiry, LOOPS + 1)? != Check::Good {
            return Ok(());
        }
        let (mut period, mut wide) = (self.t.min_period, self.t.wide);
        if wide {
            self.t.now.set_wide(true);
            self.agree();
            if self.inquiry(&mut inquiry, LOOPS)? != Check::Good {
                self.t.now.set_wide(false);
                self.agree();
                // No period that takes a wide bus.
                wide = false;
                period = period.max(U2);
            }
        }
        if self.t.max_offset == 0 {
            return Ok(());
        }
        let mut echo = true;
        loop {
            let t = &mut self.t;
            t.now.set_offset(t.max_offset);
            t.now.set_period(period);
            t.now.put(Agreement::QAS, t.qas);
            let iu = t.ius && period < U160;
            t.now.set_iu(iu);
            if iu {
                let extras = Agreement::RD_STRM | Agreement::WR_FLOW | Agreement::RTI;
                t.now.put(extras, true);
                t.now.put(Agreement::PCOMP, period == U320);
            }
            t.now.set_dt(t.dt);
            // The last, as it takes others back.
            t.now.set_wide(wide);
            self.agree();
            self.retrain(&mut |v| v.inquiry(&mut inquiry, LOOPS))?;
            self.look();
            if !echo || !self.t.now.has(Agreement::DT) {
                return Ok(());
            }
            let len = self.echo_size()?.min(ECHO);
            if len == 0 {
                return Ok(());
            }
            let pattern = pattern(len);
            if self.retrain(&mut |v| v.echo(&pattern))? != Check::Skip {
                return Ok(());
            }
            echo = false;
        }
    }
}

/// READ BUFFER.
fn read_buffer(mode: u8, len: usize) -> [u8; 10] {
    let [hi, lo] = (len as u16).to_be_bytes();
    [0x3C, mode, 0, 0, 0, 0, 0, hi, lo, 0]
}

/// Counting bytes, all lines switching, crosstalk, and a wandering bit, each
/// 32 bytes long.
fn pattern(len: usize) -> Vec<u8> {
    let mut wander = 0x0000_FFFFu32;
    let mut b: Vec<u8> = Vec::with_capacity(len + 4);
    while b.len() < len {
        let at = b.len();
        let odd = at & 2 != 0;
        match at / 32 % 4 {
            0 => b.push(at as u8),
            1 => b.extend(if odd { [0; 2] } else { [0xFF; 2] }),
            2 => b.extend(if odd { [0x55; 2] } else { [0xAA; 2] }),
            _ => {
                b.extend(wander.to_le_bytes());
                wander = wander.rotate_left(1);
            }
        }
    }
    b.truncate(len);
    b
}

impl Adapter {
    /// Read what the adapter's side of the bus is like.
    pub(crate) fn settle_spi(&self) {
        let mut p = Port::UNKNOWN;
        if let Ok(f) = self.read_page(Page::SCSI_PORT_0, 0) {
            p.read_port_0(&f.data);
        }
        if let Ok(f) = self.read_nvram(Page::SCSI_PORT_2, 0) {
            p.read_port_2(&f.data, self.atto);
        }
        p.device_0 = self.page_header(Page::SCSI_DEVICE_0, 0).ok();
        p.device_1 = self.page_header(Page::SCSI_DEVICE_1, 0).ok();
        *self.spi.enclosures.lock() = self.read_page(Page::IOC_4, 0).ok();
        let avoid_reset = p.avoid_reset;
        *self.spi.port.lock() = p;
        if !avoid_reset {
            // Whatever the BIOS agreed on with the targets.
            let _g = self.recovery();
            let r = self.task(Task::BusReset, (0, 0), true, 0);
            if matches!(r, Err(Lost::TimedOut)) {
                self.host_reset(true);
            }
        }
        self.limit_coalescing();
    }

    fn write_agreement(&self, t: &SpiTarget) {
        let Some(h) = self.spi.port.lock().device_1 else {
            return;
        };
        let mut now = t.now;
        now.put(Agreement::IDP, t.tape && now.period() == U320);
        let mut page = alloc::vec![0u8; h.len().max(16)];
        page[..4].copy_from_slice(&h.to_bytes());
        page[4..8].copy_from_slice(&now.0.to_le_bytes());
        page.truncate(h.len());
        let _ = self.write_page(PageAction::WriteCurrent, &h, t.id.into(), &page);
    }

    fn read_agreement(&self, id: u8) -> Option<Agreement> {
        self.spi.port.lock().device_0?;
        let f = self.read_page(Page::SCSI_DEVICE_0, id.into()).ok()?;
        Some(Agreement(f.data.word(4)))
    }

    /// The agreement with `target`, as last validated.
    pub fn agreement(&self, target: u32) -> Option<Agreement> {
        self.spi.targets.lock().get(&target).map(|t| t.now)
    }

    /// Find out how fast `target` can go. Nothing else is sent to it
    /// meanwhile.
    fn validate(&self, target: u32) {
        let Some(mut t) = self.spi.targets.lock().get(&target).copied() else {
            return;
        };
        {
            let port = self.spi.port.lock();
            if port.device_0.is_none() {
                return;
            }
            t.qas &= !port.no_qas;
        }
        let Ok(buf) = narf_io::dma_alloc_coherent(&self.dma, ECHO, DomainId::DRIVER_0) else {
            return;
        };
        let member = target & MEMBER != 0;
        if member && !self.quiesce_raid(true, 0, target as u8) {
            return;
        }
        // Others spin until this is over.
        let _cpu = KeepCpu::new();
        self.set_target(target, |t| t.quiet = true);
        let idle = self
            .ioc
            .regs
            .wait(self.spi.idle_ms.load(Ordering::Relaxed), &mut || {
                self.process_replies();
                self.outstanding(target).is_empty()
            });
        let mut v = Validation {
            a: self,
            target,
            t,
            buf: Arc::new(buf),
            resets: self.resets.load(Ordering::Acquire),
        };
        let done = idle && v.validate().is_ok();
        self.set_target(target, |t| t.quiet = false);
        if member {
            self.quiesce_raid(false, 0, target as u8);
        }
        if !done {
            // After the reset or the resume, or once the target is idle.
            self.spi.bus_was_reset();
            return;
        }
        v.look();
        let now = v.t.now;
        if let Some(t) = self.spi.targets.lock().get_mut(&target) {
            t.now = now;
        }
        let flag = |bit, name| if now.has(bit) { name } else { "" };
        let _ = writeln!(
            narf_console::Writer,
            "  {}: target {target:#x}: {}.{} MB/s{}{}{}{}, offset {}",
            self.name(),
            now.rate() / 1000,
            now.rate() / 100 % 10,
            flag(Agreement::WIDE, " wide"),
            flag(Agreement::DT, " DT"),
            flag(Agreement::IU, " IU"),
            flag(Agreement::QAS, " QAS"),
            now.offset()
        );
    }

    /// Set up what is new at `target`, before anything but INQUIRY goes
    /// there. `id`: where on the bus it is.
    fn meet(&self, target: u32, id: u8, i: &LongInquiry) {
        let t = SpiTarget::new(&self.spi.port.lock(), id, i);
        let disk = i.kind() == t10::PDT_DIRECT_ACCESS_BLOCK;
        self.set_target(target, |s| {
            s.tagged = i.tagged();
            s.depth = if !s.tagged {
                1
            } else if disk && t.min_period <= U160 {
                DEPTH_HIGH
            } else {
                DEPTH_LOW
            };
        });
        if t.min_period == U320 && !i.qas() && !self.raid.is_volume(target) {
            // "Disable QAS in a mixed configuration case"
            self.spi.port.lock().no_qas = true;
        }
        self.spi.targets.lock().insert(target, t);
        if i.is_there() && i.kind() == t10::PDT_PROCESSOR && i.saf_te() {
            self.add_enclosure(id);
        }
        // The firmware knows how to talk to its volumes.
        if !self.raid.is_volume(target) {
            self.validate(target);
        }
    }

    /// Tell the firmware that there is an enclosure processor at `id`
    /// (`mptspi_writeIOCPage4`).
    fn add_enclosure(&self, id: u8) {
        let Some(mut f) = self.spi.enclosures.lock().clone() else {
            return;
        };
        let n = usize::from(f.data.byte(4));
        let known = f.data.get(8..).unwrap_or_default();
        if known.chunks_exact(4).take(n).any(|s| s[..2] == [id, 0]) || n >= 0xFF {
            return;
        }
        let end = 12 + 4 * n;
        if f.data.len() < end {
            f.data.resize(end, 0);
        }
        f.data[8 + 4 * n..end].copy_from_slice(&[id, 0, 0, 0]);
        f.data[4] += 1;
        if self
            .write_page(PageAction::WriteCurrent, &f.header, id.into(), &f.data)
            .is_ok()
        {
            *self.spi.enclosures.lock() = Some(f);
        }
    }

    /// Nothing is left at `target`: whoever comes next starts slowly.
    pub(crate) fn release_bus(&self, target: u32) {
        let gone = self.spi.targets.lock().remove(&target);
        let plain = self.target(target).is_some_and(|t| !t.volume);
        if let Some(mut t) = gone.filter(|_| plain) {
            t.now = Agreement(0);
            self.write_agreement(&t);
        }
    }

    /// Look at every id of the bus.
    pub(crate) fn scan_spi(self: &Arc<Self>) {
        let own = u32::from(self.ioc.port().scsi_id);
        for target in 0..self.ids as u32 {
            if target != own {
                self.look_at(target);
            }
        }
        for m in self.raid.members() {
            self.meet_member(&m);
        }
    }

    /// Look at one of them.
    pub(crate) fn look_at(self: &Arc<Self>, target: u32) {
        if self.agreement(target).is_none() {
            let volume = self.raid.is_volume(target);
            self.set_target(target, |t| {
                t.renew();
                t.volume = volume;
            });
            match self.inquire(target) {
                Ok(i) => self.meet(target, target as u8, &i),
                Err(HostStatus::NoConnect) => return,
                Err(_) => return self.units.cut_short(Some(target)),
            }
        }
        self.scan_target(target);
    }

    fn meet_member(self: &Arc<Self>, m: &crate::raid::Member) {
        if self.agreement(m.target()).is_none() {
            let Ok(i) = self.inquire(m.target()) else {
                return;
            };
            self.meet(m.target(), m.id, &i);
        }
        self.add_member(m.target());
    }

    pub(crate) fn spi_event(self: &Arc<Self>, e: &Event) {
        const DOMAIN_VALIDATION_NEEDED: u8 = 9;
        if e.code != event::INTEGRATED_RAID || e.data[2] != DOMAIN_VALIDATION_NEEDED {
            return;
        }
        // A new disk took the place of a member.
        self.read_raid();
        let Some(m) = self.raid.member(e.data[3]) else {
            return;
        };
        self.spi.targets.lock().remove(&m.target());
        self.meet_member(&m);
    }

    /// Negotiate with every target again if the bus was reset.
    pub(crate) fn renegotiate(&self) {
        if !self.spi.renegotiate.swap(false, Ordering::AcqRel) {
            return;
        }
        let targets: Vec<u32> = self.spi.targets.lock().keys().copied().collect();
        for t in targets {
            if !self.raid.is_volume(t) {
                self.validate(t);
            }
        }
        if self.spi.renegotiate.load(Ordering::Acquire) {
            // It was cut short.
            WORK.kick();
        }
    }
}
