// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2003-2006 Red Hat, Inc.  All rights reserved.
// Copyright 2003-2006 Jeff Garzik
// Linux sources for this file:
// - drivers/ata/libata-sff.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/ata/libata-sff.c
// Modified 2026-12-22: rewritten in Rust for NARF. Everything without DMA is
// polled with the device's interrupt masked; one DMA command at a time waits
// for its interrupt.
// Linux kernel credits: see LICENSES.md.

//! The taskfile and bus-master protocols of one IDE channel.
//!
//! [`Engine`] runs one command at a time; its callers serialise. The
//! interrupt handler only ever touches a DMA command in flight, under
//! [`Engine::wait`].

use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_drivers_storage_core::req_gate::give_way;
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::Deadline;

/// Command block registers.
pub mod reg {
    pub const ERROR: u8 = 1;
    pub const FEATURE: u8 = 1;
    pub const COUNT: u8 = 2;
    pub const LBA_LOW: u8 = 3;
    pub const LBA_MID: u8 = 4;
    pub const LBA_HIGH: u8 = 5;
    pub const DEVICE: u8 = 6;
    pub const STATUS: u8 = 7;
    pub const COMMAND: u8 = 7;
}

/// Status register.
pub mod st {
    pub const ERR: u8 = 1 << 0;
    pub const DRQ: u8 = 1 << 3;
    pub const DF: u8 = 1 << 5;
    pub const DRDY: u8 = 1 << 6;
    pub const BSY: u8 = 1 << 7;
}

/// Error register.
pub mod er {
    pub const ABRT: u8 = 1 << 2;
    pub const IDNF: u8 = 1 << 4;
    pub const UNC: u8 = 1 << 6;
    pub const ICRC: u8 = 1 << 7;
    pub const AMNF: u8 = 1 << 0;
}

/// Device control register: obsolete bit 3 stays set.
const CTL: u8 = 0x08;
const NIEN: u8 = 0x02;
const SRST: u8 = 0x04;
/// Reads give the high bytes of the extended set.
const HOB: u8 = 0x80;

/// Bus-master status and command bits.
pub mod bm {
    pub const START: u8 = 1 << 0;
    /// Device to memory.
    pub const TO_MEMORY: u8 = 1 << 3;
    pub const ACTIVE: u8 = 1 << 0;
    pub const ERR: u8 = 1 << 1;
    pub const INTR: u8 = 1 << 2;
}

/// SATA status and control registers of an IDE-mode port.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Scr {
    Status = 0,
    Control = 1,
    Error = 2,
}

/// One channel's registers: I/O ports in production, a drive model in the
/// tests.
pub trait Io: Send + Sync {
    fn read(&self, reg: u8) -> u8;
    fn write(&self, reg: u8, v: u8);
    /// Status without acknowledging the interrupt.
    fn alt_status(&self) -> u8;
    fn control(&self, v: u8);
    /// Move an even number of bytes through the data register.
    fn data_in(&self, buf: &mut [u8]);
    fn data_out(&self, buf: &[u8]);

    fn has_dma(&self) -> bool;
    fn dma_command(&self) -> u8;
    fn set_dma_command(&self, v: u8);
    fn dma_status(&self) -> u8;
    /// `INTR` and `ERR` clear where `v` has them set.
    fn set_dma_status(&self, v: u8);
    fn set_prd(&self, table: u32);

    /// SATA register of `dev`'s port; `None` without access to them.
    fn scr(&self, _dev: u8, _r: Scr) -> Option<u32> {
        None
    }
    fn set_scr(&self, _dev: u8, _r: Scr, _v: u32) {}
}

/// Why a command failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The device failed it.
    Device,
    /// Unreadable medium.
    Media,
    /// No such sector.
    BadAddress,
    /// CRC error on the cable.
    Bus,
    /// The bus master could not reach memory.
    HostBus,
    /// The device broke the protocol.
    Protocol,
    Timeout,
}

/// A failed command. The channel needs a reset unless the device ended the
/// command itself ([`Self::needs_reset`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    pub cause: Cause,
    pub status: u8,
    pub error: u8,
    /// It behaved as an empty position does.
    pub no_device: bool,
    /// Bytes that a packet command moved all the same.
    pub moved: usize,
}

impl Fault {
    pub fn new(cause: Cause, status: u8) -> Self {
        Self {
            cause,
            status,
            error: 0,
            no_device: false,
            moved: 0,
        }
    }
    pub fn needs_reset(&self) -> bool {
        matches!(
            self.cause,
            Cause::Bus | Cause::HostBus | Cause::Protocol | Cause::Timeout
        )
    }
    pub fn aborted(&self) -> bool {
        self.cause == Cause::Device && self.error & er::ABRT != 0
    }
}

/// Command registers. `lba48` writes the extended set first.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Taskfile {
    pub command: u8,
    pub feature: u16,
    pub count: u16,
    pub lba: u64,
    /// Bits of the device register beyond the drive select.
    pub device: u8,
    pub lba48: bool,
}

/// The command block registers after a command.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Registers {
    pub status: u8,
    pub error: u8,
    pub count: u16,
    pub lba: u64,
    pub device: u8,
}

/// The data phase of an ATA command.
#[derive(Debug)]
pub enum Data<'a> {
    None,
    /// Programmed I/O, `block` bytes per DRQ.
    In(&'a mut [u8], usize),
    Out(&'a [u8], usize),
    /// Bus master through the table at `prd`.
    Dma {
        write: bool,
        prd: u32,
    },
}

/// The data phase of a packet command.
#[derive(Debug)]
pub enum PacketData<'a> {
    None,
    In(&'a mut [u8]),
    Out(&'a [u8]),
    /// `len` bytes by bus master; `hint` names the direction in the
    /// command, for the bridges that ask for it.
    Dma {
        write: bool,
        prd: u32,
        len: usize,
        hint: bool,
    },
}

/// What answered at a position after a reset.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Class {
    None,
    Ata,
    Atapi,
}

/// What an interrupt would mean.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Wait {
    /// Nothing: polled commands run with the device's interrupt masked.
    Idle,
    /// The end of the DMA command in flight.
    Dma,
    /// Bus-master and device status when it ended.
    Done(u8, u8),
}

/// The protocol engine of one channel.
pub struct Engine {
    io: Box<dyn Io>,
    /// Mask bus-master errors: VMware's PIIX4 reports them spuriously.
    ignore_dma_err: bool,
    wait: IrqSafeSpinLock<Wait>,
    done: AtomicBool,
    /// The command in flight may take as long as a user says, so other tasks
    /// run while it is waited for ([`Self::wait_until`]).
    patient: AtomicBool,
    /// Counts the looks of such a wait.
    looks: AtomicU32,
    /// Such waits are over.
    hurry: AtomicBool,
    /// Tests shorten every timeout by this.
    #[cfg(feature = "kernel-test")]
    time_divisor: core::sync::atomic::AtomicU64,
}

impl core::fmt::Debug for Engine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("wait", &*self.wait.lock())
            .finish_non_exhaustive()
    }
}

/// Wait at least `us` microseconds on this CPU.
pub fn delay_us(us: u64) {
    let d = Deadline::after_us(us);
    while !d.expired() {
        core::hint::spin_loop();
    }
}

/// Sleep `ms` milliseconds, letting the system run.
pub fn pause_ms(ms: u64) {
    let _ = narf_scheduler::responsive_spin_until(|| false, Deadline::after_ms(ms));
}

/// What a status of 0xFF, a bus nobody drives, means after a reset
/// (`ata_wait_ready`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Floating {
    /// No device.
    Empty,
    /// Perhaps none; some SATA devices take [`FLOATING_MS`] to drive it.
    Transient,
    /// Busy: the link says there is one.
    Busy,
}

/// Linux `ATA_TMOUT_FF_WAIT`.
const FLOATING_MS: u64 = 800;
/// Linux `ATA_EH_PRERESET_TIMEOUT`.
const PRERESET_MS: u64 = 10_000;

/// How often a DMA wait looks at the engine itself: the lost-interrupt
/// fallback, and the clock without a vector.
const LOST_IRQ_US: u64 = 1_000;

/// How much a packet device may move past the end of the buffer before the
/// command fails (`ATAPI_MAX_DRAIN`).
const ATAPI_MAX_DRAIN: usize = 16 << 10;

impl Engine {
    pub fn new(io: Box<dyn Io>, ignore_dma_err: bool) -> Self {
        Self {
            io,
            ignore_dma_err,
            wait: IrqSafeSpinLock::new(Wait::Idle),
            done: AtomicBool::new(false),
            patient: AtomicBool::new(false),
            looks: AtomicU32::new(0),
            hurry: AtomicBool::new(false),
            #[cfg(feature = "kernel-test")]
            time_divisor: core::sync::atomic::AtomicU64::new(1),
        }
    }

    #[cfg(feature = "kernel-test")]
    /// Shorten every deadline; by 0: they have all passed.
    #[doc(hidden)]
    pub fn __set_time_divisor_for_test(&self, by: u64) {
        self.time_divisor.store(by, Ordering::Relaxed);
    }

    fn deadline(&self, ms: u64) -> Deadline {
        #[cfg(feature = "kernel-test")]
        let ms = match self.time_divisor.load(Ordering::Relaxed) {
            0 => 0,
            by => ms.div_ceil(by),
        };
        Deadline::after_ms(ms)
    }

    pub fn io(&self) -> &dyn Io {
        &*self.io
    }

    // ── interrupt side ────────────────────────────────────────────

    /// Finish the DMA command in flight if the device has interrupted
    /// (`ata_bmdma_port_intr`). Whether the interrupt was ours.
    pub fn service(&self) -> bool {
        if !self.io.has_dma() {
            return false;
        }
        let mut w = self.wait.lock();
        let mut host = self.io.dma_status();
        if host & bm::INTR == 0 {
            return false;
        }
        if *w == Wait::Dma {
            // A table that has been used up clears ACTIVE; see it do so.
            for _ in 0..20 {
                if host & bm::ACTIVE == 0 {
                    break;
                }
                delay_us(1);
                host = self.io.dma_status();
            }
            self.stop_dma();
        }
        // Reading the status quiets the device; an interrupt nobody asked
        // for must be quieted too, or a shared line storms.
        let dev = self.io.read(reg::STATUS);
        self.io.set_dma_status(host);
        if *w == Wait::Dma {
            *w = Wait::Done(host, dev);
            self.done.store(true, Ordering::Release);
        }
        true
    }

    fn stop_dma(&self) {
        self.io.set_dma_command(self.io.dma_command() & !bm::START);
        // One PIO cycle for the DMA handshake to settle.
        let _ = self.io.alt_status();
    }

    // ── polling helpers ───────────────────────────────────────────

    /// Whether whoever has the channel lets other tasks run while it waits.
    pub fn is_patient(&self) -> bool {
        self.patient.load(Ordering::Acquire)
    }

    /// The channel's owner says so. It must hold no [`KeepCpu`] of its own
    /// meanwhile.
    ///
    /// [`KeepCpu`]: narf_drivers_storage_core::req_gate::KeepCpu
    pub fn set_patient(&self, on: bool) {
        self.patient.store(on, Ordering::Release);
    }

    /// Changes as long as a patient wait makes progress.
    pub fn looks(&self) -> u32 {
        self.looks.load(Ordering::Acquire)
    }

    /// Take what a patient wait waits for as overdue, from now on.
    pub fn hurry(&self) {
        self.hurry.store(true, Ordering::Release);
    }

    /// Wait for `done`, until `deadline` at most.
    fn wait_until(&self, mut done: impl FnMut() -> bool, deadline: Deadline) -> bool {
        if !self.is_patient() {
            return narf_scheduler::responsive_spin_until(done, deadline);
        }
        loop {
            self.looks.fetch_add(1, Ordering::AcqRel);
            let late = deadline.expired() || self.hurry.load(Ordering::Acquire);
            if done() {
                return true;
            }
            if late {
                return false;
            }
            if !give_way() {
                // Nothing to give way to. A task polled on top of this wait
                // could want the channel.
                let _nested = narf_scheduler::sleep_pumps::block_nested();
                if narf_scheduler::responsive_spin_until(&mut done, Deadline::after_ms(1)) {
                    return true;
                }
            }
        }
    }

    /// The 400 ns a device has to update its status.
    fn settle(&self) {
        let _ = self.io.alt_status();
        delay_us(1);
    }

    /// Wait for BSY to clear; the status then.
    fn not_busy(&self, deadline: Deadline) -> Result<u8, Fault> {
        let mut s = self.io.alt_status();
        if s & st::BSY != 0 {
            let _ = self.wait_until(
                || {
                    s = self.io.alt_status();
                    s & st::BSY == 0
                },
                deadline,
            );
        }
        if s & st::BSY == 0 {
            Ok(s)
        } else {
            Err(Fault::new(Cause::Timeout, s))
        }
    }

    /// Give the device a moment to drop BSY and DRQ (`ata_wait_idle`).
    fn wait_idle(&self) -> u8 {
        let mut s = self.io.alt_status();
        for _ in 0..1000 {
            if s & (st::BSY | st::DRQ) == 0 {
                break;
            }
            delay_us(10);
            s = self.io.alt_status();
        }
        s
    }

    fn select(&self, dev: u8) {
        self.io.write(reg::DEVICE, 0xA0 | dev << 4);
        self.settle();
    }

    /// Acknowledge the end of a command and judge its status.
    fn finish(&self, packet: bool, deadline: Deadline) -> Result<(), Fault> {
        let s = self.not_busy(deadline)?;
        // The real status register: this clears a pending interrupt.
        let _ = self.io.read(reg::STATUS);
        self.judge(s, packet)
    }

    /// Linux `__ac_err_mask` and `ata_eh_analyze_tf`. The error register of
    /// a `packet` command holds a sense key, not these bits.
    fn judge(&self, s: u8, packet: bool) -> Result<(), Fault> {
        if s & (st::BSY | st::DRQ) != 0 {
            return Err(Fault::new(Cause::Protocol, s));
        }
        if s & (st::ERR | st::DF | st::DRDY) == st::DRDY {
            return Ok(());
        }
        let error = self.io.read(reg::ERROR);
        let cause = if s & (st::ERR | st::DF) == 0 {
            // Not ready, yet no error.
            Cause::Protocol
        } else if packet {
            Cause::Device
        } else if error & er::ICRC != 0 {
            Cause::Bus
        } else if error & (er::UNC | er::AMNF) != 0 {
            Cause::Media
        } else if error & er::IDNF != 0 {
            Cause::BadAddress
        } else {
            Cause::Device
        };
        Err(Fault {
            error,
            ..Fault::new(cause, s)
        })
    }

    /// DRQ is missing where data was due.
    fn no_drq(&self, s: u8, packet: bool) -> Fault {
        match self.judge(s, packet) {
            Err(f) if s & (st::ERR | st::DF) != 0 => f,
            // Phantom devices do this too.
            _ => Fault {
                no_device: true,
                ..Fault::new(Cause::Protocol, s)
            },
        }
    }

    fn load(&self, dev: u8, tf: &Taskfile, dma: bool) {
        let _ = self.wait_idle();
        self.select(dev);
        let _ = self.wait_idle();
        self.io.control(if dma { CTL } else { CTL | NIEN });
        let l = tf.lba.to_le_bytes();
        if tf.lba48 {
            self.io.write(reg::FEATURE, (tf.feature >> 8) as u8);
            self.io.write(reg::COUNT, (tf.count >> 8) as u8);
            self.io.write(reg::LBA_LOW, l[3]);
            self.io.write(reg::LBA_MID, l[4]);
            self.io.write(reg::LBA_HIGH, l[5]);
        }
        self.io.write(reg::FEATURE, tf.feature as u8);
        self.io.write(reg::COUNT, tf.count as u8);
        self.io.write(reg::LBA_LOW, l[0]);
        self.io.write(reg::LBA_MID, l[1]);
        self.io.write(reg::LBA_HIGH, l[2]);
        self.io.write(reg::DEVICE, 0xA0 | dev << 4 | tf.device);
        let _ = self.wait_idle();
    }

    // ── commands ──────────────────────────────────────────────────

    /// Perform `tf` on `dev`. On error the caller resets the channel if
    /// [`Fault::needs_reset`]; the bus master is stopped either way.
    pub fn command(
        &self,
        dev: u8,
        tf: &Taskfile,
        data: Data<'_>,
        timeout_ms: u64,
    ) -> Result<(), Fault> {
        if self.command_any(dev, tf, data, timeout_ms)? {
            Ok(())
        } else {
            // Data is missing, whatever the device says.
            Err(Fault::new(Cause::Protocol, self.io.alt_status()))
        }
    }

    /// [`Self::command`]; false when the device ended a DMA command well but
    /// before the data did, which only the sender of the command can judge.
    pub fn command_any(
        &self,
        dev: u8,
        tf: &Taskfile,
        data: Data<'_>,
        timeout_ms: u64,
    ) -> Result<bool, Fault> {
        let deadline = self.deadline(timeout_ms);
        if let Data::Dma { write, prd } = data {
            let (whole, end) = self.run_dma(write, prd, false, deadline, |e| {
                e.load(dev, tf, true);
                e.io.write(reg::COMMAND, tf.command);
                e.settle();
                Ok(())
            })?;
            return end.map(|()| whole);
        }
        self.load(dev, tf, false);
        self.io.write(reg::COMMAND, tf.command);
        self.settle();
        match data {
            Data::In(buf, block) => {
                for chunk in buf.chunks_mut(block) {
                    let s = self.not_busy(deadline)?;
                    if s & st::DRQ == 0 {
                        return Err(self.no_drq(s, false));
                    }
                    self.io.data_in(chunk);
                    self.settle();
                    if s & (st::ERR | st::DF) != 0 {
                        // That block was junk.
                        return Err(self.failed_with_data(s, deadline));
                    }
                }
            }
            Data::Out(buf, block) => {
                for chunk in buf.chunks(block) {
                    let s = self.not_busy(deadline)?;
                    if s & st::DRQ == 0 {
                        return Err(self.no_drq(s, false));
                    }
                    if s & (st::ERR | st::DF) != 0 {
                        return Err(Fault::new(Cause::Protocol, s));
                    }
                    self.io.data_out(chunk);
                    self.settle();
                }
            }
            Data::None | Data::Dma { .. } => {}
        }
        self.finish(false, deadline).map(|()| true)
    }

    /// What the last command left in the registers of its device, with the
    /// extended set if it was `lba48` (`ata_sff_tf_read`).
    pub fn registers(&self, lba48: bool) -> Registers {
        let r = |reg| u64::from(self.io.read(reg));
        let lba = || r(reg::LBA_LOW) | r(reg::LBA_MID) << 8 | r(reg::LBA_HIGH) << 16;
        let mut now = Registers {
            status: self.io.alt_status(),
            error: self.io.read(reg::ERROR),
            count: r(reg::COUNT) as u16,
            lba: lba(),
            device: self.io.read(reg::DEVICE),
        };
        if lba48 {
            self.io.control(CTL | NIEN | HOB);
            now.count |= (r(reg::COUNT) as u16) << 8;
            now.lba |= lba() << 24;
            self.io.control(CTL | NIEN);
        }
        now
    }

    fn failed_with_data(&self, first: u8, deadline: Deadline) -> Fault {
        match self.finish(false, deadline) {
            Err(mut f) => {
                // A register block stuck at 0x7F is no device.
                f.no_device = first == 0x7F;
                f
            }
            Ok(()) => Fault::new(Cause::Device, first),
        }
    }

    /// Perform packet `cdb` on `dev`; the bytes moved. A DMA transfer that
    /// ended early reports zero.
    pub fn packet(
        &self,
        dev: u8,
        cdb: &[u8],
        data: PacketData<'_>,
        timeout_ms: u64,
    ) -> Result<usize, Fault> {
        let deadline = self.deadline(timeout_ms);
        let len = match &data {
            PacketData::In(b) => b.len(),
            PacketData::Out(b) => b.len(),
            PacketData::Dma { len, .. } => *len,
            PacketData::None => 0,
        };
        let feature = match data {
            PacketData::Dma { write, hint, .. } => 1 | u16::from(hint && !write) << 2,
            _ => 0,
        };
        // An even byte count per DRQ: odd ones confuse drives.
        let chunk = len.min(63 * 1024).next_multiple_of(2);
        let tf = Taskfile {
            command: 0xA0,
            feature,
            lba: (chunk as u64) << 8,
            ..Default::default()
        };
        let send_cdb = |e: &Self| -> Result<(), Fault> {
            e.io.write(reg::COMMAND, tf.command);
            e.settle();
            let s = e.not_busy(deadline)?;
            if s & st::DRQ == 0 {
                return Err(e.no_drq(s, true));
            }
            if s & (st::ERR | st::DF) != 0 {
                return Err(Fault::new(Cause::Protocol, s));
            }
            e.io.data_out(cdb);
            e.settle();
            Ok(())
        };
        if let PacketData::Dma { write, prd, .. } = data {
            let (whole, end) = self.run_dma(write, prd, true, deadline, |e| {
                e.load(dev, &tf, true);
                send_cdb(e)
            })?;
            let moved = if whole { len } else { 0 };
            return end.map(|()| moved).map_err(|f| Fault { moved, ..f });
        }
        self.load(dev, &tf, false);
        send_cdb(self)?;
        let mut data = data;
        let mut moved = 0;
        // What the device has asked to move.
        let mut asked = 0;
        loop {
            let s = self.not_busy(deadline)?;
            if s & st::DRQ == 0 {
                break;
            }
            if s & (st::ERR | st::DF) != 0 {
                return Err(Fault::new(Cause::Protocol, s));
            }
            let reason = self.io.read(reg::COUNT);
            let n = usize::from(self.io.read(reg::LBA_MID))
                | usize::from(self.io.read(reg::LBA_HIGH)) << 8;
            let to_host = reason & 2 != 0;
            let ok = reason & 1 == 0
                && n != 0
                && match data {
                    PacketData::In(_) => to_host,
                    PacketData::Out(_) => !to_host,
                    _ => false,
                };
            asked += n;
            if !ok || asked > len + ATAPI_MAX_DRAIN {
                return Err(Fault::new(Cause::Protocol, s));
            }
            // A drive that is never busy has its time limit too.
            if deadline.expired() {
                return Err(Fault::new(Cause::Timeout, s));
            }
            self.packet_block(&mut data, &mut moved, n);
            self.settle();
        }
        self.finish(true, deadline)
            .map(|()| moved)
            .map_err(|f| Fault { moved, ..f })
    }

    /// One DRQ block of `n` bytes: what fits the buffer goes there, the
    /// rest is drained or padded so the device can go on.
    fn packet_block(&self, data: &mut PacketData<'_>, moved: &mut usize, n: usize) {
        let before = *moved;
        let mut left = n.next_multiple_of(2);
        while left > 0 {
            let mut pad = [0u8; 2];
            match data {
                PacketData::In(b) if b.len() - *moved >= 2 => {
                    let k = left.min((b.len() - *moved) & !1);
                    self.io.data_in(&mut b[*moved..*moved + k]);
                    *moved += k;
                    left -= k;
                }
                PacketData::Out(b) if b.len() - *moved >= 2 => {
                    let k = left.min((b.len() - *moved) & !1);
                    self.io.data_out(&b[*moved..*moved + k]);
                    *moved += k;
                    left -= k;
                }
                PacketData::In(b) => {
                    self.io.data_in(&mut pad);
                    if let Some(last) = b.get_mut(*moved) {
                        *last = pad[0];
                        *moved += 1;
                    }
                    left -= 2;
                }
                PacketData::Out(b) => {
                    if let Some(last) = b.get(*moved) {
                        pad[0] = *last;
                        *moved += 1;
                    }
                    self.io.data_out(&pad);
                    left -= 2;
                }
                _ => return,
            }
        }
        // The byte that pads an odd count is not data.
        *moved = (*moved).min(before + n);
    }

    /// Run a DMA command: `issue` starts it at the device. What the device
    /// says of it, once it has ended it, and whether the table ended too.
    fn run_dma(
        &self,
        write: bool,
        prd: u32,
        packet: bool,
        deadline: Deadline,
        issue: impl FnOnce(&Self) -> Result<(), Fault>,
    ) -> Result<(bool, Result<(), Fault>), Fault> {
        self.done.store(false, Ordering::Relaxed);
        let mut cmd = self.io.dma_command() & !(bm::TO_MEMORY | bm::START);
        if !write {
            cmd |= bm::TO_MEMORY;
        }
        self.io.set_dma_command(cmd);
        // The interrupt bit of an earlier command must not end this one.
        self.io
            .set_dma_status(self.io.dma_status() | bm::INTR | bm::ERR);
        self.io.set_prd(prd);
        // Armed before the command goes out: a device that refuses it
        // interrupts at once.
        *self.wait.lock() = Wait::Dma;
        if let Err(f) = issue(self) {
            *self.wait.lock() = Wait::Idle;
            return Err(f);
        }
        {
            let w = self.wait.lock();
            if *w == Wait::Dma {
                self.io.set_dma_command(cmd | bm::START);
            }
        }
        let mut look = Deadline::after_us(LOST_IRQ_US);
        let done = self.wait_until(
            || {
                if look.expired() {
                    self.service();
                    look = Deadline::after_us(LOST_IRQ_US);
                }
                self.done.load(Ordering::Acquire)
            },
            deadline,
        );
        if !done {
            // Only the interrupt may be missing (`ata_sff_lost_interrupt`).
            self.service();
        }
        let ended = {
            let mut w = self.wait.lock();
            if *w == Wait::Dma {
                // Overdue. The engine must let go of memory before anyone
                // reuses the buffer.
                self.stop_dma();
            }
            core::mem::replace(&mut *w, Wait::Idle)
        };
        let Wait::Done(host, dev) = ended else {
            let host = self.io.dma_status();
            let cause = if host & bm::ERR != 0 && !self.ignore_dma_err {
                Cause::HostBus
            } else {
                Cause::Timeout
            };
            return Err(Fault::new(cause, self.io.alt_status()));
        };
        if host & bm::ERR != 0 && !self.ignore_dma_err {
            return Err(Fault::new(Cause::HostBus, dev));
        }
        Ok((host & bm::ACTIVE == 0, self.judge(dev, packet)))
    }

    // ── reset ─────────────────────────────────────────────────────

    /// Whether registers of position `dev` hold what is written to them.
    fn present(&self, dev: u8) -> bool {
        self.select(dev);
        for (a, b) in [(0x55, 0xAA), (0xAA, 0x55), (0x55, 0xAA)] {
            self.io.write(reg::COUNT, a);
            self.io.write(reg::LBA_LOW, b);
        }
        self.io.read(reg::COUNT) == 0x55 && self.io.read(reg::LBA_LOW) == 0xAA
    }

    /// Wait until the selected device is ready; `Ok(false)` when nothing
    /// drives the bus.
    fn ready(&self, floating: Floating, deadline: Deadline) -> Result<bool, Fault> {
        // 0xFF: no device and no pull-down.
        if self.io.alt_status() != 0xFF || floating == Floating::Busy {
            return self.not_busy(deadline).map(|_| true);
        }
        if floating == Floating::Transient {
            let _ = narf_scheduler::responsive_spin_until(
                || self.io.alt_status() != 0xFF,
                self.deadline(FLOATING_MS),
            );
            if self.io.alt_status() != 0xFF {
                return self.not_busy(deadline).map(|_| true);
            }
        }
        Ok(false)
    }

    /// Reset the SATA link of `dev`; whether a device is connected.
    /// `None` when the port's registers are not accessible.
    fn reset_link(&self, dev: u8) -> Option<bool> {
        let speed = self.io.scr(dev, Scr::Control)? & 0x0F0;
        self.io.set_scr(dev, Scr::Control, speed | 0x301);
        pause_ms(1);
        // This window sometimes loses a write: insist.
        for _ in 0..5 {
            self.io.set_scr(dev, Scr::Control, speed | 0x300);
            pause_ms(200);
            if self.io.scr(dev, Scr::Control)? & 0xF0F == 0x300 {
                break;
            }
        }
        let online = || self.io.scr(dev, Scr::Status).is_some_and(|s| s & 0xF == 3);
        // A device that is there shows up within the debounce time.
        let up = narf_scheduler::responsive_spin_until(online, Deadline::after_ms(1000));
        if let Some(e) = self.io.scr(dev, Scr::Error) {
            self.io.set_scr(dev, Scr::Error, e);
        }
        Some(up)
    }

    /// Software-reset the channel and find what is on it
    /// (`ata_sff_prereset`, `ata_sff_softreset`).
    pub fn reset(&self, slave: bool, sata: bool, timeout_ms: u64) -> Result<[Class; 2], Fault> {
        if self.io.has_dma() {
            self.stop_dma();
            self.io
                .set_dma_status(self.io.dma_status() | bm::INTR | bm::ERR);
        }
        let link0 = self.reset_link(0);
        let link1 = if slave { self.reset_link(1) } else { None };
        // A drive that is still spinning up answers no register test. One
        // that hangs is reset regardless.
        let settled = self.deadline(PRERESET_MS);
        for dev in 0..=u8::from(slave) {
            self.select(dev);
            let _ = self.ready(Floating::Empty, settled);
        }
        let floating = if link0 == Some(true) {
            Floating::Busy
        } else if sata && link0.is_none() {
            Floating::Transient
        } else {
            Floating::Empty
        };
        let deadline = self.deadline(timeout_ms);
        let seen = [self.present(0), slave && self.present(1)];
        self.select(0);
        self.io.control(CTL | NIEN);
        delay_us(20);
        self.io.control(CTL | NIEN | SRST);
        delay_us(20);
        self.io.control(CTL | NIEN);
        // Devices take a while to raise BSY.
        pause_ms(150);
        if !self.ready(floating, deadline)? && !seen[1] {
            return Ok([Class::None; 2]);
        }
        if seen[1] {
            self.select(1);
            // The registers come back to life first.
            for _ in 0..2 {
                if self.io.read(reg::COUNT) == 1 && self.io.read(reg::LBA_LOW) == 1 {
                    break;
                }
                pause_ms(50);
            }
            self.ready(floating, deadline)?;
        }
        let (first, code) = self.classify(0, seen[0]);
        // Code 0x81: device 0 says device 1 failed its diagnostics.
        let second = if slave && code != 0x81 {
            self.classify(1, seen[1]).0
        } else {
            Class::None
        };
        let on = |c: Class, link: Option<bool>| {
            if link == Some(false) {
                Class::None
            } else {
                c
            }
        };
        let found = [on(first, link0), on(second, link1)];
        self.select(u8::from(found[0] == Class::None && found[1] != Class::None));
        let _ = self.io.read(reg::STATUS);
        Ok(found)
    }

    /// Class and diagnostic code of position `dev`.
    fn classify(&self, dev: u8, seen: bool) -> (Class, u8) {
        self.select(dev);
        let code = self.io.read(reg::ERROR);
        let mid = self.io.read(reg::LBA_MID);
        let high = self.io.read(reg::LBA_HIGH);
        if !(code <= 1 || (dev == 0 && code == 0x81)) {
            return (Class::None, code);
        }
        let class = match (mid, high) {
            (0x00, 0x00) if self.io.alt_status() != 0 => Class::Ata,
            // Zoned drives answer IDENTIFY DEVICE; enclosure signatures
            // are also seen on plain disks.
            (0xCD, 0xAB) | (0x3C, 0xC3) => Class::Ata,
            (0x14, 0xEB) => Class::Atapi,
            (0x00, 0x00) => Class::None,
            // Failed diagnostics leave the signature unreliable too.
            _ if seen && code == 0 => Class::Ata,
            _ => Class::None,
        };
        (class, code)
    }
}
