// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2003-2004 Red Hat, Inc.  All rights reserved.
// Copyright 2003-2004 Jeff Garzik
// Copyright 2006 Tejun Heo <htejun@gmail.com>
// Linux sources for this file:
// - drivers/ata/libata-core.c (ata_dev_read_id, ata_dev_configure,
//   ata_dev_xfermask, ata_set_mode, ata_build_rw_tf), drivers/ata/libata-eh.c
//   (ata_eh_autopsy, ata_eh_recover), drivers/ata/libata-scsi.c
//   (ata_scsi_flush_xlat, atapi_xlat) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/tree/v6.8/drivers/ata
// Modified 2026-12-22: rewritten in Rust for NARF. Recovery runs in the
// caller that met the error; there is no error-handler thread.
// Linux kernel credits: see LICENSES.md.

//! One IDE channel and the devices on it: identification, transfer modes,
//! commands with retry, and recovery.
//!
//! The channel carries one command at a time. Whoever issues one holds
//! [`Channel::state`] for as long as the command and its recovery take, so
//! a reset never meets another command.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_block::scsi_device::ScsiData;
use narf_drivers_storage_core::ata_id::{self, AtaFeatures};
use narf_drivers_storage_core::req_gate::{give_way, KeepCpu};
use narf_drivers_storage_core::satl::{self, AtaEnd, AtaFailure};
use narf_drivers_storage_core::scsi_cmd::{RawSense, SENSE_BYTES};
use narf_io::{DmaBuffer, DmaDevice, IoError};
use narf_lib::id::DomainId;
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::Deadline;

use crate::chip::{self, Cable, ChannelInfo, Config, DriveTiming, Mode};
use crate::id::{self, Id, Modes, Quirks, SpeedDown, Trouble};
use crate::sff::{st, Cause, Class, Data, Engine, Fault, Io, PacketData, Registers, Taskfile};

/// One command's worth of disk data; a power of two above every sector
/// size, and what a single 28-bit command can address.
pub const XFER_BYTES: usize = 64 * 1024;
/// Issues of an I/O command before it fails (Linux: five retries).
const IO_TRIES: usize = 6;
const IO_TIMEOUT_MS: u64 = 30_000;
/// Linux `ata_eh_reset_timeouts`.
const RESET_TIMEOUTS_MS: [u64; 4] = [10_000, 10_000, 35_000, 5_000];
const IDENTIFY_TIMEOUTS_MS: [u64; 3] = [5_000, 10_000, 30_000];
const FLUSH_TIMEOUTS_MS: [u64; 3] = [15_000, 15_000, 30_000];
const OTHER_TIMEOUT_MS: u64 = 5_000;
/// Some disks spin up for this one.
const XFER_MODE_TIMEOUT_MS: u64 = 15_000;
const STANDBY_TIMEOUT_MS: u64 = 15_000;
/// How long a user's command may hold up a suspend or shutdown.
const QUIESCE_PATIENCE_MS: u64 = 10_000;
/// How long the channel may take to get rid of one at shutdown: a reset, and
/// a disk that spins up.
const HURRY_MS: u64 = 15_000;
/// How long a holder that lets other tasks run may go without a sign of life
/// before a wait that has its CPU gives up.
const LOST_HOLDER_MS: u64 = 2_000;

mod cmd {
    pub const DATA_SET_MANAGEMENT: u8 = 0x06;
    pub const READ_SECTORS: u8 = 0x20;
    pub const READ_SECTORS_EXT: u8 = 0x24;
    pub const READ_DMA_EXT: u8 = 0x25;
    pub const WRITE_SECTORS: u8 = 0x30;
    pub const WRITE_SECTORS_EXT: u8 = 0x34;
    pub const WRITE_DMA_EXT: u8 = 0x35;
    pub const INIT_PARAMS: u8 = 0x91;
    pub const IDENTIFY_PACKET: u8 = 0xA1;
    pub const READ_DMA: u8 = 0xC8;
    pub const WRITE_DMA: u8 = 0xCA;
    pub const STANDBY_IMMEDIATE: u8 = 0xE0;
    pub const FLUSH: u8 = 0xE7;
    pub const FLUSH_EXT: u8 = 0xEA;
    pub const IDENTIFY: u8 = 0xEC;
    pub const SET_FEATURES: u8 = 0xEF;
}

const FEATURE_XFER_MODE: u16 = 0x03;
const FEATURE_SPIN_UP: u16 = 0x07;
const LBA: u8 = 0x40;

/// What the two channels of a function share.
pub struct Host {
    pub cfg: Box<dyn Config>,
    /// Both channels keep fields in the same timing registers.
    timing: IrqSafeSpinLock<()>,
    /// I/O configuration as the firmware left it: cable detection.
    pub iocfg: u32,
    pub dma: DmaDevice,
}

impl core::fmt::Debug for Host {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Host").finish_non_exhaustive()
    }
}

impl Host {
    pub fn new(cfg: Box<dyn Config>, iocfg: u32, dma: DmaDevice) -> Self {
        Self {
            cfg,
            timing: IrqSafeSpinLock::new(()),
            iocfg,
            dma,
        }
    }
}

/// Whether the channel accepts commands.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Gate {
    Open,
    Suspended,
    Closed,
}

/// One device on the channel.
#[derive(Clone, Debug)]
struct Unit {
    class: Class,
    id: Box<Id>,
    quirks: Quirks,
    /// Modes errors have left it.
    allowed: Modes,
    pio: u8,
    dma: Option<Mode>,
    speed: SpeedDown,
    /// It stopped answering, or another device took its place.
    gone: bool,
    /// SLEEP was sent to it: only a reset gets it back.
    asleep: bool,
}

impl Unit {
    fn new(class: Class, id: Box<Id>) -> Self {
        Self {
            class,
            quirks: id::quirks(&id),
            id,
            allowed: Modes::ALL,
            pio: 0,
            dma: None,
            speed: SpeedDown::default(),
            gone: false,
            asleep: false,
        }
    }

    /// `ata_dev_same_device`, with the sizes that the disk was published
    /// with: transfers are counted in them.
    fn same_device(&self, class: Class, new: &Id) -> bool {
        self.class == class
            && ata_id::identify_model_string(&self.id) == ata_id::identify_model_string(new)
            && ata_id::identify_serial(&self.id) == ata_id::identify_serial(new)
            && (class != Class::Ata
                || id::sectors(&self.id) == id::sectors(new)
                    && sector_bytes(&self.id) == sector_bytes(new))
    }
}

struct State {
    gate: Gate,
    units: [Option<Unit>; 2],
}

/// Exclusive use of the channel.
struct Held<'a> {
    st: MutexGuard<'a, State>,
    /// Always there but during [`Channel::patiently`].
    cpu: Option<KeepCpu>,
}

/// One of [`Channel::waiting`].
struct Waiting<'a>(&'a AtomicU32);

impl<'a> Waiting<'a> {
    fn new(n: &'a AtomicU32) -> Self {
        n.fetch_add(1, Ordering::AcqRel);
        Self(n)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Why a disk or packet command failed for good.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Failed {
    /// The device is gone.
    Gone,
    /// The channel is suspended or shut down.
    Offline,
    Error(Fault),
}

/// What the block layer needs to know of a disk.
#[derive(Clone, Debug)]
pub struct DiskFacts {
    pub sectors: u64,
    pub sector_bytes: u32,
    pub features: AtaFeatures,
    pub model: String,
    pub serial: String,
    pub firmware: String,
    pub trim: bool,
}

/// Outcome of a packet command.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    /// Bytes moved.
    Good(usize),
    Check {
        sense: RawSense,
        /// Bytes moved nevertheless.
        moved: usize,
    },
    /// The device takes no commands of that length.
    TooLong,
    /// The channel had to be reset.
    Reset {
        timed_out: bool,
    },
    Gone,
    /// The channel is suspended or shut down.
    Offline,
}

#[derive(Debug)]
pub enum Buf<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

pub struct Channel {
    host: Arc<Host>,
    /// 0 primary, 1 secondary.
    pub no: u8,
    info: ChannelInfo,
    cable: Cable,
    /// The bus master may be used at all.
    dma_ok: bool,
    pub engine: Engine,
    prd: DmaBuffer,
    bounce: DmaBuffer,
    state: Mutex<State>,
    /// How many wait for the channel, not counting the senders of users'
    /// commands.
    waiting: AtomicU32,
    /// Which disks have their write cache on, for those who must not wait.
    write_cache: [AtomicBool; 2],
    /// The machine goes down.
    closing: AtomicBool,
    quiesce_patience_ms: AtomicU64,
}

impl core::fmt::Debug for Channel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Channel")
            .field("no", &self.no)
            .field("info", &self.info)
            .field("cable", &self.cable)
            .field("dma_ok", &self.dma_ok)
            .finish_non_exhaustive()
    }
}

/// The descriptor table for `len` bytes at `addr`: no entry crosses 64 KiB
/// (`ata_bmdma_fill_sg`). Count 0 means 64 KiB; the last entry is marked.
pub fn prd_entries(addr: u32, len: u32) -> alloc::vec::Vec<(u32, u32)> {
    let mut v = alloc::vec::Vec::new();
    let (mut at, mut left) = (addr, len);
    while left > 0 {
        let n = left.min(0x1_0000 - (at & 0xFFFF));
        v.push((at, n & 0xFFFF));
        at = at.wrapping_add(n);
        left -= n;
    }
    if let Some(last) = v.last_mut() {
        last.1 |= 1 << 31;
    }
    v
}

/// The read or write command for `count` sectors at `lba`
/// (`ata_build_rw_tf`, without queueing). `None`: out of its reach.
pub fn rw_taskfile(id: &Id, write: bool, dma: bool, lba: u64, count: u32) -> Option<Taskfile> {
    let f = ata_id::identify_ata_features(id);
    let end = lba.checked_add(u64::from(count))?;
    if count == 0 || count > 65536 {
        return None;
    }
    if !id::has_lba(id) {
        let (heads, spt, cyls) = id::chs(id);
        if heads == 0 || spt == 0 || count > 256 {
            return None;
        }
        let track = lba / u64::from(spt);
        let cyl = track / u64::from(heads);
        if cyl >= u64::from(cyls) {
            return None;
        }
        let sector = lba % u64::from(spt) + 1;
        return Some(Taskfile {
            command: match (write, dma) {
                (false, true) => cmd::READ_DMA,
                (true, true) => cmd::WRITE_DMA,
                (false, false) => cmd::READ_SECTORS,
                (true, false) => cmd::WRITE_SECTORS,
            },
            count: count as u16,
            lba: sector | cyl << 8,
            device: (track % u64::from(heads)) as u8,
            ..Default::default()
        });
    }
    if end <= 1 << 28 && count <= 256 {
        return Some(Taskfile {
            command: match (write, dma) {
                (false, true) => cmd::READ_DMA,
                (true, true) => cmd::WRITE_DMA,
                (false, false) => cmd::READ_SECTORS,
                (true, false) => cmd::WRITE_SECTORS,
            },
            count: count as u16 & 0xFF,
            lba: lba & 0xFF_FFFF,
            device: LBA | (lba >> 24) as u8,
            ..Default::default()
        });
    }
    if !f.lba48 || end > 1 << 48 {
        return None;
    }
    Some(Taskfile {
        command: match (write, dma) {
            (false, true) => cmd::READ_DMA_EXT,
            (true, true) => cmd::WRITE_DMA_EXT,
            (false, false) => cmd::READ_SECTORS_EXT,
            (true, false) => cmd::WRITE_SECTORS_EXT,
        },
        count: count as u16,
        lba,
        device: LBA,
        lba48: true,
        ..Default::default()
    })
}

/// Sector size in bytes (`ata_id_logical_sector_size`).
fn sector_bytes(id: &Id) -> u32 {
    if id::word(id, 106) & 0xD000 == 0x5000 {
        (u32::from(id::word(id, 118)) << 16 | u32::from(id::word(id, 117))).saturating_mul(2)
    } else {
        512
    }
}

/// Whether a packet command moves data the bus master may carry: whole
/// medium blocks, as many as there is room for. Everything else goes by
/// programmed I/O, which copes with any length.
fn dma_packet(cdb: &[u8; 16], len: usize) -> bool {
    let blocks = match cdb[0] {
        // READ and WRITE (10) and (12).
        0x28 | 0x2A => usize::from(u16::from_be_bytes([cdb[7], cdb[8]])),
        0xA8 | 0xAA => u32::from_be_bytes([cdb[6], cdb[7], cdb[8], cdb[9]]) as usize,
        // READ CD: blocks of several sizes, with a length that drives cope
        // with (`ata_check_atapi_dma`).
        0xBE => {
            let blocks = u32::from_be_bytes([0, cdb[6], cdb[7], cdb[8]]) as usize;
            return len % 16 == 0
                && blocks != 0
                && len % blocks == 0
                && matches!(len / blocks, 2048..=2744);
        }
        _ => return false,
    };
    [512, 2048]
        .iter()
        .any(|bs| blocks.checked_mul(*bs) == Some(len))
}

/// Bytes for each DRQ of the PIO command `op` that is not the driver's own,
/// with sectors of `sector` bytes, `multi` of them for READ and WRITE
/// MULTIPLE; and what the length of its data is rounded up to.
fn pio_block(op: u8, sector: usize, multi: usize, len: usize) -> (usize, usize) {
    match op {
        0x20 | 0x21 | 0x24 | 0x30 | 0x31 | 0x34 => (sector, sector),
        // READ and WRITE MULTIPLE, with EXT and FUA.
        0xC4 | 0xC5 | 0x29 | 0x39 | 0xCE => (sector * multi.max(1), sector),
        // READ and WRITE LONG: a sector and what the drive keeps with it.
        0x22 | 0x23 | 0x32 | 0x33 => (len.next_multiple_of(2), 2),
        _ => (512, 512),
    }
}

/// The PIO command that does what the DMA command `op` does.
fn pio_twin(op: u8) -> Option<u8> {
    Some(match op {
        cmd::READ_DMA => cmd::READ_SECTORS,
        cmd::READ_DMA_EXT => cmd::READ_SECTORS_EXT,
        cmd::WRITE_DMA => cmd::WRITE_SECTORS,
        cmd::WRITE_DMA_EXT => cmd::WRITE_SECTORS_EXT,
        // READ and WRITE LOG.
        0x47 => 0x2F,
        0x57 => 0x3F,
        _ => return None,
    })
}

fn taskfile_of(tf: &satl::Taskfile) -> Taskfile {
    let le = |low, high| u16::from_le_bytes([low, high]);
    let lba = [
        tf.lbal,
        tf.lbam,
        tf.lbah,
        tf.hob_lbal,
        tf.hob_lbam,
        tf.hob_lbah,
        0,
        0,
    ];
    Taskfile {
        command: tf.command,
        feature: le(tf.feature, tf.hob_feature),
        count: le(tf.nsect, tf.hob_nsect),
        lba: u64::from_le_bytes(lba),
        device: tf.device & !0x10,
        lba48: tf.lba48,
    }
}

fn registers_of(r: &Registers, lba48: bool) -> satl::Taskfile {
    let lba = r.lba.to_le_bytes();
    let [nsect, hob_nsect] = r.count.to_le_bytes();
    satl::Taskfile {
        command: r.status,
        feature: r.error,
        nsect,
        lbal: lba[0],
        lbam: lba[1],
        lbah: lba[2],
        device: r.device,
        hob_nsect,
        hob_lbal: lba[3],
        hob_lbam: lba[4],
        hob_lbah: lba[5],
        lba48,
        ..Default::default()
    }
}

impl Channel {
    pub fn new(
        host: Arc<Host>,
        no: u8,
        info: ChannelInfo,
        cable: Cable,
        dma_ok: bool,
        io: Box<dyn Io>,
    ) -> Result<Self, IoError> {
        let alloc = |n| narf_io::dma_alloc_coherent(&host.dma, n, DomainId::DRIVER_0);
        // The allocator aligns to the size: the table stays within 64 KiB.
        let prd = alloc(4096)?;
        let bounce = alloc(XFER_BYTES)?;
        let dma_ok = dma_ok && io.has_dma();
        Ok(Self {
            engine: Engine::new(io, info.model == chip::Model::PiixVmw),
            host,
            no,
            info,
            cable,
            dma_ok,
            prd,
            bounce,
            state: Mutex::new(State {
                gate: Gate::Open,
                units: [None, None],
            }),
            waiting: AtomicU32::new(0),
            write_cache: [const { AtomicBool::new(false) }; 2],
            closing: AtomicBool::new(false),
            quiesce_patience_ms: AtomicU64::new(QUIESCE_PATIENCE_MS),
        })
    }

    /// Wait for the channel. `None`: its holder lets other tasks run while a
    /// user's command does, and cannot go on as this wait has its CPU.
    fn hold(&self) -> Option<Held<'_>> {
        self.hold_until(None, false)
    }

    /// [`Self::hold`] until `limit`. The senders of users' commands (`long`)
    /// leave the channel to others for a moment each time it is free.
    fn hold_until(&self, limit: Option<Deadline>, long: bool) -> Option<Held<'_>> {
        let moment = || Deadline::after_ms(5);
        let mut theirs = moment();
        let mut waiting = None;
        let mut looks = self.engine.looks();
        let mut lost = Deadline::after_ms(LOST_HOLDER_MS);
        loop {
            let mut held = None;
            let mut attempt = || {
                if long && self.waiting.load(Ordering::Acquire) != 0 && !theirs.expired() {
                    return false;
                }
                let cpu = KeepCpu::new();
                match self.state.try_lock() {
                    Some(st) => {
                        held = Some(Held { st, cpu: Some(cpu) });
                        true
                    }
                    None => {
                        theirs = moment();
                        false
                    }
                }
            };
            if attempt() {
                return held;
            }
            if !long && waiting.is_none() {
                waiting = Some(Waiting::new(&self.waiting));
            }
            // The holder may be a task that is to run on this CPU.
            let yielded = give_way();
            if !yielded && narf_scheduler::responsive_spin_until(attempt, Deadline::after_ms(10)) {
                return held;
            }
            if yielded || !self.engine.is_patient() || self.engine.looks() != looks {
                looks = self.engine.looks();
                lost = Deadline::after_ms(LOST_HOLDER_MS);
            }
            if lost.expired() || limit.as_ref().is_some_and(|l| l.expired()) {
                return None;
            }
        }
    }

    /// The channel if it accepts commands. Suspended, it refuses rather
    /// than waits: the caller may run on top of the thread that resumes it.
    fn hold_open(&self, long: bool) -> Option<Held<'_>> {
        self.hold_until(None, long)
            .filter(|h| h.st.gate == Gate::Open && !self.closing.load(Ordering::Acquire))
    }

    /// Wait while a user's command is under way, so that [`Self::hold`] need
    /// not where it cannot let other tasks run.
    pub fn make_way(&self) {
        while self.engine.is_patient() && give_way() {}
    }

    /// Run `f`, which sends one command that may take as long as a user says:
    /// other tasks run while it is waited for.
    fn patiently<R>(&self, h: &mut Held<'_>, f: impl FnOnce(&State) -> R) -> R {
        h.cpu = None;
        self.engine.set_patient(true);
        let r = f(&h.st);
        h.cpu = Some(KeepCpu::new());
        self.engine.set_patient(false);
        r
    }

    /// Point the bus master at `len` bytes at `addr`; the table's address.
    fn map(&self, addr: u32, len: usize) -> u32 {
        for (i, (a, n)) in prd_entries(addr, len as u32).into_iter().enumerate() {
            // SAFETY: at most `len / 64 KiB + 1` entries of 8 bytes in a
            // 4 KiB buffer; the engine is stopped and the state is held.
            unsafe {
                let p = self.prd.cpu_mut_ptr::<u32>().add(2 * i);
                p.write_volatile(a.to_le());
                p.add(1).write_volatile(n.to_le());
            }
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        // The device's mask is 32 bits.
        self.prd.dma_addr().raw() as u32
    }

    // ── identification ────────────────────────────────────────────

    /// Reset the channel and identify what is on it. Call once.
    pub fn scan(&self) {
        // Nobody else knows the channel yet.
        let Some(mut h) = self.hold() else { return };
        self.restart(&mut h.st, true);
        for (dev, u) in h.st.units.iter().enumerate() {
            if let Some(u) = u {
                let _ = writeln!(
                    narf_console::Writer,
                    "  ata_piix: channel {} device {dev}: {:?} {} {}, PIO{}, {:?}",
                    self.no,
                    u.class,
                    ata_id::identify_model_string(&u.id),
                    ata_id::identify_firmware(&u.id),
                    u.pio,
                    u.dma
                );
            }
        }
    }

    /// Reset until every known device answers again, giving up on those that
    /// do not. With `scan`, new ones are taken in.
    fn restart(&self, st: &mut State, mut scan: bool) {
        while let Err(culprit) = self.reset_rounds(st, scan) {
            let Some(dev) = culprit else {
                // The channel cannot be reset.
                self.give_up(st, 0);
                self.give_up(st, 1);
                return;
            };
            // Its neighbour may do better without it.
            self.give_up(st, dev);
            if st.units.iter().flatten().all(|u| u.gone) {
                return;
            }
            scan = false;
        }
    }

    /// One reset after another, each with more patience, until one leaves
    /// every device ready. `Err`: none did, for want of the named device if
    /// it was the only trouble at the end.
    fn reset_rounds(&self, st: &mut State, scan: bool) -> Result<(), Option<u8>> {
        for u in st.units.iter_mut().flatten() {
            u.asleep = false;
        }
        let sata = self.info.model.is_sata();
        let mut culprit = None;
        for (i, timeout) in RESET_TIMEOUTS_MS.iter().enumerate() {
            let last = i + 1 == RESET_TIMEOUTS_MS.len();
            culprit = None;
            if let Ok(classes) = self.engine.reset(self.info.slave, sata, *timeout) {
                if self.identify_all(st, classes, scan, last) {
                    match self.set_modes(st) {
                        Ok(()) => return Ok(()),
                        Err(dev) => culprit = Some(dev),
                    }
                }
            }
        }
        Err(culprit)
    }

    fn give_up(&self, st: &mut State, dev: u8) {
        if let Some(u) = st.units[usize::from(dev)].as_mut().filter(|u| !u.gone) {
            u.gone = true;
            self.report_gone(dev);
        }
    }

    fn report_gone(&self, dev: u8) {
        let _ = writeln!(
            narf_console::Writer,
            "ata_piix: channel {} device {dev} does not answer, disabled",
            self.no
        );
    }

    /// Identify after a reset. Device 1 first: it holds PDIAG- until it has
    /// seen a command. Whether everything is as it should be.
    fn identify_all(&self, st: &mut State, classes: [Class; 2], scan: bool, last: bool) -> bool {
        let mut ok = true;
        for dev in [1u8, 0] {
            let slot = usize::from(dev);
            if st.units[slot].as_ref().is_some_and(|u| u.gone) {
                continue;
            }
            let known = st.units[slot].is_some();
            if classes[slot] == Class::None && !known {
                continue;
            }
            let found = match classes[slot] {
                Class::None => Err(true),
                class => self.read_id(dev, class),
            };
            match (found, &mut st.units[slot]) {
                (Ok((class, id)), Some(u)) => {
                    if u.same_device(class, &id) {
                        self.note_id(dev, &id);
                        u.id = id;
                    } else {
                        u.gone = true;
                        self.report_gone(dev);
                    }
                }
                (Ok((class, id)), empty) if scan => {
                    let u = Unit::new(class, id);
                    if !u.quirks.disable {
                        self.note_id(dev, &u.id);
                        *empty = Some(u);
                    }
                }
                (Ok(_), _) => {}
                // An empty position after all.
                (Err(true), None) => {}
                (Err(_), None) => ok &= last || !scan,
                (Err(_), Some(u)) => {
                    if last {
                        u.gone = true;
                        self.report_gone(dev);
                    } else {
                        ok = false;
                    }
                }
            }
        }
        ok
    }

    fn note_id(&self, dev: u8, id: &Id) {
        let on = ata_id::identify_ata_features(id).write_cache_enabled;
        self.write_cache[usize::from(dev)].store(on, Ordering::Release);
    }

    /// Get `dev` back if it was sent to sleep.
    fn wake(&self, st: &mut State, dev: u8) {
        if st.units[usize::from(dev)]
            .as_ref()
            .is_some_and(|u| u.asleep && !u.gone)
        {
            self.restart(st, false);
        }
    }

    /// IDENTIFY `dev` (`ata_dev_read_id`). `Err(true)`: nothing there.
    fn read_id(&self, dev: u8, mut class: Class) -> Result<(Class, Box<Id>), bool> {
        let mut may_switch = true;
        let mut spun_up = false;
        let mut set_geometry = false;
        let mut tries = IDENTIFY_TIMEOUTS_MS.iter();
        loop {
            let timeout = *tries.next().ok_or(false)?;
            let mut id: Box<Id> = Box::new([0; 512]);
            let tf = Taskfile {
                command: if class == Class::Atapi {
                    cmd::IDENTIFY_PACKET
                } else {
                    cmd::IDENTIFY
                },
                ..Default::default()
            };
            match self
                .engine
                .command(dev, &tf, Data::In(&mut id[..], 512), timeout)
            {
                Ok(()) => {}
                Err(f) if f.no_device => return Err(true),
                Err(f) if f.aborted() => {
                    // The signature may have named the wrong class.
                    if !core::mem::take(&mut may_switch) {
                        return Err(true);
                    }
                    class = if class == Class::Ata {
                        Class::Atapi
                    } else {
                        Class::Ata
                    };
                    continue;
                }
                Err(_) => return Err(false),
            }
            may_switch = false;
            let is_disk = id::is_ata(&id) || id::is_cfa(&id);
            if is_disk != (class == Class::Ata) {
                return Err(false);
            }
            let w2 = id::word(&id, 2);
            if !spun_up && matches!(w2, 0x37C8 | 0x738C) {
                // Powered up in standby: it wants to be told to spin up.
                spun_up = true;
                let r = self.features(dev, FEATURE_SPIN_UP, 0, IO_TIMEOUT_MS);
                if r.is_err() && w2 != 0x738C {
                    return Err(false);
                }
                if w2 == 0x37C8 {
                    // The data was incomplete.
                    continue;
                }
            }
            if class == Class::Ata
                && !set_geometry
                && (id::major_version(&id) < 4 || !id::has_lba(&id))
            {
                set_geometry = true;
                if self.init_params(dev, &id).is_err() {
                    return Err(false);
                }
                // The current translation may have changed.
                continue;
            }
            return Ok((class, id));
        }
    }

    /// INITIALIZE DEVICE PARAMETERS, for drives older than LBA.
    fn init_params(&self, dev: u8, id: &Id) -> Result<(), Fault> {
        let (heads, sectors) = (id::word(id, 3), id::word(id, 6));
        if !(1..=16).contains(&heads) || !(1..=255).contains(&sectors) {
            return Err(Fault::new(Cause::Protocol, 0));
        }
        let tf = Taskfile {
            command: cmd::INIT_PARAMS,
            count: sectors,
            device: (heads - 1) as u8 & 0x0F,
            ..Default::default()
        };
        match self.engine.command(dev, &tf, Data::None, OTHER_TIMEOUT_MS) {
            // A clean abort: the drive has only its default translation.
            Err(f) if f.aborted() => Ok(()),
            r => r,
        }
    }

    fn features(&self, dev: u8, feature: u16, count: u16, timeout: u64) -> Result<(), Fault> {
        let tf = Taskfile {
            command: cmd::SET_FEATURES,
            feature,
            count,
            ..Default::default()
        };
        self.engine.command(dev, &tf, Data::None, timeout)
    }

    // ── transfer modes ────────────────────────────────────────────

    /// The modes `u` may use here.
    fn modes(&self, u: &Unit) -> Modes {
        let host = Modes {
            pio: chip::PIO4,
            mwdma: self.info.model.mwdma_mask(),
            udma: self.info.model.udma_mask(),
        };
        let mut m = Modes::of_device(&u.id).and(host).and(u.allowed);
        // A drive that interrupts for its packet would confuse the engine.
        let cdb_irq = u.class == Class::Atapi && id::word(&u.id, 0) & 0x60 == 0x20;
        if !self.dma_ok || u.quirks.no_dma || cdb_irq {
            m.mwdma = 0;
            m.udma = 0;
        }
        if self.cable == Cable::Pata40 {
            m.udma &= 0x07;
        }
        m
    }

    /// Choose and program every device's modes (`ata_do_set_mode`). `Err`:
    /// the device that left the channel in need of another reset.
    fn set_modes(&self, st: &mut State) -> Result<(), u8> {
        // The host first, for both devices: a timing must be right before
        // the drive changes.
        for (dev, u) in st.units.iter_mut().enumerate() {
            let Some(u) = u.as_mut().filter(|u| !u.gone) else {
                continue;
            };
            let m = self.modes(u);
            u.pio = m.best_pio();
            u.dma = m.best_dma();
            self.program_host(dev as u8, u);
        }
        for (dev, u) in st.units.iter_mut().enumerate() {
            let Some(u) = u.as_mut().filter(|u| !u.gone) else {
                continue;
            };
            if !self.set_drive_mode(dev as u8, u) {
                return Err(dev as u8);
            }
        }
        Ok(())
    }

    fn program_host(&self, dev: u8, u: &Unit) {
        if self.info.model.is_sata() {
            return;
        }
        let d = DriveTiming {
            channel: self.no,
            slave: dev == 1,
            pio: u.pio,
            iordy: id::need_iordy(&u.id, u.pio),
            disk: u.class == Class::Ata,
        };
        let _g = self.host.timing.lock();
        chip::set_pio(&*self.host.cfg, self.info.model, d, u.pio);
        if let Some(mode) = u.dma {
            chip::set_dma(&*self.host.cfg, self.info.model, d, mode);
        }
    }

    /// Tell the drive its mode; steps down while it refuses. False when it
    /// did not survive that.
    fn set_drive_mode(&self, dev: u8, u: &mut Unit) -> bool {
        // Drives from before IORDY do not know the command.
        if !id::need_iordy(&u.id, u.pio) {
            return true;
        }
        loop {
            let mode = u.dma.unwrap_or(Mode::Pio(u.pio));
            let r = self.features(
                dev,
                FEATURE_XFER_MODE,
                u16::from(mode.xfer()),
                XFER_MODE_TIMEOUT_MS,
            );
            let f = match r {
                Ok(()) => return true,
                Err(f) => f,
            };
            // A refusal is harmless from a CompactFlash card in PIO, from a
            // drive too old to report its version, and when the mode is
            // already the active one.
            let harmless = match mode {
                Mode::Pio(n) => id::is_cfa(&u.id) || (id::major_version(&u.id) == 0 && n <= 2),
                Mode::Mwdma(n) => id::word(&u.id, 63) >> (8 + n) & 1 != 0,
                Mode::Udma(n) => id::word(&u.id, 88) >> (8 + n) & 1 != 0,
            };
            if f.cause == Cause::Device && harmless {
                return true;
            }
            match mode {
                Mode::Udma(n) => u.allowed.udma &= !(1 << n),
                Mode::Mwdma(n) => u.allowed.mwdma &= !(1 << n),
                Mode::Pio(n) if n > 0 => u.allowed.pio &= !(1 << n),
                Mode::Pio(_) => {
                    // Even the slowest refused: run it at that.
                    return !f.needs_reset();
                }
            }
            if f.needs_reset() {
                return false;
            }
            let m = self.modes(u);
            u.pio = m.best_pio();
            u.dma = m.best_dma();
            self.program_host(dev, u);
        }
    }

    // ── recovery ──────────────────────────────────────────────────

    /// After `f` from `dev`: slow it down if it keeps failing, reset the
    /// channel if that is needed. Whether the channel was reset.
    fn recover(&self, st: &mut State, dev: u8, f: &Fault, io: bool) -> bool {
        let trouble = match f.cause {
            Cause::Bus => Some(Trouble::Bus),
            Cause::Timeout => Some(Trouble::Timeout),
            Cause::Protocol if io => Some(Trouble::Timeout),
            Cause::Device if io => Some(Trouble::Device),
            _ => None,
        };
        let _ = writeln!(
            narf_console::Writer,
            "ata_piix: channel {} device {dev}: {:?} error, status {:#04x} error {:#04x}",
            self.no,
            f.cause,
            f.status,
            f.error
        );
        let pata = self.cable != Cable::Sata;
        let mut slower = false;
        if let (Some(t), Some(u)) = (trouble, st.units[usize::from(dev)].as_mut()) {
            // What was tried counts, not what the drive can do.
            let mut m = self.modes(u);
            let pata = pata || u.class == Class::Atapi;
            slower = u.speed.record(narf_time::monotonic_ns(), t, &mut m, pata);
            if slower {
                u.allowed = m;
                let _ = writeln!(
                    narf_console::Writer,
                    "ata_piix: channel {} device {dev}: limiting to {:?}",
                    self.no,
                    m.best_dma().unwrap_or(Mode::Pio(m.best_pio()))
                );
            }
        }
        if f.needs_reset() || (slower && self.set_modes(st).is_err()) {
            self.restart(st, false);
            return true;
        }
        false
    }

    /// Issue a command until it succeeds or is not worth another try. The
    /// closure gets the device and the time it may take.
    fn transact(
        &self,
        dev: u8,
        timeouts: &[u64],
        io: bool,
        mut issue: impl FnMut(&Self, &Unit, u64) -> Result<(), Fault>,
    ) -> Result<(), Failed> {
        let mut h = self.hold_open(false).ok_or(Failed::Offline)?;
        self.wake(&mut h.st, dev);
        let mut last = Failed::Gone;
        for timeout in timeouts {
            let u = match &h.st.units[usize::from(dev)] {
                Some(u) if !u.gone => u,
                _ => return Err(Failed::Gone),
            };
            let f = match issue(self, u, *timeout) {
                Ok(()) => return Ok(()),
                Err(f) => f,
            };
            last = Failed::Error(f);
            self.recover(&mut h.st, dev, &f, io);
            // Media errors are final; so is a refusal of anything but I/O.
            let again = match f.cause {
                Cause::Media => false,
                Cause::Device | Cause::BadAddress => io,
                _ => true,
            };
            if !again {
                break;
            }
        }
        Err(last)
    }

    // ── disk commands ─────────────────────────────────────────────

    /// Whether the disk at `dev` has its write cache on now.
    pub fn write_cache(&self, dev: u8) -> bool {
        self.write_cache[usize::from(dev)].load(Ordering::Acquire)
    }

    /// The disk at `dev`.
    pub fn disk(&self, dev: u8) -> Option<DiskFacts> {
        let h = self.hold()?;
        let u = h.st.units[usize::from(dev)]
            .as_ref()
            .filter(|u| u.class == Class::Ata && !u.gone)?;
        let features = ata_id::identify_ata_features(&u.id);
        Some(DiskFacts {
            sectors: id::sectors(&u.id),
            sector_bytes: sector_bytes(&u.id),
            features,
            model: ata_id::identify_model_string(&u.id),
            serial: ata_id::identify_serial(&u.id),
            firmware: ata_id::identify_firmware(&u.id),
            trim: features.trim && features.lba48 && u.dma.is_some() && !u.quirks.no_trim,
        })
    }

    /// The packet device at `dev`: model and firmware.
    pub fn packet_device(&self, dev: u8) -> Option<(String, String)> {
        let h = self.hold()?;
        let u = h.st.units[usize::from(dev)]
            .as_ref()
            .filter(|u| u.class == Class::Atapi && !u.gone)?;
        Some((
            ata_id::identify_model_string(&u.id),
            ata_id::identify_firmware(&u.id),
        ))
    }

    /// Whether `dev` was given up on.
    pub fn is_gone(&self, dev: u8) -> bool {
        self.hold()
            .is_some_and(|h| h.st.units[usize::from(dev)].as_ref().is_none_or(|u| u.gone))
    }

    /// Transfer whole sectors at `lba`, at most [`XFER_BYTES`].
    pub fn read_write(&self, dev: u8, lba: u64, mut buf: Buf<'_>) -> Result<(), Failed> {
        let len = match &buf {
            Buf::Read(b) => b.len(),
            Buf::Write(b) => b.len(),
        };
        debug_assert!(len <= XFER_BYTES);
        self.transact(dev, &[IO_TIMEOUT_MS; IO_TRIES], true, |ch, u, timeout| {
            let bs = sector_bytes(&u.id) as usize;
            let write = matches!(buf, Buf::Write(_));
            let tf = rw_taskfile(&u.id, write, u.dma.is_some(), lba, (len / bs) as u32)
                .ok_or(Fault::new(Cause::BadAddress, 0))?;
            if u.dma.is_none() {
                let data = match &mut buf {
                    Buf::Read(b) => Data::In(b, bs),
                    Buf::Write(b) => Data::Out(b, bs),
                };
                return ch.engine.command(dev, &tf, data, timeout);
            }
            if let Buf::Write(b) = &buf {
                ch.fill_bounce(b);
            }
            let prd = ch.map(ch.bounce.dma_addr().raw() as u32, len);
            ch.engine
                .command(dev, &tf, Data::Dma { write, prd }, timeout)?;
            if let Buf::Read(b) = &mut buf {
                // SAFETY: the engine is stopped and the state is held, so
                // nothing else touches the buffer; `len` fits it.
                unsafe {
                    core::ptr::copy_nonoverlapping(ch.bounce.cpu_ptr::<u8>(), b.as_mut_ptr(), len);
                }
            }
            Ok(())
        })
    }

    fn fill_bounce(&self, data: &[u8]) {
        assert!(data.len() <= XFER_BYTES);
        // SAFETY: the engine is stopped and the state is held, so nothing
        // else touches the buffer; the length was checked.
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                self.bounce.cpu_mut_ptr::<u8>(),
                data.len(),
            );
        }
    }

    /// Drain the write cache.
    pub fn flush(&self, dev: u8, ext: bool) -> Result<(), Failed> {
        self.transact(dev, &FLUSH_TIMEOUTS_MS, true, |ch, _, timeout| {
            ch.flush_once(dev, ext, timeout)
        })
    }

    fn flush_once(&self, dev: u8, ext: bool, timeout: u64) -> Result<(), Fault> {
        let tf = Taskfile {
            command: if ext { cmd::FLUSH_EXT } else { cmd::FLUSH },
            lba48: ext,
            ..Default::default()
        };
        self.engine.command(dev, &tf, Data::None, timeout)
    }

    /// Deallocate the ranges of one DATA SET MANAGEMENT block.
    pub fn trim(&self, dev: u8, ranges: &[u8; 512]) -> Result<(), Failed> {
        self.transact(dev, &[IO_TIMEOUT_MS; IO_TRIES], false, |ch, u, timeout| {
            if u.dma.is_none() {
                return Err(Fault::new(Cause::Device, 0));
            }
            ch.fill_bounce(ranges);
            let tf = Taskfile {
                command: cmd::DATA_SET_MANAGEMENT,
                feature: 1,
                count: 1,
                device: LBA,
                lba48: true,
                ..Default::default()
            };
            let prd = ch.map(ch.bounce.dma_addr().raw() as u32, 512);
            ch.engine
                .command(dev, &tf, Data::Dma { write: true, prd }, timeout)
        })
    }

    // ── commands of others ────────────────────────────────────────

    /// The disk's answer to IDENTIFY DEVICE.
    pub fn identity(&self, dev: u8) -> Option<Id> {
        let h = self.hold()?;
        h.st.units[usize::from(dev)]
            .as_ref()
            .filter(|u| u.class == Class::Ata && !u.gone)
            .map(|u| *u.id)
    }

    /// Ask the disk at `dev` again what it is: a setting has changed. Two may
    /// change one at the same time, so an answer counts only as long as the
    /// channel is held.
    pub fn renew_identity(&self, dev: u8) {
        let Some(mut h) = self.hold_open(false) else {
            return;
        };
        let Some(u) = h.st.units[usize::from(dev)]
            .as_mut()
            .filter(|u| u.class == Class::Ata && !u.gone && !u.asleep)
        else {
            return;
        };
        if let Ok((class, id)) = self.read_id(dev, Class::Ata) {
            if u.same_device(class, &id) {
                self.note_id(dev, &id);
                u.id = id;
            }
        }
    }

    /// Send the disk at `dev` a command of someone else's, once. How it ended
    /// is for its sender to judge, unless the device did not end it.
    pub fn taskfile(
        &self,
        dev: u8,
        tf: &satl::Taskfile,
        data: ScsiData<'_>,
        timeout_ms: u32,
    ) -> Result<AtaEnd, AtaFailure> {
        let len = data.len();
        if len > XFER_BYTES || tf.packet.is_some() {
            return Err(AtaFailure::NotSent);
        }
        let timeout = match timeout_ms {
            0 => IO_TIMEOUT_MS,
            ms => u64::from(ms),
        };
        let mut h = self.hold_open(true).ok_or(AtaFailure::Gone)?;
        self.wake(&mut h.st, dev);
        let u = h.st.units[usize::from(dev)]
            .as_ref()
            .filter(|u| u.class == Class::Ata && !u.gone)
            .ok_or(AtaFailure::Gone)?;
        let mut t = taskfile_of(tf);
        let dma = len != 0 && !tf.pio && u.dma.is_some();
        if len != 0 && !tf.pio && !dma {
            t.command = pio_twin(t.command).ok_or(AtaFailure::NotSent)?;
        }
        let sector = sector_bytes(&u.id) as usize;
        let multi = match id::word(&u.id, 59) {
            w if w & 0x100 != 0 => usize::from(w & 0xFF),
            _ => 1,
        };
        let write = matches!(data, ScsiData::Out(_));
        let (block, unit) = if dma {
            (0, 2)
        } else {
            pio_block(t.command, sector, multi, len)
        };
        // Whole sectors, whatever room there is for them.
        let padded = len.next_multiple_of(unit);
        if padded > XFER_BYTES {
            return Err(AtaFailure::NotSent);
        }
        let mut buf = Vec::new();
        if len != 0 {
            buf.resize(padded, 0);
            if let ScsiData::Out(from) = &data {
                buf[..len].copy_from_slice(from);
            }
        }
        if dma {
            // For a read too: what the device does not send must not be
            // what somebody else read before.
            self.fill_bounce(&buf);
        }
        let ended = self.patiently(&mut h, |_| {
            let data = if len == 0 {
                Data::None
            } else if dma {
                let prd = self.map(self.bounce.dma_addr().raw() as u32, padded);
                Data::Dma { write, prd }
            } else if write {
                Data::Out(&buf, block)
            } else {
                Data::In(&mut buf, block)
            };
            self.engine.command_any(dev, &t, data, timeout)
        });
        let mut after = self.engine.registers(tf.lba48);
        let failed = match ended {
            Ok(_) => false,
            // The device refused it, which is no trouble of the channel's.
            Err(f) if !f.needs_reset() => true,
            Err(f) => {
                self.recover(&mut h.st, dev, &f, false);
                if f.cause == Cause::Timeout {
                    return Err(AtaFailure::TimedOut);
                }
                (after.status, after.error) = (f.status | st::ERR, f.error);
                true
            }
        };
        if !failed {
            match (tf.command, tf.feature) {
                // SLEEP.
                (0xE6 | 0x99, _) => {
                    if let Some(u) = &mut h.st.units[usize::from(dev)] {
                        u.asleep = true;
                    }
                }
                // The write cache is on from here, whether or not IDENTIFY
                // DEVICE can be asked about it.
                (cmd::SET_FEATURES, 0x02) => {
                    self.write_cache[usize::from(dev)].store(true, Ordering::Release);
                }
                _ => {}
            }
            if let ScsiData::In(to) = data {
                if dma {
                    // SAFETY: the engine is stopped and the state is held, so
                    // nothing else touches the buffer; `len` fits it.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            self.bounce.cpu_ptr::<u8>(),
                            to.as_mut_ptr(),
                            len,
                        );
                    }
                } else {
                    to.copy_from_slice(&buf[..len]);
                }
            }
        }
        Ok(AtaEnd {
            after: registers_of(&after, tf.lba48),
            moved: if failed { 0 } else { len },
            failed,
        })
    }

    // ── packet commands ───────────────────────────────────────────

    /// Issue `cdb` once. `buf`: the data phase and its bus address.
    pub fn packet(
        &self,
        dev: u8,
        cdb: &[u8; 16],
        buf: Option<(Buf<'_>, u64)>,
        timeout_ms: u64,
        long: bool,
    ) -> Packet {
        let Some(mut h) = self.hold_open(long) else {
            return Packet::Offline;
        };
        let u = match &h.st.units[usize::from(dev)] {
            Some(u) if !u.gone => u,
            _ => return Packet::Gone,
        };
        let cdb_len = if id::word(&u.id, 0) & 3 == 1 { 16 } else { 12 };
        if narf_block::scsi_device::command_size(cdb[0]) > cdb_len {
            return Packet::TooLong;
        }
        let bus = |a: u64| u32::try_from(a).ok();
        let len = match &buf {
            Some((Buf::Read(b), _)) => b.len(),
            Some((Buf::Write(b), _)) => b.len(),
            None => 0,
        };
        let data = match buf {
            None => PacketData::None,
            Some((b, at)) => {
                let write = matches!(b, Buf::Write(_));
                match bus(at) {
                    Some(at) if u.dma.is_some() && dma_packet(cdb, len) => {
                        PacketData::Dma {
                            write,
                            prd: self.map(at, len),
                            len,
                            // `atapi_id_dmadir`
                            hint: id::major_version(&u.id) >= 7
                                && id::word(&u.id, 62) & 0x8000 != 0,
                        }
                    }
                    _ => match b {
                        Buf::Read(b) => PacketData::In(b),
                        Buf::Write(b) => PacketData::Out(b),
                    },
                }
            }
        };
        let send = || self.engine.packet(dev, &cdb[..cdb_len], data, timeout_ms);
        let ended = if long {
            self.patiently(&mut h, |_| send())
        } else {
            send()
        };
        let f = match ended {
            // READ CD: blocks smaller than there is room for. How much of
            // them came the engine does not tell; Linux says all.
            Ok(0) if cdb[0] == 0xBE => return Packet::Good(len),
            Ok(n) => return Packet::Good(n),
            Err(f) => f,
        };
        if !f.needs_reset() {
            // CHECK CONDITION; the device keeps the reason until asked.
            match self.request_sense(dev, cdb_len) {
                Ok(sense) => {
                    return Packet::Check {
                        sense,
                        moved: f.moved,
                    }
                }
                Err(f) => {
                    self.recover(&mut h.st, dev, &f, false);
                    return Packet::Reset {
                        timed_out: f.cause == Cause::Timeout,
                    };
                }
            }
        }
        self.recover(&mut h.st, dev, &f, true);
        Packet::Reset {
            timed_out: f.cause == Cause::Timeout,
        }
    }

    fn request_sense(&self, dev: u8, cdb_len: usize) -> Result<RawSense, Fault> {
        let mut sense = [0u8; SENSE_BYTES];
        let mut cdb = [0u8; 16];
        cdb[0] = 0x03;
        cdb[4] = sense.len() as u8;
        let n = self.engine.packet(
            dev,
            &cdb[..cdb_len],
            PacketData::In(&mut sense),
            OTHER_TIMEOUT_MS,
        )?;
        Ok(RawSense::new(&sense[..n]))
    }

    // ── power management ──────────────────────────────────────────

    /// Stop taking commands, with every disk's cache drained and, for a
    /// suspend, its heads parked. `Err`: a cache could not be drained; the
    /// channel runs on unless it is `closing`.
    pub fn quiesce(&self, closing: bool) -> Result<(), ()> {
        if closing {
            self.closing.store(true, Ordering::Release);
        }
        let hold = |ms| self.hold_until(Some(Deadline::after_ms(ms)), false);
        let mut held = hold(self.quiesce_patience_ms.load(Ordering::Relaxed));
        if held.is_none() && closing {
            // There is no later, and a user's command matters less than the
            // caches.
            self.engine.hurry();
            held = hold(HURRY_MS);
        }
        let mut h = held.ok_or(())?;
        if h.st.gate != Gate::Open {
            return Ok(());
        }
        let mut ok = true;
        for dev in 0..2u8 {
            let Some(u) = h.st.units[usize::from(dev)]
                .as_ref()
                // One that sleeps has written its cache.
                .filter(|u| u.class == Class::Ata && !u.gone && !u.asleep)
            else {
                continue;
            };
            let f = ata_id::identify_ata_features(&u.id);
            if let (true, Some(ext)) = (self.write_cache(dev), ata_id::flush_ext_choice(&f)) {
                ok &= FLUSH_TIMEOUTS_MS
                    .iter()
                    .any(|t| match self.flush_once(dev, ext, *t) {
                        Ok(()) => true,
                        Err(f) => {
                            self.recover(&mut h.st, dev, &f, true);
                            false
                        }
                    });
            }
            if !closing && ok {
                let tf = Taskfile {
                    command: cmd::STANDBY_IMMEDIATE,
                    ..Default::default()
                };
                // Best effort: parking spares the heads, nothing more.
                if let Err(f) = self
                    .engine
                    .command(dev, &tf, Data::None, STANDBY_TIMEOUT_MS)
                {
                    self.recover(&mut h.st, dev, &f, false);
                }
            }
        }
        if !ok && !closing {
            return Err(());
        }
        h.st.gate = if closing {
            Gate::Closed
        } else {
            Gate::Suspended
        };
        if ok {
            Ok(())
        } else {
            Err(())
        }
    }

    /// Bring the devices back after a suspend.
    pub fn resume(&self) {
        let Some(mut h) = self.hold() else { return };
        if h.st.gate != Gate::Suspended {
            return;
        }
        self.restart(&mut h.st, false);
        h.st.gate = Gate::Open;
    }

    #[cfg(feature = "kernel-test")]
    #[doc(hidden)]
    pub fn __set_quiesce_patience_for_test(&self, ms: u64) {
        self.quiesce_patience_ms.store(ms, Ordering::Relaxed);
    }

    #[cfg(feature = "kernel-test")]
    #[doc(hidden)]
    pub fn __mode_for_test(&self, dev: u8) -> Option<(u8, Option<Mode>)> {
        let h = self.hold()?;
        h.st.units[usize::from(dev)]
            .as_ref()
            .map(|u| (u.pio, u.dma))
    }
}
