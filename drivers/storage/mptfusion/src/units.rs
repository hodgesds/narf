// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 1999-2008 LSI Corporation
// Linux sources for this file:
// - drivers/message/fusion/mptscsih.c (mptscsih_slave_configure,
//   mptscsih_change_queue_depth) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptscsih.c
// Modified 2026-12-24: rewritten in Rust for NARF; one monitor task looks
// after all adapters.
// Linux kernel credits: see LICENSES.md.

//! The logical units found behind the adapters, and the monitor that keeps
//! them in line with what is there.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};

use narf_block::scsi as t10;
use narf_block::scsi_device::{self, ScsiDevice};
use narf_drivers_storage_core::scsi_cmd::{DataDir, HostStatus, ScsiCmd, ScsiResult, UnitChange};
use narf_drivers_storage_core::scsi_disk::{
    self, AttachError, Attachment, Inquiry, ScsiDisk, ScsiHost,
};
use narf_drivers_storage_core::{scsi_scan, scsi_unit};
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::adapter::{Adapter, Gate, Host, Pass, MEMBER};
use narf_lib::tcb_arena::TcbArc;

/// Period of the monitor, which is also Linux's for looking after the state
/// of the controller (`MPT_POLLING_INTERVAL`).
const MONITOR_PERIOD_MS: u64 = 1_000;
/// Commands per logical unit (Linux `MPT_SCSI_CMD_PER_DEV_HIGH`).
pub(crate) const DEPTH_HIGH: u16 = 64;
/// How long a unit may take to say what it is.
const INQUIRY_MS: u64 = 5_000;

static ADAPTERS: IrqSafeSpinLock<Vec<Arc<Adapter>>> = IrqSafeSpinLock::new(Vec::new());

/// Every live adapter.
pub fn adapters() -> Vec<Arc<Adapter>> {
    ADAPTERS.lock().clone()
}

/// A disk published from an adapter.
#[derive(Clone, Debug)]
struct Published {
    disk: Arc<ScsiDisk>,
    name: &'static str,
}

/// A set of targets, added to from any context.
#[derive(Debug)]
struct Targets(Vec<AtomicU64>);

impl Targets {
    fn insert(&self, target: u32) {
        if let Some(w) = self.0.get(target as usize / 64) {
            w.fetch_or(1 << (target % 64), Ordering::AcqRel);
        }
    }
    fn is_empty(&self) -> bool {
        self.0.iter().all(|w| w.load(Ordering::Acquire) == 0)
    }
    /// Empty the set.
    fn take(&self) -> Vec<u32> {
        let mut out = Vec::new();
        for (i, w) in self.0.iter().enumerate() {
            let mut bits = w.swap(0, Ordering::AcqRel);
            while bits != 0 {
                out.push(i as u32 * 64 + bits.trailing_zeros());
                bits &= bits - 1;
            }
        }
        out
    }
}

/// What the controller or a target could not be asked, for a reset, a discovery
/// or a passing fault: another try is made after a while.
#[derive(Debug)]
struct Unasked {
    targets: Targets,
    /// One of the controller's lists.
    lists: AtomicBool,
    /// When to try again, by [`narf_time::monotonic_ns`]; 0 for not at all.
    due: AtomicU64,
    /// Tries in a row that left something.
    tries: AtomicU32,
}

impl Unasked {
    /// Tries, a second to 32 seconds apart. After that something has to change
    /// first.
    const TRIES: u32 = 6;

    fn note(&self, target: Option<u32>) {
        match target {
            Some(t) => self.targets.insert(t),
            None => self.lists.store(true, Ordering::Release),
        }
        let tries = self.tries.load(Ordering::Relaxed);
        if tries < Self::TRIES {
            let due = narf_time::monotonic_ns() + (1_000_000_000 << tries);
            let _ = self
                .due
                .compare_exchange(0, due, Ordering::AcqRel, Ordering::Relaxed);
        }
    }

    /// Try again at once: what was in the way is over.
    fn hurry(&self) {
        self.tries.store(0, Ordering::Relaxed);
        self.due.store(1, Ordering::Release);
    }

    /// What to ask now, if it is time: whether for the lists, and the targets.
    fn take(&self) -> Option<(bool, Vec<u32>)> {
        let due = self.due.load(Ordering::Acquire);
        if due == 0 || due > narf_time::monotonic_ns() {
            return None;
        }
        self.due.store(0, Ordering::Release);
        self.tries.fetch_add(1, Ordering::Relaxed);
        let lists = self.lists.swap(false, Ordering::AcqRel);
        Some((lists, self.targets.take()))
    }

    /// The end of a try.
    fn tried(&self) {
        if self.targets.is_empty() && !self.lists.load(Ordering::Acquire) {
            self.tries.store(0, Ordering::Relaxed);
        }
    }
}

/// What the driver found behind an adapter.
#[derive(Debug)]
pub(crate) struct Units {
    pub attachment: Option<Attachment>,
    /// Targets whose parameters a unit attention reported changed.
    stale: Targets,
    /// Targets whose units one reported changed.
    luns: Targets,
    unasked: Unasked,
    /// Anything may have changed: scan again.
    again: AtomicBool,
    /// The first scan, which the probe does, is over.
    settled: AtomicBool,
    disks: IrqSafeSpinLock<Vec<Published>>,
    /// Units that are no disks, by target.
    others: IrqSafeSpinLock<Vec<(u32, TcbArc<ScsiDevice>)>>,
}

impl Units {
    pub fn new(attachment: Option<Attachment>, targets: usize) -> Self {
        let set = || {
            Targets(
                (0..targets.div_ceil(64))
                    .map(|_| AtomicU64::new(0))
                    .collect(),
            )
        };
        Self {
            attachment,
            stale: set(),
            luns: set(),
            unasked: Unasked {
                targets: set(),
                lists: AtomicBool::new(false),
                due: AtomicU64::new(0),
                tries: AtomicU32::new(0),
            },
            again: AtomicBool::new(false),
            settled: AtomicBool::new(false),
            disks: IrqSafeSpinLock::new(Vec::new()),
            others: IrqSafeSpinLock::new(Vec::new()),
        }
    }

    /// Have the monitor scan everything again. Any context.
    pub fn look_again(&self) {
        self.unasked.tries.store(0, Ordering::Relaxed);
        self.again.store(true, Ordering::Release);
        WORK.kick();
    }

    /// `target`, or one of the controller's own lists, could not be asked
    /// everything. Ask again later.
    pub fn cut_short(&self, target: Option<u32>) {
        self.unasked.note(target);
    }

    /// What may have cut an answer short is over.
    pub fn unhindered(&self) {
        self.unasked.hurry();
    }

    /// A unit attention came with a command. Any context.
    pub fn changed(&self, target: u32, change: UnitChange) {
        match change {
            UnitChange::Parameters => self.stale.insert(target),
            UnitChange::Luns => self.luns.insert(target),
            // The disk layer polls removable media itself.
            UnitChange::Medium => return,
        }
        WORK.kick();
    }

    pub fn disks(&self) -> Vec<Arc<ScsiDisk>> {
        self.disks
            .lock()
            .iter()
            .map(|p| Arc::clone(&p.disk))
            .collect()
    }

    /// Targets with any unit.
    pub fn targets(&self) -> Vec<u32> {
        let mut t: Vec<u32> = self.disks().iter().map(|d| d.target()).collect();
        t.extend(self.others.lock().iter().map(|(t, _)| *t));
        t.sort_unstable();
        t.dedup();
        t
    }

    /// The units known at `target`.
    fn luns_of(&self, target: u32) -> Vec<u8> {
        let mut luns: Vec<u8> = self
            .disks()
            .iter()
            .filter(|d| d.target() == target)
            .map(|d| d.lun())
            .collect();
        luns.extend(
            self.others
                .lock()
                .iter()
                .filter(|(t, _)| *t == target)
                .map(|(_, d)| d.info().lun as u8),
        );
        luns
    }

    fn disk(&self, target: u32, lun: u8) -> Option<Arc<ScsiDisk>> {
        self.disks()
            .into_iter()
            .find(|d| d.target() == target && d.lun() == lun)
    }
}

/// Standard INQUIRY data, as much as a target gives.
#[derive(Clone, Debug)]
pub(crate) struct LongInquiry(pub Vec<u8>);

impl LongInquiry {
    fn byte(&self, i: usize) -> u8 {
        self.0.get(i).copied().unwrap_or(0)
    }
    pub fn kind(&self) -> u8 {
        self.byte(0) & 0x1F
    }
    /// There is a unit at this number.
    pub fn is_there(&self) -> bool {
        self.byte(0) >> 5 == 0
    }
    /// The version of the standard it was built for.
    pub fn version(&self) -> u8 {
        self.byte(2) & 7
    }
    pub fn tagged(&self) -> bool {
        self.version() >= 2 && self.byte(7) & 0x02 != 0
    }
    pub fn wide(&self) -> bool {
        self.byte(7) & 0x60 != 0
    }
    pub fn sync(&self) -> bool {
        self.byte(7) & 0x10 != 0
    }
    /// Double transition clocking, by way of parallel protocol requests.
    pub fn dt(&self) -> bool {
        self.version() >= 3 || self.byte(56) & 0x04 != 0
    }
    /// Information units.
    pub fn ius(&self) -> bool {
        self.byte(56) & 0x01 != 0
    }
    /// Quick arbitration and selection.
    pub fn qas(&self) -> bool {
        self.byte(56) & 0x02 != 0
    }
    pub fn saf_te(&self) -> bool {
        self.0.get(44..50) == Some(b"SAF-TE")
    }
    fn standard(&self) -> Option<Inquiry> {
        self.0.first_chunk().copied()
    }
}

/// Read `buf`'s first `len` bytes.
pub(crate) fn copy_out(buf: &DmaBuffer, len: usize) -> Vec<u8> {
    let mut b = alloc::vec![0u8; len.min(buf.len())];
    // SAFETY: callers have no command under way with the buffer; the length
    // is within it.
    unsafe { core::ptr::copy_nonoverlapping(buf.cpu_ptr::<u8>(), b.as_mut_ptr(), b.len()) };
    b
}

impl Adapter {
    pub(crate) fn host(self: &Arc<Self>) -> Arc<dyn ScsiHost> {
        Arc::new(Host(Arc::clone(self)))
    }

    /// The channel and id that users know a target by. Members of a volume
    /// are on a channel of their own, as in Linux; so is, on SAS, the volume.
    pub(crate) fn address(&self, target: u32) -> (u32, u32) {
        if target & MEMBER != 0 {
            let id = self
                .raid
                .member(target as u8)
                .map_or(target & 0xFF, |m| u32::from(m.id));
            return (1, id);
        }
        let channel = if self.ioc.model.sas && self.raid.is_volume(target) {
            1
        } else {
            target >> 8
        };
        (channel, target & 0xFF)
    }

    /// Perform `cdb`, which reads into `buf`, again while it only gets unit
    /// attentions, at most three times.
    pub(crate) fn read_into(
        &self,
        target: u32,
        cdb: &[u8],
        buf: &Arc<DmaBuffer>,
        len: usize,
        ms: u64,
        pass: Pass,
    ) -> ScsiResult {
        let c = ScsiCmd::new(target, 0, cdb, ms).with_buffer(DataDir::In, buf, len);
        let mut r = self.execute_inner(&c, pass);
        for _ in 1..3 {
            if r.sense
                .is_none_or(|s| s.key != t10::SENSE_KEY_UNIT_ATTENTION)
            {
                break;
            }
            r = self.execute_inner(&c, pass);
        }
        r
    }

    /// Ask unit 0 of `target` what it is. `Err`: how that went wrong.
    pub(crate) fn inquire(&self, target: u32) -> Result<LongInquiry, HostStatus> {
        let buf = narf_io::dma_alloc_coherent(&self.dma, 256, DomainId::DRIVER_1)
            .map_err(|_| HostStatus::Error)?;
        let buf = Arc::new(buf);
        let ask = |len: u8| {
            let cdb = t10::inquiry(false, 0, len.into());
            let r = self.read_into(target, &cdb, &buf, len.into(), INQUIRY_MS, Pass::Normal);
            if r.host != HostStatus::Ok {
                return Err(r.host);
            }
            if r.status != t10::STATUS_GOOD || usize::from(len) - (r.resid as usize) < 36 {
                return Err(HostStatus::Error);
            }
            Ok(copy_out(&buf, usize::from(len) - r.resid as usize))
        };
        let short = ask(36)?;
        // There may be more. Some targets take it badly if asked for more
        // than they have.
        let all = usize::from(short[4]) + 5;
        if all <= 36 {
            return Ok(LongInquiry(short));
        }
        let all = all.min(255) as u8;
        Ok(LongInquiry(ask(all).unwrap_or(short)))
    }

    /// Attach and publish the unit at `target`:`lun`.
    fn add_unit(self: &Arc<Self>, target: u32, lun: u8) {
        let Some(at) = &self.units.attachment else {
            return;
        };
        let name = self.name();
        match ScsiDisk::attach(self.host(), target, lun) {
            Ok(disk) => {
                let dev = scsi_disk::publish(&disk, at);
                let _ = writeln!(
                    narf_console::Writer,
                    "  {name}: {dev}: {} {} at target {target:#x} lun {lun}",
                    disk.vendor(),
                    disk.model()
                );
                self.units.disks.lock().push(Published { disk, name: dev });
            }
            Err(AttachError::NoDevice) => {}
            Err(AttachError::NotADisk(inquiry)) => self.add_other(target, lun, &inquiry),
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  {name}: target {target:#x} lun {lun}: {e:?}"
                );
            }
        }
    }

    fn add_other(self: &Arc<Self>, target: u32, lun: u8, inquiry: &Inquiry) {
        let Some(at) = &self.units.attachment else {
            return;
        };
        let _ = writeln!(
            narf_console::Writer,
            "  {}: target {target:#x} lun {lun}: peripheral type {:#x}, for SG_IO only",
            self.name(),
            inquiry[0] & 0x1F
        );
        let unit = scsi_unit::publish_other(self.host(), target, lun, inquiry, at);
        self.units.others.lock().push((target, unit));
    }

    fn remove_unit(&self, target: u32, lun: u8) {
        let other = {
            let mut g = self.units.others.lock();
            g.iter()
                .position(|(t, d)| *t == target && d.info().lun == u64::from(lun))
                .map(|i| g.swap_remove(i))
        };
        if let Some((_, d)) = other {
            scsi_device::remove(&d);
        }
        let disk = {
            let mut g = self.units.disks.lock();
            g.iter()
                .position(|p| p.disk.target() == target && p.disk.lun() == lun)
                .map(|i| g.swap_remove(i))
        };
        if let Some(p) = disk {
            p.disk.mark_gone();
            scsi_disk::unpublish(p.name);
            let _ = writeln!(
                narf_console::Writer,
                "  {}: {} removed",
                self.name(),
                p.name
            );
        }
    }

    /// Take away every unit of `target`.
    pub(crate) fn remove_target(&self, target: u32) {
        for lun in self.units.luns_of(target) {
            self.remove_unit(target, lun);
        }
        if !self.ioc.model.sas {
            self.release_bus(target);
        }
    }

    /// Bring what is published of `target` in line with the units it has.
    /// False if it does not answer any more.
    pub(crate) fn scan_target(self: &Arc<Self>, target: u32) -> bool {
        let known = self.units.luns_of(target);
        let found = scsi_scan::units(&Host(Arc::clone(self)), target);
        if !matches!(
            found,
            Ok(scsi_scan::Units { complete: true, .. }) | Err(scsi_scan::ScanError::NoTarget)
        ) {
            self.units.cut_short(Some(target));
        }
        let scsi_scan::Units { luns, complete } = match found {
            Ok(units) => units,
            Err(scsi_scan::ScanError::NoTarget) => {
                self.remove_target(target);
                return false;
            }
            Err(scsi_scan::ScanError::Unknown) => return true,
        };
        for lun in &known {
            if complete && !luns.contains(lun) {
                self.remove_unit(target, *lun);
            }
        }
        for lun in luns {
            if !known.contains(&lun) {
                self.add_unit(target, lun);
            } else if let Some(d) = self.units.disk(target, lun) {
                let _ = d.revalidate();
            }
        }
        true
    }

    /// Another try with a target that could not be asked everything.
    fn ask_again(self: &Arc<Self>, target: u32) {
        if !self.ioc.model.sas {
            self.look_at(target);
        } else if let Some(t) = self.target(target).filter(|t| !t.gone) {
            if t.asked {
                self.scan_target(target);
            } else {
                self.meet_sas(target, t.volume);
            }
        }
    }

    /// Publish a disk that belongs to a volume, for tools only.
    pub(crate) fn add_member(self: &Arc<Self>, target: u32) {
        if !self.units.luns_of(target).is_empty() {
            return;
        }
        if let Some(i) = self.inquire(target).ok().and_then(|i| i.standard()) {
            self.add_other(target, 0, &i);
        }
    }

    /// Note what a target can do before anything else is sent to it.
    pub(crate) fn set_target(&self, target: u32, set: impl FnOnce(&mut crate::adapter::Target)) {
        if let Some(i) = Self::index_of(target) {
            let mut hw = self.hw.lock();
            if let Some(t) = hw.targets.get_mut(i) {
                set(t);
            }
            hw.wake_waiters();
        }
    }

    pub(crate) fn target(&self, target: u32) -> Option<crate::adapter::Target> {
        self.hw.lock().targets.get(Self::index_of(target)?).copied()
    }

    /// The probe's scan, after which the monitor follows what changes.
    pub fn first_scan(self: &Arc<Self>) {
        self.settle();
        self.scan();
        self.units.settled.store(true, Ordering::Release);
        WORK.kick();
    }

    /// Find everything there is behind the adapter.
    pub(crate) fn scan(self: &Arc<Self>) {
        self.read_raid();
        if self.ioc.model.sas {
            self.scan_sas();
        } else {
            self.scan_spi();
        }
    }

    // ── the monitor ───────────────────────────────────────────────

    /// One round: the controller's state, overdue commands, abandoned slots,
    /// events, changed units.
    pub(crate) fn service(self: &Arc<Self>) {
        if self.hw.lock().running {
            self.check_health();
        }
        if self.hw.lock().gate != Gate::Open {
            return;
        }
        self.process_replies();
        self.recover_overdue();
        self.sweep();
        self.check_discovery();
        if !self.units.settled.load(Ordering::Acquire) {
            return;
        }
        loop {
            let e = self.hw.lock().events.pop_front();
            let Some(e) = e else {
                break;
            };
            if self.ioc.model.sas {
                self.sas_event(&e);
            } else {
                self.spi_event(&e);
            }
        }
        // While commands are held back, it would be no different.
        let free = self.hw.lock().held == 0;
        let unasked = if free {
            self.units.unasked.take()
        } else {
            None
        };
        let again = self.units.again.swap(false, Ordering::AcqRel);
        if again || unasked.as_ref().is_some_and(|(lists, _)| *lists) {
            self.scan();
        }
        if let Some((_, targets)) = unasked {
            for target in targets {
                self.ask_again(target);
            }
            self.units.unasked.tried();
        }
        if !self.ioc.model.sas {
            self.renegotiate();
        }
        for target in self.units.luns.take() {
            self.scan_target(target);
        }
        for target in self.units.stale.take() {
            for lun in self.units.luns_of(target) {
                if let Some(d) = self.units.disk(target, lun) {
                    let _ = d.revalidate();
                }
            }
        }
    }
}

/// Wakes the monitor before its period is up.
pub(crate) struct Work {
    kicked: AtomicBool,
    waker: IrqSafeSpinLock<Option<Waker>>,
}

pub(crate) static WORK: Work = Work {
    kicked: AtomicBool::new(false),
    waker: IrqSafeSpinLock::new(None),
};

impl Work {
    pub fn kick(&self) {
        self.kicked.store(true, Ordering::Release);
        if let Some(w) = self.waker.lock().as_ref() {
            w.wake_by_ref();
        }
    }
}

struct WorkOrPeriod(narf_time::SleepUntil);

impl Future for WorkOrPeriod {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let old = WORK.waker.lock().replace(cx.waker().clone());
        drop(old);
        if WORK.kicked.swap(false, Ordering::AcqRel) {
            return Poll::Ready(());
        }
        Pin::new(&mut self.0).poll(cx)
    }
}

/// Start the task that looks after every adapter. Once, from a `Stage::Late`
/// initcall.
pub fn spawn_monitor_task() {
    narf_scheduler::spawn_stackful(async {
        loop {
            WorkOrPeriod(narf_time::sleep_until(narf_time::Deadline::after_ms(
                MONITOR_PERIOD_MS,
            )))
            .await;
            for a in adapters() {
                a.service();
            }
        }
    });
}

// ── power management ──────────────────────────────────────────────

fn suspend_all() -> Result<(), narf_power::device_pm::DeviceSuspendError> {
    let all = adapters();
    for (i, a) in all.iter().enumerate().rev() {
        if a.quiesce(Gate::Suspended).is_err() {
            // The fan-out does not resume a driver that failed.
            for done in &all[i + 1..] {
                done.resume();
            }
            return Err(narf_power::device_pm::DeviceSuspendError::Busy);
        }
    }
    Ok(())
}

fn resume_all() -> Result<(), narf_power::device_pm::DeviceSuspendError> {
    for a in adapters() {
        a.resume();
    }
    Ok(())
}

fn shutdown_all() {
    for a in adapters().iter().rev() {
        let _ = a.quiesce(Gate::Closed);
    }
}

/// Add a brought-up adapter and hook it into power management. Call before
/// its first scan.
pub(crate) fn install(a: &Arc<Adapter>) {
    ADAPTERS.lock().push(Arc::clone(a));
    narf_power::device_pm::register_device_pm("mptfusion", suspend_all, resume_all);
    narf_power::system::register_shutdown_hook("mptfusion", shutdown_all);
}

/// The installed adapter at `pci`.
pub(crate) fn installed(pci: narf_bus::PcieAddr) -> Option<Arc<Adapter>> {
    adapters()
        .into_iter()
        .find(|a| a.units.attachment.as_ref().is_some_and(|at| at.pci == pci))
}
