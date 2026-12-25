// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 1999-2008 LSI Corporation
// Linux sources for this file:
// - drivers/message/fusion/mptsas.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptsas.c
// - drivers/scsi/scsi.c (scsi_track_queue_full) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/scsi.c
// Modified 2026-12-24: rewritten in Rust for NARF; what is published follows
// the controller's list of devices, and phys and expanders are not kept.
// Linux kernel credits: see LICENSES.md.

//! Serial attached SCSI: which devices there are, and what the controller
//! reports about them coming, going, and being busy.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

use crate::adapter::{held, Adapter, Gate, Hw, Lost, QueueFull, MEMBER};
use crate::config::PageError;
use crate::mpi::{self, event, Context, Event, Fields, Kind, Page, SasAddr, Task};
use crate::raid::VolumeStatus;
use crate::units::{DEPTH_HIGH, WORK};

/// `ReasonCode` of a device status event.
mod device_event {
    pub const ADDED: u8 = 0x03;
    pub const NOT_RESPONDING: u8 = 0x04;
    pub const NO_PERSIST_ADDED: u8 = 0x06;
    pub const INTERNAL_RESET: u8 = 0x08;
    pub const INTERNAL_RESET_DONE: u8 = 0x0E;
}

/// `ReasonCode` of an integrated RAID event.
mod raid_event {
    pub const VOLUME_CREATED: u8 = 0x00;
    pub const VOLUME_DELETED: u8 = 0x01;
    pub const VOLUME_STATUS: u8 = 0x03;
    pub const DISK_CREATED: u8 = 0x05;
    pub const DISK_DELETED: u8 = 0x06;
    pub const DISK_STATUS: u8 = 0x08;
}

/// `ReasonCode` of the second kind.
mod ir2_event {
    pub const FOREIGN_CONFIG: u8 = 0x06;
    pub const DUAL_PORT_ADDED: u8 = 0x08;
    pub const DUAL_PORT_REMOVED: u8 = 0x09;
}

/// `DeviceInfo`: SSP, STP or SATA target.
const IS_TARGET: u32 = 0x400 | 0x200 | 0x80;
/// Device page flags: present, and mapped to a bus and id.
const USABLE: u16 = 3;
/// More devices than any of these controllers has.
const MAX_DEVICES: usize = 1024;
/// Reports of a full queue at the same depth before that depth is taken for
/// the limit.
const FULL_REPORTS: u8 = 10;

#[derive(Debug, Default)]
pub(crate) struct State {
    /// How long the controller waits for a lost device, in seconds.
    missing_delay: AtomicU16,
    /// Its firmware does not report devices that come and go.
    old_discovery: AtomicBool,
    /// Devices behind a lost expander are given up at this time.
    expander_due: AtomicU64,
}

/// SAS device page 0, as far as it matters.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Device {
    handle: u16,
    target: u32,
    /// A target that can be addressed.
    usable: bool,
}

impl Device {
    fn parse(b: &[u8]) -> Self {
        Self {
            handle: b.half(24),
            target: b.half(26).into(),
            usable: b.word(28) & IS_TARGET != 0 && b.half(32) & USABLE == USABLE,
        }
    }
}

/// The target that an event is about: its first two bytes.
fn target_of(e: &Event) -> u32 {
    e.data.half(0).into()
}

impl Adapter {
    /// Read how the controller deals with devices.
    pub(crate) fn settle_sas(&self) {
        let facts = self.ioc.facts();
        self.sas
            .old_discovery
            .store(facts.header_version >> 8 < 0x0E, Ordering::Relaxed);
        if facts.persistent_table_full {
            self.clear_not_present();
        }
        self.limit_coalescing();
        if let Ok(f) = self.read_page(Page::SAS_IO_UNIT_1, 0) {
            let v = f.data.byte(18);
            let units = u16::from(v & 0x7F);
            let secs = if v & 0x80 != 0 { units * 16 } else { units };
            self.sas.missing_delay.store(secs, Ordering::Relaxed);
        }
    }

    // ── events ────────────────────────────────────────────────────

    /// What cannot wait for the monitor. Interrupt context.
    pub(crate) fn sas_event_now(&self, hw: &mut Hw, e: &Event) {
        let index = Self::index_of(target_of(e)).unwrap_or(usize::MAX);
        let target = hw.targets.get_mut(index);
        match e.code {
            event::SAS_DISCOVERY => {
                if e.data.word(0) != 0 {
                    hw.held |= held::DISCOVERY;
                } else {
                    hw.held &= !held::DISCOVERY;
                    hw.wake_waiters();
                    self.discovered();
                }
            }
            event::SAS_DEVICE_STATUS => {
                // A volume may have the number of a disk.
                let Some(t) = target.filter(|t| !t.volume) else {
                    return;
                };
                match e.data[2] {
                    device_event::NOT_RESPONDING => t.gone = true,
                    device_event::INTERNAL_RESET => {
                        if e.logged && self.sas.missing_delay.load(Ordering::Relaxed) != 0 {
                            t.delayed = true;
                        }
                    }
                    device_event::INTERNAL_RESET_DONE => t.delayed = false,
                    _ => {}
                }
            }
            event::INTEGRATED_RAID => {
                let lost = match e.data[2] {
                    raid_event::VOLUME_DELETED => true,
                    raid_event::VOLUME_STATUS => !VolumeStatus(e.data.word(8)).is_up(),
                    _ => false,
                };
                if let Some(t) = target.filter(|t| lost && t.volume) {
                    t.gone = true;
                }
            }
            _ => {}
        }
    }

    /// The monitor's part.
    pub(crate) fn sas_event(self: &Arc<Self>, e: &Event) {
        let target = target_of(e);
        match e.code {
            event::SAS_DEVICE_STATUS => {
                let is_target = e.data.word(8) & IS_TARGET != 0;
                match e.data[2] {
                    device_event::NOT_RESPONDING => self.lose_device(target),
                    device_event::ADDED if is_target => self.add_device(target),
                    device_event::NO_PERSIST_ADDED if is_target => self.clear_not_present(),
                    _ => {}
                }
            }
            event::PERSISTENT_TABLE_FULL => self.clear_not_present(),
            event::SAS_PHY_LINK_STATUS => {
                // 1.5, 3 or 6 Gb/s: a device may be back.
                if matches!(e.data[1] >> 4, 8..=10) {
                    self.look_after_delayed();
                }
            }
            event::SAS_EXPANDER_STATUS => {
                let delay = u64::from(self.sas.missing_delay.load(Ordering::Relaxed));
                if e.data[0] == 0 || delay == 0 {
                    self.units.look_again();
                } else {
                    self.sas
                        .expander_due
                        .store(Self::deadline(delay * 1000), Ordering::Release);
                }
            }
            event::QUEUE_FULL => self.queue_full(target, e.data.half(2)),
            event::SAS_BROADCAST => {
                const ASYNCHRONOUS_EVENT: u8 = 4;
                if e.data[3] == ASYNCHRONOUS_EVENT {
                    self.broadcast();
                }
            }
            event::INTEGRATED_RAID => {
                if matches!(
                    e.data[2],
                    raid_event::VOLUME_CREATED
                        | raid_event::VOLUME_DELETED
                        | raid_event::VOLUME_STATUS
                        | raid_event::DISK_CREATED
                        | raid_event::DISK_DELETED
                        | raid_event::DISK_STATUS
                ) {
                    self.units.look_again();
                }
            }
            event::IR2 => {
                if matches!(
                    e.data[2],
                    ir2_event::FOREIGN_CONFIG
                        | ir2_event::DUAL_PORT_ADDED
                        | ir2_event::DUAL_PORT_REMOVED
                ) {
                    self.units.look_again();
                }
            }
            _ => {}
        }
    }

    /// The end of a discovery may not be reported, and lost expanders are due
    /// some time. Process context.
    pub(crate) fn check_discovery(&self) {
        let due = self.sas.expander_due.load(Ordering::Acquire);
        if due != 0
            && due <= narf_time::monotonic_ns()
            && self
                .sas
                .expander_due
                .compare_exchange(due, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            self.units.look_again();
        }
        let hw_held = self.hw.lock().held;
        if hw_held & held::DISCOVERY == 0 || hw_held & held::RESET != 0 {
            return;
        }
        const IN_PROGRESS: u8 = 8;
        if self
            .read_page(Page::SAS_IO_UNIT_0, 0)
            .is_ok_and(|f| f.data.byte(17) & IN_PROGRESS == 0)
        {
            self.release(held::DISCOVERY);
            self.discovered();
        }
    }

    /// Discovery is over: see to what it did not tell or was in the way of.
    fn discovered(&self) {
        self.units.unhindered();
        if self.sas.old_discovery.load(Ordering::Relaxed) {
            self.units.look_again();
        }
    }

    /// A device takes no more commands (`mptsas_handle_queue_full_event`).
    fn queue_full(&self, target: u32, at: u16) {
        // The limit of a member is that of its volume.
        let target = match self.raid.member_at(target) {
            Some(m) => m.volume.unwrap_or(m.target()),
            None => target,
        };
        let now = narf_time::monotonic_ns();
        let mut reduced = None;
        self.set_target(target, |t| {
            // Several reports at once are of the same event.
            if at > t.depth || t.depth <= 1 || now.wrapping_sub(t.full.seen_ns) < 16_000_000 {
                return;
            }
            let depth = t.depth - 1;
            let count = if t.full.depth == depth {
                t.full.count.saturating_add(1)
            } else {
                1
            };
            t.full = QueueFull {
                depth,
                count,
                seen_ns: now,
            };
            if count > FULL_REPORTS {
                t.depth = depth;
                reduced = Some(depth);
            }
        });
        if let Some(depth) = reduced {
            let _ = writeln!(
                narf_console::Writer,
                "  mptsas: target {target:#x}: queue depth reduced to {depth}"
            );
        }
    }

    /// Some target has something to say to all initiators, most likely that it
    /// dropped commands. Find out which, so that they need not time out
    /// (`mptsas_broadcast_primitive_work`).
    fn broadcast(&self) {
        let _g = self.recovery();
        for target in self.units.targets() {
            if target & MEMBER != 0 || self.target(target).is_none_or(|t| t.volume) {
                continue;
            }
            for (slot, lun) in self.outstanding(target) {
                let context = Context {
                    kind: Kind::Scsi,
                    index: slot,
                };
                let asked = self
                    .task(Task::Query, (target, lun), false, context.encode())
                    .and_then(|r| {
                        if mpi::task_known(&r) || !self.is_outstanding(slot, target) {
                            return Ok(());
                        }
                        self.task(Task::AbortSet, (target, lun), false, 0).map(drop)
                    });
                match asked {
                    Ok(()) => {}
                    Err(Lost::TimedOut) => {
                        self.host_reset(true);
                        return;
                    }
                    Err(Lost::Busy | Lost::Reset) => return,
                }
            }
        }
    }

    // ── devices ───────────────────────────────────────────────────

    /// The device at a bus and id, if it is a target to work with.
    fn device_at(&self, target: u32) -> Option<Device> {
        let [id, bus, ..] = target.to_le_bytes();
        let f = self
            .read_page(Page::SAS_DEVICE_0, SasAddr::Target(bus, id).encode())
            .ok()?;
        Some(Device::parse(&f.data)).filter(|d| d.usable)
    }

    /// Every target the controller knows.
    fn devices(&self) -> Result<Vec<u32>, PageError> {
        let mut found = Vec::new();
        let mut handle = 0xFFFF;
        for _ in 0..MAX_DEVICES {
            let d = match self.read_page(Page::SAS_DEVICE_0, SasAddr::After(handle).encode()) {
                Ok(f) => Device::parse(&f.data),
                Err(PageError::None) => break,
                Err(e) => return Err(e),
            };
            if d.handle == handle {
                break;
            }
            handle = d.handle;
            if d.usable {
                found.push(d.target);
            }
        }
        Ok(found)
    }

    /// The controller saw the devices that it was waiting for come back?
    fn look_after_delayed(&self) {
        for target in self.units.targets() {
            if self.target(target).is_some_and(|t| t.delayed) && self.device_at(target).is_some() {
                self.set_target(target, |t| t.delayed = false);
            }
        }
    }

    /// Publish what is at `target`, unless it is.
    fn add_device(self: &Arc<Self>, target: u32) {
        if self.device_at(target).is_none() {
            return;
        }
        if let Some(m) = self.raid.member_at(target) {
            self.add_member(m.target());
        } else if !self.raid.is_volume(target) {
            self.meet_sas(target, false);
        }
    }

    /// Publish what is at `target`, or what is missing of it.
    pub(crate) fn meet_sas(self: &Arc<Self>, target: u32, volume: bool) {
        let known = self.target(target).filter(|t| !t.gone);
        let mut new = true;
        if self.units.targets().contains(&target) {
            match known {
                Some(t) if t.asked => return,
                // It could not be asked what it can do when it came.
                Some(_) => new = false,
                None => self.drop_device(target),
            }
        }
        if new {
            self.set_target(target, |t| {
                t.renew();
                t.volume = volume;
            });
        }
        match self.inquire(target) {
            Ok(i) => self.set_target(target, |t| {
                t.tagged = i.tagged();
                t.depth = if t.tagged { DEPTH_HIGH } else { 1 };
                t.asked = true;
            }),
            Err(_) => self.units.cut_short(Some(target)),
        }
        self.scan_target(target);
    }

    /// The controller lost the disk at `target`, and waits for a reset of it
    /// before it uses the number again (`mptsas_target_reset_queue`).
    fn lose_device(self: &Arc<Self>, target: u32) {
        // What is published under that number may be a volume, which lives on,
        // and a member is published under another.
        let volume = self.target(target).is_some_and(|t| t.volume);
        if !volume {
            self.set_target(target, |t| t.gone = true);
        }
        self.reset_lost(target);
        if volume || self.raid.member_at(target).is_some() {
            self.units.look_again();
        } else {
            self.remove_target(target);
        }
    }

    fn reset_lost(&self, target: u32) {
        let _g = self.recovery();
        let r = self.task(Task::TargetReset, (target, 0), true, 0);
        if matches!(r, Err(Lost::TimedOut)) {
            self.host_reset(false);
        }
    }

    /// Give up what is published at `target`: end its commands, then take its
    /// units away.
    fn drop_device(&self, target: u32) {
        self.set_target(target, |t| t.gone = true);
        let volume = self.target(target).is_none_or(|t| t.volume);
        if !volume && !self.outstanding(target).is_empty() {
            self.reset_lost(target);
        }
        self.remove_target(target);
    }

    /// Bring what is published in line with the controller's lists.
    pub(crate) fn scan_sas(self: &Arc<Self>) {
        let Ok(devices) = self.devices() else {
            self.units.cut_short(None);
            return;
        };
        if self.hw.lock().gate != Gate::Open {
            return;
        }
        let volumes = self.raid.volumes();
        let members = self.raid.members();
        let is_there = |target: u32| {
            if target & MEMBER != 0 {
                return members
                    .iter()
                    .any(|m| m.target() == target && devices.contains(&m.address()));
            }
            let Some(t) = self.target(target).filter(|t| !t.gone) else {
                return false;
            };
            if t.volume {
                volumes.iter().any(|v| v.target == target && v.up)
            } else {
                devices.contains(&target) && !members.iter().any(|m| m.address() == target)
            }
        };
        for target in self.units.targets() {
            if !is_there(target) {
                self.drop_device(target);
            }
        }
        for target in &devices {
            if let Some(m) = members.iter().find(|m| m.address() == *target) {
                self.add_member(m.target());
            } else if !volumes.iter().any(|v| v.target == *target) {
                self.meet_sas(*target, false);
            }
        }
        for v in volumes.iter().filter(|v| v.up) {
            self.meet_sas(v.target, true);
        }
        WORK.kick();
    }
}
