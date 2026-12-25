// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 1999-2008 LSI Corporation
// Linux sources for this file:
// - drivers/message/fusion/mptbase.c (mpt_findImVolumes,
//   mpt_inactive_raid_volumes, mpt_raid_phys_disk_pg0/1) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptbase.c
// - drivers/message/fusion/mptscsih.c (mptscsih_is_phys_disk,
//   mptscsih_raid_id_to_num) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptscsih.c
// Modified 2026-12-24: rewritten in Rust for NARF; members are looked up in
// one list that is read along with the volumes.
// Linux kernel credits: see LICENSES.md.

//! Integrated RAID: which targets are volumes, and which disks belong to one.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::adapter::{Adapter, MEMBER};
use crate::config::PageError;
use crate::mpi::{Fields, Page};

/// A disk that belongs to a volume.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub bus: u8,
    pub id: u8,
    /// Its number, by which the controller passes commands to it.
    pub num: u8,
    /// The volume it belongs to, if that is known.
    pub volume: Option<u32>,
}

impl Member {
    /// The target number the driver uses for it.
    pub fn target(&self) -> u32 {
        MEMBER | u32::from(self.num)
    }
    /// The target number it would have by its address.
    pub fn address(&self) -> u32 {
        u32::from_le_bytes([self.id, self.bus, 0, 0])
    }
}

/// A volume.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    pub target: u32,
    /// It takes commands.
    pub up: bool,
}

#[derive(Debug)]
pub(crate) struct State {
    volumes: IrqSafeSpinLock<Vec<Volume>>,
    members: IrqSafeSpinLock<Vec<Member>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            volumes: IrqSafeSpinLock::new(Vec::new()),
            members: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

impl State {
    pub fn volumes(&self) -> Vec<Volume> {
        self.volumes.lock().clone()
    }
    pub fn members(&self) -> Vec<Member> {
        self.members.lock().clone()
    }
    pub fn is_volume(&self, target: u32) -> bool {
        self.volumes.lock().iter().any(|v| v.target == target)
    }
    /// The volume member behind a target.
    pub fn member_at(&self, target: u32) -> Option<Member> {
        self.members
            .lock()
            .iter()
            .find(|m| m.address() == target)
            .copied()
    }
    pub fn member(&self, num: u8) -> Option<Member> {
        self.members.lock().iter().find(|m| m.num == num).copied()
    }
}

/// Status of a volume (RAID volume page 0, and the events about it).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct VolumeStatus(pub u32);

impl VolumeStatus {
    /// Whether it takes commands: enabled, and neither inactive, failed nor
    /// missing.
    pub fn is_up(self) -> bool {
        let flags = self.0 as u8;
        let state = (self.0 >> 8) as u8;
        flags & 0x09 == 0x01 && !matches!(state, 2 | 3)
    }
}

impl Adapter {
    /// Read which volumes and members there are. What cannot be read now is as
    /// it was, and read again later.
    pub(crate) fn read_raid(&self) {
        if !self.ioc.facts().is_raid() {
            return;
        }
        let page = match self.read_page(Page::IOC_2, 0) {
            Ok(page) => page,
            Err(PageError::None) => return,
            Err(PageError::Failed) => return self.units.cut_short(None),
        };
        let b = &page.data[..];
        let mut volumes: Vec<Volume> = (0..usize::from(b.byte(8)))
            .map(|i| 12 + 8 * i)
            .take_while(|at| at + 8 <= b.len())
            .map(|at| Volume {
                target: u32::from_le_bytes([b[at], b[at + 1], 0, 0]),
                up: true,
            })
            .collect();
        let (old_volumes, old_members) = (self.raid.volumes(), self.raid.members());
        let mut members: Vec<Member> = Vec::new();
        match self.read_page(Page::IOC_3, 0) {
            Ok(page) => {
                let b = &page.data[..];
                for i in 0..usize::from(b.byte(4)) {
                    let Some(d) = b.get(8 + 4 * i..12 + 4 * i) else {
                        break;
                    };
                    let m = Member {
                        id: d[0],
                        bus: d[1],
                        num: d[3],
                        volume: None,
                    };
                    let mut add = |m: Member| Self::add(&mut members, m);
                    add(m);
                    if self.ioc.model.sas && !self.other_paths(m, &mut add) {
                        self.units.cut_short(None);
                        old_members
                            .iter()
                            .filter(|o| o.num == m.num)
                            .for_each(|o| add(*o));
                    }
                }
            }
            Err(PageError::None) => {}
            // A member that is not known for one is a disk like any other.
            Err(PageError::Failed) => {
                self.units.cut_short(None);
                members.clone_from(&old_members);
            }
        }
        for v in &mut volumes {
            let page = match self.read_page(Page::RAID_VOLUME_0, v.target) {
                Ok(page) => page,
                Err(PageError::None) => continue,
                Err(PageError::Failed) => {
                    self.units.cut_short(None);
                    if let Some(old) = old_volumes.iter().find(|o| o.target == v.target) {
                        v.up = old.up;
                    }
                    for o in old_members.iter().filter(|o| o.volume == Some(v.target)) {
                        Self::add(&mut members, *o);
                        for m in members.iter_mut().filter(|m| m.num == o.num) {
                            m.volume = o.volume;
                        }
                    }
                    continue;
                }
            };
            let b = &page.data[..];
            v.up = VolumeStatus(b.word(8)).is_up();
            for i in 0..usize::from(b.byte(36)) {
                let Some(d) = b.get(40 + 4 * i..44 + 4 * i) else {
                    break;
                };
                let num = d[3];
                // The disks of a volume that is not in use are in no list.
                if !v.up && !members.iter().any(|m| m.num == num) {
                    match self.disk(num) {
                        Ok(m) => members.push(m),
                        Err(PageError::None) => {}
                        Err(PageError::Failed) => {
                            self.units.cut_short(None);
                            members.extend(old_members.iter().filter(|o| o.num == num));
                        }
                    }
                }
                for m in members.iter_mut().filter(|m| m.num == num) {
                    m.volume = Some(v.target);
                }
            }
        }
        *self.raid.volumes.lock() = volumes;
        *self.raid.members.lock() = members;
    }

    fn add(members: &mut Vec<Member>, m: Member) {
        if !members.iter().any(|o| o.address() == m.address()) {
            members.push(m);
        }
    }

    /// Where disk `num` is.
    fn disk(&self, num: u8) -> Result<Member, PageError> {
        let page = self.read_page(Page::RAID_DISK_0, num.into())?;
        let b = &page.data[..];
        Ok(Member {
            id: b.byte(4),
            bus: b.byte(5),
            num: b.byte(7),
            volume: None,
        })
    }

    /// A SAS disk with two ports answers to two addresses. False if they
    /// can't be told now.
    fn other_paths(&self, m: Member, add: &mut dyn FnMut(Member)) -> bool {
        const BROKEN_OR_INVALID: u16 = 3;
        let page = match self.read_page(Page::RAID_DISK_1, m.num.into()) {
            Ok(page) => page,
            Err(e) => return e == PageError::None,
        };
        let b = &page.data[..];
        let paths = usize::from(b.byte(4));
        if paths < 2 {
            return true;
        }
        for i in 0..paths {
            let Some(p) = b.get(12 + 24 * i..36 + 24 * i) else {
                break;
            };
            if p.half(22) & BROKEN_OR_INVALID == 0 {
                add(Member {
                    id: p[0],
                    bus: p[1],
                    ..m
                });
            }
        }
        true
    }
}
