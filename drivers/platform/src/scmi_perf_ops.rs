// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2018-2023 ARM Ltd.
// Linux sources for portions of this file:
// - drivers/firmware/arm_scmi/perf.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/firmware/arm_scmi/perf.c
// - drivers/firmware/arm_scmi/driver.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/firmware/arm_scmi/driver.c
//   Original authors: Sudeep Holla, Cristian Marussi
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. scmi_common_fastchannel_init and _db_ring,
// scmi_perf_domain_init_fc, and the level, limits and notify calls of
// perf_proto_ops are adapted from those files.

//! The level and the limits of a performance domain (`scmi_perf_proto_ops`).
//!
//! Each is a message, which takes a while and may not be sent by the scheduler.
//! Firmware can offer a fast channel for one instead: memory that it looks at by
//! itself or when a register is written. That works in any context, and is what
//! lets schedutil change the frequency at once.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_firmware::scmi::{ScmiError, Status};
use narf_firmware::scmi_perf::{perf_msg, ScmiPerfLevel};

use super::perf::{PerfDomain, Performance};
use super::ScmiHandle;

/// Registers or memory that the kernel shares with the firmware.
pub trait FastWindow: Send + Sync + core::fmt::Debug {
    /// `ioread8` to `ioread64`. `width` is 1, 2, 4 or 8, and `offset` a multiple of
    /// it.
    fn read(&self, offset: usize, width: usize) -> u64;

    /// `iowrite8` to `iowrite64`.
    fn write(&self, offset: usize, width: usize, value: u64);
}

/// Gives the window at a physical address, of so many bytes.
pub type MapWindow<'a> = dyn Fn(u64, usize) -> Option<Arc<dyn FastWindow>> + 'a;

/// `struct scmi_fc_db_info`.
#[derive(Clone, Debug)]
struct Doorbell {
    window: Arc<dyn FastWindow>,
    width: usize,
    set: u64,
    keep: u64,
}

impl Doorbell {
    /// `scmi_common_fastchannel_db_ring`.
    fn ring(&self) {
        let kept = match self.keep {
            0 => 0,
            keep => self.window.read(0, self.width) & keep,
        };
        self.window.write(0, self.width, self.set | kept);
    }
}

/// What stands for a message (`struct scmi_fc_info`).
#[derive(Clone, Debug)]
struct FastChannel {
    window: Arc<dyn FastWindow>,
    doorbell: Option<Doorbell>,
    rate_limit_us: u32,
}

impl FastChannel {
    fn get<const N: usize>(&self) -> [u32; N] {
        core::array::from_fn(|at| self.window.read(at * 4, 4) as u32)
    }

    fn set<const N: usize>(&self, values: [u32; N]) {
        for (at, value) in values.into_iter().enumerate() {
            self.window.write(at * 4, 4, u64::from(value));
        }
        if let Some(doorbell) = &self.doorbell {
            doorbell.ring();
        }
    }
}

/// The fast channels of a domain. Those that it does not have are messages.
#[derive(Clone, Debug, Default)]
pub struct FastChannels {
    level_get: Option<FastChannel>,
    level_set: Option<FastChannel>,
    limits_get: Option<FastChannel>,
    limits_set: Option<FastChannel>,
}

impl FastChannels {
    /// `scmi_fast_switch_possible`.
    pub(super) fn sets_level(&self) -> bool {
        self.level_set.is_some()
    }

    /// `scmi_fast_switch_rate_limit`: the least time between two levels, in
    /// microseconds. 0 if the firmware does not say.
    pub(super) fn rate_limit_us(&self) -> u32 {
        let last = self.level_set.as_ref().or(self.level_get.as_ref());
        last.map_or(0, |channel| channel.rate_limit_us)
    }
}

/// `scmi_common_fastchannel_init`: the channel of `size` bytes that stands for
/// `message` of the domain `id`. `known` is true if there is one though the firmware
/// does not say so.
fn open(
    handle: &ScmiHandle,
    map: &MapWindow<'_>,
    id: u32,
    (message, size, known): (u8, u32, bool),
) -> Option<FastChannel> {
    // `scmi_protocol_msg_check` and `MSG_SUPPORTS_FASTCHANNEL`.
    let attributes = handle.with_client(|c| c.perf_message_attributes(message));
    if attributes.ok()? & 1 == 0 && !known {
        return None;
    }
    let opened = describe(handle, map, id, (message, size));
    if opened.is_none() {
        let _ = writeln!(
            narf_console::Writer,
            "  arm-scmi: Failed to get FC for protocol 13 [MSG_ID:{message} / RES_ID:{id}]. \
             Using regular messaging."
        );
    }
    opened
}

fn describe(
    handle: &ScmiHandle,
    map: &MapWindow<'_>,
    id: u32,
    (message, size): (u8, u32),
) -> Option<FastChannel> {
    let described = handle.with_client(|c| c.perf_fast_channel(id, message));
    let described = described.ok()?;
    if described.size != size || described.address % 4 != 0 {
        return None;
    }
    let doorbell = match described.doorbell {
        None => None,
        Some(bell) if bell.address % bell.width as u64 != 0 => return None,
        Some(bell) => Some(Doorbell {
            window: map(bell.address, bell.width)?,
            width: bell.width,
            set: bell.set,
            keep: bell.keep,
        }),
    };
    Some(FastChannel {
        window: map(described.address, size as usize)?,
        doorbell,
        rate_limit_us: described.rate_limit_us,
    })
}

impl PerfDomain {
    /// The level of the value `value`.
    fn level_of(&self, value: u32) -> Result<&ScmiPerfLevel, ScmiError> {
        let mut levels = self.levels.iter();
        levels
            .find(|level| level.level == value)
            .ok_or(ScmiError::Status(Status::OutOfRange))
    }

    /// The value of the level that a message calls `wire`.
    fn value_of(&self, wire: u32) -> Result<u32, ScmiError> {
        if !self.level_indexing {
            return Ok(wire);
        }
        let mut levels = self.levels.iter();
        levels
            .find(|level| level.level_index == wire)
            .map(|level| level.level)
            .ok_or(ScmiError::MalformedReply)
    }
}

impl Performance {
    /// `scmi_perf_domain_init_fc` for every domain that has fast channels.
    pub fn open_fast_channels(&mut self, map: &MapWindow<'_>) {
        let (handle, quirk) = (&*self.handle, self.level_get_quirk);
        for domain in &mut self.domains {
            let attributes = domain.attributes;
            if !attributes.fast_channel_supported() {
                continue;
            }
            let id = domain.id;
            let channel = |message: u8, size: u32| {
                let known = quirk && message == perf_msg::LEVEL_GET;
                open(handle, map, id, (message, size, known))
            };
            domain.channels.level_get = channel(perf_msg::LEVEL_GET, 4);
            domain.channels.limits_get = channel(perf_msg::LIMITS_GET, 8);
            if attributes.set_level_supported() {
                domain.channels.level_set = channel(perf_msg::LEVEL_SET, 4);
            }
            if attributes.set_limits_supported() {
                domain.channels.limits_set = channel(perf_msg::LIMITS_SET, 8);
            }
        }
    }

    pub(super) fn domain(&self, id: u32) -> Option<&PerfDomain> {
        self.domains.iter().find(|domain| domain.id == id)
    }

    /// `__scmi_perf_level_set`: go to the level that a message calls `wire`. In any
    /// context if the domain has a fast channel for it
    /// ([`FastChannels::sets_level`]), and else in a task. The hardware may take a
    /// while longer.
    pub(super) fn set_level(&self, domain: &PerfDomain, wire: u32) -> Result<(), ScmiError> {
        if let Some(channel) = &domain.channels.level_set {
            channel.set([wire]);
            return Ok(());
        }
        self.handle
            .with_client(|c| c.perf_level_set(domain.id, wire))
    }

    /// `scmi_dvfs_freq_get`: the frequency of the domain, in kHz.
    pub(super) fn frequency(&self, domain: &PerfDomain) -> Result<u32, ScmiError> {
        let wire = match &domain.channels.level_get {
            Some(channel) => {
                let [wire] = channel.get();
                wire
            }
            None => self.handle.with_client(|c| c.perf_level_get(domain.id))?,
        };
        if domain.level_indexing {
            return domain.khz_of(wire).ok_or(ScmiError::MalformedReply);
        }
        let khz = u64::from(wire).saturating_mul(domain.hz_per_level) / 1000;
        u32::try_from(khz).map_err(|_| ScmiError::MalformedReply)
    }

    /// `scmi_perf_limits_set`: the domain `id` stays between two values of its
    /// levels. 0 for one leaves it as it is. In a task.
    pub fn set_limits(&self, id: u32, (min, max): (u32, u32)) -> Result<(), ScmiError> {
        let refused = |status| Err(ScmiError::Status(status));
        let Some(domain) = self.domain(id) else {
            return refused(Status::InvalidParameters);
        };
        if !domain.attributes.set_limits_supported() {
            return refused(Status::NotSupported);
        }
        if self.version >= 3 && (min, max) == (0, 0) {
            return refused(Status::InvalidParameters);
        }
        let wire = |value: u32| match value {
            0 => Ok(0),
            value if domain.level_indexing => domain.level_of(value).map(|level| level.level_index),
            value => Ok(value),
        };
        let (min, max) = (wire(min)?, wire(max)?);
        if let Some(channel) = &domain.channels.limits_set {
            channel.set([max, min]);
            return Ok(());
        }
        self.handle
            .with_client(|c| c.perf_limits_set(id, (min, max)))
    }

    /// `scmi_perf_limits_get`: the lowest and the highest value of a level that the
    /// domain `id` may have. In a task.
    pub fn limits(&self, id: u32) -> Result<(u32, u32), ScmiError> {
        let domain = self
            .domain(id)
            .ok_or(ScmiError::Status(Status::InvalidParameters))?;
        let (min, max) = match &domain.channels.limits_get {
            Some(channel) => {
                let [max, min] = channel.get();
                (min, max)
            }
            None => self.handle.with_client(|c| c.perf_limits_get(id))?,
        };
        Ok((domain.value_of(min)?, domain.value_of(max)?))
    }

    /// `scmi_perf_set_notify_enabled`: have the firmware tell of new limits of the
    /// domain, or not any more. An error if it cannot.
    pub(super) fn notify_limits(&self, domain: &PerfDomain, on: bool) -> Result<(), ScmiError> {
        if !self.notifies_limits || !domain.attributes.limits_notification_supported() {
            return Err(ScmiError::Status(Status::NotSupported));
        }
        self.handle
            .with_client(|c| c.perf_notify_limits(domain.id, on))
    }
}

/// A window of the hardware.
#[derive(Debug)]
struct Registers {
    va: u64,
}

impl FastWindow for Registers {
    fn read(&self, offset: usize, width: usize) -> u64 {
        use narf_arch::mmio::{read16, read32, read64, read8};
        let va = self.va + offset as u64;
        // SAFETY: `map_registers` mapped the window for good, and the caller stays
        // within it. The address is a multiple of the width.
        unsafe {
            match width {
                1 => u64::from(read8(va)),
                2 => u64::from(read16(va)),
                4 => u64::from(read32(va)),
                _ => read64(va),
            }
        }
    }

    fn write(&self, offset: usize, width: usize, value: u64) {
        use narf_arch::mmio::{write16, write32, write64, write8};
        let va = self.va + offset as u64;
        // SAFETY: as in `read`.
        unsafe {
            match width {
                1 => write8(va, value as u8),
                2 => write16(va, value as u16),
                4 => write32(va, value as u32),
                _ => write64(va, value),
            }
        }
    }
}

/// Fast-channel windows already claimed, kept for good
/// ([`narf_bus::MmioClaim::keep`]): a domain's channels may share one
/// window, so the first of them reserves it and the rest reuse that
/// reservation instead of losing a second claim as busy.
static CLAIMED_WINDOWS: narf_lib::sync::IrqSafeSpinLock<Vec<narf_bus::MmioRegion>> =
    narf_lib::sync::IrqSafeSpinLock::new(Vec::new());

/// `devm_ioremap`: the [`MapWindow`] of this machine.
pub(super) fn map_registers(phys: u64, size: usize) -> Option<Arc<dyn FastWindow>> {
    let size = size as u64;
    let claimed = {
        let windows = CLAIMED_WINDOWS.lock();
        windows.iter().find_map(|window| {
            let offset = phys.checked_sub(window.phys.raw())?;
            window.subregion(offset, size)
        })
    };
    let region = match claimed {
        Some(region) => region,
        None => {
            // SAFETY: the firmware says that these are for the kernel to use
            // with it, and nobody else in the kernel does. The window may lie
            // in memory the firmware kept back, so it is claimed as firmware
            // memory; a range only partly overlapping a claimed window is
            // refused as busy rather than shared unreserved.
            let region = unsafe { narf_bus::claim_firmware(phys, size, "scmi fast channel") }
                .ok()?
                .keep();
            CLAIMED_WINDOWS.lock().push(region);
            region
        }
    };
    Some(Arc::new(Registers { va: region.virt }))
}
