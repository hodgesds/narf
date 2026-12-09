// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! APU platform singleton — the #1698 attach (tracker #2467).
//!
//! This module attaches the APU SMU telemetry owner
//! (`amdgpu_smu_apu_telemetry`) and is where its sensors are read:
//!
//!   1. resolve the discovered MP1 IP and its register mailbox;
//!   2. on Renoir or Phoenix, ask that IP for its driver-interface version
//!      and require its matching metrics ABI. Other MP1 generations use
//!      different message or table definitions and keep their own owner;
//!   3. allocate the owner with its own DMA-coherent buffer
//!      (`with_coherent_buffer`), publish the buffer's address once
//!      (`publish_dram_addr`), retain owner and mailbox in [`TELEMETRY`] and
//!      publish the hwmon node.
//!
//! # Sensors on demand
//!
//! No task refreshes telemetry. As in Linux, a hwmon read asks for what
//! it shows: [`read_metrics`] takes the retained owner and returns the
//! metrics table through `smu_cmn_get_metrics_table`'s 1 ms cache, so
//! one `sensors` pass costs one table transfer and an idle machine sends
//! the SMU nothing. The power service's `gpu_temp_mc` reports the last
//! such reading (`amdgpu_smu_temp`) and never asks the SMU itself.
//!
//! The hwmon node carries the measurements `hwmon_attributes_visible`
//! shows for an APU whose Linux definition does not depend on the PMFW
//! version: `temp1_input` (edge), `in0_input` (vddgfx), `in1_input`
//! (vddnb) and `freq1_input` (sclk), with their labels. Fan, limit,
//! junction and memory attributes are hidden for APUs there too. The
//! same node is published under the DRM device directory
//! (`.../device/hwmon/hwmon<N>`), the Linux path, with the same
//! attributes; Phoenix registers no DRM card, so it has the class node
//! only.
//! TODO(narf): `power1_input` — Renoir's `METRICS_CURR_SOCKETPOWER`
//! scaling depends on the PMFW version (`renoir_get_smu_metrics_data`),
//! which this owner does not read yet.
//!
//! # The `'static` handle story
//!
//! The mailbox adapter used to borrow the register window
//! (`SmuRegsAdapter<'a>` in `amdgpu.rs`), so no `'static` mailbox
//! handle existed on the APU path. The attach solves it by owning
//! the handle instead of borrowing it: `MmioRegion` is `Copy`
//! (phys/virt/len — a handle, not an owned mapping), so the
//! singleton copies `gpu.regs` out of the controller into an owned
//! adapter (`SmuRegsOwned`, next to `SmuRegsAdapter`) that
//! implements `SmuMmio` over the same indexed MMIO helpers. The
//! copy duplicates no ownership: the BAR mapping lives for the
//! device lifetime under PCI authority, exactly as the borrowed
//! adapter's `&MmioRegion` did.
//!
//! Both the owner and the mailbox are then retained for the device
//! lifetime: the owner is leaked into a `&'static mut` held, with the
//! mailbox, by [`TELEMETRY`]. The leak is deliberate, not a shortcut: the
//! SMU keeps DMAing into the published buffer after
//! `publish_dram_addr` (dropping the owner would free frames the SMU
//! still writes). This matches the leaked-`Box` PerCpu precedent in
//! the repo (AGENTS.md). The buffer is never unpublished or freed.
//!
//! # Shared INDEX/DATA latch
//!
//! The mailbox speaks through the MM_INDEX/MM_DATA indexed port,
//! whose latch is shared with every other `mm_read`/`mm_write`
//! user (modeset, backlight, GFX index, CP firmware). The pair is
//! atomic by construction: `amdgpu_index` holds a leaf lock for each
//! whole INDEX/DATA sequence, and a sensor read — like every other
//! indexed access — goes through it. A corrupted handshake read can
//! only fail a read (the last reading is retained, the error
//! published); it can never fabricate one.
//!
//! # Scope and refusal
//!
//! The attach runs at the top of `amdgpu_platform::start()`, before
//! `prepare()` — telemetry is independent of display, so a chip
//! whose display path is refused (Renoir/Cezanne/Rembrandt today)
//! still gets a temperature. Every refusal is a console line, not
//! a boot failure: the display bring-up proceeds without telemetry.
//! The attach is boot-once (an `ATTACHED` attempt guard) and is not
//! retried: on APUs the SMU PMFW is BIOS-resident, so no PSP load
//! precedes the mailbox use, and a SMU that does not answer the
//! bounded handshake has nothing a retry would fix.
//!
//! Fixture-validated end to end (see `tests`); silicon-untested —
//! no APU test hardware is known on Daniel's side.

use alloc::{boxed::Box, string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use narf_driver_runtime::DmaBuffer;
use narf_filesystem::FsError;
use narf_lib::mutex::Mutex;

use crate::amdgpu::SmuRegsOwned;
use crate::amdgpu_smu::{detect_version, SmuMmio};
use crate::amdgpu_smu_apu_telemetry::{ApuError, ApuMetrics, ApuTelemetryOwner, MetricsBuffer};

/// Attach attempted (succeeded or refused): `start()` runs once, and
/// the flag makes a second call a no-op even if the first attempt
/// refused partway — a refused attach is not retried.
static ATTACHED: AtomicBool = AtomicBool::new(false);

/// The owner and its mailbox, retained for the device lifetime. A reader
/// holds this across one table transfer: the mailbox wait is a bounded
/// register poll in the reader's own context (Linux holds
/// `smu->message_lock` the same way), never with interrupts masked.
struct Retained {
    owner: &'static mut ApuTelemetryOwner<DmaBuffer>,
    mailbox: SmuRegsOwned,
}
static TELEMETRY: Mutex<Option<Retained>> = Mutex::new(None);

/// The `/sys/class/hwmon/hwmon<N>` index this owner published, for the
/// device-directory node of the same device.
static CLASS_INDEX: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);
static DEVICE_PUBLISHED: AtomicBool = AtomicBool::new(false);

/// No APU attribute is writable (the Linux APU set has no power caps),
/// so no store ever runs; the shared helper still takes one. Refuse,
/// never accept-and-drop.
fn store(_name: &str, _bytes: &[u8]) -> Result<(), FsError> {
    Err(FsError::InvalidData)
}

/// Publish this card's hwmon node under its PCI device directory
/// (`.../device/hwmon/hwmon<N>`), the Linux path, with the same attributes
/// as the class node. No-op until the class node exists: the attach runs
/// at the top of `amdgpu_platform::start()`, before the Stage::Late DRM
/// projection populates the device directory. A re-populate finds the
/// existing node.
pub(crate) fn publish_device_hwmon(dev_kobj: &alloc::sync::Arc<narf_filesystem::sysfs::Kobject>) {
    let index = CLASS_INDEX.load(core::sync::atomic::Ordering::Acquire);
    if index == u32::MAX || DEVICE_PUBLISHED.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }
    crate::amdgpu_hwmon::publish_under_device(
        dev_kobj,
        index,
        attributes(),
        |name| narf_filesystem::wait_sync(show(&mut Owner, name)),
        &[],
        store,
    );
}

/// One metrics read for a sensor reader, on demand, through the owner's
/// 1 ms cache. `NotPublished` when no owner is attached.
pub(crate) async fn read_metrics() -> Result<ApuMetrics, ApuError> {
    let mut owner = TELEMETRY.lock().await;
    let retained = owner.as_mut().ok_or(ApuError::NotPublished)?;
    crate::amdgpu_smu_apu_telemetry::read(
        retained.owner,
        &mut retained.mailbox,
        narf_time::monotonic_ns(),
    )
}

/// Where a hwmon read gets its metrics: the retained owner in production.
pub(crate) trait Source {
    async fn metrics(&mut self) -> Result<ApuMetrics, ApuError>;
}
struct Owner;
impl Source for Owner {
    async fn metrics(&mut self) -> Result<ApuMetrics, ApuError> {
        read_metrics().await
    }
}

/// The APU hwmon attributes; see the module docs for what Linux shows
/// and what is left out.
pub(crate) fn attributes() -> Vec<&'static str> {
    alloc::vec![
        "temp1_input",
        "temp1_label",
        "in0_input",
        "in0_label",
        "in1_input",
        "in1_label",
        "freq1_input",
        "freq1_label",
    ]
}

fn reading(metrics: ApuMetrics) -> crate::amdgpu_hwmon::Reading {
    let (vddgfx_mv, vddsoc_mv, sclk_mhz) = match metrics {
        // METRICS_AVERAGE_GFXCLK is `ClockFrequency[CLOCK_GFXCLK]` on
        // Renoir and `GfxclkFrequency` on SMU 13.0.4.
        ApuMetrics::V12(m) => (m.vddgfx_mv, m.vddsoc_mv, m.gfxclk_mhz),
        ApuMetrics::V13(m) => (m.vddgfx_mv, m.vddsoc_mv, m.gfxclk_mhz),
    };
    crate::amdgpu_hwmon::Reading {
        // METRICS_TEMPERATURE_EDGE: `GfxTemperature / 100 *
        // SMU_TEMPERATURE_UNITS_PER_CENTIGRADES`, whole degrees.
        temp: [
            Some(metrics.edge_temperature_milli_c() / 1000 * 1000),
            None,
            None,
        ],
        vddgfx_mv: Some(vddgfx_mv),
        vddsoc_mv: Some(vddsoc_mv),
        sclk_mhz: Some(sclk_mhz.into()),
        ..Default::default()
    }
}

/// One attribute's sysfs text. A label needs no hardware; a measurement
/// is one `source` read, and its failure is the read's error.
pub(crate) async fn show(source: &mut impl Source, name: &str) -> Result<String, FsError> {
    match name {
        // amdgpu_hwmon_show_vddnb_label.
        "in1_label" => return Ok("vddnb\n".into()),
        n if n.ends_with("_label") => {
            return Ok(crate::amdgpu_hwmon::show(&Default::default(), n));
        }
        _ => {}
    }
    let metrics = source.metrics().await.map_err(|error| match error {
        ApuError::NotPublished => FsError::NoDevice,
        _ => FsError::InvalidData,
    })?;
    Ok(crate::amdgpu_hwmon::show(&reading(metrics), name))
}

/// Publish an owner's transfer buffer to the SMU.
///
/// The testable seam of the attach: production passes the
/// DMA-coherent owner and the owned mailbox; the kernel-test
/// fixture passes a fake buffer and `MockSmu`, then reads through
/// `amdgpu_smu_apu_telemetry::read` by hand.
pub(crate) fn publish<B: MetricsBuffer, M: SmuMmio>(
    owner: &mut ApuTelemetryOwner<B>,
    mailbox: &mut M,
) -> Result<(), ApuError> {
    owner.publish_dram_addr(mailbox)
}

/// Attach the APU SMU telemetry owner: allocate it, publish its
/// buffer, retain it `'static` for sensor readers and publish hwmon.
/// Nothing is spawned. A refusal at any step logs and returns; the
/// display bring-up in `amdgpu_platform::start` proceeds without
/// telemetry.
pub(crate) fn attach() {
    use core::fmt::Write as _;
    if crate::amdgpu::with_controller(|gpu| {
        crate::amdgpu_phoenix_handoff::owns_graphics_mailbox(
            gpu.chip.vid,
            gpu.chip.did,
            narf_boot::args().raw(),
        )
    }) == Some(true)
    {
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: native Phoenix graphics owns the SMU mailbox; telemetry not attached"
        );
        return;
    }
    if ATTACHED.swap(true, Ordering::AcqRel) {
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: APU telemetry attach already attempted"
        );
        return;
    }
    let resolved = crate::amdgpu::with_controller(|gpu| {
        if !gpu.is_apu() {
            return None;
        }
        use crate::amdgpu_discovery::{find_ip, HW_ID_MP1};
        let mp1 = find_ip(&gpu.ip_blocks, HW_ID_MP1, 0)?;
        let version = (mp1.major, mp1.minor, mp1.revision);
        Some((gpu.regs, gpu.mp1_mailbox_base()?, version))
    })
    .flatten();
    let Some((regs, mp1_base, mp1_ip)) = resolved else {
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: APU telemetry not attached: no APU controller or MP1 mailbox window"
        );
        return;
    };
    let mut mailbox = SmuRegsOwned::new(regs);
    let version = match detect_version(&mut mailbox, mp1_base, mp1_ip) {
        Some(version) => version,
        None => {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: no Renoir/Phoenix telemetry ABI for MP1 {}.{}.{}",
                mp1_ip.0,
                mp1_ip.1,
                mp1_ip.2
            );
            return;
        }
    };
    let owner = match ApuTelemetryOwner::with_coherent_buffer(version, mp1_base) {
        Ok(owner) => owner,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: APU telemetry not attached: DMA buffer allocation failed ({error:?})"
            );
            return;
        }
    };
    // Firmware may retain this address as soon as either table transfer is
    // attempted, including a timeout. Keep the buffer even if setup fails.
    let owner = Box::leak(Box::new(owner));
    if owner.version() == crate::amdgpu_smu::SmuVersion::V12 {
        if let Err(error) = owner.capture_display_levels(&mut mailbox) {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: DCN2.1 display clock table unavailable: {error:?}"
            );
        }
    }
    if let Err(error) = publish(owner, &mut mailbox) {
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: APU telemetry not attached: publish failed ({error:?})"
        );
        return;
    }
    // Retain both for the device lifetime: the SMU keeps DMAing into
    // the published buffer. The leak is deliberate — see the module
    // docs. `ATTACHED` admits one attach, so the slot is free.
    let Some(mut slot) = TELEMETRY.try_lock() else {
        return;
    };
    *slot = Some(Retained { owner, mailbox });
    drop(slot);
    if let Some(index) = crate::amdgpu_hwmon::publish(attributes(), |name| {
        narf_filesystem::wait_sync(show(&mut Owner, name))
    }) {
        CLASS_INDEX.store(index, Ordering::Release);
    }
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: APU telemetry attached (SMU {version:?}, sensors on demand)"
    );
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_apu_platform_tests.rs"]
mod tests;
