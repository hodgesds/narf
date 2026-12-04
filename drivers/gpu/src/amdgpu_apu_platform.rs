// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! APU platform singleton — the #1698 attach (tracker #2467).
//!
//! The APU SMU telemetry owner (`amdgpu_smu_apu_telemetry`) existed
//! with a verified decode and a `gpu_temp_mc` arm, but nothing ever
//! attached it: no production caller of `with_coherent_buffer` /
//! `publish_dram_addr` / `monitor` / `begin_epoch` existed, and no
//! APU platform singleton retained the owner. On an APU-only machine
//! `gpu_temp_mc` therefore stayed `None`. This module is the attach:
//!
//!   1. resolve the discovered MP1 IP and its register mailbox;
//!   2. on Renoir or Phoenix, ask that IP for its driver-interface version
//!      and require its matching metrics ABI. Other MP1 generations use
//!      different message or table definitions and keep their own owner;
//!   3. allocate the owner with its own DMA-coherent buffer
//!      (`with_coherent_buffer`), publish the buffer's address once
//!      (`publish_dram_addr`), begin an epoch and spawn the 1 s
//!      monitor (`monitor(owner, mailbox, epoch)`).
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
//! lifetime by leaking them into `&'static mut` refs handed to the
//! spawned monitor. The leak is deliberate, not a shortcut: the SMU
//! keeps DMAing into the published buffer after `publish_dram_addr`
//! (dropping the owner would free frames the SMU still writes),
//! and the monitor holds the mailbox for as long as it runs. This
//! matches the leaked-`Box` PerCpu precedent in the repo
//! (AGENTS.md). `stop()` (via the epoch) ends the monitor; the
//! buffer is never unpublished or freed.
//!
//! # Shared INDEX/DATA latch
//!
//! The mailbox speaks through the MM_INDEX/MM_DATA indexed port,
//! whose latch is shared with every other `mm_read`/`mm_write`
//! user (modeset, backlight, GFX index, CP firmware). The monitor
//! is the first continuously-running indexed-port user, so the
//! pair is now atomic by construction: `amdgpu_index` holds a leaf
//! lock for each whole INDEX/DATA sequence, and the monitor's
//! refreshes — like every other indexed access — go through it.
//! A corrupted handshake read can only fail a refresh (the last
//! sample is retained, the error published); it can never
//! fabricate a sample.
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

use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::amdgpu::SmuRegsOwned;
use crate::amdgpu_smu::{detect_version, SmuMmio};
use crate::amdgpu_smu_apu_telemetry::{
    begin_epoch, monitor, ApuError, ApuTelemetryOwner, MetricsBuffer,
};

/// Attach attempted (succeeded or refused): `start()` runs once, and
/// the flag makes a second call a no-op even if the first attempt
/// refused partway — a refused attach is not retried.
static ATTACHED: AtomicBool = AtomicBool::new(false);

/// Publish an owner's transfer buffer and begin its monitor epoch.
///
/// The testable seam of the attach: production passes the
/// DMA-coherent owner and the owned mailbox; the kernel-test
/// fixture passes a fake buffer and `MockSmu`, then polls the
/// monitor by hand. The caller spawns `monitor(owner, mailbox,
/// epoch)` and retains both for the device lifetime.
pub(crate) fn publish_and_begin_epoch<B: MetricsBuffer, M: SmuMmio>(
    owner: &mut ApuTelemetryOwner<B>,
    mailbox: &mut M,
) -> Result<u64, ApuError> {
    owner.publish_dram_addr(mailbox)?;
    Ok(begin_epoch())
}

/// Attach the APU SMU telemetry owner: allocate it, publish its
/// buffer, retain it `'static` and spawn its 1 s monitor. A refusal
/// at any step logs and returns; the display bring-up in
/// `amdgpu_platform::start` proceeds without telemetry.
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
    let epoch = match publish_and_begin_epoch(owner, &mut mailbox) {
        Ok(epoch) => epoch,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: APU telemetry not attached: publish failed ({error:?})"
            );
            return;
        }
    };
    // Retain both for the device lifetime: the SMU keeps DMAing into
    // the published buffer, and the monitor holds the mailbox. The
    // leak is deliberate — see the module docs.
    let mailbox = Box::leak(Box::new(mailbox));
    narf_scheduler::spawn(monitor(owner, mailbox, epoch));
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: APU telemetry attached (SMU {version:?}, 1 s cadence)"
    );
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_apu_platform_tests.rs"]
mod tests;
