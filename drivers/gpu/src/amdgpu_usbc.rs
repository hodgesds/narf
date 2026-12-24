// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Type-C and USB4 sink discovery through DMUB. Connector events request a
//! rescan; a UCSI connector number is never used as a GPU PHY/AUX index.
use super::amdgpu_dmub::{Channel, Dmub, Error};
use alloc::{sync::Arc, vec::Vec};
use core::{
    fmt::Write as _,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering},
};
use narf_lib::sync::IrqSafeSpinLock;

/// Detection is distinct from an active scanout. A successful EDID read does
/// not imply source encoder configuration or DisplayPort link training.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sink {
    pub channel: Channel,
    /// Hardware AUX channel for Legacy, tunnelling endpoint for DPIA.
    /// A native transmitter and HPD line must be resolved from board wiring.
    pub instance: u8,
    pub dpcd: [u8; 16],
    pub edid: Vec<u8>,
}
static SINKS: IrqSafeSpinLock<Vec<Sink>> = IrqSafeSpinLock::new(Vec::new());
static OWNED: AtomicBool = AtomicBool::new(false);
// 0 idle, 1 mailbox cycle in progress, 2 suspended. Suspend never waits for
// another executor task while holding a synchronous PM callback's context.
static PHASE: AtomicU8 = AtomicU8::new(0);
/// The discovery task is between [`begin_cycle`] and [`finish_cycle`].
static SCANNING: AtomicBool = AtomicBool::new(false);
/// A system suspend keeps the next cycle from starting ([`hold_scans`]).
static SCANS_HELD: AtomicBool = AtomicBool::new(false);
static DIRTY: AtomicBool = AtomicBool::new(true);
static GENERATION: AtomicU32 = AtomicU32::new(0);
pub fn sinks() -> Vec<Sink> {
    SINKS.lock().clone()
}
pub(crate) fn firmware_busy() -> bool {
    OWNED.load(Ordering::Acquire) || PHASE.load(Ordering::Acquire) == 2
}
pub(crate) fn suspend() -> bool {
    if PHASE
        .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    if !crate::amdgpu_platform::suspend() {
        PHASE.store(0, Ordering::Release);
        return false;
    }
    true
}

/// Excludes the attach worker, generic firmware replacement and GPU PM.
/// A loader leaves PHASE busy for its whole lifetime until resume replay exists.
#[derive(Debug)]
pub(crate) struct LoaderOwnership;
fn claim(owned: &AtomicBool, phase: &AtomicU8) -> bool {
    if owned
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    if phase
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        owned.store(false, Ordering::Release);
        return false;
    }
    true
}
pub(crate) fn claim_loader() -> Option<LoaderOwnership> {
    // Construct lazily: dropping a guard for a failed claim would release the
    // existing owner's state (including a suspended GPU).
    claim(&OWNED, &PHASE).then(|| LoaderOwnership)
}

#[cfg(feature = "kernel-test")]
mod ownership_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn dmub_loader_cannot_enter_suspended_or_owned_gpu() -> TestResult {
        let owned = AtomicBool::new(false);
        let phase = AtomicU8::new(2);
        if claim(&owned, &phase)
            || owned.load(Ordering::Acquire)
            || phase.load(Ordering::Acquire) != 2
        {
            return TestResult::Fail("loader entered or cleared suspended state");
        }
        phase.store(0, Ordering::Release);
        if !claim(&owned, &phase)
            || claim(&owned, &phase)
            || phase
                .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return TestResult::Fail("loader ownership failed to exclude attach/suspend");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu-dmub",
        dmub_loader_cannot_enter_suspended_or_owned_gpu
    );
    fn dmub_failed_claim_does_not_release_existing_owner() -> TestResult {
        if super::super::amdgpu::is_probed() {
            return TestResult::Skip("requires no physical AMD GPU owner");
        }
        let Some(owner) = claim_loader() else {
            return TestResult::Fail("initial loader claim");
        };
        let protected = claim_loader().is_none() && firmware_busy() && !suspend();
        drop(owner);
        if !protected {
            return TestResult::Fail("failed claim dropped existing ownership");
        }
        if !suspend() {
            return TestResult::Fail("released loader still blocks suspend");
        }
        let protected =
            claim_loader().is_none() && firmware_busy() && PHASE.load(Ordering::Acquire) == 2;
        resume();
        if !protected || firmware_busy() {
            return TestResult::Fail("failed claim released suspended state");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu-dmub",
        dmub_failed_claim_does_not_release_existing_owner
    );
}
impl Drop for LoaderOwnership {
    fn drop(&mut self) {
        PHASE.store(0, Ordering::Release);
        OWNED.store(false, Ordering::Release);
    }
}
pub(crate) fn resume() -> bool {
    if PHASE.load(Ordering::Acquire) != 2 {
        return true;
    }
    if !crate::amdgpu_platform::resume() {
        return false;
    }
    GENERATION.fetch_add(1, Ordering::AcqRel);
    PHASE.store(0, Ordering::Release);
    DIRTY.store(true, Ordering::Release);
    true
}
struct Observer;
pub(crate) fn observe_connectors() {
    narf_drivers_usbpd::ucsi::register_observer(Arc::new(Observer));
}
pub(crate) fn begin_cycle() -> bool {
    // Pairs with `hold_scans`: this sees the hold, or that sees the cycle.
    SCANNING.store(true, Ordering::SeqCst);
    let begun = !SCANS_HELD.load(Ordering::SeqCst)
        && PHASE
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
    if !begun {
        SCANNING.store(false, Ordering::SeqCst);
    }
    begun
}
pub(crate) fn finish_cycle() {
    PHASE.store(0, Ordering::Release);
    SCANNING.store(false, Ordering::SeqCst);
}
/// End a cycle whose firmware failed, and discovery with it. The phase stays
/// busy: the state of the mailbox is unknown.
pub(crate) fn abandon_cycle() {
    SCANNING.store(false, Ordering::SeqCst);
}
/// No sink discovery runs while this lives. Dropping it asks for a new one, as
/// the sinks may have changed (`dm_resume`'s `dc_link_detect`).
#[derive(Debug)]
pub(crate) struct ScansHeld(());
impl Drop for ScansHeld {
    fn drop(&mut self) {
        SCANS_HELD.store(false, Ordering::SeqCst);
        DIRTY.store(true, Ordering::Release);
    }
}
/// Hold sink discovery back for a system suspend. `None` if the cycle under way
/// does not end within `timeout_ms`.
pub(crate) async fn hold_scans(timeout_ms: u64) -> Option<ScansHeld> {
    SCANS_HELD.store(true, Ordering::SeqCst);
    let held = ScansHeld(());
    let deadline = narf_time::Deadline::after_ms(timeout_ms);
    while SCANNING.load(Ordering::SeqCst) {
        if deadline.expired() {
            return None;
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
    }
    Some(held)
}
pub(crate) fn publish_sinks(found: Vec<Sink>) {
    *SINKS.lock() = found;
}
pub(crate) async fn wait_for_rescan() {
    for _ in 0..10 {
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(100).as_instant()).await;
        if DIRTY.swap(false, Ordering::AcqRel) {
            break;
        }
    }
}
impl narf_drivers_usbpd::ucsi::ConnectorObserver for Observer {
    fn changed(&self, _: &narf_drivers_usbpd::ucsi::Connector) {
        DIRTY.store(true, Ordering::Release);
    }
}
async fn aux(
    dmub: &mut Dmub,
    channel: Channel,
    instance: u8,
    action: u8,
    address: u32,
    data: &mut [u8],
) -> Result<(), Error> {
    for _ in 0..7 {
        match dmub.aux(channel, instance, action, address, data).await {
            Err(Error::Aux(2 | 8)) => {
                narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await
            }
            other => return other,
        }
    }
    Err(Error::Aux(2))
}
async fn edid(dmub: &mut Dmub, channel: Channel, instance: u8) -> Result<Vec<u8>, Error> {
    // Reset an E-EDID segment left by an earlier read. Sinks without a
    // segment pointer may NACK address 0x30; their base block is still valid.
    match aux(dmub, channel, instance, 0, 0x30, &mut [0]).await {
        Ok(()) | Err(Error::Aux(1 | 4)) => {}
        Err(e) => return Err(e),
    }
    let result = async {
        let mut bytes = Vec::new();
        let mut blocks = 1usize;
        let mut block = 0;
        while block < blocks {
            if block >= 2 && block % 2 == 0 {
                aux(dmub, channel, instance, 0, 0x30, &mut [(block / 2) as u8]).await?;
            }
            aux(
                dmub,
                channel,
                instance,
                0x40,
                0x50,
                &mut [((block % 2) * 128) as u8],
            )
            .await?;
            let start = bytes.len();
            bytes.resize(start + 128, 0);
            for offset in (0..128).step_by(16) {
                aux(
                    dmub,
                    channel,
                    instance,
                    if offset == 112 { 0x10 } else { 0x50 },
                    0x50,
                    &mut bytes[start + offset..start + offset + 16],
                )
                .await?;
            }
            if block == 0 {
                narf_edid::Block::parse(&bytes).map_err(|_| Error::Invalid)?;
                if bytes[126] > 4 {
                    return Err(Error::Invalid);
                }
                blocks = 1 + bytes[126] as usize;
            } else if bytes[start..]
                .iter()
                .fold(0u8, |sum, b| sum.wrapping_add(*b))
                != 0
            {
                return Err(Error::Invalid);
            }
            block += 1;
        }
        Ok(bytes)
    }
    .await;
    if result.is_err() {
        // A failed MOT transfer may leave the sink's I2C transaction open.
        // The transport rejects this safely if the DMUB itself was poisoned.
        let _ = aux(dmub, channel, instance, 0x10, 0x50, &mut []).await;
    }
    result
}

pub(crate) async fn scan(dmub: &mut Dmub) -> Result<Vec<Sink>, Error> {
    let mut result = Vec::new();
    let hdmi_pads = super::amdgpu::with_controller(|gpu| {
        if !crate::amdgpu_dcn_profile::Profile::resolve(gpu).is_ok_and(|p| p.is_apu()) {
            return 0;
        }
        gpu.vbios
            .as_ref()
            .and_then(|bios| crate::amdgpu_dcn_inventory::display_paths(gpu, bios.bytes()).ok())
            .map_or(0xff, |paths| crate::amdgpu_apu_hdmi::hdmi_pads(&paths))
    })
    .unwrap_or(0);
    // DCN314 exposes four DPIAs (dcn314_resource.c), independently of the
    // number of NHI PCI functions or physical receptacles; DCN315 has none.
    // Native AUX channels are probed directly, without assuming an
    // HPD-to-DDC wiring map.
    for (channel, count) in [(Channel::Legacy, 6), (Channel::Dpia, dmub.dpias())] {
        for instance in 0..count {
            // APU HDMI pads belong to the native I2C owner. HDMI has
            // no DPCD, and an AUX probe must not reconfigure those pins.
            if channel == Channel::Legacy && hdmi_pads & (1 << instance) != 0 {
                continue;
            }
            if channel == Channel::Dpia {
                match dmub.hpd(instance, channel).await {
                    Ok(true) => {}
                    Ok(false) | Err(Error::Firmware(_)) => continue,
                    Err(e) => return Err(e),
                }
            }
            let mut dpcd = [0; 16];
            match aux(dmub, channel, instance, 0x90, 0, &mut dpcd).await {
                Ok(()) if (0x10..=0x20).contains(&dpcd[0]) => {}
                Ok(()) | Err(Error::Firmware(_) | Error::Aux(_)) => continue,
                Err(e) => return Err(e),
            }
            match edid(dmub, channel, instance).await {
                Ok(edid) => result.push(Sink {
                    channel,
                    instance,
                    dpcd,
                    edid,
                }),
                Err(Error::Firmware(_) | Error::Aux(_) | Error::Invalid) => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(result)
}
pub(crate) fn start() -> narf_init::InitResult {
    if !super::amdgpu::is_probed() || super::amdgpu::is_navi22() {
        return narf_init::InitResult::NotPresent;
    }
    // A Phoenix handoff whose firmware is not in the initramfs
    // waits for the root filesystem (`amdgpu-phoenix-display`). Neither the
    // native start nor the DAL attach below may run first: the attach keeps
    // the mailbox for the rest of boot.
    if crate::amdgpu_phoenix_handoff::defer_until_rootfs() {
        return narf_init::InitResult::Ok;
    }
    bring_up()
}

/// The native display handoff, or else the attach to the running DAL
/// firmware. Run once, from [`start`] or from the deferred Phoenix initcall.
pub(crate) fn bring_up() -> narf_init::InitResult {
    if crate::amdgpu_platform::start() {
        return narf_init::InitResult::Ok;
    }
    if crate::amdgpu_dmub_boot::inherited_retired() {
        let _ = writeln!(narf_console::Writer, "amdgpu-usbc: native replacement failed after inherited DMUB retirement; firmware attach unavailable");
        return narf_init::InitResult::NotPresent;
    }
    let Some(ownership) = claim_loader() else {
        return narf_init::InitResult::NotPresent;
    };
    let dmub = super::amdgpu::with_controller(|gpu| {
        // SAFETY: OWNED excludes firmware replacement and GPU suspend while
        // a mailbox cycle is in progress. This is the sole DMUB client.
        unsafe { Dmub::attach(gpu) }
    });
    let Some(Ok(mut dmub)) = dmub else {
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu-usbc: native DCN314 DAL firmware/mailbox unavailable: {dmub:?}"
        );
        return narf_init::InitResult::NotPresent;
    };
    // The existing attach worker owns the mailbox for the rest of boot,
    // including poisoned-channel failures where late replies are possible.
    core::mem::forget(ownership);
    narf_drivers_usbpd::ucsi::register_observer(Arc::new(Observer));
    narf_scheduler::spawn(async move {
        let mut generation = GENERATION.load(Ordering::Acquire);
        let setup = dmub.enable_notifications().await;
        PHASE.store(0, Ordering::Release);
        if let Err(e) = setup {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu-usbc: DMUB notification setup failed: {e:?}"
            );
            // Retain ownership on failure: a late firmware reply may still
            // arrive, so no other client may attach to the same mailbox.
            return;
        }
        loop {
            if PHASE
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let current = GENERATION.load(Ordering::Acquire);
                if current != generation {
                    // Firmware can relocate its VRAM mailbox over suspend.
                    // Reattach under the GPU lock while PM sees us as busy.
                    let attached = super::amdgpu::with_controller(|gpu| {
                        // SAFETY: this task retains sole DMUB ownership and
                        // PHASE excludes GPU suspend during reattachment.
                        unsafe { Dmub::attach(gpu) }
                    });
                    match attached {
                        Some(Ok(new)) => dmub = new,
                        _ => {
                            SINKS.lock().clear();
                            PHASE.store(0, Ordering::Release);
                            break;
                        }
                    }
                    if dmub.enable_notifications().await.is_err() {
                        SINKS.lock().clear();
                        PHASE.store(0, Ordering::Release);
                        break;
                    }
                    generation = current;
                }
                let found = scan(&mut dmub).await;
                PHASE.store(0, Ordering::Release);
                match found {
                    Ok(found) => {
                        let mut sinks = SINKS.lock();
                        if *sinks != found {
                            let _ = writeln!(
                                narf_console::Writer,
                                "amdgpu-usbc: {} sinks detected; native encoder modeset required",
                                found.len()
                            );
                            *sinks = found;
                        }
                    }
                    Err(e) => {
                        SINKS.lock().clear();
                        let _ = writeln!(narf_console::Writer, "amdgpu-usbc: DMUB stopped: {e:?}");
                        break;
                    }
                }
            }
            DIRTY.store(false, Ordering::Release);
            for _ in 0..10 {
                narf_time::SleepUntil::new(narf_time::Deadline::after_ms(100).as_instant()).await;
                if DIRTY.swap(false, Ordering::AcqRel) {
                    break;
                }
            }
        }
    });
    narf_init::InitResult::Ok
}
