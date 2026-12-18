// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCI Express capability surface (cap ID 0x10) + Function-Level Reset.
//!
//! Spec: PCIe base 5.0 §7.5.3. The PCI Express capability is the
//! per-function structure that lets the host read/write link state,
//! tune `MaxPayload` / `MaxReadRequest`, and request a Function-Level
//! Reset (FLR) when a device gets stuck.
//!
//! Layout (offsets relative to the cap header at `cap_offset`):
//!
//! | offset | name              | width |
//! |--------|-------------------|-------|
//! | +0     | Cap ID + Next Ptr | u16   |
//! | +2     | PCIe Capabilities | u16   |
//! | +4     | Device Caps       | u32   |
//! | +8     | Device Control    | u16   |
//! | +0xA   | Device Status     | u16   |
//! | +0xC   | Link Caps         | u32   |
//! | +0x10  | Link Control      | u16   |
//! | +0x12  | Link Status       | u16   |
//! | +0x24  | Device Caps 2     | u32   |
//! | +0x28  | Device Control 2  | u16   |
//! | +0x2A  | Device Status 2   | u16   |
//!
//! The reader functions cap-gate on `Cap<BusDeviceCap, Read>` (a
//! reader can derive from the per-driver `Write` cap via the
//! `Read ⊂ Write` lattice rule). FLR gates on `Cap<BusDeviceCap,
//! Invoke>` since it's a state-changing trigger, not a config-space
//! mutation.

use core::sync::atomic::{compiler_fence, Ordering};

use narf_capabilities::{Cap, CapError, CapOp, Read, Write};
use narf_memory::PhysAddr;

use crate::device::{BusDevice, BusKind};
use crate::pci_cap;
use crate::registry::BusDeviceCap;

/// Cap ID for the PCI Express capability.
pub const PCIE_CAP_ID: u8 = pci_cap::id::PCI_EXPRESS;

/// Errors specific to the PCI Express cap surface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PcieCapError {
    /// Caller's cap was revoked.
    AuthorityRevoked,
    /// Device isn't PCIe (virtio-mmio, etc).
    NotPcie,
    /// Device has no PCI Express capability — pre-PCIe legacy device.
    NotExpress,
    /// Device Caps reports FLR not supported (bit 28 clear).
    FlrUnsupported,
    /// FLR was issued but the device never returned to a responsive
    /// state within the bounded post-reset wait.
    FlrTimeout,
}

impl From<CapError> for PcieCapError {
    fn from(_: CapError) -> Self {
        PcieCapError::AuthorityRevoked
    }
}

/// Decoded snapshot of the PCI Express capability registers we care
/// about. Read once per query so the driver doesn't need to re-walk
/// the cap list on every field access.
#[derive(Copy, Clone, Debug)]
pub struct PcieStatus {
    /// `Device Capabilities` register (RO).
    pub device_caps: u32,
    /// `Device Control` register (RW).
    pub device_control: u16,
    /// `Device Status` register (RW1C).
    pub device_status: u16,
    /// `Link Capabilities` register (RO).
    pub link_caps: u32,
    /// `Link Status` register.
    pub link_status: u16,
}

impl PcieStatus {
    /// `MaxPayload Supported` — bits[2:0] of Device Caps. Encoded
    /// as `log2(payload/128)`, so 0 = 128, 1 = 256, ..., 5 = 4096.
    pub fn max_payload_supported(&self) -> u16 {
        128 << (self.device_caps & 0x7)
    }

    /// Currently-programmed `MaxPayload Size` — bits[7:5] of Device
    /// Control.
    pub fn max_payload_current(&self) -> u16 {
        128 << ((self.device_control >> 5) & 0x7)
    }

    /// `Function-Level Reset Capable` — bit 28 of Device Caps.
    pub fn flr_supported(&self) -> bool {
        (self.device_caps & (1 << 28)) != 0
    }

    /// Negotiated link speed — Link Status bits[3:0]. 1 = 2.5 GT/s,
    /// 2 = 5.0 GT/s, 3 = 8 GT/s, 4 = 16 GT/s, 5 = 32 GT/s.
    pub fn link_speed(&self) -> u8 {
        (self.link_status & 0xF) as u8
    }

    /// Negotiated link width — Link Status bits[9:4].
    pub fn link_width(&self) -> u8 {
        ((self.link_status >> 4) & 0x3F) as u8
    }
}

/// Read only the immediate upstream bridge's Link Control through the
/// child's current device authority. Drivers use this to follow an existing
/// platform ASPM policy without claiming or changing the shared bridge.
/// `None` means no upstream bridge or an unavailable PCIe Link Control.
pub fn parent_link_control(
    cap: &Cap<BusDeviceCap, Read>,
    child: &BusDevice,
) -> Result<Option<u16>, PcieCapError> {
    struct ParentLink<'a>(&'a BusDevice);
    impl CapOp<BusDeviceCap, Read> for ParentLink<'_> {
        type Output = Result<Option<u16>, PcieCapError>;
        fn execute(self, _: &Cap<BusDeviceCap, Read>) -> Result<Self::Output, CapError> {
            let read = || {
                pcie_cfg_phys(self.0)?;
                let Some(parent) = crate::pci::upstream_bridge(self.0) else {
                    return Ok(None);
                };
                // SAFETY: the registry supplies the actual parent config
                // window; the standard capability walker bounds every read.
                let offset = match unsafe { pci_cap::find_cap(&parent, PCIE_CAP_ID) } {
                    Ok(Some(offset)) => offset,
                    Ok(None) | Err(pci_cap::CapError::NoCapList) => return Ok(None),
                    Err(pci_cap::CapError::NotPcie) => return Err(PcieCapError::NotPcie),
                };
                if offset > 0xec {
                    return Ok(None);
                }
                let cfg = pcie_cfg_phys(&parent)?;
                // SAFETY: aligned standard PCIe Link Control, read only,
                // enclosed by the child's current capability invocation.
                let value = unsafe { cfg_read16(cfg, offset + 0x10) };
                Ok((value != u16::MAX).then_some(value))
            };
            Ok(read())
        }
    }
    cap.invoke(ParentLink(child)).map_err(PcieCapError::from)?
}

/// Read the PCI Express capability snapshot for `device`.
///
/// Cap-gated on `Cap<BusDeviceCap, Read>`.
pub fn read_status(
    cap: &Cap<BusDeviceCap, Read>,
    device: &BusDevice,
) -> Result<PcieStatus, PcieCapError> {
    cap.check_live()?;
    let cfg_phys = pcie_cfg_phys(device)?;
    // SAFETY: cap-list walker bounded; cfg-space reads are aligned.
    let off = unsafe { pci_cap::find_cap(device, PCIE_CAP_ID) }
        .map_err(|_| PcieCapError::NotPcie)?
        .ok_or(PcieCapError::NotExpress)?;
    // SAFETY: off + 0x14 < 0x100 by spec; identity-mapped MMIO.
    Ok(unsafe {
        PcieStatus {
            device_caps: cfg_read32(cfg_phys, off + 0x4),
            device_control: cfg_read16(cfg_phys, off + 0x8),
            device_status: cfg_read16(cfg_phys, off + 0xA),
            link_caps: cfg_read32(cfg_phys, off + 0xC),
            link_status: cfg_read16(cfg_phys, off + 0x12),
        }
    })
}

/// Set bits in Device Control. Useful for tuning MaxPayload /
/// MaxReadRequest, or for kicking off FLR (bit 15).
///
/// `or_bits` is OR'd in — pass `0` if all you want is the read-back.
/// Returns the post-write Device Control value.
pub fn set_device_control(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    or_bits: u16,
) -> Result<u16, PcieCapError> {
    cap.check_live()?;
    let cfg_phys = pcie_cfg_phys(device)?;
    // SAFETY: cap-list walker bounded.
    let off = unsafe { pci_cap::find_cap(device, PCIE_CAP_ID) }
        .map_err(|_| PcieCapError::NotPcie)?
        .ok_or(PcieCapError::NotExpress)?;
    // SAFETY: off + 0x8 < 0x100; aligned 16-bit access.
    let cur = unsafe { cfg_read16(cfg_phys, off + 0x8) };
    let new = cur | or_bits;
    // SAFETY: same window.
    unsafe {
        cfg_write16(cfg_phys, off + 0x8, new);
    }
    Ok(new)
}

/// ASPM Control field of Link Control (bits[1:0]: L0s, L1) —
/// Linux `PCI_EXP_LNKCTL_ASPMC`.
pub const LNKCTL_ASPMC: u16 = 0x0003;

/// ASPM Support field of Link Capabilities (bits[11:10]) —
/// Linux `PCI_EXP_LNKCAP_ASPMS`: 0 = none, 1 = L0s, 2 = L1,
/// 3 = L0s+L1. Note this is an enumeration, not a bitmask:
/// L1-only (2) does not imply L0s.
pub const LNKCAP_ASPMS_SHIFT: u32 = 10;
/// ASPM L0s enable bit in Link Control ASPMC.
pub const ASPMC_L0S: u16 = 0x1;
/// ASPM L1 enable bit in Link Control ASPMC.
pub const ASPMC_L1: u16 = 0x2;

/// Platform ASPM policy — Linux `pcie_aspm_policy` shape
/// (`drivers/pci/pcie/aspm.c`): what the platform asks for,
/// before per-link capability reconciliation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AspmPolicy {
    /// Leave firmware's ASPMC untouched (Linux default when no
    /// policy is configured and firmware enabled ASPM).
    FirmwareDefault,
    /// Disable ASPM on every link (Linux `performance` /
    /// `pcie_aspm=off`).
    Performance,
    /// Enable every state both ends support (Linux
    /// `powersave`).
    Powersave,
    /// Enable L1 only where supported, never L0s — the
    /// conservative middle some platforms pick because L0s
    /// exit latency hurts bursty devices.
    L1Only,
}

/// Decode the ASPM Support enumeration from a Link Capabilities
/// dword into (l0s, l1) support.
pub const fn aspm_support(link_caps: u32) -> (bool, bool) {
    match (link_caps >> LNKCAP_ASPMS_SHIFT) & 0x3 {
        1 => (true, false),
        2 => (false, true),
        3 => (true, true),
        _ => (false, false),
    }
}

/// Reconcile a platform policy against both ends of a link:
/// the ASPMC value to program, or `None` to leave firmware's
/// setting untouched. A state is enabled only when the policy
/// asks for it AND both the endpoint and the upstream bridge
/// support it (Linux `pcie_aspm_cap_init` intersects the two
/// ends the same way); enabling a state one end lacks is how
/// links wedge in L1 with no exit path. `bridge_link_caps` is
/// `None` for a root-complex-integrated endpoint, where the
/// endpoint's own support is the whole story.
pub const fn aspm_policy_aspmc(
    policy: AspmPolicy,
    endpoint_link_caps: u32,
    bridge_link_caps: Option<u32>,
) -> Option<u16> {
    let (ep_l0s, ep_l1) = aspm_support(endpoint_link_caps);
    let (br_l0s, br_l1) = match bridge_link_caps {
        Some(caps) => aspm_support(caps),
        None => (true, true),
    };
    let (want_l0s, want_l1) = match policy {
        AspmPolicy::FirmwareDefault => return None,
        AspmPolicy::Performance => (false, false),
        AspmPolicy::Powersave => (true, true),
        AspmPolicy::L1Only => (false, true),
    };
    let mut aspmc = 0u16;
    if want_l0s && ep_l0s && br_l0s {
        aspmc |= ASPMC_L0S;
    }
    if want_l1 && ep_l1 && br_l1 {
        aspmc |= ASPMC_L1;
    }
    Some(aspmc)
}

/// Read-modify-write Link Control (PCIe cap + 0x10): clear `clear`,
/// then set `set`. Returns the value *before* the write so callers
/// can restore it — Linux `pcie_capability_clear_and_set_word(dev,
/// PCI_EXP_LNKCTL, clear, set)`, as ath11k uses to disable ASPM
/// during firmware download and restore it afterwards.
pub fn clear_and_set_link_control(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    clear: u16,
    set: u16,
) -> Result<u16, PcieCapError> {
    cap.check_live()?;
    let cfg_phys = pcie_cfg_phys(device)?;
    // SAFETY: cap-list walker bounded.
    let off = unsafe { pci_cap::find_cap(device, PCIE_CAP_ID) }
        .map_err(|_| PcieCapError::NotPcie)?
        .ok_or(PcieCapError::NotExpress)?;
    // SAFETY: off + 0x10 < 0x100; aligned 16-bit access.
    let cur = unsafe { cfg_read16(cfg_phys, off + 0x10) };
    // SAFETY: same window.
    unsafe {
        cfg_write16(cfg_phys, off + 0x10, link_control_update(cur, clear, set));
    }
    Ok(cur)
}

/// Max_Read_Request_Size field of Device Control (bits 14:12) — Linux
/// `PCI_EXP_DEVCTL_READRQ`.
pub const DEVCTL_READRQ: u16 = 0x7000;

/// Read-modify-write Device Control (PCIe cap + 0x08): clear `clear`,
/// then set `set`. Returns the value *before* the write — Linux
/// `pcie_capability_clear_and_set_word(dev, PCI_EXP_DEVCTL, clear,
/// set)`. Unlike [`set_device_control`] (OR only) this can lower a
/// field, e.g. the Max_Read_Request_Size encoding.
pub fn clear_and_set_device_control(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    clear: u16,
    set: u16,
) -> Result<u16, PcieCapError> {
    cap.check_live()?;
    let cfg_phys = pcie_cfg_phys(device)?;
    // SAFETY: cap-list walker bounded.
    let off = unsafe { pci_cap::find_cap(device, PCIE_CAP_ID) }
        .map_err(|_| PcieCapError::NotPcie)?
        .ok_or(PcieCapError::NotExpress)?;
    // SAFETY: off + 0x8 < 0x100; aligned 16-bit access.
    let cur = unsafe { cfg_read16(cfg_phys, off + 0x8) };
    // SAFETY: same window.
    unsafe {
        cfg_write16(cfg_phys, off + 0x8, link_control_update(cur, clear, set));
    }
    Ok(cur)
}

/// The Device Control `READRQ` field value Linux's `pcie_set_readrq`
/// (drivers/pci/pci.c) programs for a request size of `rq` bytes:
/// `(ffs(rq) - 8) << 12`, or `None` (Linux `-EINVAL`) unless `rq` is a
/// power of two in 128..=4096. (The `PCIE_BUS_PERFORMANCE` MPS clamp and
/// the `no_inc_mrrs` host-bridge check are Linux bus-policy options NARF
/// does not have.)
pub const fn readrq_field(rq: u32) -> Option<u16> {
    if rq < 128 || rq > 4096 || !rq.is_power_of_two() {
        return None;
    }
    Some(((rq.trailing_zeros() - 7) as u16) << 12)
}

/// `pcie_set_readrq`: program Max_Read_Request_Size to `rq` bytes.
/// `Err(None)` for an invalid size (Linux `-EINVAL`); otherwise the
/// [`clear_and_set_device_control`] result.
pub fn set_readrq(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    rq: u32,
) -> Result<u16, Option<PcieCapError>> {
    let field = readrq_field(rq).ok_or(None)?;
    clear_and_set_device_control(cap, device, DEVCTL_READRQ, field).map_err(Some)
}

/// Pure half of [`clear_and_set_link_control`].
pub const fn link_control_update(cur: u16, clear: u16, set: u16) -> u16 {
    (cur & !clear) | set
}

/// Minimum post-FLR wait before the function may be touched again
/// (PCIe Base §6.6.2: the function may discard requests for
/// 100 ms; Linux `pcie_flr` msleeps this long before polling).
pub const FLR_MIN_WAIT_MS: u64 = 100;
/// Wedge threshold: a function still unresponsive this long after
/// FLR was issued is reported as `FlrTimeout`.
pub const FLR_POLL_TIMEOUT_MS: u64 = 200;

/// Post-FLR poll decision for one observation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FlrPoll {
    /// Still inside the minimum wait, or unresponsive but inside
    /// the wedge threshold: keep waiting.
    Wait,
    /// Minimum wait elapsed and Vendor ID reads back: responsive.
    Ready,
    /// Wedge threshold reached with no Vendor ID readback.
    Timeout,
}

/// Pure half of the post-FLR wait: readiness requires BOTH the
/// §6.6.2 minimum wait to have elapsed AND a Vendor ID readback
/// other than 0xFFFF (the all-ones value an unresponsive function
/// returns). An immediate readback is `Wait`, never `Ready`.
pub const fn flr_poll_decision(elapsed_ms: u64, vendor_id: u16) -> FlrPoll {
    if elapsed_ms < FLR_MIN_WAIT_MS {
        return FlrPoll::Wait;
    }
    if vendor_id != 0xFFFF {
        return FlrPoll::Ready;
    }
    if elapsed_ms >= FLR_POLL_TIMEOUT_MS {
        return FlrPoll::Timeout;
    }
    FlrPoll::Wait
}

/// Issue a Function-Level Reset (FLR) on `device`.
///
/// Steps (PCIe base 5.0 §6.6.2):
///   1. Confirm Device Caps bit 28 (FLR Capable) is set.
///   2. Wait for any in-flight transactions to complete (driver's
///      job — typically by quiescing its queues; here we just spin
///      a bit and assume cooperation).
///   3. Set Device Control bit 15 (Initiate FLR).
///   4. Wait at least 100 ms for the function to complete the reset
///      (PCIe spec mandate).
///   5. Re-read Vendor ID; an unresponsive function returns 0xFFFF.
///
/// Cap-gated on `Cap<BusDeviceCap, Write>` because FLR mutates
/// device state; an `Invoke`-only cap split is a follow-up once the
/// rights system grows the relevant lattice rule.
pub fn function_level_reset(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<(), PcieCapError> {
    cap.check_live()?;

    // 1. FLR-capable check via Device Caps.
    // Derive a Read cap for the snapshot read.
    let read_cap: Cap<BusDeviceCap, Read> = cap.derive()?;
    let snap = read_status(&read_cap, device)?;
    if !snap.flr_supported() {
        return Err(PcieCapError::FlrUnsupported);
    }

    // 3. Set DevCtl.InitiateFLR (bit 15).
    let _ = set_device_control(cap, device, 1 << 15)?;

    // 4. Bounded wait — 100 ms minimum per PCIe Base §6.6.2 (FLR
    // completion); 200 ms wedge threshold. The minimum is a floor,
    // not a target: a function whose Vendor ID reads back
    // immediately is still inside its reset window and may discard
    // requests, so readiness is never reported before
    // `FLR_MIN_WAIT_MS` (Linux `pcie_flr` msleeps 100 ms before
    // polling; `pci_reset::reset_flr` does the same).
    // responsive_spin_until ticks sleep_pumps so cursor/FB stay
    // alive across the post-FLR settle wait.
    let cfg_phys = pcie_cfg_phys(device)?;
    let issued_ns = narf_time::monotonic_ns();
    let elapsed_ms = || narf_time::monotonic_ns().saturating_sub(issued_ns) / 1_000_000;
    let _ = narf_scheduler::responsive_spin_until(
        || {
            // SAFETY: identity-mapped ECAM; offset 0x00 = Vendor ID.
            let vid = unsafe { cfg_read16(cfg_phys, 0x00) };
            matches!(flr_poll_decision(elapsed_ms(), vid), FlrPoll::Ready)
        },
        narf_time::Deadline::after_ms(FLR_POLL_TIMEOUT_MS),
    );
    // SAFETY: same ECAM window; offset 0x00 = Vendor ID.
    let vid = unsafe { cfg_read16(cfg_phys, 0x00) };
    match flr_poll_decision(elapsed_ms(), vid) {
        FlrPoll::Ready => Ok(()),
        FlrPoll::Wait | FlrPoll::Timeout => Err(PcieCapError::FlrTimeout),
    }
}

#[inline]
fn pcie_cfg_phys(device: &BusDevice) -> Result<PhysAddr, PcieCapError> {
    match device.kind {
        BusKind::Pcie { cfg_phys, .. } => Ok(cfg_phys),
        _ => Err(PcieCapError::NotPcie),
    }
}

// ── helpers ─────────────────────────────────────────────────────────

#[inline]
unsafe fn cfg_read16(cfg: PhysAddr, off: u64) -> u16 {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller asserts the slot is readable + 2-byte aligned.
    let v = unsafe {
        match crate::ecam::ptr_for(cfg, off) {
            Some(p) => core::ptr::read_volatile(p as *const u16),
            None => u16::MAX,
        }
    };
    compiler_fence(Ordering::SeqCst);
    v
}

#[inline]
unsafe fn cfg_read32(cfg: PhysAddr, off: u64) -> u32 {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller asserts the slot is readable + 4-byte aligned.
    let v = unsafe {
        match crate::ecam::ptr_for(cfg, off) {
            Some(p) => core::ptr::read_volatile(p as *const u32),
            None => u32::MAX,
        }
    };
    compiler_fence(Ordering::SeqCst);
    v
}

#[inline]
unsafe fn cfg_write16(cfg: PhysAddr, off: u64, value: u16) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller asserts the slot is writable + aligned.
    unsafe {
        if let Some(p) = crate::ecam::ptr_for(cfg, off) {
            core::ptr::write_volatile(p as *mut u16, value);
        };
    }
    compiler_fence(Ordering::SeqCst);
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_flr_poll_enforces_minimum_wait() -> TestResult {
        // An immediate Vendor ID readback is still inside the
        // §6.6.2 reset window: never Ready before 100 ms.
        if flr_poll_decision(0, 0x8086) != FlrPoll::Wait
            || flr_poll_decision(99, 0x8086) != FlrPoll::Wait
        {
            return TestResult::Fail("FLR readiness reported inside the 100 ms minimum wait");
        }
        if flr_poll_decision(100, 0x8086) != FlrPoll::Ready
            || flr_poll_decision(150, 0x8086) != FlrPoll::Ready
        {
            return TestResult::Fail("FLR readiness not reported after minimum wait + readback");
        }
        // No readback: Wait inside the wedge threshold, Timeout at it.
        if flr_poll_decision(100, 0xFFFF) != FlrPoll::Wait
            || flr_poll_decision(199, 0xFFFF) != FlrPoll::Wait
            || flr_poll_decision(200, 0xFFFF) != FlrPoll::Timeout
        {
            return TestResult::Fail("FLR wedge-threshold decision drift");
        }
        if FLR_MIN_WAIT_MS != 100 || FLR_POLL_TIMEOUT_MS != 200 {
            return TestResult::Fail("FLR wait constants drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_express", smoke_flr_poll_enforces_minimum_wait);

    fn smoke_flr_supported_bit() -> TestResult {
        let mut status = PcieStatus {
            device_caps: 0,
            device_control: 0,
            device_status: 0,
            link_caps: 0,
            link_status: 0,
        };
        if status.flr_supported() {
            return TestResult::Fail("FLR reported supported with Device Caps clear");
        }
        status.device_caps = 1 << 28;
        if !status.flr_supported() {
            return TestResult::Fail("FLR not reported supported with Device Caps bit 28 set");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_express", smoke_flr_supported_bit);

    fn smoke_aspm_policy_reconciliation() -> TestResult {
        // Link Caps ASPM Support enumeration at bits[11:10].
        let caps = |v: u32| v << LNKCAP_ASPMS_SHIFT;
        if aspm_support(caps(0)) != (false, false)
            || aspm_support(caps(1)) != (true, false)
            || aspm_support(caps(2)) != (false, true)
            || aspm_support(caps(3)) != (true, true)
        {
            return TestResult::Fail("ASPM Support enumeration decode drift");
        }
        // Firmware default never touches ASPMC.
        if aspm_policy_aspmc(AspmPolicy::FirmwareDefault, caps(3), Some(caps(3))).is_some() {
            return TestResult::Fail("firmware-default policy must leave ASPMC alone");
        }
        // Performance disables even where both ends support all.
        if aspm_policy_aspmc(AspmPolicy::Performance, caps(3), Some(caps(3))) != Some(0) {
            return TestResult::Fail("performance policy must clear ASPMC");
        }
        // Powersave intersects both ends: bridge L1-only drops L0s.
        if aspm_policy_aspmc(AspmPolicy::Powersave, caps(3), Some(caps(2))) != Some(ASPMC_L1) {
            return TestResult::Fail("powersave must intersect endpoint and bridge support");
        }
        // Endpoint L0s-only behind an L1-only bridge: nothing common.
        if aspm_policy_aspmc(AspmPolicy::Powersave, caps(1), Some(caps(2))) != Some(0) {
            return TestResult::Fail("disjoint ASPM support must enable nothing");
        }
        // L1Only never enables L0s; RC-integrated endpoint needs
        // no bridge.
        if aspm_policy_aspmc(AspmPolicy::L1Only, caps(3), None) != Some(ASPMC_L1)
            || aspm_policy_aspmc(AspmPolicy::Powersave, caps(3), None) != Some(ASPMC_L0S | ASPMC_L1)
        {
            return TestResult::Fail("L1Only / RC-integrated reconciliation drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_express", smoke_aspm_policy_reconciliation);
}
