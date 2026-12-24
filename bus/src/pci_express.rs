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

/// ASPM Support field of Link Capabilities (bits[11:10]) — Linux
/// `PCI_EXP_LNKCAP_ASPMS`: 0 = none, 1 = L0s, 2 = L1, 3 = both.
/// The encoding matches the ASPM Control field bit-for-bit, which
/// is what makes the policy intersection below a plain AND.
pub const LNKCAP_ASPMS_SHIFT: u32 = 10;
pub const LNKCAP_ASPMS_MASK: u32 = 0x3 << LNKCAP_ASPMS_SHIFT;

/// Platform ASPM policy — Linux `aspm_policy`
/// (drivers/pci/pcie/aspm.c), the same names the
/// `/sys/module/pcie_aspm/parameters/policy` file already prints
/// (`power::pcie_aspm_param`), which today reports `default` with
/// the OS not in control. This is the decision layer that file's
/// write side and a probe-time programmer consume.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AspmPolicy {
    /// Leave firmware's ASPM programming untouched.
    Default,
    /// Enable every link state both ends support.
    Powersave,
    /// L1 only: L0s exit latency hurts more than it saves on
    /// latency-sensitive links (Linux `POLICY_POWERSAVE` enables
    /// both; `powersupersave` is the L1-only one — named here for
    /// what it does, mapped at the sysfs boundary).
    L1Only,
    /// Disable ASPM on the link.
    Performance,
}

/// The ASPM Control field a policy programs for one link, from the
/// endpoint and upstream-bridge Link Capabilities. A state is
/// enabled only when BOTH ends advertise it (Linux
/// `pcie_aspm_cap_init` intersects `aspm_support` the same way);
/// `Default` returns `None` — firmware's choice stands, which is
/// also the only safe answer when either capability read is
/// absent (all-ones / zero from a missing function).
pub const fn aspm_policy_control(
    policy: AspmPolicy,
    endpoint_lnkcap: u32,
    bridge_lnkcap: u32,
) -> Option<u16> {
    if endpoint_lnkcap == 0 || endpoint_lnkcap == u32::MAX {
        return None;
    }
    if bridge_lnkcap == 0 || bridge_lnkcap == u32::MAX {
        return None;
    }
    let supported = ((endpoint_lnkcap & LNKCAP_ASPMS_MASK) >> LNKCAP_ASPMS_SHIFT)
        & ((bridge_lnkcap & LNKCAP_ASPMS_MASK) >> LNKCAP_ASPMS_SHIFT);
    match policy {
        AspmPolicy::Default => None,
        AspmPolicy::Powersave => Some(supported as u16),
        AspmPolicy::L1Only => Some((supported & 0x2) as u16),
        AspmPolicy::Performance => Some(0),
    }
}

/// Apply a platform ASPM policy to one link (#1849): compute the
/// ASPM Control field from both ends' Link Capabilities
/// ([`aspm_policy_control`], #4352) and program it on BOTH the
/// endpoint and the upstream bridge — Linux `pcie_aspm` programs
/// both ends, and a state enabled on one end only does not enter.
/// Returns the programmed field, or `None` when the policy leaves
/// firmware's programming untouched (`Default`, or a capability
/// read absent) — safe to offer at probe. The decision existed
/// with no programmer; ASPM state stayed firmware's choice.
pub fn apply_aspm_policy(
    cap: &Cap<BusDeviceCap, Write>,
    policy: AspmPolicy,
    endpoint: &BusDevice,
    bridge: &BusDevice,
) -> Result<Option<u16>, PcieCapError> {
    cap.check_live()?;
    let read_cap: Cap<BusDeviceCap, Read> = cap.derive()?;
    let endpoint_caps = read_status(&read_cap, endpoint)?.link_caps;
    let bridge_caps = read_status(&read_cap, bridge)?.link_caps;
    let Some(field) = aspm_policy_control(policy, endpoint_caps, bridge_caps) else {
        return Ok(None);
    };
    clear_and_set_link_control(cap, endpoint, LNKCTL_ASPMC, field)?;
    clear_and_set_link_control(cap, bridge, LNKCTL_ASPMC, field)?;
    Ok(Some(field))
}

/// The platform ASPM policy in force (#1849), as an
/// [`AspmPolicy`] discriminant. `Default` at boot: firmware's
/// programming stands until platform code (boot parameter or the
/// sysfs policy write side, Linux
/// `/sys/module/pcie_aspm/parameters/policy`) selects otherwise —
/// the same default Linux ships when the OS is not handed ASPM
/// control. Probe-time programming reads this, so a policy set
/// before enumeration reaches every link `pcieport` probes.
static ASPM_POLICY: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

impl AspmPolicy {
    const fn discriminant(self) -> u8 {
        match self {
            AspmPolicy::Default => 0,
            AspmPolicy::Powersave => 1,
            AspmPolicy::L1Only => 2,
            AspmPolicy::Performance => 3,
        }
    }

    const fn from_discriminant(value: u8) -> Self {
        match value {
            1 => AspmPolicy::Powersave,
            2 => AspmPolicy::L1Only,
            3 => AspmPolicy::Performance,
            _ => AspmPolicy::Default,
        }
    }

    /// The Linux policy name (`aspm_policy` strings in
    /// drivers/pci/pcie/aspm.c): `default`, `performance`,
    /// `powersave`, `powersupersave` (the L1-only policy).
    pub const fn name(self) -> &'static str {
        match self {
            AspmPolicy::Default => "default",
            AspmPolicy::Powersave => "powersave",
            AspmPolicy::L1Only => "powersupersave",
            AspmPolicy::Performance => "performance",
        }
    }

    /// Parse a Linux policy name, as written to the sysfs policy
    /// file or `pcie_aspm.policy=`; trailing newline tolerated.
    /// Unknown names refuse (`None`) rather than silently
    /// selecting a policy the writer did not ask for.
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim() {
            "default" => Some(AspmPolicy::Default),
            "powersave" => Some(AspmPolicy::Powersave),
            "powersupersave" => Some(AspmPolicy::L1Only),
            "performance" => Some(AspmPolicy::Performance),
            _ => None,
        }
    }
}

/// The platform ASPM policy currently in force.
pub fn aspm_policy() -> AspmPolicy {
    AspmPolicy::from_discriminant(ASPM_POLICY.load(core::sync::atomic::Ordering::Acquire))
}

/// Select the platform ASPM policy. Links probed afterwards are
/// programmed at probe; already-probed links keep their state
/// until the sysfs write side re-applies (Linux re-applies to
/// every link on a policy write — that walk is the remainder).
pub fn set_aspm_policy(policy: AspmPolicy) {
    ASPM_POLICY.store(policy.discriminant(), core::sync::atomic::Ordering::Release);
}

/// Links whose ASPM Control field probe-time policy programming
/// wrote (#1849).
pub static ASPM_POLICY_APPLIED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Apply the platform ASPM policy to every link below `bridge`
/// (#1849): each endpoint function on the bridge's secondary bus
/// gets [`apply_aspm_policy`] against the bridge. This is the
/// probe-time caller the decision + programmer lacked — without
/// it ASPM state stayed firmware's choice on every link and each
/// driver saved/restored around a state nobody owned. Returns
/// how many links were programmed; `Default` programs none and
/// touches nothing. A function without a PCIe capability is
/// skipped, not fatal: one legacy function below a port must not
/// block policy for its siblings.
pub fn apply_aspm_policy_downstream(
    cap: &Cap<BusDeviceCap, Write>,
    bridge: &BusDevice,
    endpoints: &[BusDevice],
) -> usize {
    let policy = aspm_policy();
    if policy == AspmPolicy::Default {
        return 0;
    }
    let mut applied = 0;
    for endpoint in endpoints {
        if matches!(
            apply_aspm_policy(cap, policy, endpoint, bridge),
            Ok(Some(_))
        ) {
            applied += 1;
            ASPM_POLICY_APPLIED_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
    applied
}

/// Re-apply the platform ASPM policy to every enumerated link
/// (#1849): the sysfs policy write side (Linux
/// `pcie_aspm_set_policy` walks every link on a policy change).
/// Each bridge's links are programmed through a cap claimed for
/// that bridge via the registry authority — no new ungated mint.
/// Returns how many links were programmed.
pub fn reapply_aspm_policy_all() -> usize {
    if aspm_policy() == AspmPolicy::Default {
        return 0;
    }
    let authority = crate::registry::bootstrap_registry_authority();
    let mut applied = 0;
    for bridge in crate::registry::devices() {
        let Some((secondary, _)) = crate::pci::bridge_bus_range(&bridge) else {
            continue;
        };
        let endpoints: alloc::vec::Vec<BusDevice> = crate::pci_cfg::subordinates(&bridge)
            .into_iter()
            .filter(|d| matches!(d.addr, crate::BusAddr::Pcie(a) if a.bus == secondary))
            .collect();
        if endpoints.is_empty() {
            continue;
        }
        // `_OSC`: links under a root whose negotiation failed keep the
        // firmware's ASPM setting (Linux `no_aspm` makes
        // `pcie_aspm_set_policy` refuse).
        if !crate::pci_osc::aspm_allowed(bridge.addr) {
            continue;
        }
        if let Ok((_, cap)) = crate::registry::claim_device_cap(&authority, bridge.addr) {
            applied += apply_aspm_policy_downstream(&cap, &bridge, &endpoints);
        }
    }
    applied
}

/// Driver ASPM save/disable (issue #1849): a driver that
/// must quiesce ASPM around firmware download (ath11k
/// shape) saves the current ASPM Control field and
/// disables it through the platform-policy owner instead
/// of open-coding Link Control RMW. Returns the saved
/// field for [`aspm_restore`]. Linux drivers use
/// `pcie_aspm_pm_state_change` / link-state save-restore
/// for the same contract.
pub fn aspm_save_and_disable(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<u16, PcieCapError> {
    let prev = clear_and_set_link_control(cap, device, LNKCTL_ASPMC, 0)?;
    Ok(prev & LNKCTL_ASPMC)
}

/// Driver ASPM restore (issue #1849): put back the field
/// [`aspm_save_and_disable`] saved — but only the bits
/// the platform policy in force allows, so a driver
/// restore cannot re-enable a state a `performance`
/// policy write disabled while it was away. Under
/// `Default` the saved field stands verbatim.
pub fn aspm_restore(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    saved: u16,
) -> Result<u16, PcieCapError> {
    let allowed = match aspm_policy() {
        AspmPolicy::Default | AspmPolicy::Powersave => LNKCTL_ASPMC,
        AspmPolicy::L1Only => 0x2,
        AspmPolicy::Performance => 0,
    };
    let field = saved & allowed;
    clear_and_set_link_control(cap, device, LNKCTL_ASPMC, field)?;
    Ok(field)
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

/// Device Status Transactions Pending (`PCI_EXP_DEVSTA_TRPND`,
/// bit 5): the function still has non-posted transactions
/// outstanding.
pub const DEVSTA_TRPND: u16 = 0x0020;
/// Bounded pre-FLR quiesce wait, mirroring Linux
/// `pci_wait_for_pending`'s 0/100/200/400 ms reads (700 ms total).
pub const FLR_PENDING_WAIT_MS: u64 = 700;

/// Pure half of the pre-FLR quiesce wait (#1850 step 2): FLR may
/// be issued once Transactions Pending clears; while it is set
/// the wait continues until the bounded window expires, after
/// which FLR is issued anyway — Linux `pcie_flr` ignores
/// `pci_wait_for_pending`'s result the same way, because a wedged
/// function is exactly the one FLR exists for. An all-ones
/// Device Status (function gone) never reads as quiesced.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FlrPending {
    /// Transactions Pending clear: issue FLR now.
    Quiesced,
    /// Still pending inside the bounded window: keep waiting.
    Wait,
    /// Window expired with transactions still pending: issue
    /// FLR anyway (wedged-function path).
    IssueAnyway,
}

pub const fn flr_pending_decision(devsta: u16, elapsed_ms: u64) -> FlrPending {
    if devsta != u16::MAX && devsta & DEVSTA_TRPND == 0 {
        return FlrPending::Quiesced;
    }
    if elapsed_ms >= FLR_PENDING_WAIT_MS {
        return FlrPending::IssueAnyway;
    }
    FlrPending::Wait
}

/// Issue a Function-Level Reset (FLR) on `device`.
///
/// Steps (PCIe base 5.0 §6.6.2):
///   1. Confirm Device Caps bit 28 (FLR Capable) is set.
///   2. Wait for Transactions Pending to clear (bounded;
///      [`flr_pending_decision`]) — the queue quiesce itself
///      remains the driver's job.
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

    // 2. Quiesce: bounded wait for Transactions Pending to
    // clear before issuing FLR (#1850). `pci_reset::reset_flr`
    // already waits; this path assumed cooperation and issued
    // into in-flight transactions.
    let cfg_phys = pcie_cfg_phys(device)?;
    // SAFETY: cap-list walker bounded.
    let off = unsafe { pci_cap::find_cap(device, PCIE_CAP_ID) }
        .map_err(|_| PcieCapError::NotPcie)?
        .ok_or(PcieCapError::NotExpress)?;
    let wait_start_ns = narf_time::monotonic_ns();
    let _ = narf_scheduler::responsive_spin_until(
        || {
            // SAFETY: off + 0xA < 0x100; aligned 16-bit access.
            let devsta = unsafe { cfg_read16(cfg_phys, off + 0xA) };
            let elapsed_ms = narf_time::monotonic_ns().saturating_sub(wait_start_ns) / 1_000_000;
            !matches!(flr_pending_decision(devsta, elapsed_ms), FlrPending::Wait)
        },
        narf_time::Deadline::after_ms(FLR_PENDING_WAIT_MS),
    );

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

/// `PCI_EXT_CAP_ID_LTR` — Latency Tolerance Reporting extended
/// capability (PCIe base §7.8.2).
pub const EXT_CAP_ID_LTR: u16 = 0x0018;
/// `PCI_LTR_MAX_SNOOP_LAT` offset within the LTR capability; the
/// max non-snoop latency word follows it.
pub const LTR_MAX_SNOOP_LAT: u64 = 0x04;
/// `PCI_LTR_MAX_NOSNOOP_LAT` offset within the LTR capability.
pub const LTR_MAX_NOSNOOP_LAT: u64 = 0x06;

/// Largest latency the LTR word can report with a defined
/// scale: value 0x3ff at scale 5 (33.554 ms units). Scales 6/7
/// are reserved, so requests past this saturate here instead of
/// encoding a reserved scale.
const LTR_MAX_NS: u64 = 0x3ff * 33_554_432;

/// Encode `ns` as an LTR latency word via the merged
/// [`crate::pci_link::LtrLatency`] codec (#4349), clamping to
/// [`LTR_MAX_NS`] first so saturation lands on scale 5 and the
/// reserved scales 6/7 are never programmed. 0 ns encodes 0
/// (no tolerance reported), matching a zeroed register.
fn ltr_word(ns: u64) -> u16 {
    crate::pci_link::LtrLatency::from_nanos(ns.min(LTR_MAX_NS), false)
        .map_or((5 << 10) | 0x3ff, |lat| lat.encode())
}

/// Program Latency Tolerance Reporting on `device`: write the
/// max snoop / non-snoop latency words in the LTR extended
/// capability and set `DEVCTL2_LTR_EN` when Device Caps 2
/// advertises the mechanism. Returns `Ok(false)` — touching
/// nothing — when the function has no LTR capability or does
/// not advertise the mechanism, so callers can offer it
/// unconditionally at probe. CLKREQ#/L1-substate policy stays
/// with the platform (#1848 remainder); this only makes the
/// latency values programmable, which previously only the VMD
/// quirk in `device_link` could do, for one bridge family.
pub fn program_ltr(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    max_snoop_ns: u64,
    max_nosnoop_ns: u64,
) -> Result<bool, PcieCapError> {
    cap.check_live()?;
    let cfg_phys = pcie_cfg_phys(device)?;
    // SAFETY: cap-list walker bounded; cfg-space reads aligned.
    let off = unsafe { pci_cap::find_cap(device, PCIE_CAP_ID) }
        .map_err(|_| PcieCapError::NotPcie)?
        .ok_or(PcieCapError::NotExpress)?;
    // Device Caps 2 / Control 2 exist only on PCIe cap v2+.
    // SAFETY: off + 0x2a < 0x100 by spec for v2 caps; the version
    // check below gates the reads that matter.
    let (version, devcap2) = unsafe {
        (
            cfg_read16(cfg_phys, off + 0x2) & 0xf,
            cfg_read32(cfg_phys, off + 0x24),
        )
    };
    if version < 2 || devcap2 & crate::pci_cfg::exp::DEVCAP2_LTR == 0 {
        return Ok(false);
    }
    let read = cap
        .derive::<Read>()
        .map_err(|_| PcieCapError::AuthorityRevoked)?;
    let Some(hdr) = crate::pci_cap_ext::find_cap(&read, device, EXT_CAP_ID_LTR)
        .map_err(|_| PcieCapError::NotPcie)?
    else {
        return Ok(false);
    };
    if hdr.offset + LTR_MAX_NOSNOOP_LAT + 2 > 0x1000 {
        return Ok(false);
    }
    // SAFETY: bounded LTR latency words inside the extended cap
    // the walker just validated; aligned 16-bit accesses.
    unsafe {
        cfg_write16(
            cfg_phys,
            hdr.offset + LTR_MAX_SNOOP_LAT,
            ltr_word(max_snoop_ns),
        );
        cfg_write16(
            cfg_phys,
            hdr.offset + LTR_MAX_NOSNOOP_LAT,
            ltr_word(max_nosnoop_ns),
        );
        let ctl2 = cfg_read16(cfg_phys, off + 0x28);
        cfg_write16(
            cfg_phys,
            off + 0x28,
            ctl2 | crate::pci_cfg::exp::DEVCTL2_LTR_EN,
        );
    }
    Ok(true)
}

/// Enable LTR on `device` preserving firmware's latency
/// words (#1848): set `DEVCTL2_LTR_EN` when the function
/// advertises the mechanism and carries an LTR capability,
/// without overwriting the max snoop/non-snoop values
/// firmware programmed — Linux `pci_enable_ltr` likewise
/// only flips the enable when the platform already set
/// latencies. `Ok(false)` touches nothing when absent, so
/// probe may offer it unconditionally. This is the
/// probe-time caller [`program_ltr`] lacked: values stay
/// firmware's, the mechanism actually turns on.
pub fn enable_ltr(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<bool, PcieCapError> {
    cap.check_live()?;
    let cfg_phys = pcie_cfg_phys(device)?;
    // SAFETY: cap-list walker bounded; cfg-space reads aligned.
    let off = unsafe { pci_cap::find_cap(device, PCIE_CAP_ID) }
        .map_err(|_| PcieCapError::NotPcie)?
        .ok_or(PcieCapError::NotExpress)?;
    // SAFETY: off + 0x2a < 0x100 by spec for v2 caps.
    let (version, devcap2) = unsafe {
        (
            cfg_read16(cfg_phys, off + 0x2) & 0xf,
            cfg_read32(cfg_phys, off + 0x24),
        )
    };
    if version < 2 || devcap2 & crate::pci_cfg::exp::DEVCAP2_LTR == 0 {
        return Ok(false);
    }
    let read = cap
        .derive::<Read>()
        .map_err(|_| PcieCapError::AuthorityRevoked)?;
    if crate::pci_cap_ext::find_cap(&read, device, EXT_CAP_ID_LTR)
        .map_err(|_| PcieCapError::NotPcie)?
        .is_none()
    {
        return Ok(false);
    }
    // SAFETY: bounded Device Control 2 inside the PCIe cap.
    unsafe {
        let ctl2 = cfg_read16(cfg_phys, off + 0x28);
        cfg_write16(
            cfg_phys,
            off + 0x28,
            ctl2 | crate::pci_cfg::exp::DEVCTL2_LTR_EN,
        );
    }
    LTR_ENABLED_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    Ok(true)
}

/// Functions whose LTR mechanism probe-time programming
/// enabled (#1848).
pub static LTR_ENABLED_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Offer LTR enable to every endpoint below `bridge`
/// (#1848), the probe-time caller in `pcieport`.
pub fn enable_ltr_downstream(cap: &Cap<BusDeviceCap, Write>, endpoints: &[BusDevice]) -> usize {
    endpoints
        .iter()
        .filter(|e| matches!(enable_ltr(cap, e), Ok(true)))
        .count()
}

/// Apply the CLKREQ# decision ([`crate::pci_link::clkreq_enable`],
/// #1848) to the bridge end of a link: read both ends' Link
/// Capabilities and the bridge's Link Control, and set
/// `LNKCTL_CLKREQ_EN` on the bridge only when both ends advertise
/// CLKPM and ASPM L1 is programmed. Returns `Ok(true)` when the
/// bit was set (or already set), `Ok(false)` when the decision
/// leaves the link untouched — safe to offer unconditionally at
/// probe, like [`program_ltr`]. The decision existed since #4349
/// with no programmer; clock power management could never turn on.
pub fn apply_clkreq(
    cap: &Cap<BusDeviceCap, Write>,
    endpoint: &BusDevice,
    bridge: &BusDevice,
) -> Result<bool, PcieCapError> {
    cap.check_live()?;
    let read_cap: Cap<BusDeviceCap, Read> = cap.derive()?;
    let endpoint_caps = read_status(&read_cap, endpoint)?.link_caps;
    let bridge_status = read_status(&read_cap, bridge)?;
    // Link Control is not in the snapshot; read it directly
    // (a zero-mask RMW write-back could re-trigger RW1S bits).
    let bridge_cfg = pcie_cfg_phys(bridge)?;
    // SAFETY: cap-list walker bounded.
    let bridge_off = unsafe { pci_cap::find_cap(bridge, PCIE_CAP_ID) }
        .map_err(|_| PcieCapError::NotPcie)?
        .ok_or(PcieCapError::NotExpress)?;
    // SAFETY: off + 0x10 < 0x100; aligned 16-bit access.
    let bridge_ctl = unsafe { cfg_read16(bridge_cfg, bridge_off + 0x10) };
    let Some(want) =
        crate::pci_link::clkreq_enable(endpoint_caps, bridge_status.link_caps, bridge_ctl)
    else {
        return Ok(false);
    };
    if want != bridge_ctl {
        clear_and_set_link_control(cap, bridge, 0, crate::pci_link::LNKCTL_CLKREQ_EN)?;
    }
    Ok(true)
}

/// `PCI_EXT_CAP_ID_L1SS` — L1 PM Substates extended capability
/// (PCIe Base §7.8.2).
pub const EXT_CAP_ID_L1SS: u16 = 0x001e;
/// `PCI_L1SS_CAP` offset within the L1SS capability.
pub const L1SS_CAP: u64 = 0x04;
/// `PCI_L1SS_CTL1` offset within the L1SS capability.
pub const L1SS_CTL1: u64 = 0x08;

/// Links whose L1 substates probe-time programming enabled
/// (#1848).
pub static L1SS_ENABLED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Apply the L1-substate decision
/// ([`crate::pci_link::l1ss_aspm_enable`], #1848) to one link:
/// read both ends' L1SS Capabilities and the bridge's Link
/// Control, and program the common ASPM L1.1/L1.2 enables into
/// Control 1 on BOTH ends — a substate enabled on one end only
/// does not enter. Timing fields stay firmware's. Returns
/// `Ok(true)` when substates were enabled, `Ok(false)` when the
/// decision leaves the link untouched (no L1SS cap on either
/// end, no ASPM L1 programmed, no common substate) — safe to
/// offer unconditionally at probe, like [`apply_clkreq`].
pub fn apply_l1ss(
    cap: &Cap<BusDeviceCap, Write>,
    endpoint: &BusDevice,
    bridge: &BusDevice,
) -> Result<bool, PcieCapError> {
    cap.check_live()?;
    let read_cap: Cap<BusDeviceCap, Read> = cap.derive()?;
    let endpoint_hdr = crate::pci_cap_ext::find_cap(&read_cap, endpoint, EXT_CAP_ID_L1SS)
        .map_err(|_| PcieCapError::NotPcie)?;
    let bridge_hdr = crate::pci_cap_ext::find_cap(&read_cap, bridge, EXT_CAP_ID_L1SS)
        .map_err(|_| PcieCapError::NotPcie)?;
    let (Some(endpoint_hdr), Some(bridge_hdr)) = (endpoint_hdr, bridge_hdr) else {
        return Ok(false);
    };
    if endpoint_hdr.offset + L1SS_CTL1 + 4 > 0x1000 || bridge_hdr.offset + L1SS_CTL1 + 4 > 0x1000 {
        return Ok(false);
    }
    let endpoint_cfg = pcie_cfg_phys(endpoint)?;
    let bridge_cfg = pcie_cfg_phys(bridge)?;
    // SAFETY: cap-list walker bounded.
    let bridge_off = unsafe { pci_cap::find_cap(bridge, PCIE_CAP_ID) }
        .map_err(|_| PcieCapError::NotPcie)?
        .ok_or(PcieCapError::NotExpress)?;
    // SAFETY: bounded L1SS capability registers the walker just
    // validated; aligned accesses inside the ECAM window.
    let (endpoint_cap, bridge_cap, bridge_ctl) = unsafe {
        (
            cfg_read32(endpoint_cfg, endpoint_hdr.offset + L1SS_CAP),
            cfg_read32(bridge_cfg, bridge_hdr.offset + L1SS_CAP),
            cfg_read16(bridge_cfg, bridge_off + 0x10),
        )
    };
    let Some(enable) = crate::pci_link::l1ss_aspm_enable(endpoint_cap, bridge_cap, bridge_ctl)
    else {
        return Ok(false);
    };
    // SAFETY: as above; Control 1 RMW preserves PCIPM/threshold.
    unsafe {
        for (cfg, hdr) in [(endpoint_cfg, endpoint_hdr), (bridge_cfg, bridge_hdr)] {
            let ctl1 = cfg_read32(cfg, hdr.offset + L1SS_CTL1);
            cfg_write32(
                cfg,
                hdr.offset + L1SS_CTL1,
                crate::pci_link::l1ss_ctl1_with_aspm(ctl1, enable),
            );
        }
    }
    L1SS_ENABLED_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    Ok(true)
}

/// Offer the link-power programmers to every link below `bridge`
/// (#1848): CLKREQ# ([`apply_clkreq`]) and L1 substates
/// ([`apply_l1ss`]) for each endpoint on the secondary bus.
/// Both decisions gate on ASPM L1 being programmed, so this is
/// a no-op until the platform ASPM policy (#1849) enables L1 —
/// the probe-time caller both programmers lacked. Returns how
/// many links got CLKREQ# or substates enabled.
pub fn apply_link_power_downstream(
    cap: &Cap<BusDeviceCap, Write>,
    bridge: &BusDevice,
    endpoints: &[BusDevice],
) -> usize {
    let mut applied = 0;
    for endpoint in endpoints {
        let clkreq = matches!(apply_clkreq(cap, endpoint, bridge), Ok(true));
        let l1ss = matches!(apply_l1ss(cap, endpoint, bridge), Ok(true));
        if clkreq || l1ss {
            applied += 1;
        }
    }
    applied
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
unsafe fn cfg_write32(cfg: PhysAddr, off: u64, value: u32) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller asserts the slot is writable + aligned.
    unsafe {
        if let Some(p) = crate::ecam::ptr_for(cfg, off) {
            core::ptr::write_volatile(p as *mut u32, value);
        };
    }
    compiler_fence(Ordering::SeqCst);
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

    fn smoke_flr_pending_decision() -> TestResult {
        if flr_pending_decision(0, 0) != FlrPending::Quiesced
            || flr_pending_decision(DEVSTA_TRPND, 0) != FlrPending::Wait
            || flr_pending_decision(DEVSTA_TRPND, FLR_PENDING_WAIT_MS - 1) != FlrPending::Wait
            || flr_pending_decision(DEVSTA_TRPND, FLR_PENDING_WAIT_MS) != FlrPending::IssueAnyway
            || flr_pending_decision(u16::MAX, 0) != FlrPending::Wait
        {
            return TestResult::Fail("FLR pending decision drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_express", smoke_flr_pending_decision);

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

    fn smoke_aspm_policy_control() -> TestResult {
        let both = 0x3 << LNKCAP_ASPMS_SHIFT;
        let l1_only = 0x2 << LNKCAP_ASPMS_SHIFT;
        let l0s_only = 0x1 << LNKCAP_ASPMS_SHIFT;
        // Powersave enables the intersection of both ends.
        if aspm_policy_control(AspmPolicy::Powersave, both, both) != Some(0x3)
            || aspm_policy_control(AspmPolicy::Powersave, both, l1_only) != Some(0x2)
            || aspm_policy_control(AspmPolicy::Powersave, l0s_only, l1_only) != Some(0)
        {
            return TestResult::Fail("ASPM powersave must intersect both ends' support");
        }
        if aspm_policy_control(AspmPolicy::L1Only, both, both) != Some(0x2)
            || aspm_policy_control(AspmPolicy::Performance, both, both) != Some(0)
        {
            return TestResult::Fail("ASPM L1-only/performance control drift");
        }
        // Default never touches firmware state; absent reads neither.
        if aspm_policy_control(AspmPolicy::Default, both, both).is_some()
            || aspm_policy_control(AspmPolicy::Powersave, 0, both).is_some()
            || aspm_policy_control(AspmPolicy::Powersave, both, u32::MAX).is_some()
        {
            return TestResult::Fail("ASPM default/absent must leave the link untouched");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_express", smoke_aspm_policy_control);

    fn smoke_aspm_policy_names() -> TestResult {
        // Linux policy names round-trip; unknown names refuse.
        for policy in [
            AspmPolicy::Default,
            AspmPolicy::Powersave,
            AspmPolicy::L1Only,
            AspmPolicy::Performance,
        ] {
            if AspmPolicy::parse(policy.name()) != Some(policy) {
                return TestResult::Fail("ASPM policy name must round-trip");
            }
        }
        if AspmPolicy::parse("powersupersave\n") != Some(AspmPolicy::L1Only)
            || AspmPolicy::parse("aggressive").is_some()
            || AspmPolicy::parse("").is_some()
        {
            return TestResult::Fail("ASPM policy parse drift");
        }
        // The platform policy defaults to Default (firmware's
        // choice stands) and the setter is observable. Restore
        // the prior value: other fixtures share this static.
        let prior = aspm_policy();
        set_aspm_policy(AspmPolicy::Powersave);
        let observed = aspm_policy();
        set_aspm_policy(prior);
        if observed != AspmPolicy::Powersave || aspm_policy() != prior {
            return TestResult::Fail("ASPM platform policy state drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_express", smoke_aspm_policy_names);

    fn smoke_ltr_word_saturates_at_defined_scale() -> TestResult {
        // 0 = no tolerance; 3145728 ns, the VMD quirk word 0x1003
        // (3 at scale 4), encodes exactly at the smallest scale that
        // holds it: 96 at scale 3 (32768 ns units).
        let quirk_ns = crate::pci_link::LtrLatency::decode(0x1003).nanos();
        if ltr_word(0) != 0
            || ltr_word(500) != 500
            || quirk_ns != 3_145_728
            || ltr_word(quirk_ns) != (3 << 10) | 96
        {
            return TestResult::Fail("LTR word encode drift");
        }
        // Rounding up never understates the requested tolerance.
        for ns in [1u64, 1023, 1024, 1025, 100_000, 1_000_000, 33_000_000] {
            if crate::pci_link::LtrLatency::decode(ltr_word(ns)).nanos() < ns {
                return TestResult::Fail("LTR encode must not understate the tolerance");
            }
        }
        // Past the defined-scale maximum: saturate at scale 5,
        // never a reserved scale 6/7.
        if ltr_word(u64::MAX) != (5 << 10) | 0x3ff {
            return TestResult::Fail("LTR encode must saturate at scale 5 value 0x3ff");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_express", smoke_ltr_word_saturates_at_defined_scale);
}
