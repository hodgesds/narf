// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Endpoint PCI Power Management Event registers.
//!
//! This is a child of `pci`, not a PCIe Root Port service. The caller owns
//! the endpoint's configuration authority and serializes PMCSR with its
//! power-state writer. A successful arm does not prove a platform wake route.
//! Linux: `drivers/pci/pci.c::{pci_pme_capable,__pci_pme_active}` and
//! `include/uapi/linux/pci_regs.h`.

use narf_capabilities::{Cap, CapError, CapOp, Read, Write};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use super::{cfg_read16, cfg_write16, pcie_cfg_phys, pmcsr_offset, PciError};
use crate::device::BusDevice;
use crate::registry::BusDeviceCap;
use crate::BusAddr;

#[cfg(feature = "kernel-test")]
#[path = "pci_pme_fault.rs"]
mod fault;
#[cfg(feature = "kernel-test")]
pub use fault::{ReadbackFailure, __test_arm_readback_failure, __test_disarm_readback_failure};

const PME_ENABLE: u16 = 1 << 8;
const PME_STATUS: u16 = 1 << 15;

/// D-state from which the endpoint must be able to generate PME.
/// D3cold capability alone does not establish an auxiliary-power supply.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WakeState {
    D0 = 0,
    D1 = 1,
    D2 = 2,
    D3Hot = 3,
    D3Cold = 4,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PmeError {
    Pci(PciError),
    /// PME from the requested D-state is absent in the PM capability.
    Unsupported,
    /// Another owner already has PME enabled. Its status is left untouched.
    AlreadyEnabled,
    /// The function no longer responds or its PM capability is malformed.
    Unavailable,
    /// PMCSR did not retain the requested enable bit.
    Readback,
}

impl From<PciError> for PmeError {
    fn from(error: PciError) -> Self {
        Self::Pci(error)
    }
}

impl From<CapError> for PmeError {
    fn from(_: CapError) -> Self {
        Self::Pci(PciError::AuthorityRevoked)
    }
}

/// One bounded PM capability/PMCSR read under current endpoint authority.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// PMC.PME_Support, bit0=D0 through bit4=D3cold.
    pub supported_states: u8,
    pub enabled: bool,
    pub pending: bool,
}

impl Status {
    pub fn supports(self, state: WakeState) -> bool {
        self.supported_states & (1 << state as u8) != 0
    }
}

fn read(device: &BusDevice) -> Result<(narf_memory::PhysAddr, u64, Status), PmeError> {
    let cfg = pcie_cfg_phys(device)?;
    let off = pmcsr_offset(device)?;
    // The standard capability list bounds the header, but the complete
    // eight-byte PM capability must also fit before extended config space.
    if off > 0xfc {
        return Err(PmeError::Unavailable);
    }
    // SAFETY: both aligned words lie within the discovered PM capability.
    let (pmc, pmcsr) = unsafe { (cfg_read16(cfg, off - 2), cfg_read16(cfg, off)) };
    if !(1..=3).contains(&(pmc & 7)) || pmcsr == u16::MAX {
        return Err(PmeError::Unavailable);
    }
    Ok((
        cfg,
        off,
        Status {
            supported_states: ((pmc >> 11) & 0x1f) as u8,
            enabled: pmcsr & PME_ENABLE != 0,
            pending: pmcsr & PME_STATUS != 0,
        },
    ))
}

pub fn status(cap: &Cap<BusDeviceCap, Read>, device: &BusDevice) -> Result<Status, PmeError> {
    struct Query<'a>(&'a BusDevice);
    impl CapOp<BusDeviceCap, Read> for Query<'_> {
        type Output = Result<Status, PmeError>;
        fn execute(self, _: &Cap<BusDeviceCap, Read>) -> Result<Self::Output, CapError> {
            Ok(read(self.0).map(|(_, _, status)| status))
        }
    }
    cap.invoke(Query(device))?
}

/// The functions whose driver armed PME itself and looks at the status itself.
static DRIVER_ARMED: IrqSafeSpinLock<TcbVec<BusAddr>> = IrqSafeSpinLock::new(TcbVec::new());

/// Whether the driver of the function has its PME, from [`arm`] to [`disarm`]. The
/// PCI core leaves the status alone then.
pub fn armed_by_driver(device: &BusDevice) -> bool {
    DRIVER_ARMED.lock().contains(&device.addr)
}

/// Clear a stale W1C PME_Status and enable the endpoint's PME source.
/// Refuses an already-enabled source without writing it. Does not change
/// D-state, auxiliary power, upstream bridges or interrupt routing.
pub fn arm(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    state: WakeState,
) -> Result<(), PmeError> {
    struct Arm<'a>(&'a BusDevice, WakeState);
    impl CapOp<BusDeviceCap, Write> for Arm<'_> {
        type Output = Result<(), PmeError>;
        fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<Self::Output, CapError> {
            let modify = || {
                let (cfg, off, status) = read(self.0)?;
                if !status.supports(self.1) {
                    return Err(PmeError::Unsupported);
                }
                if status.enabled {
                    return Err(PmeError::AlreadyEnabled);
                }
                // SAFETY: exact PMCSR under the caller's current Write
                // invocation; preserve D-state and all unrelated fields.
                unsafe {
                    let pmcsr = cfg_read16(cfg, off);
                    cfg_write16(cfg, off, pmcsr | PME_ENABLE | PME_STATUS);
                    #[cfg(feature = "kernel-test")]
                    if fault::fail_readback(cfg, true) {
                        return Err(PmeError::Readback);
                    }
                    let readback = cfg_read16(cfg, off);
                    if readback == u16::MAX || readback & PME_ENABLE == 0 {
                        return Err(PmeError::Readback);
                    }
                }
                Ok(())
            };
            Ok(modify())
        }
    }
    let armed = cap.invoke(Arm(device, state))?;
    if armed.is_ok() {
        DRIVER_ARMED.lock().push(device.addr);
    }
    armed
}

/// The PM capability's PMC and PMCSR words (Linux
/// `pci_read_config_word(dev, dev->pm_cap + PCI_PM_PMC / PCI_PM_CTRL)`).
/// `Pci(CapNotPresent)` without a PM capability (`!dev->pm_cap`);
/// `Unavailable` for a malformed capability or an all-ones PMCSR (the
/// function no longer responds, Linux `PCI_POSSIBLE_ERROR(pmcsr)`).
pub fn registers(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<Pm, PmeError> {
    struct Query<'a>(&'a BusDevice);
    impl CapOp<BusDeviceCap, Write> for Query<'_> {
        type Output = Result<Pm, PmeError>;
        fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<Self::Output, CapError> {
            Ok(read(self.0).map(|(cfg, off, _)| {
                // SAFETY: `read` validated both words of the PM capability.
                let (pmc, pmcsr) = unsafe { (cfg_read16(cfg, off - 2), cfg_read16(cfg, off)) };
                Pm { pmc, pmcsr }
            }))
        }
    }
    cap.invoke(Query(device))?
}

/// PMC and PMCSR as read by [`registers`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Pm {
    pub pmc: u16,
    pub pmcsr: u16,
}

impl Pm {
    /// `PCI_PM_CAP_PME_MASK >> 11`: bit0 = D0 … bit4 = D3cold.
    pub const fn pme_support(self) -> u8 {
        ((self.pmc >> 11) & 0x1f) as u8
    }
    /// `PCI_PM_CAP_D1`.
    pub const fn d1_support(self) -> bool {
        self.pmc & (1 << 9) != 0
    }
    /// `PCI_PM_CAP_D2`.
    pub const fn d2_support(self) -> bool {
        self.pmc & (1 << 10) != 0
    }
}

/// Write PMCSR verbatim (Linux `pci_write_config_word(dev, dev->pm_cap +
/// PCI_PM_CTRL, pmcsr)`): the caller composes the PowerState, PME_En and
/// the W1C PME_Status bit exactly as the PCI core does.
pub fn write_pmcsr(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    pmcsr: u16,
) -> Result<(), PmeError> {
    struct Store<'a>(&'a BusDevice, u16);
    impl CapOp<BusDeviceCap, Write> for Store<'_> {
        type Output = Result<(), PmeError>;
        fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<Self::Output, CapError> {
            let target = pcie_cfg_phys(self.0).and_then(|cfg| Ok((cfg, pmcsr_offset(self.0)?)));
            let (cfg, off) = match target {
                Ok((_, off)) if off > 0xfc => return Ok(Err(PmeError::Unavailable)),
                Ok(target) => target,
                Err(e) => return Ok(Err(e.into())),
            };
            // SAFETY: exact PMCSR of the discovered PM capability under the
            // caller's current Write invocation.
            unsafe { cfg_write16(cfg, off, self.1) };
            Ok(Ok(()))
        }
    }
    cap.invoke(Store(device, pmcsr))?
}

/// Linux `__pci_pme_active(dev, enable)`: nothing without PME support;
/// otherwise PMCSR is rewritten with PME_Status acknowledged (W1C) and
/// PME_En set or cleared, every other field preserved. Unlike [`arm`] it
/// neither refuses an already-enabled source nor reads the enable back:
/// these are the PCI core's own semantics, for the PCI PM layer.
pub fn pme_active(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    enable: bool,
) -> Result<(), PmeError> {
    let pm = registers(cap, device)?;
    if pm.pme_support() == 0 {
        return Ok(());
    }
    let mut pmcsr = pm.pmcsr | PME_STATUS | PME_ENABLE;
    if !enable {
        pmcsr &= !PME_ENABLE;
    }
    write_pmcsr(cap, device, pmcsr)
}

/// The wake half of Linux `pci_pm_init` (`drivers/pci/pci.c`): a function
/// whose PMC advertises PME from any state is made wakeup-capable
/// (`device_set_wakeup_capable(&dev->dev, true)`, left disabled for user
/// space to enable) and its PME generation is turned off
/// (`pci_pme_active(dev, false)`). Returns whether PME is supported. A
/// function without a usable PM capability is left alone (`Ok(false)`).
pub fn pm_init(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<bool, PmeError> {
    let pm = match registers(cap, device) {
        Ok(pm) => pm,
        Err(PmeError::Pci(PciError::CapNotPresent)) | Err(PmeError::Unavailable) => {
            return Ok(false)
        }
        Err(e) => return Err(e),
    };
    if pm.pme_support() == 0 {
        return Ok(false);
    }
    crate::wakeup::device_set_wakeup_capable(cap, device, true)
        .map_err(|_| PmeError::Pci(PciError::AuthorityRevoked))?;
    pme_active(cap, device, false)?;
    Ok(true)
}

/// Read terminal PME_Status, then disable PME and acknowledge that status.
/// The platform wake owner must retain its claim until this succeeds, even
/// when suspend preparation fails. A status bit does not identify a packet.
pub fn disarm(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<bool, PmeError> {
    let observation = disarm_observed(cap, device)?;
    observation.terminal?;
    Ok(observation.pending)
}

/// A real pre-W1C observation survives failed disable readback. The outer
/// Ok carries an observation, not terminal retirement; require terminal Ok.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DisarmObservation {
    pub pending: bool,
    pub terminal: Result<(), PmeError>,
}

pub fn disarm_observed(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<DisarmObservation, PmeError> {
    struct Disarm<'a>(&'a BusDevice);
    impl CapOp<BusDeviceCap, Write> for Disarm<'_> {
        type Output = Result<DisarmObservation, PmeError>;
        fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<Self::Output, CapError> {
            let modify = || {
                let (cfg, off, status) = read(self.0)?;
                let mut pending = status.pending;
                // SAFETY: exact PMCSR under current endpoint Write
                // authority, writing one only to the W1C PME_Status bit.
                let terminal = unsafe {
                    let pmcsr = cfg_read16(cfg, off);
                    if pmcsr == u16::MAX {
                        Err(PmeError::Unavailable)
                    } else {
                        pending |= pmcsr & PME_STATUS != 0;
                        cfg_write16(cfg, off, (pmcsr & !PME_ENABLE) | PME_STATUS);
                        let readback = cfg_read16(cfg, off);
                        if readback != u16::MAX {
                            pending |= readback & PME_STATUS != 0;
                        }
                        #[cfg(feature = "kernel-test")]
                        let injected = fault::fail_readback(cfg, false);
                        #[cfg(not(feature = "kernel-test"))]
                        let injected = false;
                        if injected || readback & PME_ENABLE != 0 {
                            Err(PmeError::Readback)
                        } else {
                            Ok(())
                        }
                    }
                };
                Ok(DisarmObservation { pending, terminal })
            };
            Ok(modify())
        }
    }
    let observed = cap.invoke(Disarm(device))?;
    if observed.as_ref().is_ok_and(|o| o.terminal.is_ok()) {
        DRIVER_ARMED.lock().retain(|addr| *addr != device.addr);
    }
    observed
}
