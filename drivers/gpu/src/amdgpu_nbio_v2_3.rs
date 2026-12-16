// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NBIO 2.3 ASPM for the discrete RDNA2 GPUs: `nv_common_hw_init`'s
//! `nv_program_aspm`, which runs `nbio_v2_3_program_aspm` (and its
//! `nbio_v2_3_program_ltr`) when `amdgpu_device_should_use_aspm` says so.
//! `amdgpu_discovery.c` gives `nbio_v2_3_funcs` NBIO 2.1.1, 2.3.x and 3.3.x;
//! Navi22 is NBIO 3.3.1.
//!
//! Linux runs it first in the COMMON block's hw_init, before PSP and SMU
//! hw_init, and again on every resume and reset (`nv_common_resume` is
//! `nv_common_hw_init`). The link-controller registers are SMN addresses
//! reached through `PCIE_INDEX2`/`DATA2` (`RREG32_PCIE`, under the index
//! latch); the BIF straps are NBIO `_BASE_IDX` 2 MMIO.
use crate::amdgpu::AmdGpu;
use crate::amdgpu_discovery as discovery;
use core::sync::atomic::{AtomicU8, Ordering};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

/// The NBIO versions `amdgpu_discovery.c` serves with `nbio_v2_3_funcs`.
pub const VERSIONS: &[(u8, u8, u8)] = &[
    (2, 1, 1),
    (2, 3, 0),
    (2, 3, 1),
    (2, 3, 2),
    (3, 3, 0),
    (3, 3, 1),
    (3, 3, 2),
    (3, 3, 3),
];

// SMN addresses (`nbio_v2_3.c`'s own defines), through RREG32_PCIE.
pub const PCIE_LC_CNTL: u32 = 0x1114_0280; // linux: smnPCIE_LC_CNTL
pub const PCIE_LC_CNTL3: u32 = 0x1114_02d4; // linux: smnPCIE_LC_CNTL3
pub const PCIE_LC_CNTL6: u32 = 0x1114_02ec; // linux: smnPCIE_LC_CNTL6
pub const PCIE_LC_CNTL7: u32 = 0x1114_02f0; // linux: smnPCIE_LC_CNTL7
pub const DEVICE_CNTL2: u32 = 0x1014_008c; // linux: smnBIF_CFG_DEV0_EPF0_DEVICE_CNTL2
pub const TX_LTR_CNTL: u32 = 0x1012_3538; // linux: smnRCC_EP_DEV0_0_EP_PCIE_TX_LTR_CNTL
pub const PCIE_LTR_CAP: u32 = 0x1014_0324; // linux: smnBIF_CFG_DEV0_EPF0_PCIE_LTR_CAP
pub const PSWUSP0_PCIE_LC_CNTL2: u32 = 0x1114_02c4; // linux: smnPSWUSP0_PCIE_LC_CNTL2
pub const NBIF_MGCG_CTRL_LCLK: u32 = 0x1013_a21c; // linux: smnNBIF_MGCG_CTRL_LCLK

// `_BASE_IDX` 2 (`nbio_2_3_offset.h`), through RREG32_SOC15(NBIO, 0, ...).
pub const RCC_BIF_STRAP0: u32 = 0x0000; // linux: mmRCC_BIF_STRAP0
pub const RCC_BIF_STRAP2: u32 = 0x0002; // linux: mmRCC_BIF_STRAP2
pub const RCC_BIF_STRAP3: u32 = 0x0003; // linux: mmRCC_BIF_STRAP3
pub const RCC_BIF_STRAP5: u32 = 0x0005; // linux: mmRCC_BIF_STRAP5

// `nbio_2_3_sh_mask.h`.
const LC_L0S_INACTIVITY_SHIFT: u32 = 8; // linux: PCIE_LC_CNTL__LC_L0S_INACTIVITY__SHIFT
const LC_L0S_INACTIVITY_MASK: u32 = 0x0000_0f00; // linux: PCIE_LC_CNTL__LC_L0S_INACTIVITY_MASK
const LC_L1_INACTIVITY_SHIFT: u32 = 12; // linux: PCIE_LC_CNTL__LC_L1_INACTIVITY__SHIFT
const LC_L1_INACTIVITY_MASK: u32 = 0x0000_f000; // linux: PCIE_LC_CNTL__LC_L1_INACTIVITY_MASK
const LC_PMI_TO_L1_DIS: u32 = 0x0001_0000; // linux: PCIE_LC_CNTL__LC_PMI_TO_L1_DIS_MASK
const LC_NBIF_ASPM_INPUT_EN: u32 = 0x0000_0010; // linux: PCIE_LC_CNTL7__LC_NBIF_ASPM_INPUT_EN_MASK
const NBIF_MGCG_REG_DIS_LCLK: u32 = 0x0000_1000; // linux: NBIF_MGCG_CTRL_LCLK__NBIF_MGCG_REG_DIS_LCLK_MASK
const LC_DSC_DONT_ENTER_L23_AFTER_PME_ACK: u32 = 0x0080_0000; // linux: PCIE_LC_CNTL3__LC_DSC_DONT_ENTER_L23_AFTER_PME_ACK_MASK
const STRAP_VLINK_ASPM_IDLE_TIMER_SHIFT: u32 = 0; // linux: RCC_BIF_STRAP3__STRAP_VLINK_ASPM_IDLE_TIMER__SHIFT
const STRAP_VLINK_ASPM_IDLE_TIMER_MASK: u32 = 0x0000_ffff; // linux: RCC_BIF_STRAP3__STRAP_VLINK_ASPM_IDLE_TIMER_MASK
const STRAP_VLINK_PM_L1_ENTRY_TIMER_SHIFT: u32 = 16; // linux: RCC_BIF_STRAP3__STRAP_VLINK_PM_L1_ENTRY_TIMER__SHIFT
const STRAP_VLINK_PM_L1_ENTRY_TIMER_MASK: u32 = 0xffff_0000; // linux: RCC_BIF_STRAP3__STRAP_VLINK_PM_L1_ENTRY_TIMER_MASK
const STRAP_VLINK_LDN_ENTRY_TIMER_SHIFT: u32 = 0; // linux: RCC_BIF_STRAP5__STRAP_VLINK_LDN_ENTRY_TIMER__SHIFT
const STRAP_VLINK_LDN_ENTRY_TIMER_MASK: u32 = 0x0000_ffff; // linux: RCC_BIF_STRAP5__STRAP_VLINK_LDN_ENTRY_TIMER_MASK
const DEVICE_CNTL2_LTR_EN: u32 = 0x0400; // linux: BIF_CFG_DEV0_EPF0_DEVICE_CNTL2__LTR_EN_MASK
const LC_ALLOW_PDWN_IN_L1: u32 = 0x0002_0000; // linux: PSWUSP0_PCIE_LC_CNTL2__LC_ALLOW_PDWN_IN_L1_MASK
const LC_ALLOW_PDWN_IN_L23: u32 = 0x0004_0000; // linux: PSWUSP0_PCIE_LC_CNTL2__LC_ALLOW_PDWN_IN_L23_MASK
const LC_RCV_L0_TO_RCV_L0S_DIS: u32 = 0x0020_0000; // linux: PSWUSP0_PCIE_LC_CNTL2__LC_RCV_L0_TO_RCV_L0S_DIS_MASK
const LC_L1_POWERDOWN: u32 = 0x0020_0000; // linux: PCIE_LC_CNTL6__LC_L1_POWERDOWN_MASK
const LC_RX_L0S_STANDBY_EN: u32 = 0x8000_0000; // linux: PCIE_LC_CNTL6__LC_RX_L0S_STANDBY_EN_MASK
const STRAP_LTR_IN_ASPML1_DIS: u32 = 0x0000_4000; // linux: RCC_BIF_STRAP2__STRAP_LTR_IN_ASPML1_DIS_MASK
const LTR_PRIV_MSG_DIS_IN_PM_NON_D0: u32 = 0x0000_4000; // linux: EP_PCIE_TX_LTR_CNTL__LTR_PRIV_MSG_DIS_IN_PM_NON_D0_MASK
/// `RCC_BIF_STRAP0.STRAP_PX_CAPABLE`, sienna_cichlid's BACO support check.
pub const STRAP_PX_CAPABLE: u32 = 0x0000_0080; // linux: RCC_BIF_STRAP0__STRAP_PX_CAPABLE_MASK

// `nbio_v2_3.c`'s Navi10 defaults.
const L0S_INACTIVITY_DEFAULT: u32 = 0x0; // linux: NAVI10_PCIE__LC_L0S_INACTIVITY_DEFAULT
const L1_INACTIVITY_DEFAULT: u32 = 0xa; // linux: NAVI10_PCIE__LC_L1_INACTIVITY_DEFAULT
const L1_INACTIVITY_TBT_DEFAULT: u32 = 0xe; // linux: NAVI10_PCIE__LC_L1_INACTIVITY_TBT_DEFAULT
                                            // linux: n/a (literal 0x75EB in nbio_v2_3.c:nbio_v2_3_program_ltr)
const TX_LTR_CNTL_VALUE: u32 = 0x75eb;
// linux: n/a (literal 0x10011001 in nbio_v2_3.c:nbio_v2_3_program_aspm)
const PCIE_LTR_CAP_VALUE: u32 = 0x1001_1001;
// linux: n/a (literals 0x5DE0 / 0x0010 / 0x0010 in nbio_v2_3.c:nbio_v2_3_program_aspm)
const ASPM_IDLE_TIMER: u32 = 0x5de0;
const PM_L1_ENTRY_TIMER: u32 = 0x0010;
const LDN_ENTRY_TIMER: u32 = 0x0010;

/// Register access as `nbio_v2_3.c` uses it.
pub(crate) trait Io {
    /// `RREG32_PCIE(address)`.
    fn pcie(&mut self, address: u32) -> u32;
    /// `WREG32_PCIE(address, value)`.
    fn set_pcie(&mut self, address: u32, value: u32);
    /// `RREG32_SOC15(NBIO, 0, register)`, a `_BASE_IDX` 2 register.
    fn strap(&mut self, register: u32) -> u32;
    fn set_strap(&mut self, register: u32, value: u32);
}

/// Linux's `def = data = RREG; data = ...; if (def != data) WREG`.
fn update_pcie(io: &mut impl Io, address: u32, f: impl FnOnce(u32) -> u32) {
    let def = io.pcie(address);
    let data = f(def);
    if def != data {
        io.set_pcie(address, data);
    }
}
fn update_strap(io: &mut impl Io, register: u32, f: impl FnOnce(u32) -> u32) {
    let def = io.strap(register);
    let data = f(def);
    if def != data {
        io.set_strap(register, data);
    }
}

/// `nbio_v2_3_program_ltr`.
pub(crate) fn program_ltr(io: &mut impl Io) {
    io.set_pcie(TX_LTR_CNTL, TX_LTR_CNTL_VALUE);
    update_strap(io, RCC_BIF_STRAP2, |v| v & !STRAP_LTR_IN_ASPML1_DIS);
    update_pcie(io, TX_LTR_CNTL, |v| v & !LTR_PRIV_MSG_DIS_IN_PM_NON_D0);
    update_pcie(io, DEVICE_CNTL2, |v| v | DEVICE_CNTL2_LTR_EN);
}

/// `nbio_v2_3_program_aspm`. `ltr_path` is `pdev->ltr_path`; `removable`
/// is `dev_is_removable` (a Thunderbolt/USB4 tunnel keeps L1 entry longer).
pub(crate) fn program_aspm(io: &mut impl Io, ltr_path: bool, removable: bool) {
    update_pcie(io, PCIE_LC_CNTL, |v| {
        (v & !(LC_L1_INACTIVITY_MASK | LC_L0S_INACTIVITY_MASK)) | LC_PMI_TO_L1_DIS
    });
    update_pcie(io, PCIE_LC_CNTL7, |v| v | LC_NBIF_ASPM_INPUT_EN);
    update_pcie(io, NBIF_MGCG_CTRL_LCLK, |v| v | NBIF_MGCG_REG_DIS_LCLK);
    update_pcie(io, PCIE_LC_CNTL3, |v| {
        v | LC_DSC_DONT_ENTER_L23_AFTER_PME_ACK
    });
    update_strap(io, RCC_BIF_STRAP3, |v| {
        v & !(STRAP_VLINK_ASPM_IDLE_TIMER_MASK | STRAP_VLINK_PM_L1_ENTRY_TIMER_MASK)
    });
    update_strap(io, RCC_BIF_STRAP5, |v| {
        v & !STRAP_VLINK_LDN_ENTRY_TIMER_MASK
    });
    update_pcie(io, DEVICE_CNTL2, |v| v & !DEVICE_CNTL2_LTR_EN);
    io.set_pcie(PCIE_LTR_CAP, PCIE_LTR_CAP_VALUE);
    update_pcie(io, PSWUSP0_PCIE_LC_CNTL2, |v| {
        (v | LC_ALLOW_PDWN_IN_L1 | LC_ALLOW_PDWN_IN_L23) & !LC_RCV_L0_TO_RCV_L0S_DIS
    });
    update_pcie(io, PCIE_LC_CNTL6, |v| {
        v | LC_L1_POWERDOWN | LC_RX_L0S_STANDBY_EN
    });
    // "Don't bother about LTR if LTR is not enabled in the path".
    if ltr_path {
        program_ltr(io);
    }
    update_strap(io, RCC_BIF_STRAP3, |v| {
        v | ASPM_IDLE_TIMER << STRAP_VLINK_ASPM_IDLE_TIMER_SHIFT
            | PM_L1_ENTRY_TIMER << STRAP_VLINK_PM_L1_ENTRY_TIMER_SHIFT
    });
    update_strap(io, RCC_BIF_STRAP5, |v| {
        v | LDN_ENTRY_TIMER << STRAP_VLINK_LDN_ENTRY_TIMER_SHIFT
    });
    let l1 = if removable {
        L1_INACTIVITY_TBT_DEFAULT
    } else {
        L1_INACTIVITY_DEFAULT
    };
    update_pcie(io, PCIE_LC_CNTL, |v| {
        (v | L0S_INACTIVITY_DEFAULT << LC_L0S_INACTIVITY_SHIFT | l1 << LC_L1_INACTIVITY_SHIFT)
            & !LC_PMI_TO_L1_DIS
    });
    update_pcie(io, PCIE_LC_CNTL3, |v| {
        v & !LC_DSC_DONT_ENTER_L23_AFTER_PME_ACK
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No NBIO 2.3-family block (or its banks fall outside the BAR).
    Unsupported,
    /// The device grant was revoked.
    Revoked,
}

/// The NBIO banks: `_BASE_IDX` 0 through `PCIE_DATA2` (the SMN pair) and
/// `_BASE_IDX` 2 through `RCC_BIF_STRAP5`.
struct Mmio {
    regs: MmioRegion,
    pcie: u64,
    straps: u64,
}
impl Io for Mmio {
    fn pcie(&mut self, address: u32) -> u32 {
        // SAFETY: the NBIO bank reaches PCIE_DATA2 (checked at
        // construction); amdgpu_smn holds the index latch.
        unsafe { crate::amdgpu_smn::read(&self.regs, self.pcie, address) }
    }
    fn set_pcie(&mut self, address: u32, value: u32) {
        // SAFETY: as `pcie`.
        unsafe { crate::amdgpu_smn::write(&self.regs, self.pcie, address, value) }
    }
    fn strap(&mut self, register: u32) -> u32 {
        // SAFETY: register <= RCC_BIF_STRAP5, inside the bounded bank.
        unsafe { self.regs.read32(self.straps + u64::from(register) * 4) }
    }
    fn set_strap(&mut self, register: u32, value: u32) {
        // SAFETY: as `strap`.
        unsafe {
            self.regs
                .write32(self.straps + u64::from(register) * 4, value)
        }
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}

/// `pdev->ltr_path`, read once (Linux sets it at enumeration, before
/// `program_aspm` clears and re-sets the GPU's own LTR enable): 0 unread,
/// 1 no path, 2 path.
static LTR_PATH: AtomicU8 = AtomicU8::new(0);
fn ltr_path() -> bool {
    match LTR_PATH.load(Ordering::Acquire) {
        1 => false,
        2 => true,
        _ => {
            let path = crate::amdgpu::pci_device()
                .is_some_and(|device| narf_bus::pci_link::ltr_path(&device));
            LTR_PATH.store(1 + u8::from(path), Ordering::Release);
            path
        }
    }
}

/// `nv_program_aspm` from `nv_common_hw_init`: program NBIO ASPM when
/// `amdgpu_device_should_use_aspm`. `Ok(false)` when ASPM is not used.
/// NARF marks no PCI device removable (no Thunderbolt/USB4 PCIe tunnels),
/// so `dev_is_removable` is false.
///
/// # Safety
/// The caller owns the GPU's registers exclusively (a cold boot, recovery
/// or resume before any engine starts); the SMN index pair is shared only
/// through `amdgpu_smn`'s latch.
pub(crate) unsafe fn common_hw_init(
    gpu: &AmdGpu,
    authority: Cap<BusDeviceCap, Write>,
) -> Result<bool, Error> {
    if !crate::amdgpu::should_use_aspm(false) {
        return Ok(false);
    }
    let bank = |index, last| {
        crate::amdgpu_psp_ring::bank(gpu, discovery::HW_ID_NBIF, VERSIONS, index, last)
            .map_err(|_| Error::Unsupported)
    };
    let mut io = Mmio {
        regs: gpu.regs,
        pcie: bank(0, crate::amdgpu_smn::PCIE_DATA2 as u32)?,
        straps: bank(2, RCC_BIF_STRAP5)?,
    };
    // linux: n/a (dev_is_removable: NARF marks no PCI device removable)
    let removable = false;
    let ltr = ltr_path();
    authority
        .invoke(Op(|| program_aspm(&mut io, ltr, removable)))
        .map_err(|_| Error::Revoked)?;
    Ok(true)
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_nbio_v2_3_tests.rs"]
mod tests;
