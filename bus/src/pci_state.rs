// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/pci/pci.c (GPL-2.0): pci_save_state, pci_restore_state,
//   pci_save_pcie_state, pci_restore_pcie_state, pci_restore_config_space.
// - drivers/pci/pcie/aspm.c: pci_save_aspm_l1ss_state,
//   pci_restore_aspm_l1ss_state, pci_save_ltr_state, pci_restore_ltr_state,
//   pci_bridge_reconfigure_ltr.
// - drivers/pci/pcie/aer.c, dpc.c, ptm.c, drivers/pci/vc.c, rebar.c, ats.c,
//   iov.c: the save and restore of each capability.
// Linux kernel credits: see LICENSES.md.

//! The configuration state that a PCI function loses in D3: Linux
//! `pci_save_state` and `pci_restore_state`.
//!
//! [`save_state`] keeps the whole 64-byte header, of an endpoint or of a
//! bridge, and the control registers of the capabilities that software
//! programs: PCI Express, LTR, L1 substates, PCI-X, DPC, AER, PTM, ACS, ATS,
//! virtual channels, resizable BARs, SR-IOV, MSI and MSI-X.
//! [`restore_state`] writes them back in Linux's order, the Command register
//! after the BARs.
//!
//! PASID, PRI and TPH are not here: NARF never enables them on a function, and
//! Linux restores each only where it was enabled.

use narf_capabilities::{Cap, Write};
use narf_lib::tcb_arena::TcbVec;

use crate::device::BusDevice;
use crate::msi::SavedMsi;
use crate::msix::SavedMsix;
use crate::pci::PciError;
use crate::pci_cfg::{self, exp, port_type};
use crate::registry::BusDeviceCap;

const CAP_ID_PCIX: u8 = 0x07;
/// `PCI_X_CMD`.
const PCIX_CMD: u64 = 2;

const EXT_ERR: u16 = 0x01;
const EXT_VC: u16 = 0x02;
const EXT_MFVC: u16 = 0x08;
const EXT_VC9: u16 = 0x09;
const EXT_ACS: u16 = 0x0d;
const EXT_ATS: u16 = 0x0f;
const EXT_SRIOV: u16 = 0x10;
const EXT_REBAR: u16 = 0x15;
const EXT_LTR: u16 = 0x18;
const EXT_DPC: u16 = 0x1d;
const EXT_L1SS: u16 = 0x1e;
const EXT_PTM: u16 = 0x1f;

/// `PCI_LTR_MAX_SNOOP_LAT`, with the no-snoop latency in its upper half.
const LTR_MAX_SNOOP_LAT: u64 = 4;
const L1SS_CTL1: u64 = 0x08;
const L1SS_CTL2: u64 = 0x0c;
/// `PCI_L1SS_CTL1_L1_2_MASK`.
const L1SS_CTL1_L1_2_MASK: u32 = 0x05;
/// `PCI_EXP_LNKCTL_ASPMC`.
const LNKCTL_ASPMC: u16 = 0x03;
/// `PCI_EXP_DPC_CTL`.
const DPC_CTL: u64 = 0x06;
/// `PCI_ACS_CTRL`, `PCI_ATS_CTRL`.
const ACS_CTRL: u64 = 0x06;
const ATS_CTRL: u64 = 0x06;
const ATS_CTRL_ENABLE: u16 = 0x8000;
/// `PCI_PTM_CTRL`.
const PTM_CTRL: u64 = 0x08;
const PTM_CTRL_ENABLE: u32 = 1;
const PTM_CTRL_ROOT: u32 = 2;

const AER_UNCOR_STATUS: u64 = 0x04;
const AER_COR_STATUS: u64 = 0x10;
const AER_ROOT_COMMAND: u64 = 0x2c;
const AER_ROOT_STATUS: u64 = 0x30;
/// `PCI_ERR_UNCOR_MASK`, `PCI_ERR_UNCOR_SEVER`, `PCI_ERR_COR_MASK`,
/// `PCI_ERR_CAP`.
const AER_SAVED: [u64; 4] = [0x08, 0x0c, 0x14, 0x18];

const REBAR_CTRL: u64 = 0x08;
/// `PCI_REBAR_CTRL_NBAR_MASK`, `PCI_REBAR_CTRL_BAR_SIZE`.
const REBAR_CTRL_NBAR: u32 = 0xe0;
const REBAR_CTRL_BAR_SIZE: u32 = 0x1f00;

const SRIOV_CTRL: u64 = 0x08;
const SRIOV_CTRL_VFE: u16 = 0x01;
const SRIOV_CTRL_ARI: u16 = 0x10;
const SRIOV_NUM_VF: u64 = 0x10;
const SRIOV_SYS_PGSIZE: u64 = 0x20;
const SRIOV_BAR: u64 = 0x24;

/// The registers of `pci_save_pcie_state`, in its order.
const EXP_SAVED: [u64; 7] = [
    exp::DEVCTL,
    exp::LNKCTL,
    exp::SLTCTL,
    exp::RTCTL,
    exp::DEVCTL2,
    exp::LNKCTL2,
    exp::SLTCTL2,
];
/// `DEVCTL2`'s place in [`EXP_SAVED`].
const EXP_DEVCTL2: usize = 4;

/// The L1 substate controls (`PCI_L1SS_CTL2`, `PCI_L1SS_CTL1`) of a function
/// and of the port above its link.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct SavedL1ss {
    child: (u32, u32),
    parent: (u32, u32),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct SavedSriov {
    ctrl: u16,
    num_vf: u16,
    page_size: u32,
    bars: [u32; 6],
}

/// One VC resource: its port arbitration table and its control register.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SavedVcResource {
    table_offset: u64,
    table: TcbVec<u32>,
    ctrl: u32,
}

/// One virtual channel capability.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SavedVc {
    pos: u64,
    port_ctrl: u16,
    table_offset: u64,
    table: TcbVec<u32>,
    resources: TcbVec<SavedVcResource>,
}

/// What [`save_state`] keeps of one function.
#[derive(Clone, Debug)]
pub struct SavedPciState {
    header: [u32; 16],
    exp: Option<[u16; EXP_SAVED.len()]>,
    ltr: Option<u32>,
    l1ss: Option<SavedL1ss>,
    pcix: Option<u16>,
    dpc: Option<u16>,
    aer: Option<([u32; AER_SAVED.len()], Option<u32>)>,
    ptm: Option<u32>,
    acs: Option<u16>,
    ats: Option<u16>,
    vc: TcbVec<SavedVc>,
    rebar: TcbVec<(u64, u32)>,
    sriov: Option<SavedSriov>,
    msi: Option<SavedMsi>,
    msix: Option<SavedMsix>,
}

impl SavedPciState {
    /// The Command register at the time of the save.
    pub fn command(&self) -> u16 {
        self.header[1] as u16
    }
}

/// A register at `pos` of capability `id`, if the function has it.
fn ext16(device: &BusDevice, id: u16, reg: u64) -> Option<u16> {
    pci_cfg::read16(device, pci_cfg::find_ext_cap(device, id)? + reg)
}

fn ext32(device: &BusDevice, id: u16, reg: u64) -> Option<u32> {
    pci_cfg::read32(device, pci_cfg::find_ext_cap(device, id)? + reg)
}

fn has_root_control(device: &BusDevice) -> bool {
    matches!(
        pci_cfg::pcie_type(device),
        Some(port_type::ROOT_PORT | port_type::RC_EC)
    )
}

/// `pci_save_aspm_l1ss_state`: nothing for the port above a link, whose
/// registers go with the function below.
fn save_l1ss(device: &BusDevice) -> Option<SavedL1ss> {
    if pci_cfg::is_downstream_port(device) {
        return None;
    }
    let read = |d: &BusDevice| {
        let pos = pci_cfg::find_ext_cap(d, EXT_L1SS)?;
        Some((
            pci_cfg::read32(d, pos + L1SS_CTL2)?,
            pci_cfg::read32(d, pos + L1SS_CTL1)?,
        ))
    };
    let child = read(device)?;
    let parent = read(&crate::pci::upstream_bridge(device)?)?;
    Some(SavedL1ss { child, parent })
}

/// `pci_restore_aspm_l1ss_state`: L0s and L1 off on both ends, L1.2 off below
/// and then above, the timing values, and the enables again.
fn restore_l1ss(device: &BusDevice, saved: &SavedL1ss) {
    let Some(parent) = crate::pci::upstream_bridge(device) else {
        return;
    };
    let (Some(child_pos), Some(parent_pos)) = (
        pci_cfg::find_ext_cap(device, EXT_L1SS),
        pci_cfg::find_ext_cap(&parent, EXT_L1SS),
    ) else {
        return;
    };
    let child_link = pci_cfg::pcie_read16(device, exp::LNKCTL).unwrap_or(0);
    let parent_link = pci_cfg::pcie_read16(&parent, exp::LNKCTL).unwrap_or(0);
    let aspm = (child_link | parent_link) & LNKCTL_ASPMC != 0;
    if aspm {
        pci_cfg::pcie_write16(device, exp::LNKCTL, child_link & !LNKCTL_ASPMC);
        pci_cfg::pcie_write16(&parent, exp::LNKCTL, parent_link & !LNKCTL_ASPMC);
    }
    for (d, pos) in [(device, child_pos), (&parent, parent_pos)] {
        if let Some(ctl1) = pci_cfg::read32(d, pos + L1SS_CTL1) {
            pci_cfg::write32(d, pos + L1SS_CTL1, ctl1 & !L1SS_CTL1_L1_2_MASK);
        }
    }
    pci_cfg::write32(&parent, parent_pos + L1SS_CTL2, saved.parent.0);
    pci_cfg::write32(device, child_pos + L1SS_CTL2, saved.child.0);
    pci_cfg::write32(
        &parent,
        parent_pos + L1SS_CTL1,
        saved.parent.1 & !L1SS_CTL1_L1_2_MASK,
    );
    pci_cfg::write32(
        device,
        child_pos + L1SS_CTL1,
        saved.child.1 & !L1SS_CTL1_L1_2_MASK,
    );
    if (saved.parent.1 | saved.child.1) & L1SS_CTL1_L1_2_MASK != 0 {
        pci_cfg::write32(&parent, parent_pos + L1SS_CTL1, saved.parent.1);
        pci_cfg::write32(device, child_pos + L1SS_CTL1, saved.child.1);
    }
    if aspm {
        pci_cfg::pcie_write16(&parent, exp::LNKCTL, parent_link);
        pci_cfg::pcie_write16(device, exp::LNKCTL, child_link);
    }
}

/// `pci_restore_pcie_state`.
fn restore_pcie(device: &BusDevice, saved: &SavedPciState) {
    // The latencies before LTR itself is enabled in Device Control 2.
    if let (Some(ltr), Some(pos)) = (saved.ltr, pci_cfg::find_ext_cap(device, EXT_LTR)) {
        pci_cfg::write32(device, pos + LTR_MAX_SNOOP_LAT, ltr);
    }
    if let Some(l1ss) = &saved.l1ss {
        restore_l1ss(device, l1ss);
    }
    let Some(regs) = &saved.exp else {
        return;
    };
    // pci_bridge_reconfigure_ltr: a downstream port clears its LTR enable
    // when the link goes down. A function had LTR on only with it on above.
    if regs[EXP_DEVCTL2] & exp::DEVCTL2_LTR_EN != 0 {
        if let Some(bridge) = crate::pci::upstream_bridge(device) {
            if let Some(ctl2) = pci_cfg::pcie_read16(&bridge, exp::DEVCTL2) {
                if ctl2 & exp::DEVCTL2_LTR_EN == 0 {
                    pci_cfg::pcie_write16(&bridge, exp::DEVCTL2, ctl2 | exp::DEVCTL2_LTR_EN);
                }
            }
        }
    }
    for (reg, value) in EXP_SAVED.into_iter().zip(regs) {
        pci_cfg::pcie_write16(device, reg, *value);
    }
}

/// The phases a VC capability word offers, as (mask, phases), largest first.
fn phases(word: u32, table: &[(u32, u32)]) -> u32 {
    table
        .iter()
        .find(|(mask, _)| word & mask != 0)
        .map_or(0, |&(_, phases)| phases)
}

fn read_table(device: &BusDevice, offset: u64, bytes: u32) -> TcbVec<u32> {
    (0..u64::from(bytes / 4))
        .map(|i| pci_cfg::read32(device, offset + i * 4).unwrap_or(0))
        .collect()
}

fn write_table(device: &BusDevice, offset: u64, table: &[u32]) {
    for (i, value) in table.iter().enumerate() {
        pci_cfg::write32(device, offset + i as u64 * 4, *value);
    }
}

const VC_PORT_CAP1: u64 = 0x04;
const VC_PORT_CAP2: u64 = 0x08;
const VC_PORT_CTRL: u64 = 0x0c;
const VC_PORT_CTRL_LOAD_TABLE: u16 = 1;
const VC_PORT_STATUS: u64 = 0x0e;
const VC_PORT_STATUS_TABLE: u16 = 1;
const VC_RES_CAP: u64 = 0x10;
const VC_RES_CTRL: u64 = 0x14;
const VC_RES_CTRL_LOAD_TABLE: u32 = 0x0001_0000;
const VC_RES_CTRL_ARB_SELECT: u32 = 0x000e_0000;
const VC_RES_CTRL_ID: u32 = 0x0700_0000;
const VC_RES_CTRL_ENABLE: u32 = 0x8000_0000;
const VC_RES_STATUS: u64 = 0x1a;
const VC_RES_STATUS_TABLE: u16 = 1;
const VC_RES_STATUS_NEGO: u16 = 2;
/// `PCI_CAP_VC_PER_VC_SIZEOF`.
const VC_STRIDE: u64 = 0x0c;

/// `pci_vc_do_save_buffer(.., true)` for the capability at `pos`.
fn save_vc(device: &BusDevice, pos: u64) -> Option<SavedVc> {
    let cap1 = pci_cfg::read32(device, pos + VC_PORT_CAP1)?;
    let (evcc, lpevcc) = (cap1 & 7, (cap1 >> 4) & 7);
    let entry_bits = 1 << ((cap1 >> 10) & 3);
    let (mut table_offset, mut table) = (0, TcbVec::new());
    if lpevcc != 0 {
        let cap2 = pci_cfg::read32(device, pos + VC_PORT_CAP2)?;
        let offset = u64::from(cap2 >> 24) * 16;
        if offset != 0 {
            let phases = phases(cap2, &[(0x8, 128), (0x4, 64), (0x2, 32)]);
            table_offset = pos + offset;
            table = read_table(device, table_offset, (lpevcc + 1) * phases * 4 / 8);
        }
    }
    let mut resources = TcbVec::new();
    for i in 0..u64::from(evcc) + 1 {
        let res = pos + i * VC_STRIDE;
        let cap = pci_cfg::read32(device, res + VC_RES_CAP)?;
        let offset = u64::from(cap >> 24) * 16;
        let phases = phases(cap, &[(0x20, 256), (0x18, 128), (0x4, 64), (0x2, 32)]);
        resources.push(SavedVcResource {
            table_offset: pos + offset,
            table: if offset == 0 {
                TcbVec::new()
            } else {
                read_table(device, pos + offset, entry_bits * phases / 8)
            },
            ctrl: pci_cfg::read32(device, res + VC_RES_CTRL)?,
        });
    }
    Some(SavedVc {
        pos,
        port_ctrl: pci_cfg::read16(device, pos + VC_PORT_CTRL)?,
        table_offset,
        table,
        resources,
    })
}

/// `pci_wait_for_pending(dev, pos, mask)`: up to 700 ms.
fn wait_clear(device: &BusDevice, reg: u64, mask: u16) {
    let _ = narf_scheduler::responsive_spin_until(
        || pci_cfg::read16(device, reg).is_none_or(|v| v & mask == 0),
        narf_time::Deadline::after_ms(700),
    );
}

/// `pci_vc_enable`: a VC is enabled from the port above the link, on both ends.
fn enable_vc(device: &BusDevice, vc: &SavedVc, res: u64) {
    if !pci_cfg::is_downstream_port(device) {
        return;
    }
    let ctrl_reg = res + VC_RES_CTRL;
    let Some(ctrl) = pci_cfg::read32(device, ctrl_reg) else {
        return;
    };
    let vc9 = pci_cfg::read32(device, vc.pos).is_some_and(|h| h & 0xffff == u32::from(EXT_VC9));
    let link = (!vc9)
        .then(|| crate::pci::upstream_bridge(device))
        .flatten()
        .and_then(|up| {
            let pos = pci_cfg::find_ext_cap(&up, EXT_VC)?;
            let evcc = u64::from(pci_cfg::read32(&up, pos + VC_PORT_CAP1)? & 7);
            // VC0 is always enabled.
            (1..=evcc).find_map(|i| {
                let res = pos + i * VC_STRIDE;
                let other = pci_cfg::read32(&up, res + VC_RES_CTRL)?;
                (other & VC_RES_CTRL_ID == ctrl & VC_RES_CTRL_ID).then_some((up, res, other))
            })
        });
    if let Some((up, up_res, other)) = &link {
        if other & VC_RES_CTRL_ENABLE != 0 {
            pci_cfg::write32(up, up_res + VC_RES_CTRL, other & !VC_RES_CTRL_ENABLE);
        }
        pci_cfg::write32(up, up_res + VC_RES_CTRL, other | VC_RES_CTRL_ENABLE);
    }
    pci_cfg::write32(device, ctrl_reg, ctrl | VC_RES_CTRL_ENABLE);
    wait_clear(device, res + VC_RES_STATUS, VC_RES_STATUS_NEGO);
    if let Some((up, up_res, _)) = &link {
        wait_clear(up, up_res + VC_RES_STATUS, VC_RES_STATUS_NEGO);
    }
}

/// `pci_vc_do_save_buffer(.., false)`.
fn restore_vc(device: &BusDevice, vc: &SavedVc) {
    // The arbitration select first, while only VC0 is in operation.
    pci_cfg::write16(device, vc.pos + VC_PORT_CTRL, vc.port_ctrl);
    if !vc.table.is_empty() {
        write_table(device, vc.table_offset, &vc.table);
        if let Some(ctrl) = pci_cfg::read16(device, vc.pos + VC_PORT_CTRL) {
            pci_cfg::write16(
                device,
                vc.pos + VC_PORT_CTRL,
                ctrl | VC_PORT_CTRL_LOAD_TABLE,
            );
            wait_clear(device, vc.pos + VC_PORT_STATUS, VC_PORT_STATUS_TABLE);
        }
    }
    for (i, saved) in vc.resources.iter().enumerate() {
        let res = vc.pos + i as u64 * VC_STRIDE;
        write_table(device, saved.table_offset, &saved.table);
        let Some(now) = pci_cfg::read32(device, res + VC_RES_CTRL) else {
            return;
        };
        // The enable bit stays as it is; it is set below, on both ends.
        let ctrl = (now & VC_RES_CTRL_ENABLE) | (saved.ctrl & !VC_RES_CTRL_ENABLE);
        pci_cfg::write32(device, res + VC_RES_CTRL, ctrl);
        if saved.ctrl & VC_RES_CTRL_ARB_SELECT != 0 {
            pci_cfg::write32(device, res + VC_RES_CTRL, ctrl | VC_RES_CTRL_LOAD_TABLE);
            wait_clear(device, res + VC_RES_STATUS, VC_RES_STATUS_TABLE);
        }
        if (saved.ctrl ^ ctrl) & VC_RES_CTRL_ENABLE != 0 {
            enable_vc(device, vc, res);
        }
    }
}

/// The control register of every resizable BAR, with its offset.
fn save_rebar(device: &BusDevice) -> TcbVec<(u64, u32)> {
    let Some(pos) = pci_cfg::find_ext_cap(device, EXT_REBAR) else {
        return TcbVec::new();
    };
    let count = match pci_cfg::read32(device, pos + REBAR_CTRL) {
        Some(ctrl) if ctrl != u32::MAX => u64::from((ctrl & REBAR_CTRL_NBAR) >> 5),
        _ => 0,
    };
    (0..count)
        .filter_map(|i| {
            let reg = pos + REBAR_CTRL + i * 8;
            Some((reg, pci_cfg::read32(device, reg)?))
        })
        .collect()
}

fn save_sriov(device: &BusDevice) -> Option<SavedSriov> {
    let pos = pci_cfg::find_ext_cap(device, EXT_SRIOV)?;
    let mut bars = [0; 6];
    for (i, bar) in bars.iter_mut().enumerate() {
        *bar = pci_cfg::read32(device, pos + SRIOV_BAR + i as u64 * 4)?;
    }
    Some(SavedSriov {
        ctrl: pci_cfg::read16(device, pos + SRIOV_CTRL)?,
        num_vf: pci_cfg::read16(device, pos + SRIOV_NUM_VF)?,
        page_size: pci_cfg::read32(device, pos + SRIOV_SYS_PGSIZE)?,
        bars,
    })
}

/// `sriov_restore_state`.
fn restore_sriov(device: &BusDevice, saved: &SavedSriov) {
    let Some(pos) = pci_cfg::find_ext_cap(device, EXT_SRIOV) else {
        return;
    };
    let ctrl = pci_cfg::read16(device, pos + SRIOV_CTRL).unwrap_or(u16::MAX);
    if ctrl & SRIOV_CTRL_VFE != 0 {
        return;
    }
    pci_cfg::write16(
        device,
        pos + SRIOV_CTRL,
        (ctrl & !SRIOV_CTRL_ARI) | (saved.ctrl & SRIOV_CTRL_ARI),
    );
    write_table(device, pos + SRIOV_BAR, &saved.bars);
    pci_cfg::write32(device, pos + SRIOV_SYS_PGSIZE, saved.page_size);
    pci_cfg::write16(device, pos + SRIOV_NUM_VF, saved.num_vf);
    pci_cfg::write16(device, pos + SRIOV_CTRL, saved.ctrl);
    if saved.ctrl & SRIOV_CTRL_VFE != 0 {
        let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(100));
    }
}

/// Linux `pci_save_state(dev)`. The function is in D0 and still decodes its
/// BARs, since an MSI-X table is read there.
pub fn save_state(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<SavedPciState, PciError> {
    cap.check_live()?;
    let mut header = [0; 16];
    for (i, word) in header.iter_mut().enumerate() {
        *word = pci_cfg::read32(device, i as u64 * 4).ok_or(PciError::NotPcie)?;
    }
    if header[0] == u32::MAX {
        return Err(PciError::NotReady);
    }
    let pcie = pci_cfg::pcie_cap(device).is_some();
    Ok(SavedPciState {
        header,
        exp: pcie.then(|| EXP_SAVED.map(|reg| pci_cfg::pcie_read16(device, reg).unwrap_or(0))),
        ltr: pcie
            .then(|| ext32(device, EXT_LTR, LTR_MAX_SNOOP_LAT))
            .flatten(),
        l1ss: pcie.then(|| save_l1ss(device)).flatten(),
        pcix: pci_cfg::find_cap(device, CAP_ID_PCIX)
            .and_then(|pos| pci_cfg::read16(device, pos + PCIX_CMD)),
        dpc: ext16(device, EXT_DPC, DPC_CTL),
        aer: pci_cfg::find_ext_cap(device, EXT_ERR).map(|pos| {
            let read = |reg| pci_cfg::read32(device, pos + reg).unwrap_or(0);
            (
                AER_SAVED.map(read),
                has_root_control(device).then(|| read(AER_ROOT_COMMAND)),
            )
        }),
        ptm: ext32(device, EXT_PTM, PTM_CTRL),
        acs: ext16(device, EXT_ACS, ACS_CTRL),
        ats: ext16(device, EXT_ATS, ATS_CTRL),
        vc: [EXT_MFVC, EXT_VC, EXT_VC9]
            .into_iter()
            .filter_map(|id| save_vc(device, pci_cfg::find_ext_cap(device, id)?))
            .collect(),
        rebar: save_rebar(device),
        sriov: save_sriov(device),
        msi: crate::msi::save_msi(cap, device)
            .ok()
            .filter(SavedMsi::enabled),
        // Linux keeps the table in its MSI descriptors.
        msix: crate::msix::save_msix(cap, device).ok().flatten(),
    })
}

/// `pci_restore_config_dword`: written only when it differs, or always with
/// `force`.
fn restore_dword(device: &BusDevice, saved: &SavedPciState, index: usize, force: bool) {
    let reg = index as u64 * 4;
    if force || pci_cfg::read32(device, reg) != Some(saved.header[index]) {
        pci_cfg::write32(device, reg, saved.header[index]);
    }
}

/// `pci_restore_config_space`: from the top down, so that the BARs and the
/// windows are in place before the Command register.
fn restore_header(device: &BusDevice, saved: &SavedPciState) {
    let bridge = (saved.header[3] >> 16) & 0x7f == 1;
    for index in (0..16).rev() {
        // The prefetchable window of a bridge is always written: some Intel
        // bridges need that after S3.
        restore_dword(device, saved, index, bridge && (9..=11).contains(&index));
    }
}

/// `pci_aer_clear_status`, where the system owns AER.
fn clear_aer_status(device: &BusDevice, pos: u64) {
    if crate::pci_osc::native_control(device.addr) & crate::pci_osc::control::AER == 0 {
        return;
    }
    let root = has_root_control(device).then_some(AER_ROOT_STATUS);
    for reg in root.into_iter().chain([AER_COR_STATUS, AER_UNCOR_STATUS]) {
        if let Some(status) = pci_cfg::read32(device, pos + reg) {
            pci_cfg::write32(device, pos + reg, status);
        }
    }
}

/// Linux `pci_restore_state(dev)`. The function is back in D0. A state with
/// bus mastering on is refused while DMA is closed to the function, before
/// any write.
pub fn restore_state(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    saved: &SavedPciState,
) -> Result<(), PciError> {
    cap.check_live()?;
    crate::pci::refuse_blocked_mastering(device, saved.command())?;
    restore_pcie(device, saved);
    if let (Some(ats), Some(pos)) = (saved.ats, pci_cfg::find_ext_cap(device, EXT_ATS)) {
        if ats & ATS_CTRL_ENABLE != 0 {
            pci_cfg::write16(device, pos + ATS_CTRL, ats);
        }
    }
    for vc in &saved.vc {
        restore_vc(device, vc);
    }
    for &(reg, ctrl) in &saved.rebar {
        if let Some(now) = pci_cfg::read32(device, reg).filter(|v| *v != u32::MAX) {
            let size = ctrl & REBAR_CTRL_BAR_SIZE;
            pci_cfg::write32(device, reg, (now & !REBAR_CTRL_BAR_SIZE) | size);
        }
    }
    if let (Some(dpc), Some(pos)) = (saved.dpc, pci_cfg::find_ext_cap(device, EXT_DPC)) {
        pci_cfg::write16(device, pos + DPC_CTL, dpc);
    }
    if let (Some(ptm), Some(pos)) = (saved.ptm, pci_cfg::find_ext_cap(device, EXT_PTM)) {
        pci_cfg::write32(device, pos + PTM_CTRL, ptm);
    }
    if let (Some((regs, root)), Some(pos)) = (&saved.aer, pci_cfg::find_ext_cap(device, EXT_ERR)) {
        clear_aer_status(device, pos);
        for (reg, value) in AER_SAVED.into_iter().zip(regs) {
            pci_cfg::write32(device, pos + reg, *value);
        }
        if let Some(root) = root {
            pci_cfg::write32(device, pos + AER_ROOT_COMMAND, *root);
        }
    }
    crate::pci::enable_bridges_for_command(device, saved.command())?;
    restore_header(device, saved);
    if let (Some(cmd), Some(pos)) = (saved.pcix, pci_cfg::find_cap(device, CAP_ID_PCIX)) {
        pci_cfg::write16(device, pos + PCIX_CMD, cmd);
    }
    // `pci_restore_msi_state`, each only when it was enabled.
    if let Some(msi) = &saved.msi {
        let _ = crate::msi::restore_msi(cap, device, msi);
    }
    if let Some(msix) = &saved.msix {
        let _ = crate::msix::restore_msix(cap, device, msix);
    }
    if let (Some(acs), Some(pos)) = (saved.acs, pci_cfg::find_ext_cap(device, EXT_ACS)) {
        pci_cfg::write16(device, pos + ACS_CTRL, acs);
    }
    if let Some(sriov) = &saved.sriov {
        restore_sriov(device, sriov);
    }
    Ok(())
}

/// `pci_suspend_ptm`: turn Precision Time Measurement off for the sleep, which
/// lets some machines sleep deeper. Returns the control word to give to
/// [`resume_ptm`], or `None` where it was off.
pub fn suspend_ptm(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Option<u32> {
    cap.check_live().ok()?;
    let pos = pci_cfg::find_ext_cap(device, EXT_PTM)?;
    let ctrl = pci_cfg::read32(device, pos + PTM_CTRL)?;
    if ctrl == u32::MAX || ctrl & PTM_CTRL_ENABLE == 0 {
        return None;
    }
    let off = ctrl & !(PTM_CTRL_ENABLE | PTM_CTRL_ROOT);
    pci_cfg::write32(device, pos + PTM_CTRL, off);
    Some(ctrl)
}

/// `pci_resume_ptm`.
pub fn resume_ptm(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice, ctrl: u32) {
    if cap.check_live().is_err() {
        return;
    }
    if let Some(pos) = pci_cfg::find_ext_cap(device, EXT_PTM) {
        pci_cfg::write32(device, pos + PTM_CTRL, ctrl);
    }
}

/// `pcie_pme_root_status_cleanup`: some firmware leaves PME Status set in the
/// root port after a wakeup, which keeps the next PME from being seen.
pub fn clear_root_pme_status(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) {
    /// `PCI_EXP_RTSTA_PME`, write one to clear.
    const RTSTA_PME: u32 = 0x0001_0000;
    if cap.check_live().is_err() || !has_root_control(device) {
        return;
    }
    if let Some(pos) = pci_cfg::pcie_cap(device) {
        pci_cfg::write32(device, pos + exp::RTSTA, RTSTA_PME);
    }
}

/// `pci_disable_enabled_device`: an enabled function may not master the bus in
/// the sleep. Returns whether it did before (`pci_dev->is_busmaster`).
pub fn disable_enabled_device(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> bool {
    use crate::pci::cmd::BUS_MASTER;
    crate::pci_enable::enable_count(device.addr) > 0
        && crate::pci::read_command(cap, device).is_ok_and(|c| c != u16::MAX && c & BUS_MASTER != 0)
        && crate::pci::clear_command(cap, device, BUS_MASTER).is_ok()
}

/// `pci_pm_reenable_device`. The decoding came back with the Command register.
pub fn reenable_device(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice, master: bool) {
    if master {
        let _ = crate::pci::set_command(cap, device, crate::pci::cmd::BUS_MASTER);
    }
}

/// `PCI_RESET_WAIT`, `PCIE_RESET_READY_POLL_MS`, `PCIE_LINK_RETRAIN_TIMEOUT_MS`.
const RESET_WAIT_MS: u64 = 1_000;
const READY_POLL_MS: u64 = 60_000;
const LINK_TIMEOUT_MS: u64 = 1_000;
/// `PCI_EXP_LNKCAP_DLLLARC`, `PCI_EXP_LNKSTA_DLLLA`.
const LNKCAP_DLL_REPORTING: u32 = 0x0010_0000;
const LNKSTA_DLL_ACTIVE: u16 = 0x2000;

fn sleep_ms(ms: u64) {
    let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(ms));
}

/// `pci_dev_wait`: until the function answers, at most `ms`.
fn wait_answer(device: &BusDevice, ms: u64) -> bool {
    narf_scheduler::responsive_spin_until(
        || pci_cfg::read32(device, 0x04).is_some_and(|v| v != u32::MAX),
        narf_time::Deadline::after_ms(ms),
    )
}

/// `pci_bridge_wait_for_secondary_bus`, after `bridge` got its power back:
/// until the functions below it answer, with `delay_ms` as their longest
/// `d3cold_delay`. `false` when the link or the function did not come up.
pub fn wait_for_secondary_bus(
    cap: &Cap<BusDeviceCap, Write>,
    bridge: &BusDevice,
    delay_ms: u64,
) -> bool {
    let (Some(addr), Some((secondary, _))) = (
        pci_cfg::pcie_addr(bridge),
        crate::pci::bridge_bus_range(bridge),
    ) else {
        return true;
    };
    let child = crate::registry::devices().into_iter().find(|d| {
        pci_cfg::pcie_addr(d).is_some_and(|a| a.segment == addr.segment && a.bus == secondary)
    });
    let Some(child) = child.filter(|_| delay_ms != 0 && cap.check_live().is_ok()) else {
        return true;
    };
    if pci_cfg::pcie_cap(bridge).is_none() {
        // Conventional PCI: Trhfa and Tpvrh.
        sleep_ms(1_000 + delay_ms);
        return true;
    }
    if !pci_cfg::is_downstream_port(bridge) {
        return true;
    }
    let reports =
        pci_cfg::pcie_read32(bridge, exp::LNKCAP).is_some_and(|c| c & LNKCAP_DLL_REPORTING != 0);
    let active = || {
        pci_cfg::pcie_read16(bridge, exp::LNKSTA)
            .is_some_and(|s| s != u16::MAX && s & LNKSTA_DLL_ACTIVE != 0)
    };
    // Up to 5 GT/s the wait starts with the power, above it with the link.
    if crate::pci_link::speed_cap(bridge) <= crate::pci_link::PCIE_SPEED_5_0GT {
        sleep_ms(delay_ms);
        return wait_answer(&child, RESET_WAIT_MS.saturating_sub(delay_ms))
            || (reports && active() && wait_answer(&child, READY_POLL_MS - RESET_WAIT_MS));
    }
    if !reports {
        sleep_ms(LINK_TIMEOUT_MS);
    } else if !narf_scheduler::responsive_spin_until(
        active,
        narf_time::Deadline::after_ms(LINK_TIMEOUT_MS),
    ) {
        return false;
    }
    sleep_ms(delay_ms);
    wait_answer(&child, READY_POLL_MS.saturating_sub(delay_ms))
}

/// What `pci_bridge_d3_possible` reads from a port.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PortPower {
    /// A root port, or an upstream or downstream port of a switch.
    pub port: bool,
    /// `is_pciehp`: the slot is hot-plug capable.
    pub hotplug: bool,
    /// `pciehp_is_native`: the system handles its hot-plug events.
    pub native_hotplug: bool,
    /// `is_thunderbolt`: part of an Intel Thunderbolt controller.
    pub thunderbolt: bool,
}

/// `pcieport` binds `device`: a PCIe port or a root complex event collector.
/// The event collector has no functions below it.
pub fn is_port_function(device: &BusDevice) -> bool {
    matches!(
        pci_cfg::pcie_type(device),
        Some(port_type::ROOT_PORT | port_type::UPSTREAM | port_type::DOWNSTREAM | port_type::RC_EC)
    )
}

/// Whether `device` is a downstream port of a switch.
pub fn is_switch_downstream_port(device: &BusDevice) -> bool {
    pci_cfg::pcie_type(device) == Some(port_type::DOWNSTREAM)
}

/// Read [`PortPower`] of `device`.
pub fn port_power(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> PortPower {
    const EXT_VNDR: u16 = 0x0b;
    const INTEL: u16 = 0x8086;
    /// `PCI_VSEC_ID_INTEL_TBT`.
    const VSEC_TBT: u32 = 0x1234;
    let port = matches!(
        pci_cfg::pcie_type(device),
        Some(port_type::ROOT_PORT | port_type::UPSTREAM | port_type::DOWNSTREAM)
    );
    if cap.check_live().is_err() || !port {
        return PortPower::default();
    }
    let control = crate::pci_osc::native_control(device.addr);
    PortPower {
        port,
        hotplug: pci_cfg::pcie_read32(device, exp::SLTCAP)
            .is_some_and(|c| c != u32::MAX && c & exp::SLTCAP_HPC != 0),
        native_hotplug: control & crate::pci_osc::control::NATIVE_HOTPLUG != 0,
        thunderbolt: device.id.vendor == INTEL
            && ext32(device, EXT_VNDR, 4).is_some_and(|h| h & 0xffff == VSEC_TBT),
    }
}
