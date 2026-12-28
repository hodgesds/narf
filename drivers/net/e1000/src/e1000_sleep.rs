// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 1999 - 2018 Intel Corporation.
// Linux sources for portions of this file:
// - drivers/net/ethernet/intel/e1000e/netdev.c (GPL-2.0)
// - drivers/net/ethernet/intel/e1000e/ich8lan.c (GPL-2.0)
// - drivers/net/ethernet/intel/e1000e/82571.c (GPL-2.0)
// - drivers/net/ethernet/intel/e1000e/phy.c (GPL-2.0)
//   Derived work from Linux v7.4. Modified for NARF. See LICENSES.md.

//! The e1000e half of a system sleep: `__e1000_shutdown`, the S0ix flows and
//! `__e1000_resume` of the 82574L and of the I217, I218 and I219 in a PCH.
//!
//! The PHY of a PCH part is a chip of its own. The MAC reaches it over a
//! PCIe-like link while the machine runs and over SMBus while it sleeps. When
//! only a magic packet or a link change may wake the machine, the PHY goes to
//! its ultra low power (ULP) state. From Cannon Point on, the MAC also has to
//! let go of its clocks, or the platform does not reach its deepest idle
//! state (S0ix). Where the management engine runs, it does part of this and
//! the driver only asks.
//!
//! Every step that waits has a limit, and a step that fails is left out: the
//! function goes to sleep in any case, and [`Nic::reset`] builds the PHY and
//! the MAC up again on resume.

use core::cell::Cell;

use super::*;

/// Registers of the MAC (`regs.h`, `ich8lan.h`).
const REG_STRAP: u64 = 0x0000C;
const REG_FEXTNVM6: u64 = 0x00010;
const REG_FEXTNVM5: u64 = 0x00014;
const REG_CTRL_EXT: u64 = 0x00018;
const REG_FEXTNVM: u64 = 0x00028;
const REG_KMRNCTRLSTA: u64 = 0x00034;
const REG_FEXTNVM3: u64 = 0x0003C;
const REG_FEXTNVM7: u64 = 0x000E4;
const REG_LEDCTL: u64 = 0x00E00;
const REG_EXTCNF_SIZE: u64 = 0x00F08;
const REG_PHY_CTRL: u64 = 0x00F10;
const REG_DPGFR: u64 = 0x00FAC;
/// `RDFH`, `RDFT`, `RDFHS`, `RDFTS`, `RDFPC` and their transmit twins.
const PACKET_BUFFER_POINTERS: [u64; 10] = [
    0x03410, 0x03418, 0x03420, 0x03428, 0x03430, 0x02410, 0x02418, 0x02420, 0x02428, 0x02430,
];
const REG_KABGTXD: u64 = 0x03004;
const REG_MTA: u64 = 0x05200;
const REG_RAL: u64 = 0x05400;
pub(super) const REG_WUC: u64 = 0x05800;
pub(super) const REG_WUFC: u64 = 0x05808;
pub(super) const REG_WUS: u64 = 0x05810;
const REG_MANC: u64 = 0x05820;
const REG_H2ME: u64 = 0x05B50;
const REG_EXFWSM: u64 = 0x05B58;
const REG_FEXTNVM8: u64 = 0x05BB0;
const REG_FEXTNVM9: u64 = 0x05BB4;
const REG_FEXTNVM12: u64 = 0x05BC0;

const CTRL_SPD_100: u32 = 0x0000_0100;
const CTRL_SPD_1000: u32 = 0x0000_0200;
const CTRL_FRCSPD: u32 = 0x0000_0800;
const CTRL_LANPHYPC_OVERRIDE: u32 = 0x0001_0000;
const CTRL_LANPHYPC_VALUE: u32 = 0x0002_0000;
const CTRL_ADVD3WUC: u32 = 0x0010_0000;
const CTRL_EN_PHY_PWR_MGMT: u32 = 0x0020_0000;
const CTRL_PHY_RST: u32 = 0x8000_0000;
const STATUS_LAN_INIT_DONE: u32 = 0x0000_0200;
const STATUS_PHYRA: u32 = 0x0000_0400;
const CTRL_EXT_LPCD: u32 = 0x0000_0004;
const CTRL_EXT_DPG_EN: u32 = 0x0000_0008;
const CTRL_EXT_FORCE_SMBUS: u32 = 0x0000_0800;
const CTRL_EXT_SPD_BYPS: u32 = 0x0000_8000;
const CTRL_EXT_DMA_DYN_CLK_EN: u32 = 0x0008_0000;
const EXTCNF_GATE_PHY_CFG: u32 = 0x0000_0080;
const PHY_CTRL_D0A_LPLU: u32 = 0x0000_0002;
const PHY_CTRL_NOND0A_LPLU: u32 = 0x0000_0004;
const PHY_CTRL_NOND0A_GBE_DISABLE: u32 = 0x0000_0008;
const PHY_CTRL_GBE_DISABLE: u32 = 0x0000_0040;
const FEXTNVM_SW_CONFIG: u32 = 1 << 27;
const FEXTNVM3_PHY_CFG_COUNTER_MASK: u32 = 0x0C00_0000;
const FEXTNVM3_PHY_CFG_COUNTER_50MSEC: u32 = 0x0800_0000;
const FEXTNVM6_REQ_PLL_CLK: u32 = 0x0000_0100;
const FEXTNVM7_DISABLE_SMB_PERST: u32 = 0x0000_0020;
const FEXTNVM12_PHYPD_CTRL_MASK: u32 = 0x00C0_0000;
const FEXTNVM12_PHYPD_CTRL_P1: u32 = 0x0080_0000;
const KMRNCTRLSTA_OFFSET_SHIFT: u32 = 16;
const KMRNCTRLSTA_REN: u32 = 0x0020_0000;
const KMRNCTRLSTA_K1_CONFIG: u32 = 0x7;
const KMRNCTRLSTA_K1_ENABLE: u16 = 0x0002;
const KABGTXD_BGSQLBIAS: u32 = 0x0005_0000;
const FWSM_RSPCIPHY: u32 = 0x0000_0040;
const FWSM_ULP_CFG_DONE: u32 = 0x0000_0400;
/// `E1000_ICH_MNG_IAMT_MODE << E1000_FWSM_MODE_SHIFT`.
const FWSM_IAMT_MODE: u32 = 0x2 << 1;
const EXFWSM_DPG_EXIT_DONE: u32 = 0x0000_0001;
const H2ME_START_DPG: u32 = 0x0000_0001;
const H2ME_EXIT_DPG: u32 = 0x0000_0002;
const H2ME_ULP: u32 = 0x0000_0800;
const H2ME_ENFORCE_SETTINGS: u32 = 0x0000_1000;
const MANC_BLK_PHY_RST_ON_IDE: u32 = 0x0004_0000;

/// Bits of `WUC`.
pub const WUC_APME: u32 = 0x0001;
pub const WUC_PME_EN: u32 = 0x0002;
const WUC_PME_STATUS: u32 = 0x0004;
const WUC_APMPME: u32 = 0x0008;
pub const WUC_PHY_WAKE: u32 = 0x0100;
/// Bits of `WUFC` and `WUS`.
pub const WUFC_LNKC: u32 = 0x0001;
pub const WUFC_MAG: u32 = 0x0002;
pub const WUFC_EX: u32 = 0x0004;
pub const WUFC_MC: u32 = 0x0008;
pub const WUFC_BC: u32 = 0x0010;

/// `RCTL_MO_3`, `RCTL_BAM` and `RCTL_PMCF`, copied to the PHY's `BM_RCTL`.
const RCTL_MO_MASK: u32 = 0x0000_3000;
const RCTL_PMCF: u32 = 0x0080_0000;
const BM_RCTL_UPE: u16 = 0x0001;
const BM_RCTL_MPE: u16 = 0x0002;
const BM_RCTL_MO_SHIFT: u32 = 3;
const BM_RCTL_MO_MASK: u16 = 3 << 3;
const BM_RCTL_BAM: u16 = 0x0020;
const BM_RCTL_PMCF: u16 = 0x0040;
const BM_RCTL_RFCE: u16 = 0x0080;

/// `E1000_PCH_LPT_RAR_ENTRIES` and `mta_reg_count` of a PCH part.
const RAR_ENTRIES: u16 = 12;
const MTA_WORDS: u16 = 32;

/// A PHY register as (page, number).
type PhyReg = (u16, u16);
const PHY_CONTROL: PhyReg = (0, 0);
const PHY_ID1: PhyReg = (0, 2);
const PHY_ID2: PhyReg = (0, 3);
const EMI_ADDR: PhyReg = (0, 0x10);
const EMI_DATA: PhyReg = (0, 0x11);
const HV_OEM_BITS: PhyReg = (768, 25);
const HV_SMB_ADDR: PhyReg = (768, 26);
const HV_LED_CONFIG: PhyReg = (768, 30);
/// `BM_PORT_GEN_CFG`, which is `BM_WUC_ENABLE_REG` too.
const BM_PORT_GEN_CFG: PhyReg = (769, 17);
const DFT_CTRL: PhyReg = (769, 20);
const CV_SMB_CTRL: PhyReg = (769, 23);
const SX_CTRL: PhyReg = (769, 28);
const HV_PM_CTRL: PhyReg = (770, 17);
const PHY_TIMEOUTS: PhyReg = (770, 21);
const LPI_GPIO_CTRL: PhyReg = (772, 18);
const LPI_CTRL: PhyReg = (772, 20);
const MEMPWR: PhyReg = (772, 26);
const CGFREG: PhyReg = (772, 29);
const ULP_CONFIG1: PhyReg = (779, 16);
/// `BM_WUC_PAGE`, whose registers are reached through another window.
const WAKE_PAGE: u16 = 800;
const BM_RCTL: PhyReg = (WAKE_PAGE, 0);
const BM_WUC: PhyReg = (WAKE_PAGE, 1);
const BM_WUFC: PhyReg = (WAKE_PAGE, 2);
const BM_WUS: PhyReg = (WAKE_PAGE, 3);
const PROXY_CTRL: PhyReg = (WAKE_PAGE, 70);

const PHY_CONTROL_PDOWN: u16 = 1 << 11;
const PHY_REVISION_MASK: u32 = 0xFFFF_FFF0;
const PHY_PAGE_SELECT: u16 = 0x1F;
const MAX_PHY_MULTI_PAGE_REG: u16 = 0xF;
const WAKE_ADDRESS_OPCODE: u16 = 0x11;
const WAKE_DATA_OPCODE: u16 = 0x12;
const BM_WUC_ENABLE_BIT: u16 = 1 << 2;
const BM_WUC_HOST_WU_BIT: u16 = 1 << 4;
const BM_WUC_ME_WU_BIT: u16 = 1 << 5;
const OEM_BITS_LPLU: u16 = 0x0004;
const OEM_BITS_GBE_DIS: u16 = 0x0040;
const OEM_BITS_RESTART_AN: u16 = 0x0400;
const SMB_ADDR_MASK: u16 = 0x007F;
const SMB_ADDR_VALID: u16 = 0x0080;
const SMB_ADDR_PEC_EN: u16 = 0x0200;
const SMB_ADDR_FREQ_MASK: u16 = 0x1100;
const FORCE_SMBUS: u16 = 0x0001;
const PM_CTRL_K1_CLK_REQ: u16 = 0x0200;
const PM_CTRL_K1_ENABLE: u16 = 0x4000;
const TIMEOUTS_K1_EXIT_TO_MASK: u16 = 0x0FC0;
const PROXY_AUTO_DISABLE: u16 = 0x0080;
const SX_ENABLE_LPI_RESET: u16 = 0x1000;
const MEMPWR_DISABLE_SMB_RELEASE: u16 = 0x0010;
const CGFREG_ENABLE_MTA_RESET: u16 = 0x0002;
const AUTO_EN_LPI: u16 = 0x0800;
const LPI_100_ENABLE: u16 = 0x2000;
const LPI_1000_ENABLE: u16 = 0x4000;
const EMI_EEE_ADVERTISEMENT: u16 = 0x8001;
const EMI_EEE_LP_ABILITY: u16 = 0x8002;
const EEE_100_SUPPORTED: u16 = 1 << 1;
const EEE_1000_SUPPORTED: u16 = 1 << 2;

const ULP_START: u16 = 0x0001;
const ULP_IND: u16 = 0x0004;
const ULP_STICKY: u16 = 0x0010;
const ULP_INBAND_EXIT: u16 = 0x0020;
const ULP_WOL_HOST: u16 = 0x0040;
const ULP_RESET_TO_SMBUS: u16 = 0x0100;
const ULP_EN_LANPHYPC: u16 = 0x0400;
const ULP_DIS_CLR_STICKY_ON_PERST: u16 = 0x0800;
const ULP_DISABLE_SMB_PERST: u16 = 0x1000;

/// The flash registers, from `Regs::flash` on (`ich8lan.h`).
const FLASH_GFPREG: u64 = 0x0;
const FLASH_HSFSTS: u64 = 0x4;
const FLASH_HSFCTL: u64 = 0x6;
const FLASH_FADDR: u64 = 0x8;
const FLASH_FDATA0: u64 = 0x10;
/// Where they are in BAR 0 from the Sunrise Point on.
const FLASH_BASE_ADDR: u64 = 0xE000;
const HSFSTS_DONE: u16 = 1 << 0;
const HSFSTS_ERR: u16 = 1 << 1;
const HSFSTS_DAEL: u16 = 1 << 2;
const HSFSTS_IN_PROGRESS: u16 = 1 << 5;
const HSFSTS_DESC_VALID: u16 = 1 << 14;
const HSFCTL_GO: u16 = 1 << 0;
const HSFCTL_CYCLE_MASK: u16 = 3 << 1;
const HSFCTL_COUNT_SHIFT: u32 = 8;
const HSFCTL_COUNT_MASK: u16 = 3 << HSFCTL_COUNT_SHIFT;
const FLASH_LINEAR_ADDR_MASK: u32 = 0x00FF_FFFF;
const FLASH_REPEAT: usize = 10;
/// `E1000_ICH_NVM_SIG_WORD`: the word that marks the valid bank.
const NVM_SIG_WORD: u32 = 0x13;
/// `E1000_ICH8_SHADOW_RAM_WORDS`: the words of a bank that are used.
const NVM_WORDS: u32 = 2048;
/// `NVM_INIT_CONTROL2_REG` and `NVM_INIT_CONTROL3_PORT_A` of the 82574L.
const NVM_INIT_CONTROL2: u16 = 0x0F;
const NVM_INIT_CONTROL3_PORT_A: u16 = 0x24;
const NVM_CTRL2_MNGM: u16 = 0x6000;
const NVM_CTRL3_APME: u16 = 0x0400;

/// The generation of the PCH a MAC is in: `e1000_pci_tbl` and `mac.type`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Pch {
    Lpt,
    Spt,
    Cnp,
    Tgp,
    Adp,
    Mtp,
    Ptp,
}

/// The parts this file knows.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Part {
    I82574,
    Pch(Pch),
}

impl Part {
    /// `None` for a classic 8254x.
    pub fn of(did: u16) -> Option<Self> {
        let pch = match did {
            E1000E_DEV_82574L => return Some(Self::I82574),
            E1000E_DEV_I217LM | E1000E_DEV_I217V | E1000E_DEV_I218LM | E1000E_DEV_I218V
            | E1000E_DEV_I218LM2 | E1000E_DEV_I218V2 | E1000E_DEV_I218LM3 | E1000E_DEV_I218V3 => {
                Pch::Lpt
            }
            E1000E_DEV_I219LM | E1000E_DEV_I219V | E1000E_DEV_I219LM2 | E1000E_DEV_I219V2
            | E1000E_DEV_I219LM3 | E1000E_DEV_I219LM4 | E1000E_DEV_I219V4 | E1000E_DEV_I219LM5
            | E1000E_DEV_I219V5 | E1000E_DEV_I219LM12 | E1000E_DEV_I219V12 => Pch::Spt,
            E1000E_DEV_I219LM6 | E1000E_DEV_I219V6 | E1000E_DEV_I219LM7 | E1000E_DEV_I219V7
            | E1000E_DEV_I219LM8 | E1000E_DEV_I219V8 | E1000E_DEV_I219LM9 | E1000E_DEV_I219V9
            | E1000E_DEV_I219LM10 | E1000E_DEV_I219V10 | E1000E_DEV_I219LM11
            | E1000E_DEV_I219V11 => Pch::Cnp,
            E1000E_DEV_I219LM13 | E1000E_DEV_I219V13 | E1000E_DEV_I219LM14 | E1000E_DEV_I219V14
            | E1000E_DEV_I219LM15 | E1000E_DEV_I219V15 => Pch::Tgp,
            E1000E_DEV_I219LM16 | E1000E_DEV_I219V16 | E1000E_DEV_I219LM17 | E1000E_DEV_I219V17
            | E1000E_DEV_I219LM19 | E1000E_DEV_I219V19 | E1000E_DEV_I219LM22
            | E1000E_DEV_I219V22 | E1000E_DEV_I219LM23 | E1000E_DEV_I219V23 => Pch::Adp,
            E1000E_DEV_I219LM18 | E1000E_DEV_I219V18 | E1000E_DEV_I219LM20 | E1000E_DEV_I219V20
            | E1000E_DEV_I219LM21 | E1000E_DEV_I219V21 | E1000E_DEV_I219LM24
            | E1000E_DEV_I219V24 => Pch::Mtp,
            E1000E_DEV_I219LM25 | E1000E_DEV_I219V25 | E1000E_DEV_I219LM27 | E1000E_DEV_I219V27
            | E1000E_DEV_I219LM29 | E1000E_DEV_I219V29 => Pch::Ptp,
            _ => return None,
        };
        Some(Self::Pch(pch))
    }
}

/// `disable_k1_list`: the machines on which K1, the idle state of the link
/// between the MAC and the PHY, loses packets. The vendor, and what the
/// product name or the product version contains.
const K1_OFF_NAMES: [(&str, &str); 1] = [("Dell Inc.", "Dell Pro 16 Plus PB16250")];
const K1_OFF_VERSIONS: [(&str, &str); 1] = [("LENOVO", "ThinkPad P14s Gen 5")];

/// Whether K1 stays off for the part `did` in the machine `system`.
pub fn k1_stays_off(did: u16, system: &narf_firmware_smbios::SmbiosSystem) -> bool {
    // `DMI_MATCH` looks for a part of the string.
    fn contains(text: &[u8], part: &str) -> bool {
        text.windows(part.len()).any(|w| w == part.as_bytes())
    }
    let listed = |list: &[(&str, &str)], text: &[u8]| {
        list.iter()
            .any(|(vendor, part)| contains(&system.manufacturer, vendor) && contains(text, part))
    };
    matches!(Part::of(did), Some(Part::Pch(pch)) if pch >= Pch::Mtp)
        && (listed(&K1_OFF_NAMES, &system.product_name)
            || listed(&K1_OFF_VERSIONS, &system.version))
}

/// The register file, so that a test can put a model in its place.
pub trait Regs {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);
    fn delay_us(&self, us: u64);
    /// The flash registers of an I217 or I218, in BAR 1.
    fn flash(&self) -> Option<&MmioRegion>;
}

/// [`Regs`] over the BARs of a device.
#[derive(Debug)]
pub struct Bars<'a> {
    pub mmio: &'a MmioRegion,
    pub flash: Option<&'a MmioRegion>,
}

impl Regs for Bars<'_> {
    fn read32(&self, offset: u64) -> u32 {
        // SAFETY: the driver owns BAR 0; every offset here is a register of
        // the part the caller found.
        unsafe { self.mmio.read32(offset) }
    }
    fn write32(&self, offset: u64, value: u32) {
        // SAFETY: as above.
        unsafe { self.mmio.write32(offset, value) }
    }
    fn delay_us(&self, us: u64) {
        let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_us(us));
    }
    fn flash(&self) -> Option<&MmioRegion> {
        self.flash
    }
}

type Result<T = ()> = core::result::Result<T, E1000Error>;

/// One e1000e while it goes to sleep and comes back.
#[derive(Debug)]
pub struct Nic<R: Regs> {
    regs: R,
    part: Part,
    did: u16,
    /// `phy->id` with the revision, as probe read it; 0 when it could not.
    phy_id: u32,
    /// `FLAG2_DISABLE_K1`.
    k1_off: bool,
    /// `phy->retry_enabled`.
    retry: Cell<bool>,
}

impl<R: Regs> Nic<R> {
    /// `None` for a classic 8254x.
    pub fn new(regs: R, did: u16, phy_id: u32) -> Option<Self> {
        Some(Self {
            regs,
            part: Part::of(did)?,
            did,
            phy_id,
            k1_off: false,
            retry: Cell::new(true),
        })
    }

    /// Keep K1 off, see [`k1_stays_off`].
    pub fn without_k1(mut self, k1_off: bool) -> Self {
        self.k1_off = k1_off;
        self
    }

    fn pch(&self) -> Option<Pch> {
        match self.part {
            Part::I82574 => None,
            Part::Pch(pch) => Some(pch),
        }
    }

    fn is_pch_from(&self, first: Pch) -> bool {
        self.pch().is_some_and(|pch| pch >= first)
    }

    fn update(&self, offset: u64, clear: u32, set: u32) {
        self.regs
            .write32(offset, self.regs.read32(offset) & !clear | set);
    }

    /// Read `offset` until `ready`, `tries` times and `us` apart.
    fn poll(&self, offset: u64, tries: usize, us: u64, ready: impl Fn(u32) -> bool) -> bool {
        for _ in 0..tries {
            if ready(self.regs.read32(offset)) {
                return true;
            }
            self.regs.delay_us(us);
        }
        ready(self.regs.read32(offset))
    }

    fn msleep(&self, ms: u64) {
        self.regs.delay_us(ms * 1000);
    }

    fn link_up(&self) -> bool {
        self.regs.read32(REG_STATUS) & STATUS_LU != 0
    }

    /// The management engine runs.
    fn me_valid(&self) -> bool {
        self.regs.read32(REG_FWSM) & ICH_FWSM_FW_VALID != 0
    }

    // PHY access.

    /// `e1000_acquire_swflag_ich8lan` or `e1000_get_hw_semaphore_82574`: they
    /// are the same bit.
    fn acquire(&self) -> Result {
        if self.pch().is_some()
            && !self.poll(REG_EXTCNF_CTRL, 100, 1000, |v| v & EXTCNF_CTRL_SWFLAG == 0)
        {
            return Err(E1000Error::PhyOwnershipTimeout);
        }
        let tries = if self.pch().is_some() { 1000 } else { 20 };
        self.update(REG_EXTCNF_CTRL, 0, EXTCNF_CTRL_SWFLAG);
        for _ in 0..tries {
            if self.regs.read32(REG_EXTCNF_CTRL) & EXTCNF_CTRL_SWFLAG != 0 {
                return Ok(());
            }
            self.regs.delay_us(1000);
            if self.pch().is_none() {
                self.update(REG_EXTCNF_CTRL, 0, EXTCNF_CTRL_SWFLAG);
            }
        }
        self.release();
        Err(E1000Error::PhyOwnershipTimeout)
    }

    fn release(&self) {
        self.update(REG_EXTCNF_CTRL, EXTCNF_CTRL_SWFLAG, 0);
    }

    /// Run `f` as the owner of the PHY.
    fn owned<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        self.acquire()?;
        let result = f();
        self.release();
        result
    }

    /// `e1000e_read_phy_reg_mdic` and `e1000e_write_phy_reg_mdic`.
    fn mdic(&self, addr: u32, reg: u16, write: Option<u16>) -> Result<u16> {
        let tries = if self.retry.get() { 3 } else { 1 };
        let command = (u32::from(reg) << MDIC_REG_SHIFT)
            | (addr << MDIC_PHY_SHIFT)
            | match write {
                Some(data) => MDIC_OP_WRITE | u32::from(data),
                None => MDIC_OP_READ,
            };
        let mut result = Err(E1000Error::PhyMdioTimeout);
        for attempt in 0..tries {
            if attempt != 0 {
                self.msleep(10);
            }
            self.regs.write32(REG_MDIC, command);
            // `E1000_GEN_POLL_TIMEOUT` * 3 reads, 50 us apart.
            if !self.poll(REG_MDIC, 1920, 50, |v| v & MDIC_READY != 0) {
                continue;
            }
            let word = self.regs.read32(REG_MDIC);
            if word & MDIC_ERROR == 0 && (word >> MDIC_REG_SHIFT) & 0x1F == u32::from(reg) {
                return Ok((word & MDIC_DATA_MASK) as u16);
            }
            result = Err(E1000Error::PhyMdioError);
        }
        result
    }

    /// `e1000_set_page_igp`.
    fn set_page(&self, page: u16) -> Result {
        self.mdic(1, PHY_PAGE_SELECT, Some(page << 5)).map(|_| ())
    }

    /// `__e1000_read_phy_reg_hv` and `__e1000_write_phy_reg_hv`, by the owner
    /// of the PHY.
    fn hv(&self, (page, reg): PhyReg, write: Option<u16>) -> Result<u16> {
        if self.pch().is_none() {
            return self.mdic(1, reg, write);
        }
        if page == WAKE_PAGE {
            let enable = self.wake_page_open()?;
            let value = self.wake_reg(reg, write)?;
            self.wake_page_close(enable)?;
            return Ok(value);
        }
        // `e1000_get_phy_addr_for_hv_page`.
        let addr = if page >= 768 { 1 } else { 2 };
        if reg > MAX_PHY_MULTI_PAGE_REG {
            self.set_page(if page == 768 { 0 } else { page })?;
        }
        self.mdic(addr, reg & 0x1F, write)
    }

    fn phy_read(&self, reg: PhyReg) -> Result<u16> {
        self.hv(reg, None)
    }

    fn phy_write(&self, reg: PhyReg, value: u16) -> Result {
        self.hv(reg, Some(value)).map(|_| ())
    }

    fn phy_update(&self, reg: PhyReg, clear: u16, set: u16) -> Result {
        let value = self.phy_read(reg)?;
        self.phy_write(reg, value & !clear | set)
    }

    /// `e1000_enable_phy_wakeup_reg_access_bm`. Returns what
    /// [`Self::wake_page_close`] puts back.
    fn wake_page_open(&self) -> Result<u16> {
        self.set_page(BM_PORT_GEN_CFG.0)?;
        let enable = self.mdic(1, BM_PORT_GEN_CFG.1, None)?;
        // No wake-up while the registers change.
        let open = enable & !(BM_WUC_ME_WU_BIT | BM_WUC_HOST_WU_BIT) | BM_WUC_ENABLE_BIT;
        self.mdic(1, BM_PORT_GEN_CFG.1, Some(open))?;
        self.set_page(WAKE_PAGE)?;
        Ok(enable)
    }

    /// `e1000_disable_phy_wakeup_reg_access_bm`.
    fn wake_page_close(&self, enable: u16) -> Result {
        self.set_page(BM_PORT_GEN_CFG.0)?;
        self.mdic(1, BM_PORT_GEN_CFG.1, Some(enable)).map(|_| ())
    }

    /// `e1000_access_phy_wakeup_reg_bm` with the page open.
    fn wake_reg(&self, reg: u16, write: Option<u16>) -> Result<u16> {
        self.mdic(1, WAKE_ADDRESS_OPCODE, Some(reg))?;
        self.mdic(1, WAKE_DATA_OPCODE, write)
    }

    /// `e1000_read_emi_reg_locked`.
    fn emi_read(&self, addr: u16) -> Result<u16> {
        self.phy_write(EMI_ADDR, addr)?;
        self.phy_read(EMI_DATA)
    }

    // NVM.

    /// `e1000e_read_nvm_eerd` of the 82574L.
    fn nvm_eerd(&self, word: u16) -> Result<u16> {
        self.owned(|| {
            self.regs.write32(REG_EERD, (u32::from(word) << 2) | 1);
            if self.poll(REG_EERD, 10_000, 50, |v| v & 2 != 0) {
                Ok((self.regs.read32(REG_EERD) >> 16) as u16)
            } else {
                Err(E1000Error::Other("e1000 NVM read timed out"))
            }
        })
    }

    /// `er16flash(ICH_FLASH_HSFSTS)`.
    fn flash_status(&self) -> Result<u16> {
        if self.is_pch_from(Pch::Spt) {
            return Ok(self.regs.read32(FLASH_BASE_ADDR + FLASH_HSFSTS) as u16);
        }
        let flash = self.flash_bar()?;
        // SAFETY: BAR 1 of an I217 or I218 holds the flash registers.
        Ok(unsafe { flash.read16(FLASH_HSFSTS) })
    }

    fn flash_bar(&self) -> Result<&MmioRegion> {
        self.regs
            .flash()
            .ok_or(E1000Error::Other("e1000 flash registers are not mapped"))
    }

    /// Write HSFSTS or, with `control`, HSFCTL, which share a dword from the
    /// Sunrise Point on.
    fn flash_write(&self, control: bool, value: u16) -> Result {
        if self.is_pch_from(Pch::Spt) {
            let word = u32::from(value) << if control { 16 } else { 0 };
            self.regs.write32(FLASH_BASE_ADDR + FLASH_HSFSTS, word);
            return Ok(());
        }
        let offset = if control { FLASH_HSFCTL } else { FLASH_HSFSTS };
        let flash = self.flash_bar()?;
        // SAFETY: as in `flash_status`.
        unsafe { flash.write16(offset, value) };
        Ok(())
    }

    fn flash_control(&self) -> Result<u16> {
        if self.is_pch_from(Pch::Spt) {
            return Ok((self.regs.read32(FLASH_BASE_ADDR + FLASH_HSFSTS) >> 16) as u16);
        }
        let flash = self.flash_bar()?;
        // SAFETY: as in `flash_status`.
        Ok(unsafe { flash.read16(FLASH_HSFCTL) })
    }

    /// `e1000_flash_cycle_init_ich8lan`.
    fn flash_cycle_init(&self) -> Result {
        let status = self.flash_status()?;
        if status & HSFSTS_DESC_VALID == 0 {
            return Err(E1000Error::Other("e1000 flash descriptor is not valid"));
        }
        // Clear both errors by writing 1.
        self.flash_write(false, status | HSFSTS_ERR | HSFSTS_DAEL)?;
        self.flash_wait(|v| v & HSFSTS_IN_PROGRESS == 0)?;
        let status = self.flash_status()?;
        self.flash_write(false, status | HSFSTS_DONE)
    }

    /// Wait for a state of HSFSTS. Linux allows ten seconds; a read takes
    /// microseconds, so a tenth is plenty.
    fn flash_wait(&self, ready: impl Fn(u16) -> bool) -> Result<u16> {
        for _ in 0..100_000 {
            let status = self.flash_status()?;
            if ready(status) {
                return Ok(status);
            }
            self.regs.delay_us(1);
        }
        Err(E1000Error::Other("e1000 flash is busy"))
    }

    /// `e1000_read_flash_data_ich8lan` and `e1000_read_flash_data32_ich8lan`:
    /// `bytes` (1, 2 or 4) from the byte `offset` of the NVM.
    fn flash_read(&self, offset: u32, bytes: u16) -> Result<u32> {
        let spt = self.is_pch_from(Pch::Spt);
        let base = if spt {
            0
        } else {
            let flash = self.flash_bar()?;
            // SAFETY: as in `flash_status`.
            (unsafe { flash.read32(FLASH_GFPREG) } & 0x1FFF) << 12
        };
        let address = (offset & FLASH_LINEAR_ADDR_MASK) + base;
        for _ in 0..FLASH_REPEAT {
            self.regs.delay_us(1);
            self.flash_cycle_init()?;
            let control = self.flash_control()? & !(HSFCTL_COUNT_MASK | HSFCTL_CYCLE_MASK)
                | ((bytes - 1) << HSFCTL_COUNT_SHIFT);
            self.flash_write(true, control)?;
            if spt {
                self.regs.write32(FLASH_BASE_ADDR + FLASH_FADDR, address);
            } else {
                let flash = self.flash_bar()?;
                // SAFETY: as in `flash_status`.
                unsafe { flash.write32(FLASH_FADDR, address) };
            }
            self.flash_write(true, self.flash_control()? | HSFCTL_GO)?;
            let status = self.flash_wait(|v| v & HSFSTS_DONE != 0)?;
            if status & HSFSTS_ERR != 0 {
                continue;
            }
            return Ok(if spt {
                self.regs.read32(FLASH_BASE_ADDR + FLASH_FDATA0)
            } else {
                let flash = self.flash_bar()?;
                // SAFETY: as in `flash_status`.
                unsafe { flash.read32(FLASH_FDATA0) }
            });
        }
        Err(E1000Error::Other("e1000 flash read failed"))
    }

    /// The words of one NVM bank (`e1000_init_nvm_params_ich8lan`).
    fn bank_words(&self) -> Result<u32> {
        if self.is_pch_from(Pch::Spt) {
            let units = ((self.regs.read32(REG_STRAP) >> 1) & 0x1F) + 1;
            return Ok(units * 4096 / 4);
        }
        let flash = self.flash_bar()?;
        // SAFETY: as in `flash_status`.
        let region = unsafe { flash.read32(FLASH_GFPREG) };
        let sectors = (((region >> 16) & 0x1FFF) + 1).saturating_sub(region & 0x1FFF);
        Ok((sectors << 12) / 4)
    }

    /// `e1000_valid_nvm_bank_detect_ich8lan`: the first word of the valid
    /// bank, or of bank 0 when neither says that it is.
    fn valid_bank(&self) -> u32 {
        let Ok(words) = self.bank_words() else {
            return 0;
        };
        let valid = |first: u32| {
            self.nvm_word_at(first + NVM_SIG_WORD)
                .is_ok_and(|word| word >> 14 == 0b10)
        };
        if !valid(0) && valid(words) {
            words
        } else {
            0
        }
    }

    /// One word of the flash, counted from its first bank.
    fn nvm_word_at(&self, word: u32) -> Result<u16> {
        if self.is_pch_from(Pch::Spt) {
            // Only whole dwords.
            let dword = self.flash_read((word & !1) * 2, 4)?;
            return Ok((dword >> ((word & 1) * 16)) as u16);
        }
        Ok(self.flash_read(word * 2, 2)? as u16)
    }

    // Going to sleep.

    /// The Wake-on-LAN half of `e1000_probe`, after the first reset: whether
    /// the NVM asks for the magic packet, and whether the PHY does the waking
    /// (`FLAG2_HAS_PHY_WAKEUP`).
    pub fn wake_config(&self) -> (bool, bool) {
        if self.pch().is_none() {
            let apme = self
                .nvm_eerd(NVM_INIT_CONTROL3_PORT_A)
                .is_ok_and(|word| word & NVM_CTRL3_APME != 0);
            return (apme, false);
        }
        let wuc = self.regs.read32(REG_WUC);
        (wuc & WUC_APME != 0, wuc & WUC_PHY_WAKE != 0)
    }

    /// The PHY identifier with its revision, 0 when the PHY does not answer.
    pub fn read_phy_id(&self) -> u32 {
        self.owned(|| self.phy_id_regs()).unwrap_or(0)
    }

    fn phy_id_regs(&self) -> Result<u32> {
        let high = self.phy_read(PHY_ID1)?;
        let low = self.phy_read(PHY_ID2)?;
        let id = u32::from(high) << 16 | u32::from(low);
        if high == 0xFFFF || low == 0xFFFF || id == 0 {
            return Err(E1000Error::PhyNotPresent);
        }
        Ok(id)
    }

    /// `check_mng_mode`: management traffic uses this port.
    pub fn manageability(&self) -> bool {
        if self.pch().is_none() {
            return self
                .nvm_eerd(NVM_INIT_CONTROL2)
                .is_ok_and(|word| word & NVM_CTRL2_MNGM != 0);
        }
        let fwsm = self.regs.read32(REG_FWSM);
        fwsm & ICH_FWSM_FW_VALID != 0 && fwsm & FWSM_IAMT_MODE != 0
    }

    /// `check_reset_block`: the firmware does not let the driver reset the PHY.
    fn reset_blocked(&self) -> bool {
        if self.pch().is_none() {
            return self.regs.read32(REG_MANC) & MANC_BLK_PHY_RST_ON_IDE != 0;
        }
        !self.poll(REG_FWSM, 30, 10_000, |v| v & FWSM_RSPCIPHY != 0)
    }

    /// The device part of `e1000e_pm_suspend`: `__e1000_shutdown` with the
    /// filters `wufc`, then the S0ix flow. `rctl` is the receive word without
    /// its enable bit. `eee` says whether the driver lets EEE run.
    pub fn suspend(&self, wufc: u32, phy_wakeup: bool, rctl: u32, eee: bool) {
        // An event that has happened already cannot wake the machine.
        let wufc = if self.link_up() {
            wufc & !WUFC_LNKC
        } else {
            wufc
        };
        // A failure here leaves the rest of the PHY set-up out, as in Linux.
        let _ = self.shutdown(wufc, phy_wakeup, rctl, eee);
        if self.is_pch_from(Pch::Cnp) {
            self.s0ix_entry();
        }
    }

    fn shutdown(&self, wufc: u32, phy_wakeup: bool, rctl: u32, eee: bool) -> Result {
        if wufc == 0 {
            self.regs.write32(REG_WUC, 0);
            self.regs.write32(REG_WUFC, 0);
            // `e1000_power_down_phy_copper_ich8lan` and its 82571 twin.
            if !self.manageability() && !self.reset_blocked() {
                let _ = self.owned(|| self.phy_update(PHY_CONTROL, 0, PHY_CONTROL_PDOWN));
                self.msleep(1);
            }
        } else {
            // The receiver looks for the wake-up frames.
            let multicast = if wufc & WUFC_MC != 0 { RCTL_MPE } else { 0 };
            self.regs.write32(REG_RCTL, rctl | RCTL_EN | multicast);
            let phy_power = if phy_wakeup { 0 } else { CTRL_EN_PHY_PWR_MGMT };
            self.update(REG_CTRL, 0, CTRL_ADVD3WUC | phy_power);
            if self.pch().is_some() {
                self.suspend_workarounds(eee);
            }
            if phy_wakeup {
                self.init_phy_wakeup(wufc)?;
            } else {
                self.regs.write32(REG_WUFC, wufc);
                self.regs.write32(REG_WUC, WUC_PME_EN);
            }
            // ULP cannot wake on unicast, multicast or broadcast frames.
            if wufc & (WUFC_EX | WUFC_MC | WUFC_BC) == 0 && self.has_ulp() {
                self.enable_ulp(wufc)?;
            }
        }
        if eee && self.pch().is_some() {
            let _ = self.owned(|| self.eee_in_sleep());
        }
        Ok(())
    }

    /// The end of `__e1000_shutdown`: the speeds at which both ends do EEE.
    fn eee_in_sleep(&self) -> Result {
        let both = self.emi_read(EMI_EEE_ADVERTISEMENT)? & self.emi_read(EMI_EEE_LP_ABILITY)?;
        let mut enable = 0;
        if both & EEE_100_SUPPORTED != 0 {
            enable |= LPI_100_ENABLE;
        }
        if both & EEE_1000_SUPPORTED != 0 {
            enable |= LPI_1000_ENABLE;
        }
        self.phy_update(LPI_CTRL, 0, enable)
    }

    /// `e1000_suspend_workarounds_ich8lan` for an I217 PHY.
    fn suspend_workarounds(&self, eee: bool) {
        let mut phy_ctrl = self.regs.read32(REG_PHY_CTRL) | PHY_CTRL_GBE_DISABLE;
        // The same parts take no PLL clock in K1.
        if self.has_ulp() {
            self.update(REG_FEXTNVM6, FEXTNVM6_REQ_PLL_CLK, 0);
        }
        let _ = self.owned(|| {
            if eee {
                let both =
                    self.emi_read(EMI_EEE_ADVERTISEMENT)? & self.emi_read(EMI_EEE_LP_ABILITY)?;
                if both & EEE_100_SUPPORTED != 0 {
                    // 100 Mbit/s with EEE needs less than 10 without.
                    phy_ctrl &= !(PHY_CTRL_D0A_LPLU | PHY_CTRL_NOND0A_LPLU);
                    self.phy_update(LPI_GPIO_CTRL, 0, AUTO_EN_LPI)?;
                }
            }
            if !self.me_valid() {
                // The proxy and the LPI enable reset only on power good, and
                // a reset of the PHY does not release the SMBus.
                self.phy_update(PROXY_CTRL, 0, PROXY_AUTO_DISABLE)?;
                self.phy_update(SX_CTRL, 0, SX_ENABLE_LPI_RESET)?;
                self.phy_update(MEMPWR, MEMPWR_DISABLE_SMB_RELEASE, 0)?;
            }
            self.phy_update(CGFREG, 0, CGFREG_ENABLE_MTA_RESET)
        });
        self.regs.write32(REG_PHY_CTRL, phy_ctrl);
        let _ = self.oem_bits_config(false);
        let _ = self.owned(|| self.write_smbus_addr());
    }

    /// `e1000_oem_bits_config_ich8lan`.
    fn oem_bits_config(&self, d0: bool) -> Result {
        let mut set = 0;
        if self.regs.read32(REG_FEXTNVM) & FEXTNVM_SW_CONFIG == 0 {
            return Ok(());
        }
        let phy_ctrl = self.regs.read32(REG_PHY_CTRL);
        let (gbe, lplu) = if d0 {
            (PHY_CTRL_GBE_DISABLE, PHY_CTRL_D0A_LPLU)
        } else {
            (
                PHY_CTRL_GBE_DISABLE | PHY_CTRL_NOND0A_GBE_DISABLE,
                PHY_CTRL_D0A_LPLU | PHY_CTRL_NOND0A_LPLU,
            )
        };
        if phy_ctrl & gbe != 0 {
            set |= OEM_BITS_GBE_DIS;
        }
        if phy_ctrl & lplu != 0 {
            set |= OEM_BITS_LPLU;
        }
        // The new link speed takes effect with a new negotiation.
        if !self.reset_blocked() {
            set |= OEM_BITS_RESTART_AN;
        }
        self.owned(|| self.phy_update(HV_OEM_BITS, OEM_BITS_GBE_DIS | OEM_BITS_LPLU, set))
    }

    /// `e1000_write_smbus_addr`.
    fn write_smbus_addr(&self) -> Result {
        let strap = self.regs.read32(REG_STRAP);
        let mut clear = SMB_ADDR_MASK;
        let mut set = ((strap & 0x00FE_0000) >> 17) as u16 | SMB_ADDR_PEC_EN | SMB_ADDR_VALID;
        if let Some(freq) = ((strap & 0x3000) >> 12).checked_sub(1) {
            clear |= SMB_ADDR_FREQ_MASK;
            set |= ((freq & 1) << 8) as u16 | ((freq & 2) << 11) as u16;
        }
        self.phy_update(HV_SMB_ADDR, clear, set)
    }

    /// `e1000_init_phy_wakeup`: the PHY keeps the filters and wakes the MAC.
    fn init_phy_wakeup(&self, wufc: u32) -> Result {
        self.owned(|| {
            let enable = self.wake_page_open()?;
            let halves = |value: u32| (value as u16, (value >> 16) as u16);
            // `e1000_copy_rx_addrs_to_phy_ich8lan`.
            for i in 0..RAR_ENTRIES {
                let slot = REG_RAL + u64::from(i) * 8;
                let (low, middle) = halves(self.regs.read32(slot));
                let (high, valid) = halves(self.regs.read32(slot + 4));
                let first = 16 + i * 4;
                self.wake_reg(first, Some(low))?;
                self.wake_reg(first + 1, Some(middle))?;
                self.wake_reg(first + 2, Some(high))?;
                self.wake_reg(first + 3, Some(valid & 0x8000))?;
            }
            for i in 0..MTA_WORDS {
                let (low, high) = halves(self.regs.read32(REG_MTA + u64::from(i) * 4));
                self.wake_reg(128 + i * 2, Some(low))?;
                self.wake_reg(129 + i * 2, Some(high))?;
            }
            let mut bm_rctl = self.wake_reg(BM_RCTL.1, None)?;
            let rctl = self.regs.read32(REG_RCTL);
            for (mac, phy) in [
                (RCTL_UPE, BM_RCTL_UPE),
                (RCTL_MPE, BM_RCTL_MPE),
                (RCTL_BAM, BM_RCTL_BAM),
                (RCTL_PMCF, BM_RCTL_PMCF),
            ] {
                if rctl & mac != 0 {
                    bm_rctl |= phy;
                }
            }
            bm_rctl &= !BM_RCTL_MO_MASK;
            bm_rctl |= (((rctl & RCTL_MO_MASK) >> 12) << BM_RCTL_MO_SHIFT) as u16;
            if self.regs.read32(REG_CTRL) & CTRL_RFCE != 0 {
                bm_rctl |= BM_RCTL_RFCE;
            }
            self.wake_reg(BM_RCTL.1, Some(bm_rctl))?;

            let mut wuc = WUC_PME_EN;
            if wufc & (WUFC_MAG | WUFC_LNKC) != 0 {
                wuc |= WUC_APME;
            }
            self.regs.write32(REG_WUFC, wufc);
            self.regs
                .write32(REG_WUC, WUC_PHY_WAKE | WUC_APMPME | WUC_PME_STATUS | wuc);
            self.wake_reg(BM_WUFC.1, Some(wufc as u16))?;
            self.wake_reg(BM_WUC.1, Some(wuc as u16))?;
            self.wake_page_close(enable | BM_WUC_ENABLE_BIT | BM_WUC_HOST_WU_BIT)
        })
    }

    /// The parts whose PHY has the ultra low power state.
    fn has_ulp(&self) -> bool {
        self.pch().is_some()
            && !matches!(
                self.did,
                E1000E_DEV_I217LM | E1000E_DEV_I217V | E1000E_DEV_I218LM2 | E1000E_DEV_I218V2
            )
    }

    /// `e1000e_force_smbus`.
    fn force_smbus(&self) -> Result {
        // The switch always answers with an MDI error.
        self.retry.set(false);
        let value = self.phy_read(CV_SMB_CTRL);
        if let Ok(value) = value {
            let _ = self.phy_write(CV_SMB_CTRL, value | FORCE_SMBUS);
        }
        self.retry.set(true);
        value?;
        self.update(REG_CTRL_EXT, 0, CTRL_EXT_FORCE_SMBUS);
        Ok(())
    }

    /// `e1000_enable_ulp_lpt_lp` on the way to a sleep.
    fn enable_ulp(&self, wufc: u32) -> Result {
        if self.me_valid() {
            self.update(REG_H2ME, 0, H2ME_ULP | H2ME_ENFORCE_SETTINGS);
            return Ok(());
        }
        self.owned(|| {
            self.force_smbus()?;
            // An I218 PHY of revision 6 enters ULP only with gigabit off.
            let revision_6 = self.phy_id & !PHY_REVISION_MASK == 6;
            let oem_bits = if revision_6 {
                let value = self.phy_read(HV_OEM_BITS)?;
                self.phy_write(HV_OEM_BITS, value | OEM_BITS_LPLU | OEM_BITS_GBE_DIS)?;
                Some(value)
            } else {
                None
            };
            let mut ulp = self.phy_read(ULP_CONFIG1)?;
            ulp |= ULP_RESET_TO_SMBUS | ULP_DISABLE_SMB_PERST | ULP_STICKY;
            ulp &= !(ULP_WOL_HOST | ULP_INBAND_EXIT);
            if wufc & WUFC_LNKC != 0 {
                ulp |= ULP_WOL_HOST;
            }
            let _ = self.phy_write(ULP_CONFIG1, ulp);
            self.update(REG_FEXTNVM7, 0, FEXTNVM7_DISABLE_SMB_PERST);
            let _ = self.phy_write(ULP_CONFIG1, ulp | ULP_START);
            if let Some(value) = oem_bits.filter(|_| self.link_up()) {
                self.phy_write(HV_OEM_BITS, value)?;
            }
            Ok(())
        })
    }

    /// `e1000e_s0ix_entry_flow`.
    fn s0ix_entry(&self) {
        if self.me_valid() && self.is_pch_from(Pch::Adp) {
            self.update(REG_H2ME, H2ME_EXIT_DPG, H2ME_START_DPG);
        } else {
            let phy = |reg, clear, set| {
                let _ = self.owned(|| self.phy_update(reg, clear, set));
            };
            // No periodic inband message and no PCIe clock in K1.
            phy(HV_PM_CTRL, PM_CTRL_K1_CLK_REQ, 1 << 10);
            // A new packet does not end K1.
            phy(CGFREG, 0, 1 << 5);
            phy(CV_SMB_CTRL, 0, FORCE_SMBUS);
            self.update(REG_CTRL_EXT, 0, CTRL_EXT_FORCE_SMBUS);
            // Stop the PLL and the SerDes of the PHY.
            phy(DFT_CTRL, 0, 1 << 0 | 1 << 7 | 1 << 8 | 1 << 9);
            self.update(REG_EXTCNF_CTRL, 0, EXTCNF_GATE_PHY_CFG);
            // No conditioning of a disconnected cable.
            self.update(REG_DPGFR, 0, 1 << 2);
            self.update(REG_CTRL_EXT, 0, CTRL_EXT_DMA_DYN_CLK_EN);
        }
        // Power gating in the MAC, not ended by a clock request.
        self.update(REG_FEXTNVM7, 0, 1 << 22);
        self.update(REG_FEXTNVM12, 0, 1 << 12);
        // The PGCB clock runs; K1 off and mPHY power gating at any speed.
        self.update(REG_FEXTNVM9, 1 << 28, 0);
        self.update(REG_FEXTNVM6, 0, 1 << 31);
        self.update(REG_FEXTNVM8, 0, 1 << 9);
        // LANPHYPC follows the counter of the PMC.
        self.update(REG_FEXTNVM5, 0, 1 << 7);
        // No clock for time stamps.
        self.update(REG_FEXTNVM7, 1 << 0, 1 << 31);
        self.update(REG_CTRL_EXT, 0, CTRL_EXT_DPG_EN);
        // A packet left in the buffers would hold the power gate open.
        for pointer in PACKET_BUFFER_POINTERS {
            if self.regs.read32(pointer) != 0 {
                self.regs.write32(pointer, 0);
            }
        }
    }

    // Coming back.

    /// The device part of `e1000e_pm_resume` up to the reset of the MAC.
    pub fn resume(&self, phy_wakeup: bool) {
        if self.is_pch_from(Pch::Cnp) {
            self.s0ix_exit();
        }
        if self.pch().is_some() && self.init_phy_workarounds().is_ok() {
            let _ = self.owned(|| self.leave_rapid_start());
        }
        // `e1000_power_up_phy_copper`.
        let _ = self.owned(|| self.phy_update(PHY_CONTROL, PHY_CONTROL_PDOWN, 0));
        if phy_wakeup {
            let _ = self.owned(|| self.phy_write(BM_WUS, !0));
        } else {
            self.regs.write32(REG_WUS, !0);
        }
    }

    /// `e1000e_s0ix_exit_flow`.
    fn s0ix_exit(&self) {
        if self.me_valid() && self.is_pch_from(Pch::Adp) {
            // The management engine keeps its clock.
            self.update(REG_FEXTNVM, 0, 1 << 3);
            self.update(REG_H2ME, H2ME_START_DPG, H2ME_EXIT_DPG);
            let _ = self.poll(REG_EXFWSM, 250, 10_000, |v| v & EXFWSM_DPG_EXIT_DONE != 0);
        } else {
            let phy = |reg, clear, set| {
                let _ = self.owned(|| self.phy_update(reg, clear, set));
            };
            self.update(REG_DPGFR, 1 << 2, 0);
            self.update(REG_CTRL_EXT, CTRL_EXT_DMA_DYN_CLK_EN, 0);
            phy(HV_PM_CTRL, 1 << 10, PM_CTRL_K1_CLK_REQ);
            phy(CGFREG, 1 << 5, 0);
            phy(CV_SMB_CTRL, FORCE_SMBUS, 0);
            self.update(REG_CTRL_EXT, CTRL_EXT_FORCE_SMBUS, 0);
        }
        self.update(REG_CTRL_EXT, CTRL_EXT_DPG_EN, 0);
        self.update(REG_FEXTNVM7, 1 << 31, 1 << 0);
        self.update(REG_FEXTNVM7, 1 << 22, 0);
        self.update(REG_FEXTNVM8, 1 << 9, 0);
        self.update(REG_FEXTNVM6, 1 << 31, 0);
        self.update(REG_FEXTNVM9, 0, 1 << 28);
        self.update(REG_FEXTNVM12, 1 << 12, 0);
        self.update(REG_FEXTNVM5, 1 << 7, 0);
    }

    /// `e1000_toggle_lanphypc_pch_lpt`: a power cycle of the PHY.
    fn toggle_lanphypc(&self) {
        self.update(
            REG_FEXTNVM3,
            FEXTNVM3_PHY_CFG_COUNTER_MASK,
            FEXTNVM3_PHY_CFG_COUNTER_50MSEC,
        );
        self.update(REG_CTRL, CTRL_LANPHYPC_VALUE, CTRL_LANPHYPC_OVERRIDE);
        let _ = self.regs.read32(REG_STATUS);
        self.regs.delay_us(10);
        self.update(REG_CTRL, CTRL_LANPHYPC_OVERRIDE, 0);
        let _ = self.regs.read32(REG_STATUS);
        let _ = self.poll(REG_CTRL_EXT, 20, 5000, |v| v & CTRL_EXT_LPCD != 0);
        self.msleep(30);
    }

    /// `e1000_disable_ulp_lpt_lp`, forced.
    fn disable_ulp(&self) -> Result {
        if !self.has_ulp() {
            return Ok(());
        }
        if self.me_valid() {
            self.update(REG_H2ME, H2ME_ULP, H2ME_ENFORCE_SETTINGS);
            let done = self.poll(REG_FWSM, 250, 10_000, |v| v & FWSM_ULP_CFG_DONE == 0);
            if !done {
                return Err(E1000Error::Other("e1000 firmware keeps the PHY in ULP"));
            }
            self.update(REG_H2ME, H2ME_ENFORCE_SETTINGS, 0);
            return Ok(());
        }
        let result = self.owned(|| {
            self.toggle_lanphypc();
            self.retry.set(false);
            let mut smbus = self.phy_read(CV_SMB_CTRL);
            if smbus.is_err() {
                // The MAC may still be on PCIe: meet the PHY on the SMBus.
                self.update(REG_CTRL_EXT, 0, CTRL_EXT_FORCE_SMBUS);
                self.msleep(50);
                smbus = self.phy_read(CV_SMB_CTRL);
            }
            if let Ok(value) = smbus {
                let _ = self.phy_write(CV_SMB_CTRL, value & !FORCE_SMBUS);
            }
            self.retry.set(true);
            smbus?;
            self.update(REG_CTRL_EXT, CTRL_EXT_FORCE_SMBUS, 0);
            // Entering ULP switched K1 off.
            self.phy_update(HV_PM_CTRL, 0, PM_CTRL_K1_ENABLE)?;
            let ulp = self.phy_read(ULP_CONFIG1)?
                & !(ULP_IND
                    | ULP_STICKY
                    | ULP_RESET_TO_SMBUS
                    | ULP_WOL_HOST
                    | ULP_INBAND_EXIT
                    | ULP_EN_LANPHYPC
                    | ULP_DIS_CLR_STICKY_ON_PERST
                    | ULP_DISABLE_SMB_PERST);
            let _ = self.phy_write(ULP_CONFIG1, ulp);
            let _ = self.phy_write(ULP_CONFIG1, ulp | ULP_START);
            self.update(REG_FEXTNVM7, FEXTNVM7_DISABLE_SMB_PERST, 0);
            Ok(())
        });
        let _ = self.phy_hw_reset();
        let _ = self.post_phy_reset();
        self.msleep(50);
        result
    }

    /// `e1000_phy_is_accessible_pchlan`, by the owner of the PHY.
    fn phy_is_accessible(&self) -> bool {
        let known = |id: u32| self.phy_id == 0 || (id ^ self.phy_id) & PHY_REVISION_MASK == 0;
        let found = self
            .phy_id_regs()
            .or_else(|_| self.phy_id_regs())
            .is_ok_and(known);
        // Leave the SMBus, unless the management engine uses it.
        if found && !self.me_valid() {
            self.retry.set(false);
            let _ = self.phy_update(CV_SMB_CTRL, FORCE_SMBUS, 0);
            self.retry.set(true);
            self.update(REG_CTRL_EXT, CTRL_EXT_FORCE_SMBUS, 0);
        }
        found
    }

    /// `e1000_reconfigure_k1_params`, by the owner of the PHY.
    fn reconfigure_k1(&self) -> Result {
        if !self.is_pch_from(Pch::Mtp) {
            return Ok(());
        }
        self.update(
            REG_FEXTNVM12,
            FEXTNVM12_PHYPD_CTRL_MASK,
            FEXTNVM12_PHYPD_CTRL_P1,
        );
        self.msleep(1);
        if self.k1_off {
            self.disable_k1();
            return Ok(());
        }
        self.phy_update(PHY_TIMEOUTS, TIMEOUTS_K1_EXIT_TO_MASK, 0xF00)
    }

    /// `e1000_configure_k1_ich8lan` with K1 off, by the owner of the PHY.
    fn disable_k1(&self) {
        let offset = KMRNCTRLSTA_K1_CONFIG << KMRNCTRLSTA_OFFSET_SHIFT;
        self.regs.write32(REG_KMRNCTRLSTA, offset | KMRNCTRLSTA_REN);
        let _ = self.regs.read32(REG_STATUS);
        self.regs.delay_us(2);
        let config = self.regs.read32(REG_KMRNCTRLSTA) as u16 & !KMRNCTRLSTA_K1_ENABLE;
        self.regs
            .write32(REG_KMRNCTRLSTA, offset | u32::from(config));
        let _ = self.regs.read32(REG_STATUS);
        self.regs.delay_us(2 + 20);
        // The MAC takes the setting when its speed changes: force one for a
        // moment.
        let ctrl_ext = self.regs.read32(REG_CTRL_EXT);
        let ctrl = self.regs.read32(REG_CTRL);
        let forced = ctrl & !(CTRL_SPD_1000 | CTRL_SPD_100) | CTRL_FRCSPD;
        for (ctrl, ctrl_ext) in [(forced, ctrl_ext | CTRL_EXT_SPD_BYPS), (ctrl, ctrl_ext)] {
            self.regs.write32(REG_CTRL, ctrl);
            self.regs.write32(REG_CTRL_EXT, ctrl_ext);
            let _ = self.regs.read32(REG_STATUS);
            self.regs.delay_us(20);
        }
    }

    /// The K1 step of `e1000_init_hw_ich8lan`, after every reset of the MAC.
    /// The parts before the Meteor Lake have none.
    pub fn init_k1(&self) {
        if self.is_pch_from(Pch::Mtp) {
            let _ = self.owned(|| self.reconfigure_k1());
        }
    }

    /// `e1000_init_phy_workarounds_pchlan`: whatever state the sleep left the
    /// PHY in, reach it and reset it.
    fn init_phy_workarounds(&self) -> Result {
        self.update(REG_EXTCNF_CTRL, 0, EXTCNF_GATE_PHY_CFG);
        let _ = self.disable_ulp();
        self.owned(|| {
            self.retry.set(false);
            // The PHY may not answer yet.
            let _ = self.reconfigure_k1();
            let reached = self.reach_phy();
            self.retry.set(true);
            reached
        })?;
        if self.reset_blocked() {
            return Ok(());
        }
        self.phy_hw_reset()?;
        if self.reset_blocked() {
            return Err(E1000Error::Other("e1000 firmware blocks the PHY"));
        }
        self.owned(|| self.reconfigure_k1())
    }

    fn reach_phy(&self) -> Result {
        if self.phy_is_accessible() {
            return Ok(());
        }
        // The PHY may be on the SMBus. The MAC ends its retries first.
        self.update(REG_CTRL_EXT, 0, CTRL_EXT_FORCE_SMBUS);
        self.msleep(50);
        if self.phy_is_accessible() {
            return Ok(());
        }
        if self.reset_blocked() {
            return Err(E1000Error::PhyNotPresent);
        }
        self.toggle_lanphypc();
        if self.phy_is_accessible() {
            return Ok(());
        }
        // The power cycle put the PHY back on PCIe.
        self.update(REG_CTRL_EXT, CTRL_EXT_FORCE_SMBUS, 0);
        if self.phy_is_accessible() {
            return Ok(());
        }
        Err(E1000Error::PhyNotPresent)
    }

    /// `e1000e_phy_hw_reset_generic`.
    fn phy_hw_reset(&self) -> Result {
        if self.reset_blocked() {
            return Ok(());
        }
        self.owned(|| {
            let ctrl = self.regs.read32(REG_CTRL);
            self.regs.write32(REG_CTRL, ctrl | CTRL_PHY_RST);
            let _ = self.regs.read32(REG_STATUS);
            self.regs.delay_us(100);
            self.regs.write32(REG_CTRL, ctrl);
            let _ = self.regs.read32(REG_STATUS);
            self.regs.delay_us(150);
            Ok(())
        })?;
        self.config_done();
        Ok(())
    }

    /// `e1000_get_cfg_done_ich8lan`. A missing NVM is found by the first read
    /// of [`Self::lcd_config`].
    fn config_done(&self) {
        self.msleep(10);
        let _ = self.poll(REG_STATUS, 1500, 100, |v| v & STATUS_LAN_INIT_DONE != 0);
        self.update(REG_STATUS, STATUS_LAN_INIT_DONE, 0);
        self.update(REG_STATUS, STATUS_PHYRA, 0);
    }

    /// `e1000_post_phy_reset_ich8lan`.
    fn post_phy_reset(&self) -> Result {
        if self.reset_blocked() {
            return Ok(());
        }
        self.msleep(10);
        let _ = self.owned(|| self.phy_update(BM_PORT_GEN_CFG, BM_WUC_HOST_WU_BIT, 0));
        self.owned(|| self.lcd_config())?;
        self.oem_bits_config(true)
    }

    /// `e1000_sw_lcd_config_ich8lan`: the PHY settings of the NVM, where the
    /// hardware does not load them.
    fn lcd_config(&self) -> Result {
        if self.regs.read32(REG_FEXTNVM) & FEXTNVM_SW_CONFIG == 0 {
            return Ok(());
        }
        let size = (self.regs.read32(REG_EXTCNF_SIZE) >> 16) & 0xFF;
        if size == 0 {
            return Ok(());
        }
        let base = ((self.regs.read32(REG_EXTCNF_CTRL) >> 16) & 0xFFF) * 2;
        self.write_smbus_addr()?;
        self.phy_write(HV_LED_CONFIG, self.regs.read32(REG_LEDCTL) as u16)?;
        if base + size * 2 > NVM_WORDS {
            return Err(E1000Error::Other("e1000 NVM names no PHY settings"));
        }
        let bank = self.valid_bank();
        let mut page = 0;
        for i in 0..size {
            let data = self.nvm_word_at(bank + base + i * 2)?;
            let reg = self.nvm_word_at(bank + base + i * 2 + 1)?;
            if reg == PHY_PAGE_SELECT {
                page = data;
                continue;
            }
            self.phy_write((page >> 5, reg & 0x1F), data)?;
        }
        Ok(())
    }

    /// The iRST half of `e1000_resume_workarounds_pchlan`.
    fn leave_rapid_start(&self) -> Result {
        self.phy_update(LPI_GPIO_CTRL, AUTO_EN_LPI, 0)?;
        if !self.me_valid() {
            self.phy_update(MEMPWR, 0, MEMPWR_DISABLE_SMB_RELEASE)?;
            self.phy_write(PROXY_CTRL, 0)?;
        }
        self.phy_update(CGFREG, CGFREG_ENABLE_MTA_RESET, 0)
    }

    /// `e1000_reset_hw_ich8lan` with the units already stopped, for a PCH
    /// part. The MAC and the PHY reset together, so that the link between
    /// them starts afresh. Returns whether the MAC came out of its reset.
    pub fn reset(&self) -> bool {
        let phy = if self.reset_blocked() {
            0
        } else {
            CTRL_PHY_RST
        };
        self.msleep(10);
        // The reset drops the ownership.
        let _ = self.acquire();
        let ctrl = self.regs.read32(REG_CTRL);
        // No read here: the hardware hangs on one.
        self.regs.write32(REG_CTRL, ctrl | phy | CTRL_RST);
        self.msleep(20);
        if !self.poll(REG_CTRL, 100, 1000, |v| v & CTRL_RST == 0) {
            return false;
        }
        if phy != 0 {
            self.config_done();
            let _ = self.post_phy_reset();
        }
        self.regs.write32(REG_IMC, !0);
        let _ = self.regs.read32(REG_ICR);
        self.update(REG_KABGTXD, 0, KABGTXD_BGSQLBIAS);
        if self.is_pch_from(Pch::Ptp) {
            // Set after a reset; it would gate the power at any time.
            self.update(REG_CTRL_EXT, CTRL_EXT_DPG_EN, 0);
        }
        // The first step of `e1000_init_hw_ich8lan` that a sleep undoes.
        self.init_k1();
        true
    }
}

mod tests {
    use alloc::collections::BTreeMap;
    use core::cell::RefCell;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    /// A PCH MAC with its PHY and its flash.
    #[derive(Default)]
    struct State {
        mac: BTreeMap<u64, u32>,
        /// By PHY address, page (0 below register 16) and register.
        phy: BTreeMap<(u32, u16, u16), u16>,
        /// The registers of page 800.
        wake: BTreeMap<u16, u16>,
        page: u16,
        wake_addr: u16,
        nvm: BTreeMap<u32, u16>,
        flash_done: bool,
        phy_resets: usize,
        /// `KMRNCTRLSTA_K1_CONFIG`, and whether the MAC has taken it.
        k1: u16,
        k1_taken: bool,
    }

    #[derive(Default)]
    struct Model(RefCell<State>);

    const PHY_SMBUS: (u32, u16, u16) = (1, 769, 23);
    const PHY_ULP: (u32, u16, u16) = (1, 779, 16);

    impl State {
        fn mac(&self, reg: u64) -> u32 {
            self.mac.get(&reg).copied().unwrap_or(0)
        }
        fn phy(&self, reg: (u32, u16, u16)) -> u16 {
            self.phy.get(&reg).copied().unwrap_or(0)
        }

        /// One MDIO transaction.
        fn mdio(&mut self, command: u32) -> u32 {
            let reg = ((command >> 16) & 0x1F) as u16;
            let addr = (command >> 21) & 0x1F;
            let write = (command & MDIC_OP_WRITE != 0).then_some(command as u16);
            // The PHY hears only a MAC on the same side.
            let smbus = self.phy(PHY_SMBUS) & FORCE_SMBUS != 0;
            if smbus != (self.mac(REG_CTRL_EXT) & CTRL_EXT_FORCE_SMBUS != 0) {
                return command | MDIC_READY | MDIC_ERROR;
            }
            let value = if reg == PHY_PAGE_SELECT {
                self.page = write.unwrap_or(0) >> 5;
                self.page
            } else if self.page == WAKE_PAGE && reg == WAKE_ADDRESS_OPCODE && addr == 1 {
                self.wake_addr = write.unwrap_or(0);
                self.wake_addr
            } else if self.page == WAKE_PAGE && reg == WAKE_DATA_OPCODE && addr == 1 {
                let slot = self.wake.entry(self.wake_addr).or_insert(0);
                *slot = write.unwrap_or(*slot);
                *slot
            } else {
                let page = if reg > MAX_PHY_MULTI_PAGE_REG {
                    self.page
                } else {
                    0
                };
                let slot = self.phy.entry((addr, page, reg)).or_insert(0);
                *slot = write.unwrap_or(*slot);
                *slot
            };
            command & !MDIC_DATA_MASK | u32::from(value) | MDIC_READY
        }

        fn ctrl(&mut self, value: u32) {
            let old = self.mac(REG_CTRL);
            if old & CTRL_LANPHYPC_OVERRIDE != 0 && value & CTRL_LANPHYPC_OVERRIDE == 0 {
                // A power cycle ends SMBus mode, unless ULP keeps it.
                let ulp = self.phy(PHY_ULP) & ULP_RESET_TO_SMBUS;
                self.phy
                    .insert(PHY_SMBUS, if ulp != 0 { FORCE_SMBUS } else { 0 });
            }
            if value & CTRL_PHY_RST != 0 {
                self.phy_resets += 1;
                *self.mac.entry(REG_STATUS).or_insert(0) |= STATUS_LAN_INIT_DONE;
            }
            if value & CTRL_RST != 0 {
                self.mac.insert(REG_EXTCNF_CTRL, 0);
                self.mac.insert(REG_PHY_CTRL, 0);
                // K1 is on after a reset.
                self.k1 = KMRNCTRLSTA_K1_ENABLE;
                self.k1_taken = false;
            }
            self.mac
                .insert(REG_CTRL, value & !(CTRL_RST | CTRL_PHY_RST));
        }

        fn flash_go(&mut self) {
            let word = self.mac(FLASH_BASE_ADDR + FLASH_FADDR) / 2;
            let half = |word: u32| u32::from(self.nvm.get(&word).copied().unwrap_or(0));
            let data = half(word) | half(word + 1) << 16;
            self.mac.insert(FLASH_BASE_ADDR + FLASH_FDATA0, data);
            self.flash_done = true;
        }
    }

    impl Regs for &Model {
        fn read32(&self, offset: u64) -> u32 {
            let state = self.0.borrow();
            match offset {
                REG_CTRL_EXT => state.mac(offset) | CTRL_EXT_LPCD,
                REG_EXFWSM => EXFWSM_DPG_EXIT_DONE,
                _ if offset == FLASH_BASE_ADDR + FLASH_HSFSTS => {
                    let done = if state.flash_done { HSFSTS_DONE } else { 0 };
                    u32::from(HSFSTS_DESC_VALID | done)
                }
                _ => state.mac(offset),
            }
        }
        fn write32(&self, offset: u64, value: u32) {
            let mut state = self.0.borrow_mut();
            match offset {
                REG_MDIC => {
                    let word = state.mdio(value);
                    state.mac.insert(REG_MDIC, word);
                }
                REG_CTRL => state.ctrl(value),
                REG_KMRNCTRLSTA => {
                    // The model has one register behind this window.
                    if value & KMRNCTRLSTA_REN == 0 {
                        state.k1 = value as u16;
                        state.k1_taken = false;
                    }
                    let word = value & !0xFFFF | u32::from(state.k1);
                    state.mac.insert(offset, word);
                }
                REG_CTRL_EXT => {
                    let forced = state.mac(REG_CTRL) & CTRL_FRCSPD != 0;
                    if forced && value & CTRL_EXT_SPD_BYPS != 0 {
                        state.k1_taken = true;
                    }
                    state.mac.insert(offset, value);
                }
                _ if offset == FLASH_BASE_ADDR + FLASH_HSFSTS => {
                    if value & u32::from(HSFSTS_DONE) != 0 {
                        state.flash_done = false;
                    }
                    if (value >> 16) as u16 & HSFCTL_GO != 0 {
                        state.flash_go();
                    }
                }
                _ => {
                    state.mac.insert(offset, value);
                }
            }
        }
        fn delay_us(&self, _us: u64) {}
        fn flash(&self) -> Option<&MmioRegion> {
            None
        }
    }

    const PHY_ID: u32 = 0x0154_00A6;

    fn model(fwsm: u32) -> Model {
        let model = Model::default();
        {
            let mut state = model.0.borrow_mut();
            state.mac.insert(REG_FWSM, fwsm | FWSM_RSPCIPHY);
            state.phy.insert((2, 0, 2), (PHY_ID >> 16) as u16);
            state.phy.insert((2, 0, 3), PHY_ID as u16);
        }
        model
    }

    /// The registers that `e1000e_s0ix_entry_flow` sets on every part.
    fn power_gates(state: &State) -> bool {
        state.mac(REG_FEXTNVM7) & (1 << 22 | 1 << 31) != 0
            && state.mac(REG_FEXTNVM6) & 1 << 31 != 0
            && state.mac(REG_FEXTNVM8) & 1 << 9 != 0
            && state.mac(REG_FEXTNVM5) & 1 << 7 != 0
            && state.mac(REG_CTRL_EXT) & CTRL_EXT_DPG_EN != 0
    }

    /// `e1000e_s0ix_entry_flow` and `e1000e_s0ix_exit_flow`, by the driver and
    /// by the management engine.
    fn smoke_e1000e_s0ix_flow() -> TestResult {
        let own = model(0);
        let Some(nic) = Nic::new(&own, E1000E_DEV_I219LM7, PHY_ID) else {
            return TestResult::Fail("the I219 is not a PCH part");
        };
        own.0.borrow_mut().mac.insert(PACKET_BUFFER_POINTERS[0], 7);
        nic.suspend(0, true, RCTL_BAM, false);
        {
            let state = own.0.borrow();
            if !power_gates(&state)
                || state.mac(REG_CTRL_EXT) & CTRL_EXT_DMA_DYN_CLK_EN == 0
                || state.mac(REG_DPGFR) & 1 << 2 == 0
                || state.phy(PHY_SMBUS) & FORCE_SMBUS == 0
                || state.mac(PACKET_BUFFER_POINTERS[0]) != 0
            {
                return TestResult::Fail("the I219 holds the machine out of S0ix");
            }
            if state.phy((2, 0, 0)) & PHY_CONTROL_PDOWN == 0 || state.mac(REG_WUFC) != 0 {
                return TestResult::Fail("a sleep without Wake-on-LAN keeps the PHY up");
            }
        }
        nic.resume(true);
        if !nic.reset() {
            return TestResult::Fail("the I219 stayed in its reset");
        }
        {
            let state = own.0.borrow();
            let ext = state.mac(REG_CTRL_EXT);
            if ext & (CTRL_EXT_DPG_EN | CTRL_EXT_DMA_DYN_CLK_EN | CTRL_EXT_FORCE_SMBUS) != 0
                || state.mac(REG_FEXTNVM7) & (1 << 22 | 1 << 31) != 0
                || state.mac(REG_FEXTNVM6) & 1 << 31 != 0
                || state.phy(PHY_SMBUS) & FORCE_SMBUS != 0
                || state.phy((2, 0, 0)) & PHY_CONTROL_PDOWN != 0
                || state.mac(REG_EXTCNF_CTRL) & EXTCNF_CTRL_SWFLAG != 0
                || state.phy_resets == 0
            {
                return TestResult::Fail("the I219 is not out of S0ix after the resume");
            }
        }

        // With a management engine, the driver asks and keeps off the PHY.
        let managed = model(ICH_FWSM_FW_VALID);
        let Some(nic) = Nic::new(&managed, E1000E_DEV_I219LM16, PHY_ID) else {
            return TestResult::Fail("the I219 is not a PCH part");
        };
        nic.suspend(0, true, RCTL_BAM, false);
        {
            let state = managed.0.borrow();
            if state.mac(REG_H2ME) & (H2ME_START_DPG | H2ME_EXIT_DPG) != H2ME_START_DPG
                || !power_gates(&state)
                || state.phy(PHY_SMBUS) & FORCE_SMBUS != 0
            {
                return TestResult::Fail("the management engine was not asked for S0ix");
            }
        }
        nic.resume(true);
        if managed.0.borrow().mac(REG_H2ME) & (H2ME_START_DPG | H2ME_EXIT_DPG) != H2ME_EXIT_DPG {
            return TestResult::Fail("the management engine was not asked to leave S0ix");
        }

        // Before the Cannon Point there is no such flow.
        let old = model(0);
        if let Some(nic) = Nic::new(&old, E1000E_DEV_I219LM, PHY_ID) {
            nic.suspend(0, true, RCTL_BAM, false);
        }
        if old.0.borrow().mac(REG_FEXTNVM8) != 0 {
            return TestResult::Fail("a Sunrise Point took the S0ix flow");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/e1000", smoke_e1000e_s0ix_flow);

    /// `e1000_init_phy_wakeup`, `e1000_enable_ulp_lpt_lp` and
    /// `e1000_disable_ulp_lpt_lp`.
    fn smoke_e1000e_phy_wakes_from_ulp() -> TestResult {
        let bars = model(0);
        let Some(nic) = Nic::new(&bars, E1000E_DEV_I218LM3, PHY_ID) else {
            return TestResult::Fail("the I218 is not a PCH part");
        };
        {
            let mut state = bars.0.borrow_mut();
            state.mac.insert(REG_RAL, 0x4433_2211);
            state.mac.insert(REG_RAL + 4, 0x8000_6655);
            state.mac.insert(REG_MTA, 0xAABB_CCDD);
        }
        nic.suspend(WUFC_MAG, true, RCTL_BAM, false);
        let ulp = ULP_STICKY | ULP_RESET_TO_SMBUS | ULP_DISABLE_SMB_PERST | ULP_START;
        {
            let state = bars.0.borrow();
            let wake = |reg| state.wake.get(&reg).copied().unwrap_or(0);
            if (wake(16), wake(17), wake(18), wake(19)) != (0x2211, 0x4433, 0x6655, 0x8000)
                || (wake(128), wake(129)) != (0xCCDD, 0xAABB)
                || wake(BM_RCTL.1) & BM_RCTL_BAM == 0
            {
                return TestResult::Fail("the PHY does not have the filters of the MAC");
            }
            if u32::from(wake(BM_WUFC.1)) != WUFC_MAG
                || u32::from(wake(BM_WUC.1)) != WUC_PME_EN | WUC_APME
                || state.mac(REG_WUFC) != WUFC_MAG
                || state.mac(REG_WUC) & WUC_PHY_WAKE == 0
                || state.phy((1, 769, 17)) & BM_WUC_HOST_WU_BIT == 0
                || state.mac(REG_RCTL) & RCTL_EN == 0
            {
                return TestResult::Fail("the magic packet is not armed in the PHY");
            }
            if state.phy(PHY_ULP) != ulp
                || state.mac(REG_FEXTNVM7) & FEXTNVM7_DISABLE_SMB_PERST == 0
                || state.mac(REG_CTRL_EXT) & CTRL_EXT_FORCE_SMBUS == 0
            {
                return TestResult::Fail("the PHY did not go to ultra low power");
            }
        }
        nic.resume(true);
        {
            let state = bars.0.borrow();
            if state.phy(PHY_ULP) != ULP_START
                || state.mac(REG_CTRL_EXT) & CTRL_EXT_FORCE_SMBUS != 0
                || state.phy(PHY_SMBUS) & FORCE_SMBUS != 0
                || state.mac(REG_FEXTNVM7) & FEXTNVM7_DISABLE_SMB_PERST != 0
                || state.phy((1, 770, 17)) & PM_CTRL_K1_ENABLE == 0
            {
                return TestResult::Fail("the PHY is still in ultra low power");
            }
        }

        // That state does not see a unicast frame.
        let unicast = model(0);
        if let Some(nic) = Nic::new(&unicast, E1000E_DEV_I218LM3, PHY_ID) {
            nic.suspend(WUFC_MAG | WUFC_EX, true, RCTL_BAM, false);
        }
        if unicast.0.borrow().phy(PHY_ULP) != 0 {
            return TestResult::Fail("ultra low power would miss the unicast frame");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/e1000", smoke_e1000e_phy_wakes_from_ulp);

    /// `disable_k1_list` and `e1000_configure_k1_ich8lan`: the machines of the
    /// list, and K1 off again after every reset.
    fn smoke_e1000e_k1_stays_off() -> TestResult {
        let machine = |vendor: &str, name: &str, version: &str| {
            let mut system = narf_firmware_smbios::SmbiosSystem::ZERO;
            system.manufacturer[..vendor.len()].copy_from_slice(vendor.as_bytes());
            system.product_name[..name.len()].copy_from_slice(name.as_bytes());
            system.version[..version.len()].copy_from_slice(version.as_bytes());
            system
        };
        let dell = machine("Dell Inc.", "Dell Pro 16 Plus PB16250", "");
        let lenovo = machine("LENOVO", "21ME", "ThinkPad P14s Gen 5 Intel");
        for (did, system, off) in [
            (E1000E_DEV_I219LM18, &dell, true),
            (E1000E_DEV_I219LM18, &lenovo, true),
            // Older than the Meteor Lake.
            (E1000E_DEV_I219LM16, &dell, false),
            (
                E1000E_DEV_I219LM18,
                &machine("LENOVO", "ThinkPad P14s Gen 5", ""),
                false,
            ),
            (
                E1000E_DEV_I219LM18,
                &machine("Dell Inc.", "Latitude", ""),
                false,
            ),
        ] {
            if k1_stays_off(did, system) != off {
                return TestResult::Fail("the wrong machines keep K1 off");
            }
        }
        for off in [true, false] {
            let bars = model(0);
            let Some(nic) = Nic::new(&bars, E1000E_DEV_I219LM18, PHY_ID) else {
                return TestResult::Fail("the I219 is not a PCH part");
            };
            let nic = nic.without_k1(off);
            if !nic.reset() {
                return TestResult::Fail("the model did not come out of its reset");
            }
            let state = bars.0.borrow();
            if (state.k1 & KMRNCTRLSTA_K1_ENABLE == 0) != off || state.k1_taken != off {
                return TestResult::Fail("K1 is not as the machine needs it");
            }
            if state.mac(REG_CTRL) & CTRL_FRCSPD != 0
                || state.mac(REG_CTRL_EXT) & CTRL_EXT_SPD_BYPS != 0
            {
                return TestResult::Fail("the forced speed stayed");
            }
            if state.mac(REG_FEXTNVM12) & FEXTNVM12_PHYPD_CTRL_MASK != FEXTNVM12_PHYPD_CTRL_P1
                || (state.phy((1, 770, 21)) == 0xF00) == off
            {
                return TestResult::Fail("the K1 power state or its timeout is wrong");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/e1000", smoke_e1000e_k1_stays_off);

    /// `e1000_sw_lcd_config_ich8lan`: after a reset the PHY gets the settings
    /// from the valid bank of the NVM.
    fn smoke_e1000e_phy_settings_from_the_nvm() -> TestResult {
        let bars = model(0);
        let Some(nic) = Nic::new(&bars, E1000E_DEV_I219LM, PHY_ID) else {
            return TestResult::Fail("the I219 is not a PCH part");
        };
        {
            let mut state = bars.0.borrow_mut();
            state.mac.insert(REG_FEXTNVM, FEXTNVM_SW_CONFIG);
            state.mac.insert(REG_EXTCNF_SIZE, 2 << 16);
            // STRAP says 4 KiB, so bank 1 starts at word 1024.
            state.nvm.insert(1024 + NVM_SIG_WORD, 0x8000);
            for (i, word) in [770 << 5, PHY_PAGE_SELECT, 0x1234, 21]
                .into_iter()
                .enumerate()
            {
                state.nvm.insert(1024 + 0x40 + i as u32, word);
            }
        }
        // The pointer counts dwords. A MAC reset clears it in the model.
        bars.0.borrow_mut().mac.insert(REG_EXTCNF_CTRL, 0x20 << 16);
        if nic.post_phy_reset().is_err() || bars.0.borrow().phy((1, 770, 21)) != 0x1234 {
            return TestResult::Fail("the PHY did not get its settings from the NVM");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/e1000", smoke_e1000e_phy_settings_from_the_nvm);
}
