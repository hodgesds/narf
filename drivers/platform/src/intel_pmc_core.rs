// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel PMC core: the Power Management Controller's PWRMBASE registers and
//! `/sys/kernel/debug/pmc_core/`, after Linux 7.4-rc6
//! `drivers/platform/x86/intel/pmc/` (`core.c`, `core.h`, `cnp.c`, `tgl.c`,
//! `adl.c`).
//!
//! Bound on Tiger Lake, Alder Lake and Raptor Lake client parts
//! (`intel_pmc_core_ids`): ADL-P / RPL-P / TGL-L take `tgl_reg_map`,
//! ADL-S / RPL / RPL-S take `adl_reg_map`. PWRMBASE is the ACPI LPIT
//! SLP_S0 residency counter's address less the map's counter offset
//! (`get_primary_reg_base`), else `PMC_BASE_ADDR_DEFAULT`.
//!
//! Files (`pmc_core_dbgfs_register`): `slp_s0_residency_usec`,
//! `pch_ip_power_gating_status`, `ltr_ignore`, `ltr_restore`, `ltr_show`,
//! `package_cstate_show`, `substate_residencies`, `lpm_latch_mode`. Every
//! read is a live register or MSR read.
//!
//! LINUX-GAP: `substate_status_registers` and
//! `substate_live_status_registers` (the per-map LPM status bit names are
//! not ported), `substate_requirements` (needs the ACPI `_DSM` LPM
//! requirement buffer, `pmc_core_get_tgl_lpm_reqs`), and ADL-S's
//! `pson_residency_usec` are not created. `pll_status`,
//! `mphy_core_lanes_power_gating_status`, `slp_s0_debug_status` and
//! `s0ix_blocker` are absent on these maps in Linux too. The suspend-time
//! LTR ignore (`cnl_suspend`) is not wired.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_filesystem::FsError;
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};

// core.h.
const PMC_BASE_ADDR_DEFAULT: u64 = 0xFE00_0000;
const CNP_PMC_SLP_S0_RES_COUNTER_OFFSET: u32 = 0x193C;
const CNP_PMC_LTR_IGNORE_OFFSET: u32 = 0x1B0C;
const CNP_PMC_HOST_PPFEAR0A: u32 = 0x1D90;
const CNP_PMC_MMIO_REG_LEN: u64 = 0x2000;
const CNP_PPFEAR_NUM_ENTRIES: u32 = 8;
const ICL_PPFEAR_NUM_ENTRIES: u32 = 9;
const PPFEAR_MAX_NUM_ENTRIES: u32 = 13;
const TGL_PMC_SLP_S0_RES_COUNTER_STEP: u64 = 0x7A;
const TGL_NUM_IP_IGN_ALLOWED: u32 = 23;
const TGL_PMC_LPM_RES_COUNTER_STEP_X2: u64 = 61;
const TGL_LPM_STS_LATCH_EN_OFFSET: u32 = 0x1C34;
const TGL_LPM_EN_OFFSET: u32 = 0x1C78;
const TGL_LPM_RESIDENCY_OFFSET: u32 = 0x1C80;
const TGL_LPM_PRI_OFFSET: u32 = 0x1C7C;
const ADL_NUM_IP_IGN_ALLOWED: u32 = 23;
const ADL_PMC_SLP_S0_RES_COUNTER_OFFSET: u32 = 0x1098;
const ADL_LPM_EN_OFFSET: u32 = 0x179C;
const ADL_LPM_RESIDENCY_OFFSET: u32 = 0x17A4;
const ADL_LPM_PRI_OFFSET: u32 = 0x17A0;
const ADL_LPM_STATUS_LATCH_EN_OFFSET: u32 = 0x1704;
const ETR3_OFFSET: u32 = 0x1048;
const ETR3_CLEAR_LPM_EVENTS: u32 = 1 << 28;
const LPM_STS_LATCH_MODE: u32 = 1 << 31;
const LPM_MAX_NUM_MODES: usize = 8;
const LPM_DEFAULT_PRI: [u8; LPM_MAX_NUM_MODES] = [7, 6, 2, 5, 4, 1, 3, 0];
const MTPMC_MASK: u32 = 0xffff_0000;
const LTR_REQ_SNOOP: u32 = 1 << 15;
const LTR_REQ_NONSNOOP: u32 = 1 << 31;

/// `pmc_lpm_modes`.
pub const LPM_MODES: [&str; LPM_MAX_NUM_MODES] = [
    "S0i2.0", "S0i2.1", "S0i2.2", "S0i3.0", "S0i3.1", "S0i3.2", "S0i3.3", "S0i3.4",
];

/// `msr_map`: the package C-state residency MSRs.
pub const MSR_MAP: [(&str, u32); 7] = [
    ("Package C2", 0x60D),  // MSR_PKG_C2_RESIDENCY
    ("Package C3", 0x3F8),  // MSR_PKG_C3_RESIDENCY
    ("Package C6", 0x3F9),  // MSR_PKG_C6_RESIDENCY
    ("Package C7", 0x3FA),  // MSR_PKG_C7_RESIDENCY
    ("Package C8", 0x630),  // MSR_PKG_C8_RESIDENCY
    ("Package C9", 0x631),  // MSR_PKG_C9_RESIDENCY
    ("Package C10", 0x632), // MSR_PKG_C10_RESIDENCY
];

/// One `struct pmc_bit_map` entry: a name and its bit within a byte.
type BitMap = (&'static str, u8);

/// `cnp.c::cnp_pfear_map`: eight IPs per PPFEAR byte, bit = index % 8.
const CNP_PFEAR_MAP: [BitMap; 64] = {
    const NAMES: [&str; 64] = [
        "PMC",
        "OPI-DMI",
        "SPI/eSPI",
        "XHCI",
        "SPA",
        "SPB",
        "SPC",
        "GBE",
        "SATA",
        "HDA_PGD0",
        "HDA_PGD1",
        "HDA_PGD2",
        "HDA_PGD3",
        "SPD",
        "LPSS",
        "LPC",
        "SMB",
        "ISH",
        "P2SB",
        "NPK_VNN",
        "SDX",
        "SPE",
        "Fuse",
        "SBR8",
        "CSME_FSC",
        "USB3_OTG",
        "EXI",
        "CSE",
        "CSME_KVM",
        "CSME_PMT",
        "CSME_CLINK",
        "CSME_PTIO",
        "CSME_USBR",
        "CSME_SUSRAM",
        "CSME_SMT1",
        "CSME_SMT4",
        "CSME_SMS2",
        "CSME_SMS1",
        "CSME_RTC",
        "CSME_PSF",
        "SBR0",
        "SBR1",
        "SBR2",
        "SBR3",
        "SBR4",
        "SBR5",
        "CSME_PECI",
        "PSF1",
        "PSF2",
        "PSF3",
        "PSF4",
        "CNVI",
        "UFS0",
        "EMMC",
        "SPF",
        "SBR6",
        "SBR7",
        "NPK_AON",
        "HDA_PGD4",
        "HDA_PGD5",
        "HDA_PGD6",
        "PSF6",
        "PSF7",
        "PSF8",
    ];
    let mut map = [("", 0u8); 64];
    let mut i = 0;
    while i < 64 {
        map[i] = (NAMES[i], 1 << (i % 8));
        i += 1;
    }
    map
};

/// `tgl.c::tgl_pfear_map`.
const TGL_PFEAR_MAP: [BitMap; 7] = [
    ("PSF9", 1 << 0),
    ("RES_66", 1 << 1),
    ("RES_67", 1 << 2),
    ("RES_68", 1 << 3),
    ("RES_69", 1 << 4),
    ("RES_70", 1 << 5),
    ("TBTLSX", 1 << 6),
];

/// `adl.c::adl_pfear_map`. Linux indexes the PPFEAR byte by the entry's
/// position (`pf_regs[index / 8]`), not its listed bit, and so does this.
const ADL_PFEAR_MAP: [BitMap; 34] = [
    ("SPI/eSPI", 1 << 2),
    ("XHCI", 1 << 3),
    ("SPA", 1 << 4),
    ("SPB", 1 << 5),
    ("SPC", 1 << 6),
    ("GBE", 1 << 7),
    ("SATA", 1 << 0),
    ("HDA_PGD0", 1 << 1),
    ("HDA_PGD1", 1 << 2),
    ("HDA_PGD2", 1 << 3),
    ("HDA_PGD3", 1 << 4),
    ("SPD", 1 << 5),
    ("LPSS", 1 << 6),
    ("SMB", 1 << 0),
    ("ISH", 1 << 1),
    ("ITH", 1 << 3),
    ("XDCI", 1 << 1),
    ("DCI", 1 << 2),
    ("CSE", 1 << 3),
    ("CSME_KVM", 1 << 4),
    ("CSME_PMT", 1 << 5),
    ("CSME_CLINK", 1 << 6),
    ("CSME_PTIO", 1 << 7),
    ("CSME_USBR", 1 << 0),
    ("CSME_SUSRAM", 1 << 1),
    ("CSME_SMT1", 1 << 2),
    ("CSME_SMS2", 1 << 4),
    ("CSME_SMS1", 1 << 5),
    ("CSME_RTC", 1 << 6),
    ("CSME_PSF", 1 << 7),
    ("CNVI", 1 << 3),
    ("HDA_PGD4", 1 << 2),
    ("HDA_PGD5", 1 << 3),
    ("HDA_PGD6", 1 << 4),
];

/// `cnp.c::cnp_ltr_show_map`: name and LTR register offset.
const CNP_LTR_SHOW_MAP: [(&str, u32); 25] = [
    ("SOUTHPORT_A", 0x1B60),
    ("SOUTHPORT_B", 0x1B64),
    ("SATA", 0x1B68),
    ("GIGABIT_ETHERNET", 0x1B6C),
    ("XHCI", 0x1B70),
    ("Reserved", 0x1B74),
    ("ME", 0x1B78),
    ("EVA", 0x1B7C),
    ("SOUTHPORT_C", 0x1B80),
    ("HD_AUDIO", 0x1B84),
    ("CNV", 0x1BF0),
    ("LPSS", 0x1B8C),
    ("SOUTHPORT_D", 0x1B94),
    ("SOUTHPORT_E", 0x1B98),
    ("CAMERA", 0x1B90),
    ("ESPI", 0x1B9C),
    ("SCC", 0x1BA0),
    ("ISH", 0x1BA4),
    ("UFSX2", 0x1BF8),
    ("EMMC", 0x1BF4),
    ("WIGIG", 0x1BFC),
    ("THC0", 0x1C04),
    ("THC1", 0x1C08),
    ("CURRENT_PLATFORM", 0x1B50),
    ("AGGREGATED_SYSTEM", 0x1B54),
];

/// `adl.c::adl_ltr_show_map`.
const ADL_LTR_SHOW_MAP: [(&str, u32); 26] = [
    ("SOUTHPORT_A", 0x1B60),
    ("SOUTHPORT_B", 0x1B64),
    ("SATA", 0x1B68),
    ("GIGABIT_ETHERNET", 0x1B6C),
    ("XHCI", 0x1B70),
    ("SOUTHPORT_F", 0x1C00),
    ("ME", 0x1B78),
    ("SATA1", 0x1B7C),
    ("SOUTHPORT_C", 0x1B80),
    ("HD_AUDIO", 0x1B84),
    ("CNV", 0x1BF0),
    ("LPSS", 0x1B8C),
    ("SOUTHPORT_D", 0x1B94),
    ("SOUTHPORT_E", 0x1B98),
    ("SATA2", 0x1B90),
    ("ESPI", 0x1B9C),
    ("SCC", 0x1BA0),
    ("ISH", 0x1BA4),
    ("UFSX2", 0x1BF8),
    ("EMMC", 0x1BF4),
    ("WIGIG", 0x1BFC),
    ("THC0", 0x1C04),
    ("THC1", 0x1C08),
    ("SOUTHPORT_G", 0x1B74),
    ("CURRENT_PLATFORM", 0x1B50),
    ("AGGREGATED_SYSTEM", 0x1B54),
];

/// How `pmc_core_adjust_slp_s0_step` scales the SLP_S0 counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlpS0Step {
    /// The legacy counter's tick (122 µs on TGL).
    Ticks(u64),
    /// ADL PCH: an LPM residency counter, `GET_X2_COUNTER(step_x2)` µs.
    LpmX2(u64),
}

/// The part of `struct pmc_reg_map` the files read.
#[derive(Debug)]
pub struct RegMap {
    /// Linux's map name, for the log.
    pub name: &'static str,
    /// `pfear_sts`: the maps, each indexed from 0.
    pub pfear: &'static [&'static [BitMap]],
    pub slp_s0_offset: u32,
    pub slp_s0_step: SlpS0Step,
    pub ltr_show: &'static [(&'static str, u32)],
    pub ltr_ignore_offset: u32,
    pub regmap_length: u64,
    pub ppfear0_offset: u32,
    pub ppfear_buckets: u32,
    pub ltr_ignore_max: u32,
    pub lpm_res_counter_step_x2: u64,
    pub etr3_offset: u32,
    pub lpm_sts_latch_en_offset: u32,
    pub lpm_en_offset: u32,
    pub lpm_priority_offset: u32,
    pub lpm_residency_offset: u32,
}

/// `tgl.c::tgl_reg_map` (TGL-L, ADL-P, RPL-P).
pub static TGL_REG_MAP: RegMap = RegMap {
    name: "tgl_reg_map",
    pfear: &[&CNP_PFEAR_MAP, &TGL_PFEAR_MAP],
    slp_s0_offset: CNP_PMC_SLP_S0_RES_COUNTER_OFFSET,
    slp_s0_step: SlpS0Step::Ticks(TGL_PMC_SLP_S0_RES_COUNTER_STEP),
    ltr_show: &CNP_LTR_SHOW_MAP,
    ltr_ignore_offset: CNP_PMC_LTR_IGNORE_OFFSET,
    regmap_length: CNP_PMC_MMIO_REG_LEN,
    ppfear0_offset: CNP_PMC_HOST_PPFEAR0A,
    ppfear_buckets: ICL_PPFEAR_NUM_ENTRIES,
    ltr_ignore_max: TGL_NUM_IP_IGN_ALLOWED,
    lpm_res_counter_step_x2: TGL_PMC_LPM_RES_COUNTER_STEP_X2,
    etr3_offset: ETR3_OFFSET,
    lpm_sts_latch_en_offset: TGL_LPM_STS_LATCH_EN_OFFSET,
    lpm_en_offset: TGL_LPM_EN_OFFSET,
    lpm_priority_offset: TGL_LPM_PRI_OFFSET,
    lpm_residency_offset: TGL_LPM_RESIDENCY_OFFSET,
};

/// `adl.c::adl_reg_map` (ADL-S, RPL, RPL-S).
pub static ADL_REG_MAP: RegMap = RegMap {
    name: "adl_reg_map",
    pfear: &[&ADL_PFEAR_MAP],
    slp_s0_offset: ADL_PMC_SLP_S0_RES_COUNTER_OFFSET,
    slp_s0_step: SlpS0Step::LpmX2(TGL_PMC_LPM_RES_COUNTER_STEP_X2),
    ltr_show: &ADL_LTR_SHOW_MAP,
    ltr_ignore_offset: CNP_PMC_LTR_IGNORE_OFFSET,
    regmap_length: CNP_PMC_MMIO_REG_LEN,
    ppfear0_offset: CNP_PMC_HOST_PPFEAR0A,
    ppfear_buckets: CNP_PPFEAR_NUM_ENTRIES,
    ltr_ignore_max: ADL_NUM_IP_IGN_ALLOWED,
    lpm_res_counter_step_x2: TGL_PMC_LPM_RES_COUNTER_STEP_X2,
    etr3_offset: ETR3_OFFSET,
    lpm_sts_latch_en_offset: ADL_LPM_STATUS_LATCH_EN_OFFSET,
    lpm_en_offset: ADL_LPM_EN_OFFSET,
    lpm_priority_offset: ADL_LPM_PRI_OFFSET,
    lpm_residency_offset: ADL_LPM_RESIDENCY_OFFSET,
};

/// `intel_pmc_core_ids`: the map of a family-6 model.
pub fn map_for_model(family: u16, model: u16) -> Option<&'static RegMap> {
    if family != 6 {
        return None;
    }
    match model {
        // INTEL_TIGERLAKE_L, INTEL_ALDERLAKE_L, INTEL_RAPTORLAKE_P:
        // tgl_l_pmc_dev.
        0x8C | 0x9A | 0xBA => Some(&TGL_REG_MAP),
        // INTEL_ALDERLAKE, INTEL_RAPTORLAKE, INTEL_RAPTORLAKE_S,
        // INTEL_BARTLETTLAKE: adl_pmc_dev.
        0x97 | 0xB7 | 0xBF | 0xD7 => Some(&ADL_REG_MAP),
        _ => None,
    }
}

/// PWRMBASE register access (`pmc_core_reg_read` / `_write` /
/// `_read_byte`).
pub trait Regs: Send + Sync {
    fn read32(&self, offset: u32) -> u32;
    fn read8(&self, offset: u32) -> u8;
    fn write32(&self, offset: u32, value: u32);
}

/// The ioremapped PWRMBASE window.
struct Mmio {
    va: u64,
    len: u64,
}

impl Regs for Mmio {
    fn read32(&self, offset: u32) -> u32 {
        debug_assert!(u64::from(offset) + 4 <= self.len);
        // SAFETY: `va` is this driver's ioremap of `regmap_length` bytes of
        // PWRMBASE (Device attributes) and every offset is a map register
        // inside it.
        unsafe { core::ptr::read_volatile((self.va + u64::from(offset)) as *const u32) }
    }
    fn read8(&self, offset: u32) -> u8 {
        debug_assert!(u64::from(offset) < self.len);
        // SAFETY: as for `read32`.
        unsafe { core::ptr::read_volatile((self.va + u64::from(offset)) as *const u8) }
    }
    fn write32(&self, offset: u32, value: u32) {
        debug_assert!(u64::from(offset) + 4 <= self.len);
        // SAFETY: as for `read32`.
        unsafe { core::ptr::write_volatile((self.va + u64::from(offset)) as *mut u32, value) }
    }
}

/// One bound PMC (`struct pmc` with the `pmc_dev` lock).
pub struct Pmc {
    pub map: &'static RegMap,
    regs: Box<dyn Regs>,
    /// `lpm_en_modes[..num_lpm_modes]`, in priority order.
    lpm_en_modes: Vec<u8>,
    /// `pmcdev->lock`: register read-modify-writes.
    lock: IrqSafeSpinLock<()>,
}

impl core::fmt::Debug for Pmc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pmc")
            .field("map", &self.map.name)
            .field("lpm_en_modes", &self.lpm_en_modes)
            .finish_non_exhaustive()
    }
}

/// `pmc_core_pri_verify`: eight unique 4-bit levels below 8.
fn pri_verify(mut lpm_pri: u32) -> Option<[u8; LPM_MAX_NUM_MODES]> {
    if lpm_pri == 0 {
        return None;
    }
    let mut order = [0u8; LPM_MAX_NUM_MODES];
    for slot in &mut order {
        let level = (lpm_pri & 0xF) as u8;
        if usize::from(level) >= LPM_MAX_NUM_MODES {
            return None;
        }
        *slot = level;
        lpm_pri >>= 4;
    }
    for i in 0..LPM_MAX_NUM_MODES - 1 {
        if order[i + 1..].contains(&order[i]) {
            return None;
        }
    }
    Some(order)
}

impl Pmc {
    /// A PMC over `regs`, its low power modes read as
    /// `pmc_core_pmc_get_low_power_modes` does.
    pub fn new(map: &'static RegMap, regs: Box<dyn Regs>) -> Self {
        let lpm_en = regs.read32(map.lpm_en_offset);
        let mut pri_order = LPM_DEFAULT_PRI;
        if let Some(mode_order) = pri_verify(regs.read32(map.lpm_priority_offset)) {
            for (mode, &level) in mode_order.iter().enumerate() {
                pri_order[usize::from(level)] = mode as u8;
            }
        }
        let lpm_en_modes = pri_order
            .iter()
            .rev()
            .copied()
            .filter(|&mode| lpm_en & (1 << mode) != 0)
            .collect();
        Self {
            map,
            regs,
            lpm_en_modes,
            lock: IrqSafeSpinLock::new(()),
        }
    }

    /// The enabled low power modes, highest priority first.
    pub fn lpm_en_modes(&self) -> &[u8] {
        &self.lpm_en_modes
    }

    /// `pmc_core_dev_state_get`: SLP_S0 residency in µs.
    pub fn slp_s0_residency_us(&self) -> u64 {
        let value = u64::from(self.regs.read32(self.map.slp_s0_offset));
        match self.map.slp_s0_step {
            SlpS0Step::Ticks(step) => value * step,
            SlpS0Step::LpmX2(x2) => value * (x2 >> 1),
        }
    }

    /// `pmc_core_ppfear_show`.
    pub fn ppfear_text(&self) -> String {
        let buckets = self.map.ppfear_buckets.min(PPFEAR_MAX_NUM_ENTRIES);
        let pf_regs: Vec<u8> = (0..buckets)
            .map(|i| self.regs.read8(self.map.ppfear0_offset + i))
            .collect();
        let mut out = String::new();
        let mut ip = 0;
        for map in self.map.pfear {
            for (index, (name, bit)) in map.iter().enumerate().take(buckets as usize * 8) {
                let state = if bit & pf_regs[index / 8] != 0 {
                    "Off"
                } else {
                    "On"
                };
                let _ = writeln!(out, "PMC0:PCH IP: {ip:<2} - {name:<32}\tState: {state}");
                ip += 1;
            }
        }
        out
    }

    /// `pmc_core_ltr_show`.
    pub fn ltr_text(&self) -> String {
        let ignore = {
            let _guard = self.lock.lock();
            self.regs.read32(self.map.ltr_ignore_offset)
        };
        let mut out = String::new();
        for (index, (name, offset)) in self.map.ltr_show.iter().enumerate() {
            let ignored = index as u32 <= self.map.ltr_ignore_max && ignore & (1 << index) != 0;
            let raw = self.regs.read32(*offset);
            let snoop = raw & !MTPMC_MASK;
            let nonsnoop = (raw >> 16) & !MTPMC_MASK;
            let decode = |v: u32| u64::from(v & 0x3FF) * convert_ltr_scale((v >> 10) & 0x7);
            let decoded_nonsnoop = if raw & LTR_REQ_NONSNOOP != 0 {
                decode(nonsnoop)
            } else {
                0
            };
            let decoded_snoop = if raw & LTR_REQ_SNOOP != 0 {
                decode(snoop)
            } else {
                0
            };
            let _ = writeln!(
                out,
                "{index}\tPMC0:{name:<32}\tLTR: RAW: 0x{raw:<16x}\tNon-Snoop(ns): \
                 {decoded_nonsnoop:<16}\tSnoop(ns): {decoded_snoop:<16}\tLTR_IGNORE: {}",
                u8::from(ignored)
            );
        }
        out
    }

    /// `pmc_core_send_ltr_ignore`: set or clear LTR ignore bit `value`
    /// (`EINVAL` past `ltr_ignore_max`).
    pub fn send_ltr_ignore(&self, value: u32, ignore: bool) -> Result<(), FsError> {
        if value > self.map.ltr_ignore_max {
            return Err(FsError::InvalidData);
        }
        let _guard = self.lock.lock();
        let mut reg = self.regs.read32(self.map.ltr_ignore_offset);
        if ignore {
            reg |= 1 << value;
        } else {
            reg &= !(1 << value);
        }
        self.regs.write32(self.map.ltr_ignore_offset, reg);
        Ok(())
    }

    /// `pmc_core_ltr_write`: a base-10 `kstrtou32_from_user`.
    pub fn ltr_write(&self, buf: &[u8], ignore: bool) -> Result<(), FsError> {
        let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        let value = narf_filesystem::fsopts::kstrtouint(text, 10).ok_or(FsError::InvalidData)?;
        self.send_ltr_ignore(value, ignore)
    }

    /// `pmc_core_substate_res_show`.
    pub fn substate_residencies_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "pmc0 {:>10} {:>15}", "Substate", "Residency");
        for &mode in &self.lpm_en_modes {
            let raw = u64::from(
                self.regs
                    .read32(self.map.lpm_residency_offset + 4 * u32::from(mode)),
            );
            let residency = (self.map.lpm_res_counter_step_x2 * raw) >> 1;
            let _ = writeln!(out, "{:>15} {residency:>15}", LPM_MODES[usize::from(mode)]);
        }
        out
    }

    /// `pmc_core_lpm_latch_mode_show`.
    pub fn latch_mode_text(&self) -> String {
        let reg = self.regs.read32(self.map.lpm_sts_latch_en_offset);
        let c10 = reg & LPM_STS_LATCH_MODE == 0;
        let mut out = String::from(if c10 { "[c10]" } else { "c10" });
        for &mode in &self.lpm_en_modes {
            let name = LPM_MODES[usize::from(mode)];
            if reg & (1 << mode) != 0 && !c10 {
                let _ = write!(out, " [{name}]");
            } else {
                let _ = write!(out, " {name}");
            }
        }
        out.push_str(" clear\n");
        out
    }

    /// `pmc_core_lpm_latch_mode_write`: an enabled substate name latches
    /// that mode, `c10` latches on C10, `clear` clears the LPM events.
    pub fn latch_mode_write(&self, buf: &[u8]) -> Result<(), FsError> {
        if buf.len() > 7 {
            return Err(FsError::InvalidData);
        }
        let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        // `sysfs_streq`: one trailing newline is ignored.
        let text = text.strip_suffix('\n').unwrap_or(text);
        let mode = LPM_MODES
            .iter()
            .position(|m| *m == text)
            .filter(|&m| self.lpm_en_modes.contains(&(m as u8)));
        let _guard = self.lock.lock();
        match (mode, text) {
            (Some(mode), _) => self.regs.write32(
                self.map.lpm_sts_latch_en_offset,
                LPM_STS_LATCH_MODE | (1 << mode),
            ),
            (None, "clear") => {
                let reg = self.regs.read32(self.map.etr3_offset);
                self.regs
                    .write32(self.map.etr3_offset, reg | ETR3_CLEAR_LPM_EVENTS);
            }
            (None, "c10") => {
                let reg = self.regs.read32(self.map.lpm_sts_latch_en_offset);
                self.regs
                    .write32(self.map.lpm_sts_latch_en_offset, reg & !LPM_STS_LATCH_MODE);
            }
            _ => return Err(FsError::InvalidData),
        }
        Ok(())
    }
}

/// `convert_ltr_scale`: 0..=5 → `1 << (5 * scale)` ns; invalid scales 0.
fn convert_ltr_scale(scale: u32) -> u64 {
    if scale > 5 {
        0
    } else {
        1 << (5 * scale)
    }
}

/// `pmc_core_pkgc_show`: each package C-state MSR that reads, in µs
/// (`count * 1000 / tsc_khz`).
pub fn pkgc_text(read_msr: &dyn Fn(u32) -> Option<u64>, tsc_khz: u64) -> String {
    let mut out = String::new();
    if tsc_khz == 0 {
        return out;
    }
    for (name, msr) in MSR_MAP {
        let Some(count) = read_msr(msr) else {
            continue;
        };
        let us = (u128::from(count) * 1000 / u128::from(tsc_khz)) as u64;
        let _ = writeln!(out, "{name:<8} : {us}");
    }
    out
}

/// The bound PMC.
static PMC: OnceLock<Pmc> = OnceLock::new();

/// The bound PMC, if any.
pub fn bound() -> Option<&'static Pmc> {
    PMC.get()
}

fn pmc_show(
    render: fn(&Pmc) -> String,
) -> impl Fn(&mut String) -> Result<(), FsError> + Send + Sync + 'static {
    move |out| {
        let pmc = PMC.get().ok_or(FsError::NoDevice)?;
        out.push_str(&render(pmc));
        Ok(())
    }
}

/// `pmc_core_dbgfs_register` for the bound PMC, under `parent`.
pub fn create_files(parent: &DebugDir, name: &str) -> Result<(), FsError> {
    let dir = parent.create_dir(name)?;
    dir.create_file(
        "slp_s0_residency_usec",
        DebugFile::show(
            0o444,
            pmc_show(|p| alloc::format!("{}\n", p.slp_s0_residency_us())),
        ),
    )?;
    dir.create_file(
        "pch_ip_power_gating_status",
        DebugFile::show(0o444, pmc_show(Pmc::ppfear_text)),
    )?;
    dir.create_file(
        "ltr_ignore",
        DebugFile::show(0o644, |_| Ok(()))
            .store(|buf| PMC.get().ok_or(FsError::NoDevice)?.ltr_write(buf, true)),
    )?;
    dir.create_file(
        "ltr_restore",
        DebugFile::show(0o200, |_| Ok(()))
            .store(|buf| PMC.get().ok_or(FsError::NoDevice)?.ltr_write(buf, false)),
    )?;
    dir.create_file("ltr_show", DebugFile::show(0o444, pmc_show(Pmc::ltr_text)))?;
    dir.create_file(
        "package_cstate_show",
        DebugFile::show(0o444, |out| {
            let tsc_khz = narf_arch::x86_64::tsc::frequency_hz() / 1000;
            let read = |msr: u32| narf_arch::x86_64::msr::rdmsr_safe_on_cpu(0, msr).ok();
            out.push_str(&pkgc_text(&read, tsc_khz));
            Ok(())
        }),
    )?;
    dir.create_file(
        "substate_residencies",
        DebugFile::show(0o444, pmc_show(Pmc::substate_residencies_text)),
    )?;
    dir.create_file(
        "lpm_latch_mode",
        DebugFile::show(0o644, pmc_show(Pmc::latch_mode_text))
            .store(|buf| PMC.get().ok_or(FsError::NoDevice)?.latch_mode_write(buf)),
    )?;
    Ok(())
}

/// Why the PMC did not bind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmcError {
    /// Not an Intel part `intel_pmc_core_ids` lists.
    UnknownCpu,
    /// PWRMBASE could not be mapped.
    Map,
    /// Already bound.
    Bound,
}

/// `pmc_core_probe`: bind on a listed CPU, map PWRMBASE, read the low
/// power modes and create `pmc_core/`.
pub fn init() -> Result<(), PmcError> {
    let id = narf_arch::x86_64::ident::read();
    if !matches!(id.vendor, narf_arch::x86_64::ident::Vendor::Intel) {
        return Err(PmcError::UnknownCpu);
    }
    let map = map_for_model(id.family, id.model).ok_or(PmcError::UnknownCpu)?;
    // `get_primary_reg_base`.
    let base = narf_acpi::lpit::residency_count_address().map_or(PMC_BASE_ADDR_DEFAULT, |addr| {
        addr - u64::from(map.slp_s0_offset)
    });
    // Not reserved, as in Linux (`get_primary_reg_base`, plain `ioremap`):
    // firmware may describe a part of this block as a device of its own,
    // whose driver reserves it.
    // SAFETY: PWRMBASE is PMC MMIO, and this driver uses the residency and
    // status registers, which are nobody else's. Device attributes keep the
    // accesses uncached and ordered.
    let mapping =
        unsafe { narf_bus::map_mmio_shared(base, map.regmap_length) }.map_err(|_| PmcError::Map)?;
    let regs = Box::new(Mmio {
        va: mapping.virt,
        len: map.regmap_length,
    });
    PMC.set(Pmc::new(map, regs)).map_err(|_| PmcError::Bound)?;
    let _ = create_files(&DebugDir::root(), "pmc_core");
    let _ = writeln!(
        narf_console::Writer,
        "intel_pmc_core: {} at PWRMBASE {base:#x}",
        map.name
    );
    Ok(())
}

#[path = "intel_pmc_core_tests.rs"]
mod tests;
