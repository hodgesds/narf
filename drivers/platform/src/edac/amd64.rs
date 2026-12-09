// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `amd64_edac`'s unified-memory-controller path (Linux
//! `drivers/edac/amd64_edac.c`, families 17h and later): per-UMC registers
//! read over SMN, DIMM sizes from the chip-select base/mask pairs
//! (`umc_addr_mask_to_cs_size`), ECC state from `UMC_CAP_HI` /
//! `SDP_CTRL` (`umc_ecc_enabled`), and DRAM ECC errors from the SMCA UMC
//! banks (`decode_umc_error`).
//!
//! Only node 0 (the root complex at `0000:00:00.0`) is probed: the client
//! parts NARF targets are single-node. The pre-Zen DCT path and the MI200 /
//! MI300 GPU nodes are not ported.
//!
//! LINUX-GAP: there is no AMD address translation library
//! (`drivers/ras/amd/atl`), so a UMC error's normalized address is not
//! turned into a system address. Linux without `amd_atl` loaded does the
//! same: the error is counted against its chip select and channel with
//! page 0 and "Cannot decode normalized address".

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use narf_arch::x86_64::ident::{self, Vendor};
use narf_arch::x86_64::mce_core::{self as mce, McRecord, MCI_STATUS_DEFERRED, MCI_STATUS_SYNDV};
use narf_arch::x86_64::smca::{BankType, SmcaBankInfo};
use narf_lib::percpu::MAX_CPUS;
use narf_memory::edac::{
    self, DevType, DimmDesc, EdacMode, ErrType, ErrorDesc, Layer, LayerType, McDesc, MemType,
};

const UMCCH_BASE_ADDR: u32 = 0x0;
const UMCCH_BASE_ADDR_SEC: u32 = 0x10;
const UMCCH_ADDR_MASK: u32 = 0x20;
const UMCCH_ADDR_MASK_SEC: u32 = 0x28;
const UMCCH_ADDR_MASK_SEC_DDR5: u32 = 0x30;
const UMCCH_DIMM_CFG: u32 = 0x80;
const UMCCH_DIMM_CFG_DDR5: u32 = 0x90;
const UMCCH_UMC_CFG: u32 = 0x100;
const UMCCH_SDP_CTRL: u32 = 0x104;
const UMCCH_ECC_CTRL: u32 = 0x14C;
const UMCCH_UMC_CAP_HI: u32 = 0xDF4;

const UMC_ECC_CHIPKILL_CAP: u32 = 1 << 31;
const UMC_ECC_ENABLED: u32 = 1 << 30;
const UMC_SDP_INIT: u32 = 1 << 31;
const DCSB_CS_ENABLE: u32 = 1 << 0;

const CS_EVEN_PRIMARY: u32 = 1 << 0;
const CS_ODD_PRIMARY: u32 = 1 << 1;
const CS_EVEN_SECONDARY: u32 = 1 << 2;
const CS_ODD_SECONDARY: u32 = 1 << 3;
const CS_3R_INTERLEAVE: u32 = 1 << 4;
const CS_EVEN: u32 = CS_EVEN_PRIMARY | CS_EVEN_SECONDARY;
const CS_ODD: u32 = CS_ODD_PRIMARY | CS_ODD_SECONDARY;

/// Chip selects per UMC (`umc_prep_chip_selects`' `b_cnt`).
const CS_PER_UMC: usize = 4;
/// `PCI_DEVICE_ID_AMD_MI200_DF_F3`.
const MI200_DF_F3: u16 = 0x14d3;

/// `struct amd64_umc`.
#[derive(Copy, Clone, Debug, Default)]
pub struct Umc {
    pub dimm_cfg: u32,
    pub umc_cfg: u32,
    pub sdp_ctrl: u32,
    pub ecc_ctrl: u32,
    pub umc_cap_hi: u32,
}

/// One UMC's chip-select bases and masks (`struct chip_select`).
#[derive(Copy, Clone, Debug, Default)]
pub struct Csels {
    pub bases: [u32; CS_PER_UMC],
    pub bases_sec: [u32; CS_PER_UMC],
    pub masks: [u32; CS_PER_UMC],
    pub masks_sec: [u32; CS_PER_UMC],
}

/// `struct amd64_pvt`, the UMC part.
#[derive(Clone, Debug)]
pub struct Pvt {
    pub fam: u32,
    pub model: u32,
    pub max_mcs: usize,
    pub zn_regs_v2: bool,
    pub ctl_name: String,
    pub umc: Vec<Umc>,
    pub csels: Vec<Csels>,
}

/// `per_family_init` for the UMC families; `None` where Linux uses
/// another ops group (pre-17h DCT, GPU nodes) or has no entry.
pub fn per_family_init(fam: u32, model: u32, f3_device: u16) -> Option<Pvt> {
    let (max_mcs, v2) = match (fam, model) {
        (0x17, 0x30..=0x3f) => (8, false),
        (0x17, _) | (0x18, _) => (2, false),
        (0x19, 0x00..=0x0f) => (8, false),
        (0x19, 0x10..=0x1f) => (12, true),
        (0x19, 0x30..=0x3f) if f3_device == MI200_DF_F3 => return None,
        (0x19, 0x30..=0x3f) => (8, false),
        (0x19, 0x40..=0x4f) => (4, false),
        (0x19, 0x60..=0x6f) => (2, true),
        (0x19, 0x70..=0x7f) => (4, true),
        (0x19, 0x90..=0x9f) => return None,
        (0x19, 0xa0..=0xaf) => (12, true),
        (0x19, _) => (2, false),
        (0x1a, 0x00..=0x1f) => (12, true),
        (0x1a, 0x40..=0x4f) => (2, true),
        (0x1a, 0x50..=0x57) | (0x1a, 0xc0..=0xc7) => (16, true),
        (0x1a, 0x90..=0xaf) => (8, true),
        (0x1a, _) => (2, false),
        _ => return None,
    };
    Some(Pvt {
        fam,
        model,
        max_mcs,
        zn_regs_v2: v2,
        ctl_name: format!("F{fam:02X}h_M{model:02X}h"),
        umc: alloc::vec![Umc::default(); max_mcs],
        csels: alloc::vec![Csels::default(); max_mcs],
    })
}

/// `get_umc_base`: channel Y at `0xY50000`.
const fn umc_base(ch: usize) -> u32 {
    0x50000 + ((ch as u32) << 20)
}

impl Pvt {
    fn mask_regs(&self) -> usize {
        if self.zn_regs_v2 {
            4
        } else {
            2
        }
    }

    /// `umc_read_base_mask` + `umc_read_mc_regs` through `smn` (a failed
    /// read leaves the field 0, as Linux's zeroed `pvt` does).
    pub fn hw_info_get(&mut self, smn: impl Fn(u32) -> Option<u32>) {
        let rd = |a: u32| smn(a).unwrap_or(0);
        let (mask_sec, dimm_cfg) = if self.zn_regs_v2 {
            (UMCCH_ADDR_MASK_SEC_DDR5, UMCCH_DIMM_CFG_DDR5)
        } else {
            (UMCCH_ADDR_MASK_SEC, UMCCH_DIMM_CFG)
        };
        for u in 0..self.max_mcs {
            let base = umc_base(u);
            for cs in 0..CS_PER_UMC {
                let c = cs as u32 * 4;
                self.csels[u].bases[cs] = rd(base + UMCCH_BASE_ADDR + c);
                self.csels[u].bases_sec[cs] = rd(base + UMCCH_BASE_ADDR_SEC + c);
            }
            for cs in 0..self.mask_regs() {
                let c = cs as u32 * 4;
                self.csels[u].masks[cs] = rd(base + UMCCH_ADDR_MASK + c);
                self.csels[u].masks_sec[cs] = rd(base + mask_sec + c);
            }
            self.umc[u] = Umc {
                dimm_cfg: rd(base + dimm_cfg),
                umc_cfg: rd(base + UMCCH_UMC_CFG),
                sdp_ctrl: rd(base + UMCCH_SDP_CTRL),
                ecc_ctrl: rd(base + UMCCH_ECC_CTRL),
                umc_cap_hi: rd(base + UMCCH_UMC_CAP_HI),
            };
        }
    }

    fn csrow_enabled(&self, cs: usize, u: usize) -> bool {
        self.csels[u].bases[cs] & DCSB_CS_ENABLE != 0
    }

    fn csrow_sec_enabled(&self, cs: usize, u: usize) -> bool {
        self.csels[u].bases_sec[cs] & DCSB_CS_ENABLE != 0
    }

    /// `instance_has_memory`.
    pub fn has_memory(&self) -> bool {
        (0..self.max_mcs).any(|u| (0..CS_PER_UMC).any(|cs| self.csrow_enabled(cs, u)))
    }

    /// `umc_ecc_enabled`: every initialised UMC reports ECC, and there is
    /// at least one.
    pub fn ecc_enabled(&self) -> bool {
        let mut en = 0u32;
        let mut ecc = 0u32;
        for (i, u) in self.umc.iter().enumerate() {
            if u.sdp_ctrl & UMC_SDP_INIT == 0 {
                continue;
            }
            en |= 1 << i;
            if u.umc_cap_hi & UMC_ECC_ENABLED != 0 {
                ecc |= 1 << i;
            }
        }
        en != 0 && en == ecc
    }

    /// `umc_determine_edac_ctl_cap` as `umc_init_csrows` reads it.
    fn edac_mode(&self) -> (EdacMode, DevType) {
        let (mut ecc, mut cpk, mut x4, mut x16) = (true, true, true, true);
        for u in self.umc.iter().filter(|u| u.sdp_ctrl & UMC_SDP_INIT != 0) {
            ecc &= u.umc_cap_hi & UMC_ECC_ENABLED != 0;
            cpk &= u.umc_cap_hi & UMC_ECC_CHIPKILL_CAP != 0;
            x4 &= u.dimm_cfg & (1 << 6) != 0;
            x16 &= u.dimm_cfg & (1 << 7) != 0;
        }
        match (ecc, cpk) {
            (false, _) => (EdacMode::None, DevType::Unknown),
            (true, false) => (EdacMode::Secded, DevType::Unknown),
            (true, true) if x4 => (EdacMode::S4ecd4ed, DevType::X4),
            (true, true) if x16 => (EdacMode::S16ecd16ed, DevType::X16),
            (true, true) => (EdacMode::S8ecd8ed, DevType::X8),
        }
    }

    /// `umc_determine_memory_type`.
    fn dram_type(&self, u: usize) -> MemType {
        let umc = &self.umc[u];
        if umc.sdp_ctrl & UMC_SDP_INIT == 0 {
            return MemType::Empty;
        }
        let (lr, r) = (umc.dimm_cfg & (1 << 5) != 0, umc.dimm_cfg & (1 << 4) != 0);
        if self.zn_regs_v2 && umc.umc_cfg & 0x7 == 0x1 {
            if lr {
                MemType::Lrddr5
            } else if r {
                MemType::Rddr5
            } else {
                MemType::Ddr5
            }
        } else if lr {
            MemType::Lrddr4
        } else if r {
            MemType::Rddr4
        } else {
            MemType::Ddr4
        }
    }

    /// `umc_get_cs_mode`.
    fn cs_mode(&self, dimm: usize, u: usize) -> u32 {
        let mut mode = 0;
        if self.csrow_enabled(2 * dimm, u) {
            mode |= CS_EVEN_PRIMARY;
        }
        if self.csrow_enabled(2 * dimm + 1, u) {
            mode |= CS_ODD_PRIMARY;
        }
        if self.csrow_sec_enabled(2 * dimm, u) {
            mode |= CS_EVEN_SECONDARY;
        }
        if self.csrow_sec_enabled(2 * dimm + 1, u) {
            mode |= CS_ODD_SECONDARY;
        }
        let count = (0..CS_PER_UMC)
            .filter(|&cs| self.csrow_enabled(cs, u))
            .count();
        if count == 3 && self.csels[u].masks[0] == self.csels[u].masks[1] {
            mode |= CS_3R_INTERLEAVE;
        }
        mode
    }

    /// `umc_addr_mask_to_cs_size`, MiB.
    fn cs_size_mb(&self, u: usize, mode: u32, csrow: usize) -> u32 {
        if mode == 0
            || (mode & CS_EVEN == 0 && csrow & 1 == 0)
            || (mode & CS_ODD == 0 && csrow & 1 == 1)
        {
            return 0;
        }
        let nr = if self.zn_regs_v2 { csrow } else { csrow >> 1 };
        let mask = if mode & (CS_EVEN_PRIMARY | CS_ODD_PRIMARY) != 0 {
            self.csels[u].masks[nr]
        } else {
            0
        };
        let mask_sec = if mode & (CS_EVEN_SECONDARY | CS_ODD_SECONDARY) != 0 {
            self.csels[u].masks_sec[nr]
        } else {
            0
        };
        (calculate_cs_size(mask, mode) + calculate_cs_size(mask_sec, mode)) >> 10
    }

    /// `umc_get_csrow_nr_pages`.
    pub fn csrow_nr_pages(&self, u: usize, csrow: usize) -> u64 {
        u64::from(self.cs_size_mb(u, self.cs_mode(csrow >> 1, u), csrow)) << (20 - 12)
    }

    /// `init_one_instance` + `umc_setup_mci_misc_attrs` + `umc_init_csrows`.
    pub fn mc_desc(&self, dev_name: &str) -> McDesc {
        let (edac_mode, dtype) = self.edac_mode();
        let mut dimms = Vec::new();
        for u in 0..self.max_mcs {
            for cs in 0..CS_PER_UMC {
                if !self.csrow_enabled(cs, u) {
                    continue;
                }
                dimms.push(DimmDesc {
                    location: [cs as u32, u as u32, 0],
                    nr_pages: self.csrow_nr_pages(u, cs),
                    grain: 64,
                    mtype: self.dram_type(u),
                    dtype,
                    edac_mode,
                    label: None,
                });
            }
        }
        McDesc {
            mod_name: String::from("amd64_edac"),
            ctl_name: self.ctl_name.clone(),
            dev_name: String::from(dev_name),
            layers: alloc::vec![
                Layer {
                    ty: LayerType::ChipSelect,
                    size: CS_PER_UMC as u32,
                    is_virt_csrow: true,
                },
                Layer {
                    ty: LayerType::Channel,
                    size: self.max_mcs as u32,
                    is_virt_csrow: false,
                },
            ],
            // `edac_mc_alloc` leaves `csbased` clear: `dimm<N>` objects.
            csbased: false,
            dimms,
        }
    }
}

/// `calculate_cs_size`, KiB.
pub fn calculate_cs_size(mask: u32, mode: u32) -> u32 {
    if mask == 0 {
        return 0;
    }
    let msb = 31 - mask.leading_zeros() as i32;
    let weight = mask.count_ones() as i32;
    let zero_bits = msb - weight - i32::from(mode & CS_3R_INTERLEAVE != 0);
    let hi = msb - zero_bits;
    if !(1..=31).contains(&hi) {
        return 0;
    }
    // GENMASK(hi, 1).
    let deinterleaved = (u32::MAX >> (31 - hi)) & !1;
    (deinterleaved >> 2) + 1
}

/// `topology_amd_node_id` of each CPU, read on that CPU at probe time.
static NODE_OF_CPU: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0) }; MAX_CPUS];
static DECODER_ON: AtomicBool = AtomicBool::new(false);

fn read_node_id(_: u64) -> u64 {
    // SAFETY: CPUID 0x8000001E exists on every family-17h+ part (probe
    // checked the family).
    let (_, _, ecx, _) = unsafe { narf_arch::x86_64::cpuid::cpuid(0x8000_001E, 0) };
    u64::from(ecx & 0xff)
}

const ERR_SYND: &str = "MCA_SYND not valid - unknown syndrome and csrow";
const ERR_NORM_ADDR: &str = "Cannot decode normalized address";

/// `decode_umc_error` + `__log_ecc_error`: the EDAC log line, or `None`
/// when node `node` has no controller.
pub fn decode_umc_error(node: u32, rec: &McRecord) -> Option<String> {
    let mut ecc_type = (rec.status >> 45) & 0x3;
    if rec.status & MCI_STATUS_DEFERRED != 0 {
        ecc_type = 3;
    }
    let ty = match ecc_type {
        2 => ErrType::Corrected,
        1 => ErrType::Uncorrected,
        3 => ErrType::Deferred,
        _ => return None,
    };
    let (mut csrow, mut channel, mut syndrome) = (0i32, 0i32, 0u64);
    let msg = if rec.status & MCI_STATUS_SYNDV == 0 {
        ERR_SYND
    } else {
        if ecc_type == 2 {
            let length = (rec.synd >> 18) & 0x3f;
            if length != 0 {
                syndrome = (rec.synd >> 32) & (u64::MAX >> (64 - length));
            }
            // A zero length is Linux's ERR_CHANNEL, which the failed
            // address translation below overwrites.
        }
        // `umc_get_err_info`.
        channel = ((rec.ipid & 0xffff_ffff) >> 20) as i32;
        csrow = (rec.synd & 0x7) as i32;
        // LINUX-GAP: no address translation (module doc).
        ERR_NORM_ADDR
    };
    edac::handle_error(
        node,
        &ErrorDesc {
            ty,
            count: 1,
            page_frame_number: 0,
            offset_in_page: 0,
            syndrome,
            pos: [csrow, channel, -1],
            msg,
            other_detail: "",
        },
    )
}

/// The `amd_decode_mce` → `decode_dram_ecc` hook: SMCA UMC banks with
/// extended error code 0 (DRAM ECC).
fn decode(rec: &McRecord) -> bool {
    if !rec.smca || (rec.status >> 16) & 0x3f != 0 {
        return false;
    }
    if !BankType::of(&SmcaBankInfo::decode(rec.ipid)).is_umc() {
        return false;
    }
    let node = NODE_OF_CPU
        .get(rec.cpu as usize)
        .map_or(0, |n| n.load(Ordering::Relaxed));
    match decode_umc_error(u32::from(node), rec) {
        Some(line) => {
            super::log(&line);
            true
        }
        None => false,
    }
}

/// `amd64_edac_init` → `probe_one_instance(0)`.
pub fn init() {
    let id = ident::read();
    if !matches!(id.vendor, Vendor::Amd | Vendor::Hygon) || id.family < 0x17 {
        return;
    }
    let Some((_, root_cfg)) = super::pci_function(0x1022, 0, 0, 0) else {
        return;
    };
    let f3 = super::pci_function(0x1022, 0, 0x18, 3);
    let f3_device = f3.as_ref().map_or(0, |(d, _)| d.id.device);
    let Some(mut pvt) = per_family_init(u32::from(id.family), u32::from(id.model), f3_device)
    else {
        return;
    };
    pvt.hw_info_get(|a| narf_bus::amd_smn::read(root_cfg, a));
    if !pvt.has_memory() {
        super::log("EDAC amd64: Node 0: No DIMMs detected.");
        return;
    }
    if !pvt.ecc_enabled() {
        super::log("EDAC amd64: Node 0: DRAM ECC disabled.");
        return;
    }
    let dev_name = if f3.is_some() { "0000:00:18.3" } else { "" };
    if edac::add_mc(0, pvt.mc_desc(dev_name), super::now_ns()).is_err() {
        super::log("EDAC amd64: Error probing instance: 0");
        return;
    }
    for cpu in 0..MAX_CPUS as u32 {
        if narf_lib::smp::is_online(cpu) {
            if let Ok(n) = narf_lib::smp_call::call_on_cpu(cpu, read_node_id, 0) {
                NODE_OF_CPU[cpu as usize].store(n as u8, Ordering::Relaxed);
            }
        }
    }
    if !DECODER_ON.swap(true, Ordering::AcqRel) {
        mce::register_decoder(decode);
    }
    super::log(&format!(
        "EDAC MC0: Giving out device to module amd64_edac controller {}: DEV {} (INTERRUPT)",
        pvt.ctl_name, dev_name
    ));
    super::log(&format!("EDAC amd64: {} detected (node 0).", pvt.ctl_name));
}

/// A Zen 4 laptop-like instance: two DDR5 UMCs, one 2-rank DIMM each.
fn fake_pvt(ecc: bool) -> Pvt {
    let mut p = per_family_init(0x19, 0x74, 0).unwrap_or_else(|| Pvt {
        fam: 0,
        model: 0,
        max_mcs: 0,
        zn_regs_v2: false,
        ctl_name: String::new(),
        umc: Vec::new(),
        csels: Vec::new(),
    });
    for u in 0..2 {
        p.umc[u] = Umc {
            dimm_cfg: 0,
            umc_cfg: 0x1, // DDR5
            sdp_ctrl: UMC_SDP_INIT,
            ecc_ctrl: 0,
            umc_cap_hi: if ecc { UMC_ECC_ENABLED } else { 0 },
        };
        p.csels[u].bases[0] = 1;
        p.csels[u].bases[1] = 1;
        // AddrMask [31:1] = address [39:9]: 0x00fffffe is 4 GiB per chip
        // select on a zn_regs_v2 part (one mask per CS).
        p.csels[u].masks[0] = 0x00ff_fffe;
        p.csels[u].masks[1] = 0x00ff_fffe;
    }
    p
}

fn smoke_amd64_edac_umc_decode() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if calculate_cs_size(0x00ff_fffe, 0) != 4 << 20 {
        return TestResult::Fail("calculate_cs_size differs from Linux");
    }
    let off = fake_pvt(false);
    if !off.has_memory() || off.ecc_enabled() {
        return TestResult::Fail("ECC-off UMCs reported ECC on");
    }
    let p = fake_pvt(true);
    if p.ctl_name != "F19h_M74h" || p.max_mcs != 4 || !p.zn_regs_v2 || !p.ecc_enabled() {
        return TestResult::Fail("per_family_init / umc_ecc_enabled differ from Linux");
    }
    let desc = p.mc_desc("0000:00:18.3");
    if desc.dimms.len() != 4
        || desc
            .dimms
            .iter()
            .any(|d| d.nr_pages != 1 << 20 || d.mtype != MemType::Ddr5)
        || desc.dimms[0].edac_mode != EdacMode::Secded
    {
        return TestResult::Fail("UMC chip selects sized or typed wrongly");
    }
    const IDX: u32 = 91;
    if edac::add_mc(IDX, desc, 0).is_err() {
        return TestResult::Fail("add_mc refused the UMC controller");
    }
    // A corrected DRAM ECC error: UMC channel 1 (IPID [31:20]), CS 1
    // (SYND [2:0]), syndrome length 16.
    let rec = McRecord {
        status: mce::MCI_STATUS_VAL | (2 << 45) | MCI_STATUS_SYNDV,
        ipid: (0x96 << 32) | (1 << 20),
        synd: (0xbeef << 32) | (16 << 18) | 1,
        smca: true,
        amd: true,
        ..McRecord::ZERO
    };
    let line = decode_umc_error(IDX, &rec);
    let counts = edac::with_mc(IDX, |m| {
        (
            m.ce_mc,
            m.dimms
                .iter()
                .find(|d| d.location[..2] == [1, 1])
                .map(|d| d.ce_count),
        )
    });
    edac::del_mc(IDX);
    if line.as_deref()
        != Some(
            "EDAC MC91: 1 CE Cannot decode normalized address on mc#91csrow#1channel#1 \
             (csrow:1 channel:1 page:0x0 offset:0x0 grain:64 syndrome:0xbeef)",
        )
    {
        return TestResult::Fail("decode_umc_error log line differs");
    }
    if counts != Some((1, Some(1))) {
        return TestResult::Fail("CE not counted against csrow 1 / channel 1");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("drivers/platform/edac", smoke_amd64_edac_umc_decode);
