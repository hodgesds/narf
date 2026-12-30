// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `igen6_edac` for the Alder Lake family (Linux `drivers/edac/igen6_edac.c`,
//! `adl_cfg`: ADL-S/P, ADL-N, Amston Lake, Arizona Beach, RPL-P host
//! bridges). In-band ECC (IBECC) is a fused option: `CAPID_E` says whether
//! the SoC has it and `IBECC_ACTIVATE` whether firmware turned it on. With
//! either off — the usual client part, the NUC12 among them — no controller
//! is registered, as in Linux.
//!
//! With IBECC on, each memory controller (one 64 KiB MCHBAR window) becomes
//! `mc<N>` with its channels and DIMMs from the `MAD_*` registers. A memory
//! error raises a machine check (`adl_cfg.machine_check`); the decoder reads
//! and clears every controller's `ECC_ERROR_LOG`, translates the error
//! address down to channel and sub-channel (`igen6_decode`) and counts it.
//! MTL-P/PS, ARL-UH and PTL-H share the ADL register layout with a
//! different IBECC error-log offset (0x170) and are probed through
//! the same path via [`ResConfig`] (#4119); EHL/ICL/TGL use a
//! different IMC base and remain unported.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_arch::x86_64::mce_core::{self as mce, McRecord};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::edac::{
    self, DevType, DimmDesc, EdacMode, ErrType, ErrorDesc, Layer, LayerType, McDesc, MemType,
};

/// `adl_cfg` host-bridge device IDs.
const ADL_DIDS: [u16; 25] = [
    0x4601, 0x4602, 0x4621, 0x4641, // ADL
    0x4614, 0x4617, 0x461b, 0x461c, 0x4673, 0x4674, 0x4675, 0x4677, 0x4678, 0x4679, 0x467c,
    0x4632, // ADL-N
    0x4676, // AZB
    0x464a, 0x4646, 0x4652, // ASL
    0xa706, 0xa707, 0xa708, 0xa716, 0xa718, // RPL-P
];

/// Per-family resource config (Linux `struct res_config` subset).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResConfig {
    pub name: &'static str,
    pub num_imc: usize,
    pub imc_base: u64,
    pub ibecc_base: u64,
    pub ibecc_error_log_offset: u64,
}

/// ADL/RPL-P (`adl_cfg`/`rpl_p_cfg`).
pub const ADL_CFG: ResConfig = ResConfig {
    name: "adl",
    num_imc: 2,
    imc_base: 0xd800,
    ibecc_base: 0xd400,
    ibecc_error_log_offset: 0x68,
};
/// MTL-P / ARL-UH / PTL-H (`mtl_p_cfg`): same bases, error log at
/// +0x170.
pub const MTL_P_CFG: ResConfig = ResConfig {
    name: "mtl_p",
    num_imc: 2,
    imc_base: 0xd800,
    ibecc_base: 0xd400,
    ibecc_error_log_offset: 0x170,
};
/// MTL-PS (`mtl_ps_cfg`): as MTL-P; IBECC presence is the MMIO
/// MEMSS disable bit rather than CAPID_E (checked in `init`).
pub const MTL_PS_CFG: ResConfig = ResConfig {
    name: "mtl_ps",
    ..MTL_P_CFG
};

/// Host-bridge DIDs per config (Linux `igen6_pci_tbl`): MTL-P
/// 0x7d02/0x7d14, ARL-UH 0x7d06/0x7d20/0x7d30, PTL-H
/// 0xb000..0xb005/0xb008/0xb011/0xb014/0xb015/0xb028..0xb02a,
/// MTL-PS 0x7d21..0x7d24.
pub fn res_config_for(did: u16) -> Option<ResConfig> {
    if ADL_DIDS.contains(&did) {
        return Some(ADL_CFG);
    }
    match did {
        0x7d02
        | 0x7d14
        | 0x7d06
        | 0x7d20
        | 0x7d30
        | 0xb000..=0xb005
        | 0xb008
        | 0xb011
        | 0xb014
        | 0xb015
        | 0xb028..=0xb02a => Some(MTL_P_CFG),
        0x7d21..=0x7d24 => Some(MTL_PS_CFG),
        _ => None,
    }
}

const NUM_CHANNELS: usize = 2;
const NUM_DIMMS: usize = 2;
const MAX_IMC_TO_PROBE: u64 = 8;

const MCHBAR_OFFSET: u64 = 0x48;
const MCHBAR_EN: u64 = 1;
const MCHBAR_SIZE: u64 = 0x10000;
const MCHBAR_MASK: u64 = genmask(41, 17);
const TOM_OFFSET: u64 = 0xa0;
const TOM_MASK: u64 = genmask(41, 20);
const TOLUD_OFFSET: u64 = 0xbc;
const CAPID_E_OFFSET: u64 = 0xf0;
const CAPID_E_IBECC: u32 = 1 << 12;
const ERRSTS_OFFSET: u64 = 0xc8;
const ERRCMD_OFFSET: u64 = 0xca;
const ERR_CE: u16 = 1 << 6;
const ERR_UE: u16 = 1 << 7;

const IMC_BASE: u64 = 0xd800;
const MAD_INTER_CHANNEL: u64 = IMC_BASE;
const MAD_INTRA_CH0: u64 = IMC_BASE + 4;
const MAD_DIMM_CH0: u64 = IMC_BASE + 0xc;
const CHANNEL_HASH: u64 = IMC_BASE + 0x24;
const CHANNEL_EHASH: u64 = IMC_BASE + 0x28;
const MAD_MC_HASH: u64 = IMC_BASE + 0x1b8;
const IBECC_BASE: u64 = 0xd400;
const IBECC_ACTIVATE: u64 = IBECC_BASE;
const ECC_ERROR_LOG: u64 = IBECC_BASE + 0x68;
const ECC_ERROR_LOG_CE: u64 = 1 << 62;
const ECC_ERROR_LOG_UE: u64 = 1 << 63;
const ECCERRLOG_ADDR_MASK: u64 = genmask(45, 5);

const fn genmask(hi: u32, lo: u32) -> u64 {
    (u64::MAX >> (63 - hi)) & !((1u64 << lo) - 1)
}

/// `GET_BITFIELD(v, lo, hi)`.
const fn bits(v: u64, lo: u32, hi: u32) -> u64 {
    (v & genmask(hi, lo)) >> lo
}

/// One controller's 64 KiB register window (a live mapping, or RAM in the
/// smoke).
#[derive(Copy, Clone, Debug)]
pub struct Window(pub u64);

impl Window {
    fn rd32(self, off: u64) -> u32 {
        // SAFETY: `off` is a register inside the window, which stays mapped
        // for the driver's life.
        unsafe { core::ptr::read_volatile((self.0 + off) as *const u32) }
    }

    fn rd64(self, off: u64) -> u64 {
        // SAFETY: as `rd32`; the 64-bit registers are 8-byte aligned.
        unsafe { core::ptr::read_volatile((self.0 + off) as *const u64) }
    }

    fn wr64(self, off: u64, v: u64) {
        // SAFETY: as `rd64`.
        unsafe { core::ptr::write_volatile((self.0 + off) as *mut u64, v) }
    }
}

/// `struct igen6_imc`.
#[derive(Clone, Debug)]
pub struct Imc {
    pub mc: u32,
    pub window: Window,
    ch_s_size: u64,
    ch_l_map: u64,
    dimm_l_map: [u64; NUM_CHANNELS],
    dimm_l_size: [u64; NUM_CHANNELS],
    dimm_s_size: [u64; NUM_CHANNELS],
    size: u64,
}

/// `struct igen6_pvt` and the globals it implies (`igen6_tolud`,
/// `igen6_tom`).
#[derive(Clone, Debug)]
pub struct Pvt {
    pub tolud: u64,
    pub tom: u64,
    pub ms_s_size: u64,
    pub imcs: Vec<Imc>,
    cfg: Option<narf_memory::PhysAddr>,
    pub res: ResConfig,
}

impl Imc {
    pub fn new(mc: u32, window: Window) -> Self {
        Self {
            mc,
            window,
            ch_s_size: 0,
            ch_l_map: 0,
            dimm_l_map: [0; NUM_CHANNELS],
            dimm_l_size: [0; NUM_CHANNELS],
            dimm_s_size: [0; NUM_CHANNELS],
            size: 0,
        }
    }

    /// `get_mem_type`.
    fn mem_type(&self) -> MemType {
        match bits(u64::from(self.window.rd32(MAD_INTER_CHANNEL)), 0, 2) {
            0 => MemType::Ddr4,
            1 => MemType::Ddr3,
            2 => MemType::Lpddr3,
            3 => MemType::Lpddr4,
            4 => MemType::Wio2,
            _ => MemType::Unknown,
        }
    }

    /// `get_dev_type`.
    fn dev_type(&self, chan: usize, dimm: usize) -> DevType {
        let v = u64::from(self.window.rd32(MAD_DIMM_CH0 + chan as u64 * 4));
        let width = if dimm as u64 == self.dimm_l_map[chan] {
            bits(v, 7, 8)
        } else {
            bits(v, 24, 25)
        };
        match width {
            0 => DevType::X8,
            1 => DevType::X16,
            2 => DevType::X32,
            _ => DevType::Unknown,
        }
    }

    /// `igen6_get_dimm_config`: the DIMMs, or `Err` when the controller
    /// has memory but its IBECC is not active.
    pub fn dimm_config(&mut self) -> Result<Vec<DimmDesc>, ()> {
        let mtype = self.mem_type();
        let ecc = self.window.rd32(IBECC_ACTIVATE) & 1 != 0;
        let inter = u64::from(self.window.rd32(MAD_INTER_CHANNEL));
        self.ch_s_size = bits(inter, 12, 19) << 29;
        self.ch_l_map = bits(inter, 4, 4);
        let mut dimms = Vec::new();
        for i in 0..NUM_CHANNELS {
            let intra = u64::from(self.window.rd32(MAD_INTRA_CH0 + i as u64 * 4));
            let mad = u64::from(self.window.rd32(MAD_DIMM_CH0 + i as u64 * 4));
            self.dimm_l_map[i] = bits(intra, 0, 0);
            self.dimm_l_size[i] = bits(mad, 0, 6) << 29;
            self.dimm_s_size[i] = bits(mad, 16, 22) << 29;
            self.size += self.dimm_s_size[i] + self.dimm_l_size[i];
            let mut ndimms = 0;
            for j in 0..NUM_DIMMS {
                let dsize = if j as u64 == self.dimm_l_map[i] {
                    self.dimm_l_size[i]
                } else {
                    self.dimm_s_size[i]
                };
                if dsize == 0 {
                    continue;
                }
                dimms.push(DimmDesc {
                    location: [i as u32, j as u32, 0],
                    nr_pages: (dsize >> 20) << 8,
                    grain: 64,
                    mtype,
                    dtype: self.dev_type(i, j),
                    edac_mode: EdacMode::Secded,
                    label: Some(format!("MC#{}_Chan#{i}_DIMM#{j}", self.mc)),
                });
                ndimms += 1;
            }
            if ndimms > 0 && !ecc {
                super::log(&format!(
                    "EDAC igen6: MC{} In-Band ECC is disabled",
                    self.mc
                ));
                return Err(());
            }
        }
        Ok(dimms)
    }

    /// `igen6_register_mci`.
    pub fn register(&mut self, dev_name: &str) -> Result<(), ()> {
        let dimms = self.dimm_config()?;
        let desc = McDesc {
            mod_name: String::from("igen6_edac"),
            ctl_name: format!("Intel_client_SoC MC#{}", self.mc),
            dev_name: String::from(dev_name),
            layers: alloc::vec![
                Layer {
                    ty: LayerType::Channel,
                    size: NUM_CHANNELS as u32,
                    is_virt_csrow: false,
                },
                Layer {
                    ty: LayerType::Slot,
                    size: NUM_DIMMS as u32,
                    is_virt_csrow: true,
                },
            ],
            csbased: false,
            dimms,
        };
        edac::add_mc(self.mc, desc, super::now_ns()).map_err(|_| ())
    }

    /// `ecclog_read_and_clear`.
    fn ecclog_read_and_clear(&self, res: ResConfig) -> u64 {
        let off = res.ibecc_base + res.ibecc_error_log_offset;
        let log = self.window.rd64(off);
        if log == u64::MAX || log & (ECC_ERROR_LOG_CE | ECC_ERROR_LOG_UE) == 0 {
            return 0;
        }
        self.window.wr64(off, log);
        log
    }
}

/// `squeeze_addr`: drop the bit at `intlv_bit`.
fn squeeze_addr(addr: u64, intlv_bit: u32) -> u64 {
    (bits(addr, intlv_bit + 1, 63) << intlv_bit) | (addr & ((1u64 << intlv_bit) - 1))
}

/// `compute_hash`.
fn compute_hash(addr: u64, mask: u64, mut base: u64, intlv_bit: u32) -> u64 {
    let hash_addr = addr & (mask | (1u64 << intlv_bit));
    for i in 6..20 {
        base ^= (hash_addr >> i) & 1;
    }
    base
}

/// `translate_to_lower_level`: (slice address, slice id).
fn to_lower_level(addr: u64, mask: u64, intlv_bit: u32, s_size: u64, l_map: u64) -> (u64, u64) {
    if addr >= 2 * s_size {
        return (addr - s_size, l_map);
    }
    let id = if mask == 0 {
        bits(addr, intlv_bit, intlv_bit)
    } else {
        compute_hash(addr, mask, 0, intlv_bit)
    };
    (squeeze_addr(addr, intlv_bit), id)
}

/// `CHANNEL_HASH_MODE` / `_MASK` / `_LSB_MASK_BIT` of a hash register.
fn hash_params(v: u32) -> (u64, u32) {
    let v = u64::from(v);
    let mask = if bits(v, 28, 28) != 0 {
        bits(v, 6, 19) << 6
    } else {
        0
    };
    (mask, bits(v, 24, 26) as u32 + 6)
}

impl Pvt {
    /// `mem_addr_to_sys_addr`.
    fn mem_to_sys(&self, maddr: u64) -> u64 {
        const G4: u64 = 1 << 32;
        if maddr < self.tolud {
            maddr
        } else if self.tom <= G4 {
            maddr - self.tolud + G4
        } else if maddr < G4 {
            maddr - self.tolud + self.tom
        } else {
            maddr
        }
    }

    /// `adl_err_addr_to_imc_addr`.
    fn imc_addr(&self, eaddr: u64, imc: &Imc) -> u64 {
        if eaddr >= 2 * self.ms_s_size {
            return eaddr - self.ms_s_size;
        }
        let lsb = bits(u64::from(imc.window.rd32(MAD_MC_HASH)), 1, 3) as u32 + 6;
        to_lower_level(eaddr, 0, lsb, self.ms_s_size, 0).0
    }

    /// `ecclog_handler` + `ecclog_work_cb` + `igen6_decode` +
    /// `igen6_output_error`: how many controllers logged an error.
    pub fn handle_ecclogs(&self) -> usize {
        let mut n = 0;
        for imc in &self.imcs {
            let log = imc.ecclog_read_and_clear(self.res);
            if log == 0 {
                continue;
            }
            n += 1;
            let eaddr = log & ECCERRLOG_ADDR_MASK;
            let sys = self.mem_to_sys(eaddr);
            let addr = self.imc_addr(eaddr, imc);
            if addr >= self.tom {
                continue;
            }
            let (mask, lsb) = hash_params(imc.window.rd32(CHANNEL_HASH));
            let (chan_addr, chan) = to_lower_level(addr, mask, lsb, imc.ch_s_size, imc.ch_l_map);
            let c = (chan as usize).min(NUM_CHANNELS - 1);
            let (mask, lsb) = hash_params(imc.window.rd32(CHANNEL_EHASH));
            let (_, sub) =
                to_lower_level(chan_addr, mask, lsb, imc.dimm_s_size[c], imc.dimm_l_map[c]);
            let ty = if log & ECC_ERROR_LOG_UE != 0 {
                ErrType::Uncorrected
            } else {
                ErrType::Corrected
            };
            if let Some(line) = edac::handle_error(
                imc.mc,
                &ErrorDesc {
                    ty,
                    count: 1,
                    page_frame_number: sys >> 12,
                    offset_in_page: sys & 0xfff,
                    syndrome: bits(log, 46, 61),
                    pos: [chan as i32, sub as i32, -1],
                    msg: "",
                    other_detail: "",
                },
            ) {
                super::log(&line);
            }
        }
        // `ecclog_irq_work_cb` → `errsts_clear`.
        if n > 0 {
            if let Some(cfg) = self.cfg {
                if let Some(sts) = super::cfg_read(cfg, ERRSTS_OFFSET, 2) {
                    let sts = sts as u16;
                    if sts & (ERR_CE | ERR_UE) != 0 {
                        super::cfg_write16(cfg, ERRSTS_OFFSET, sts);
                    }
                }
            }
        }
        n
    }
}

static PVT: IrqSafeSpinLock<Option<Pvt>> = IrqSafeSpinLock::new(None);
static DECODER_ON: AtomicBool = AtomicBool::new(false);

/// `ecclog_mce_handler`: memory errors only (`(status & 0xefff) >> 7 ==
/// 1`).
fn decode(rec: &McRecord) -> bool {
    if (rec.status & 0xefff) >> 7 != 1 {
        return false;
    }
    let pvt = PVT.lock().clone();
    pvt.is_some_and(|p| p.handle_ecclogs() > 0)
}

fn cfg64(cfg: narf_memory::PhysAddr, off: u64) -> Option<u64> {
    let lo = super::cfg_read(cfg, off, 4)?;
    let hi = super::cfg_read(cfg, off + 4, 4)?;
    Some(u64::from(lo) | (u64::from(hi) << 32))
}

/// `igen6_probe`, config selected by host-bridge DID.
pub fn init() {
    let Some((dev, cfg)) = super::pci_function(0x8086, 0, 0, 0) else {
        return;
    };
    let Some(res) = res_config_for(dev.id.device) else {
        return;
    };
    // `igen6_pci_setup`: `tgl_ibecc_available`, TOLUD, TOM, MCHBAR.
    let Some(capid_e) = super::cfg_read(cfg, CAPID_E_OFFSET, 4) else {
        return;
    };
    if capid_e & CAPID_E_IBECC != 0 {
        return;
    }
    let (Some(tolud), Some(tom), Some(mchbar)) = (
        super::cfg_read(cfg, TOLUD_OFFSET, 4),
        cfg64(cfg, TOM_OFFSET),
        cfg64(cfg, MCHBAR_OFFSET),
    ) else {
        return;
    };
    if mchbar & MCHBAR_EN == 0 {
        super::log("EDAC igen6: MCHBAR is disabled");
        return;
    }
    let mchbar = mchbar & MCHBAR_MASK;
    let mut pvt = Pvt {
        tolud: u64::from(tolud) & genmask(31, 20),
        tom: tom & TOM_MASK,
        ms_s_size: 0,
        imcs: Vec::new(),
        cfg: Some(cfg),
        res,
    };
    // `igen6_register_mcis`.
    let dev_name = "0000:00:00.0";
    for pmc in 0..MAX_IMC_TO_PROBE {
        // Mapped here and not through `narf_bus`, whose mappings stay: a
        // window with no controller behind it is unmapped below. Nothing is
        // reserved, as in Linux (`map_imc_window`, plain `ioremap`).
        // SAFETY: the controller window is MCHBAR MMIO, and the error
        // registers in it are no other driver's.
        let Ok(claim) = (unsafe {
            narf_memory::ioremap_cap::claim_device_window(mchbar + pmc * MCHBAR_SIZE, MCHBAR_SIZE)
        }) else {
            continue;
        };
        // SAFETY: claimed above.
        let Ok(map) = (unsafe {
            narf_memory::ioremap::ioremap_window(&claim, narf_memory::ioremap::MmioAttrs::Device)
        }) else {
            continue;
        };
        let window = Window(map.va());
        if window.rd32(MAD_INTER_CHANNEL) == u32::MAX {
            // SAFETY: the mapping was made above and is not used again.
            unsafe { narf_memory::ioremap::iounmap(map) };
            continue;
        }
        let mut imc = Imc::new(pvt.imcs.len() as u32, window);
        if imc.register(dev_name).is_err() {
            for i in &pvt.imcs {
                edac::del_mc(i.mc);
            }
            return;
        }
        super::log(&format!(
            "EDAC MC{}: Giving out device to module igen6_edac controller Intel_client_SoC MC#{}: DEV {dev_name} (INTERRUPT)",
            imc.mc, imc.mc
        ));
        pvt.imcs.push(imc);
        if pvt.imcs.len() >= res.num_imc {
            break;
        }
    }
    if pvt.imcs.is_empty() {
        super::log("EDAC igen6: No mc found.");
        return;
    }
    // `igen6_mem_slice_setup` (no CMF hash on ADL).
    if pvt.imcs.len() > 1 {
        pvt.ms_s_size = pvt.imcs[0].size.min(pvt.imcs[1].size);
    }
    *PVT.lock() = Some(pvt.clone());
    if !DECODER_ON.swap(true, Ordering::AcqRel) {
        mce::register_decoder(decode);
    }
    // `errcmd_enable_error_reporting(true)`.
    if let Some(cmd) = super::cfg_read(cfg, ERRCMD_OFFSET, 2) {
        super::cfg_write16(cfg, ERRCMD_OFFSET, cmd as u16 | ERR_CE | ERR_UE);
    }
    // Errors pending from before the handler was registered.
    pvt.handle_ecclogs();
}

fn smoke_igen6_ibecc_decode() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // A RAM stand-in for one controller window: one 8 GiB DIMM on each
    // channel, channel interleave on address bit 6 (no hash).
    let mut regs = alloc::vec![0u64; (MCHBAR_SIZE / 8) as usize];
    let window = Window(regs.as_mut_ptr() as u64);
    let set32 = |off: u64, v: u32| {
        // SAFETY: `off` is inside `regs`, which outlives every use here.
        unsafe { core::ptr::write_volatile((window.0 + off) as *mut u32, v) }
    };
    set32(MAD_INTER_CHANNEL, 3 | (16 << 12)); // LPDDR4, 8 GiB short channel
    set32(MAD_DIMM_CH0, 16); // ch0: 8 GiB large DIMM, x8
    set32(MAD_DIMM_CH0 + 4, 16);
    let mut imc = Imc::new(93, window);
    if imc.register("0000:00:00.0").is_ok() {
        edac::del_mc(93);
        return TestResult::Fail("registered a controller with IBECC inactive");
    }
    set32(IBECC_ACTIVATE, 1);
    let mut imc = Imc::new(93, window);
    if imc.register("0000:00:00.0").is_err() {
        return TestResult::Fail("IBECC-active controller not registered");
    }
    let pvt = Pvt {
        tolud: 2 << 30,
        tom: 16 << 30,
        ms_s_size: 0,
        imcs: alloc::vec![imc],
        cfg: None,
        res: ADL_CFG,
    };
    // A CE at memory address 0x1_0000_0040 (above 4 GiB: the system
    // address is the same). Address bit 6 picks channel 1.
    let log = ECC_ERROR_LOG_CE | (0x1234 << 46) | 0x1_0000_0040;
    window.wr64(ECC_ERROR_LOG, log);
    let n = pvt.handle_ecclogs();
    let state = edac::with_mc(93, |m| {
        let d = m.dimms.iter().find(|d| d.location[..2] == [1, 0]);
        (
            m.ce_mc,
            m.ce_noinfo_count,
            d.map(|d| (d.ce_count, d.label.clone())),
        )
    });
    let cleared = window.rd64(ECC_ERROR_LOG);
    edac::del_mc(93);
    drop(regs);
    if n != 1 || cleared != log {
        // Write-1-to-clear: RAM keeps the written value.
        return TestResult::Fail("ECC_ERROR_LOG not read and written back");
    }
    match state {
        Some((1, 0, Some((1, label)))) if label == "MC#93_Chan#1_DIMM#0" => TestResult::Pass,
        _ => TestResult::Fail("IBECC error not counted against channel 1 DIMM 0"),
    }
}
narf_kernel_test::kernel_test_in!("drivers/platform/edac", smoke_igen6_ibecc_decode);

#[cfg(test)]
mod res_config_tests {
    use super::{res_config_for, ADL_CFG, MTL_PS_CFG, MTL_P_CFG};

    #[test]
    fn did_to_config() {
        assert_eq!(res_config_for(0x4601), Some(ADL_CFG));
        assert_eq!(res_config_for(0x7d02), Some(MTL_P_CFG));
        assert_eq!(res_config_for(0x7d06), Some(MTL_P_CFG));
        assert_eq!(res_config_for(0xb000), Some(MTL_P_CFG));
        assert_eq!(res_config_for(0x7d21), Some(MTL_PS_CFG));
        assert_eq!(res_config_for(0xffff), None);
        assert_eq!(MTL_P_CFG.ibecc_error_log_offset, 0x170);
    }
}
