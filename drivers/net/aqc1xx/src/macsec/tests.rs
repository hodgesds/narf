// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

#![cfg(target_arch = "x86_64")]
//! Fixture tests for the Atlantic MACsec offload (`aq_macsec.c` +
//! `macsec/macsec_api.c`) on an AQC107 (B1, FW 2.x) fake.
//!
//! The fake models the device, not the driver: the MAC's MDIO interface
//! (address / write / read cycles on `0x280..0x290`), the PHY's MSS
//! lookup tables behind MMD 0x1E (a LUT strobe moves a row between the
//! data registers and the table), the firmware semaphores, MIF downloads
//! and the B1 config-mailbox upload. Its literals are transcribed from
//! the Linux sources.
//!
//! The expected values are Linux's own output: the generated block
//! below is the log of Linux 7.4-rc5 `aq_macsec.c` + `macsec_api.c`,
//! compiled on the host against the same device model and driven
//! through the same SecY / SC / SA sequence (`harness_mdo.c`,
//! `oracle2rs.py`). The single-record conversation expectations come
//! from the same harness (`harness_t1.c`) and `aq_phy.c`'s MDIO frame.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::macsec::{
    make_sci, MacsecContext, OffloadKind, OffloadedSecY, SaContext, SaParams, SecY, TxSa,
    ValidationType,
};

use super::*;
use crate::hw::{AqHw, RegIo, ATL_HW_CHIP_ATLANTIC, ATL_HW_CHIP_REVISION_B1};
use crate::nic::AqNic;
use narf_lib::tcb_arena::TcbArc;

/// One LUT row write: `(egress, table select, row, data words)`.
type Lut = (bool, u16, u16, &'static [u16]);

// ---------------------------------------------------------------------------
// Fake device
// ---------------------------------------------------------------------------

const FAKE_MDIO_CMD: u64 = 0x284; // HW_ATL_GLB_MDIO_IFACE_N_ADR(2)
const FAKE_MDIO_WDATA: u64 = 0x288; // (3)
const FAKE_MDIO_ADDR: u64 = 0x28C; // (4)
const FAKE_MDIO_RDATA: u64 = 0x290; // (5)
const FAKE_SEM_MDIO: u64 = 0x3A0; // HW_ATL_GLB_CPU_SEM_ADR(HW_ATL_FW_SM_MDIO)
const FAKE_SEM_RAM: u64 = 0x3A8; // HW_ATL_GLB_CPU_SEM_ADR(HW_ATL_FW_SM_RAM)
const FAKE_MIF_CMD: u64 = 0x200;
const FAKE_MIF_ADDR: u64 = 0x208;
const FAKE_MIF_VAL: u64 = 0x20C;
const FAKE_MBOX_DATA: u64 = 0x328;
const FAKE_MBOX_ADDR: u64 = 0x32C; // also scratchpad 12
const FAKE_MCP_FORCE_INTR: u64 = 0x404;
const FAKE_MPI_CONTROL: u64 = 0x368;
const FAKE_MPI_STATE: u64 = 0x370;
const FAKE_MMD_VEND1: u16 = 0x1E;
/// `FW2X_RATE_10G | 5G | 2G5 | 1G | 100M`.
const FAKE_MPI_RATES: u32 = 0x800 | 0x400 | 0x200 | 0x100 | 0x20;
const FAKE_MBOX: u32 = 0x0010_0000;
const FAKE_RPC: u32 = 0x0020_0000;
/// `offsetof(struct hw_atl_utils_mbox, info.caps_lo)`.
const FAKE_CAPS_LO: u32 = FAKE_MBOX + 132;
/// `BIT(CAPS_LO_MACSEC)`.
const FAKE_CAPS_MACSEC: u32 = 1 << 15;

#[derive(Default)]
pub(crate) struct MssState {
    pub(crate) regs: BTreeMap<u64, u32>,
    pub(crate) writes: Vec<(u64, u32)>,
    pub(crate) reads: Vec<u64>,
    pub(crate) mdio_addr: u16,
    pub(crate) phy: BTreeMap<u16, u16>,
    pub(crate) lut_e: BTreeMap<(u16, u16), Vec<u16>>,
    pub(crate) lut_i: BTreeMap<(u16, u16), Vec<u16>>,
    pub(crate) lut_log: Vec<(bool, u16, u16, Vec<u16>)>,
    /// MMD 0x1E writes `(addr, data)` and reads `addr`.
    pub(crate) mdio_writes: Vec<(u16, u16)>,
    pub(crate) mdio_reads: Vec<u16>,
    /// The MIB rows hold `fake_counter` values.
    pub(crate) counters: bool,
    pub(crate) mif: BTreeMap<u32, u32>,
    pub(crate) mif_addr: u32,
    pub(crate) mif_val: u32,
}

/// The preloaded counter word of a MIB row (the oracle's
/// `preload_counters`).
fn fake_counter(egress: bool, row: u16, i: u16) -> u16 {
    let (r, i) = (u32::from(row), u32::from(i));
    if egress {
        ((r * 0x31 + i * 0x1d3 + 0x123) & 0x7fff) as u16
    } else {
        ((r * 0x57 + i * 0x2c9 + 0x456) & 0x7fff) as u16
    }
}

impl MssState {
    fn phy_get(&self, a: u16) -> u16 {
        self.phy.get(&a).copied().unwrap_or(0)
    }

    fn lut_row(&self, egress: bool, sel: u16, row: u16) -> Vec<u16> {
        let n = if egress { 28 } else { 24 };
        let map = if egress { &self.lut_e } else { &self.lut_i };
        if let Some(w) = map.get(&(sel, row)) {
            return w.clone();
        }
        let mib = if egress { 3 } else { 6 };
        if self.counters && sel == mib {
            return (0..n).map(|i| fake_counter(egress, row, i)).collect();
        }
        alloc::vec![0; usize::from(n)]
    }

    /// A clause-45 write to the PHY: the MSS LUT strobes move rows.
    fn phy_write(&mut self, mmd: u16, addr: u16, data: u16) {
        if mmd != FAKE_MMD_VEND1 {
            return;
        }
        self.mdio_writes.push((addr, data));
        self.phy.insert(addr, data);
        for (egress, ctl, sel_reg, base, n) in [
            (true, 0x5081u16, 0x5080u16, 0x50A0u16, 28u16),
            (false, 0x8081, 0x8080, 0x80A0, 24),
        ] {
            if addr != ctl {
                continue;
            }
            let sel = self.phy_get(sel_reg) >> 12;
            let row = self.phy_get(sel_reg) & 0x1ff;
            if data & 0x8000 != 0 {
                let words: Vec<u16> = (0..n).map(|i| self.phy_get(base + i)).collect();
                self.lut_log.push((egress, sel, row, words.clone()));
                if egress {
                    self.lut_e.insert((sel, row), words);
                } else {
                    self.lut_i.insert((sel, row), words);
                }
            }
            if data & 0x4000 != 0 {
                let words = self.lut_row(egress, sel, row);
                for (i, w) in words.iter().enumerate() {
                    self.phy.insert(base + i as u16, *w);
                }
            }
        }
    }

    fn phy_read(&mut self, mmd: u16, addr: u16) -> u16 {
        if mmd != FAKE_MMD_VEND1 {
            return 0xffff;
        }
        self.mdio_reads.push(addr);
        self.phy_get(addr)
    }
}

pub(crate) struct FakeMss {
    pub(crate) st: IrqSafeSpinLock<MssState>,
}

impl FakeMss {
    pub(crate) fn new() -> Arc<Self> {
        let mut st = MssState::default();
        st.mif.insert(FAKE_CAPS_LO, FAKE_CAPS_MACSEC);
        // MPI control holds the requested link rates (`aq_fw2x_set_link_speed`:
        // 10G | 5G | 2.5G | 1G | 100M). Linux's send_macsec_req wait
        // compares this whole word with the state's MACsec bit, so it only
        // ends at once because these bits are set.
        st.regs.insert(FAKE_MPI_CONTROL, FAKE_MPI_RATES);
        Arc::new(Self {
            st: IrqSafeSpinLock::new(st),
        })
    }

    pub(crate) fn take_luts(&self) -> Vec<(bool, u16, u16, Vec<u16>)> {
        core::mem::take(&mut self.st.lock().lut_log)
    }
}

impl RegIo for FakeMss {
    fn read32(&self, off: u64) -> u32 {
        let mut st = self.st.lock();
        st.reads.push(off);
        match off {
            // Reading a free firmware semaphore takes it.
            0x3A0..=0x3BC => 1,
            FAKE_MIF_ADDR => st.mif_addr,
            FAKE_MIF_VAL => st.mif_val,
            _ => st.regs.get(&off).copied().unwrap_or(0),
        }
    }

    fn write32(&self, off: u64, v: u32) {
        let mut st = self.st.lock();
        st.writes.push((off, v));
        match off {
            FAKE_MDIO_CMD => {
                if v & 0x8000 != 0 {
                    let mmd = (v & 0x1f) as u16;
                    match (v >> 12) & 3 {
                        3 => {
                            st.mdio_addr = st.regs.get(&FAKE_MDIO_ADDR).copied().unwrap_or(0) as u16
                        }
                        2 => {
                            let (a, d) = (
                                st.mdio_addr,
                                st.regs.get(&FAKE_MDIO_WDATA).copied().unwrap_or(0) as u16,
                            );
                            st.phy_write(mmd, a, d);
                        }
                        1 => {
                            let a = st.mdio_addr;
                            let d = st.phy_read(mmd, a);
                            st.regs.insert(FAKE_MDIO_RDATA, u32::from(d));
                        }
                        _ => {}
                    }
                }
                // The command completes at once: MDIO_BUSY (bit 31) clear.
                st.regs.insert(off, v & 0x7fff_ffff);
            }
            FAKE_MIF_ADDR => st.mif_addr = v,
            FAKE_MIF_CMD => {
                if v == 0x8000 {
                    // MIF download step: the word at the address; B1
                    // moves MIF_ADDR on.
                    let a = st.mif_addr;
                    st.mif_val = st.mif.get(&a).copied().unwrap_or(0);
                    st.mif_addr = a.wrapping_add(4);
                }
                st.regs.insert(off, v & !0x100);
            }
            FAKE_MCP_FORCE_INTR => {
                if v & 2 != 0 {
                    // The firmware takes the B1 mailbox word and clears
                    // the area nibble of scratchpad 12; the bit
                    // self-clears.
                    let ctl = st.regs.get(&FAKE_MBOX_ADDR).copied().unwrap_or(0);
                    let data = st.regs.get(&FAKE_MBOX_DATA).copied().unwrap_or(0);
                    if ctl & 0xF000_0000 == 0x8000_0000 {
                        st.mif.insert(FAKE_RPC + (ctl & 0xFFFF), data);
                    }
                    st.regs.insert(FAKE_MBOX_ADDR, 0);
                }
                st.regs.insert(off, v & !2);
            }
            _ => {
                st.regs.insert(off, v);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The NIC, the interface and the SecYs
// ---------------------------------------------------------------------------

fn send(_: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
    Ok(())
}

pub(crate) const MAC0: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const MAC1: [u8; 6] = [0x02, 0x66, 0x77, 0x88, 0x99, 0xaa];
const PEER: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
const PEER2: [u8; 6] = [0x02, 0x01, 0x02, 0x03, 0x04, 0x05];

pub(crate) fn k1() -> [u8; 16] {
    core::array::from_fn(|i| i as u8)
}
pub(crate) fn k2() -> [u8; 16] {
    core::array::from_fn(|i| 0x10 + i as u8)
}
fn k3() -> [u8; 32] {
    core::array::from_fn(|i| 0x20 + i as u8)
}

/// An AQC107 (B1, FW 2.x) NIC over `fake` with carrier up, after
/// `aq_macsec_init`, registered as an interface with its MACsec ops
/// (`aq_macsec_register_ops`, the probe path).
pub(crate) fn fake_nic(fake: &Arc<FakeMss>) -> Result<(TcbArc<AqNic>, String), &'static str> {
    let board =
        crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x07B1, 0).ok_or("no AQC107 board")?;
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let nic = TcbArc::new(AqNic::new(board, AqHw::new(regs, board.caps), None, 1));
    nic.disable_timer_tasks();
    {
        let mut g = nic.lock();
        g.hw.fw_ops = Some(&crate::hw_atl::fw2x::AQ_FW_2X_OPS);
        g.hw.mbox_addr = FAKE_MBOX;
        g.hw.rpc_addr = FAKE_RPC;
        g.hw.chip_features = ATL_HW_CHIP_ATLANTIC | ATL_HW_CHIP_REVISION_B1;
        g.link_status.mbps = 1000;
        aq_macsec_init(&mut g).map_err(|_| "aq_macsec_init failed")?;
        if g.macsec_cfg.is_none() {
            return Err("CAPS_LO_MACSEC did not enable MACsec");
        }
    }
    crate::netdev::netif_carrier_on(&nic);
    let name = narf_net::iface::register("aqms%d", [0x02, 0, 0, 0, 0x07, 0xB1], send);
    nic.ndev.ifname.set(name.clone());
    aq_macsec_register_ops(&nic);
    if narf_net::macsec::macsec_offload(&name).is_none() {
        narf_net::iface::unregister(&name);
        return Err("aq_macsec_register_ops did not offer the ops");
    }
    Ok((nic, name))
}

/// The oracle's SecYs spell out every field (`harness_mdo.c`), where
/// Linux's `macsec_init_secy` defaults differ (`encrypt` off, `send_sci`
/// on).
fn secy0() -> SecY {
    let mut s = SecY::new("macsec0", MAC0);
    s.replay_protect = true;
    s.replay_window = 32;
    s.tx_sc.encrypt = true;
    s.tx_sc.send_sci = true;
    s
}

fn secy1() -> SecY {
    let mut s = SecY::new("macsec1", MAC1);
    s.key_len = 32;
    s.validate_frames = ValidationType::Check;
    s.tx_sc.encoding_sa = 3;
    s.tx_sc.encrypt = false;
    s.tx_sc.send_sci = false;
    s.tx_sc.end_station = true;
    s.tx_sc.scb = true;
    s
}

fn sa(pn: u64, active: bool) -> SaParams {
    SaParams {
        pn: Some(pn),
        active: Some(active),
        ..SaParams::default()
    }
}

/// The LUT writes of one step against the oracle's.
pub(crate) fn check_step(
    fake: &FakeMss,
    step: &str,
    ret: Result<(), i32>,
) -> Result<(), &'static str> {
    let luts = fake.take_luts();
    let Some((_, want_ret, want)) = ORACLE_STEPS.iter().find(|s| s.0 == step) else {
        return Err("step missing from the oracle");
    };
    let got_ret = match ret {
        Ok(()) => 0,
        Err(e) => -e,
    };
    if got_ret != *want_ret {
        return Err("return value differs from Linux");
    }
    if luts.len() != want.len() {
        return Err("number of LUT row writes differs from Linux");
    }
    for (g, w) in luts.iter().zip(want.iter()) {
        if g.0 != w.0 || g.1 != w.1 || g.2 != w.2 {
            return Err("LUT table / select / row differs from Linux");
        }
        let n = g.3.len();
        if w.3.len() > n || g.3[..w.3.len()] != *w.3 || g.3[w.3.len()..].iter().any(|x| *x != 0) {
            return Err("LUT row image differs from Linux");
        }
    }
    Ok(())
}

/// The scenario's SecYs on `name`.
struct Secys {
    s0: OffloadedSecY,
    s1: OffloadedSecY,
}

pub(crate) fn peer() -> Sci {
    make_sci(PEER, 1)
}
fn peer2() -> Sci {
    make_sci(PEER2, 2)
}

/// Steps add_secy0 .. enable of the oracle; `check` compares each
/// step's LUT writes with Linux's.
fn setup_secys(
    nic: &TcbArc<AqNic>,
    fake: &FakeMss,
    name: &str,
    check: bool,
) -> Result<Secys, &'static str> {
    let chk = |step: &str, r: Result<(), i32>| -> Result<(), &'static str> {
        if check {
            check_step(fake, step, r)
        } else {
            fake.take_luts();
            r.map_err(|_| "setup step failed")
        }
    };
    let s0 = OffloadedSecY::create(name, secy0());
    chk("add_secy0", s0.as_ref().map(|_| ()).map_err(|e| *e))?;
    let mut s0 = s0.map_err(|_| "create macsec0 failed")?;
    chk("dev_open0", s0.open())?;
    chk("add_txsa0", s0.add_txsa(0, &k1(), sa(1, true)))?;
    chk("add_rxsc0", s0.add_rxsc(peer(), None))?;
    chk("add_rxsa0", s0.add_rxsa(peer(), 0, &k2(), sa(1, true)))?;
    let s1 = OffloadedSecY::create(name, secy1());
    chk("add_secy1", s1.as_ref().map(|_| ()).map_err(|e| *e))?;
    let mut s1 = s1.map_err(|_| "create macsec1 failed")?;
    chk("dev_open1", s1.open())?;
    chk("add_txsa1", s1.add_txsa(3, &k3(), sa(0x1234_5678, true)))?;
    chk("add_rxsc1", s1.add_rxsc(peer2(), None))?;
    let mut x = secy0();
    x.netdev = String::from("macsec2");
    // Another SCI: `macsec_newlink` refuses a lower device's SCI twice
    // (-EBUSY) before the driver is asked.
    x.sci = make_sci(MAC0, 2);
    x.xpn = true;
    let xpn = OffloadedSecY::create(name, x);
    if check {
        check_step(
            fake,
            "add_secy_xpn",
            xpn.as_ref().map(|_| ()).map_err(|e| *e),
        )?;
    } else {
        fake.take_luts();
    }
    if xpn.is_ok() {
        return Err("an XPN SecY was offloaded (Linux refuses it)");
    }
    let r = aq_macsec_enable(&mut nic.lock()).map_err(|e| e.errno());
    chk("enable", r)?;
    Ok(Secys { s0, s1 })
}

fn finish(name: &str, r: Result<(), &'static str>) -> TestResult {
    narf_net::iface::unregister(name);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// `aq_mdio_write_word` / `aq_mdio_read_word` frames on the MAC's MDIO
/// interface (`aq_phy.c`): address cycle (op 3), then the data into
/// interface 3 and a write cycle (op 2), or a read cycle (op 1) and
/// interface 5. MMD 0x1E on PHY 0.
fn mdio_write_frame(out: &mut Vec<(u64, u32)>, addr: u16, data: u16) {
    out.push((FAKE_MDIO_ADDR, u32::from(addr)));
    out.push((FAKE_MDIO_CMD, 0x8000 | (3 << 12) | 0x1E));
    out.push((FAKE_MDIO_WDATA, u32::from(data)));
    out.push((FAKE_MDIO_CMD, 0x8000 | (2 << 12) | 0x1E));
}
fn mdio_read_frame(out: &mut Vec<(u64, u32)>, addr: u16) {
    out.push((FAKE_MDIO_ADDR, u32::from(addr)));
    out.push((FAKE_MDIO_CMD, 0x8000 | (3 << 12) | 0x1E));
    out.push((FAKE_MDIO_CMD, 0x8000 | (1 << 12) | 0x1E));
}

fn smoke_aqc107_macsec_mdio_record_conversation() -> TestResult {
    let fake = FakeMss::new();
    let Some(board) = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x07B1, 0) else {
        return TestResult::Fail("no AQC107 board");
    };
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let mut hw = AqHw::new(regs, board.caps);

    // aq_mss_set_egress_sa_record(row 5): the semaphore, 28 data words
    // in adjacent pairs (8 packed, 20 cleared), LUT select 2 / row
    // 32 + 5, the write strobe, the semaphore back.
    let rec = aq_mss_egress_sa_record {
        start_time: 0xAABB_CCDD,
        stop_time: 0x0102_0304,
        next_pn: 0x1122_3344,
        sat_pn: 1,
        fresh: 1,
        valid: 1,
    };
    if aq_mss_set_egress_sa_record(&mut hw, &rec, 5).is_err() {
        return TestResult::Fail("aq_mss_set_egress_sa_record failed");
    }
    let mut want_mdio: Vec<(u16, u16)> = alloc::vec![
        (0x50a0, 0xccdd),
        (0x50a1, 0xaabb),
        (0x50a2, 0x0304),
        (0x50a3, 0x0102),
        (0x50a4, 0x3344),
        (0x50a5, 0x1122),
        (0x50a6, 0x0003),
        (0x50a7, 0x8000),
    ];
    want_mdio.extend((0x50a8..0x50bc).map(|a| (a, 0)));
    want_mdio.extend([(0x5080, 0x2025), (0x5081, 0x8000)]);
    let mut want_regs = Vec::new();
    for (a, d) in want_mdio.iter() {
        mdio_write_frame(&mut want_regs, *a, *d);
    }
    want_regs.push((FAKE_SEM_MDIO, 1));
    {
        let mut st = fake.st.lock();
        if st.mdio_writes != want_mdio {
            return TestResult::Fail("egress SA record: MSS words differ from Linux");
        }
        if st.writes != want_regs {
            return TestResult::Fail("egress SA record: MDIO frames differ from aq_phy.c");
        }
        if st.reads.first() != Some(&FAKE_SEM_MDIO) {
            return TestResult::Fail("MDIO used before the firmware MDIO semaphore");
        }
        st.writes.clear();
        st.reads.clear();
        st.mdio_writes.clear();
        // The oracle's rxsc1 pre-class image in row 3.
        st.lut_i.insert(
            (1, 3),
            [
                0x0002u16, 0x0405, 0x0203, 0x0201, 0x0000, 0x88e5, 0, 0, 0, 0, 0x0405, 0x0203,
                0x0201, 0, 0, 0, 0xfe00, 0xf007, 0x0803, 0x0080, 0, 0, 0, 0,
            ]
            .to_vec(),
        );
    }

    // aq_mss_get_ingress_preclass_record(row 3): odd, so row 2 is read
    // (and dropped) first; each read is select/row, the read strobe, then
    // 20 words in pairs.
    let mut p = aq_mss_ingress_preclass_record::default();
    if aq_mss_get_ingress_preclass_record(&mut hw, &mut p, 3).is_err() {
        return TestResult::Fail("aq_mss_get_ingress_preclass_record failed");
    }
    let mut want_regs = Vec::new();
    let mut want_reads = Vec::new();
    for row in [0x1002u16, 0x1003] {
        mdio_write_frame(&mut want_regs, 0x8080, row);
        mdio_write_frame(&mut want_regs, 0x8081, 0x4000);
        for a in 0x80a0u16..0x80b4 {
            mdio_read_frame(&mut want_regs, a);
            want_reads.push(a);
        }
    }
    want_regs.push((FAKE_SEM_MDIO, 1));
    let want = aq_mss_ingress_preclass_record {
        sci: [0x0405_0002, 0x0201_0203],
        eth_type: 0x88e5,
        mac_sa: [0x0203_0405, 0x0201],
        sci_mask: 0xff,
        eth_type_mask: 3,
        sa_mask: 0x3f,
        sc_idx: 4,
        valid: 1,
        ..Default::default()
    };
    let st = fake.st.lock();
    if st.writes != want_regs || st.mdio_reads != want_reads {
        return TestResult::Fail("pre-class read: MDIO conversation differs from Linux");
    }
    if p != want {
        return TestResult::Fail("pre-class read: record decode differs from Linux");
    }
    // Out-of-range rows are -EINVAL without touching the device.
    drop(st);
    let n = fake.st.lock().writes.len();
    if aq_mss_set_egress_sa_record(&mut hw, &rec, NUMROWS_EGRESSSARECORD) != Err(22)
        || fake.st.lock().writes.len() != n + 1
    {
        return TestResult::Fail("out-of-range row not refused like Linux");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc107_macsec_mdio_record_conversation
);

fn smoke_aqc107_macsec_fw_mailbox_request() -> TestResult {
    let fake = FakeMss::new();
    let (nic, name) = match fake_nic(&fake) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let r = (|| {
        {
            let mut st = fake.st.lock();
            st.writes.clear();
            st.lut_log.clear();
        }
        aq_macsec_enable(&mut nic.lock()).map_err(|_| "aq_macsec_enable failed")?;
        // aq_fw2x_send_macsec_req: CAPS_LO_MACSEC from the mailbox, the
        // six request dwords through the B1 config mailbox, the
        // CAPS_LO_MACSEC toggle in 0x368, the response from rpc + 4.
        let words = [0u32, 0, 1, 0xffff_ffff, 0xffff_ffff, 1];
        let mut want = alloc::vec![(FAKE_MIF_ADDR, FAKE_CAPS_LO), (FAKE_MIF_CMD, 0x8000)];
        for (i, w) in words.iter().enumerate() {
            want.push((FAKE_MBOX_DATA, *w));
            want.push((FAKE_MBOX_ADDR, 0x8000_0000 | (4 * i as u32)));
            want.push((FAKE_MCP_FORCE_INTR, 2));
        }
        want.push((FAKE_MPI_CONTROL, FAKE_MPI_RATES | 0x8000));
        want.extend([(FAKE_MIF_ADDR, FAKE_RPC + 4), (FAKE_MIF_CMD, 0x8000)]);
        let st = fake.st.lock();
        let mbox: Vec<(u64, u32)> = st
            .writes
            .iter()
            .copied()
            .filter(|(a, _)| {
                matches!(
                    *a,
                    FAKE_MIF_ADDR
                        | FAKE_MIF_CMD
                        | FAKE_MBOX_DATA
                        | FAKE_MBOX_ADDR
                        | FAKE_MCP_FORCE_INTR
                        | FAKE_MPI_CONTROL
                )
            })
            .collect();
        if mbox != want {
            return Err("macsec_cfg_msg mailbox conversation differs from Linux");
        }
        if st
            .writes
            .iter()
            .filter(|w| **w == (FAKE_SEM_RAM, 1))
            .count()
            != 3
        {
            return Err("RAM semaphore not released after each mailbox transfer");
        }
        for (i, w) in words.iter().enumerate() {
            if st.mif.get(&(FAKE_RPC + 4 * i as u32)) != Some(w) {
                return Err("firmware config area does not hold the request");
            }
        }
        drop(st);
        // Then the EAPOL bypass rows (the oracle's first two enable writes)
        // and nothing else: no SC is configured.
        let luts = fake.take_luts();
        let want = &ORACLE_STEPS
            .iter()
            .find(|s| s.0 == "enable")
            .ok_or("oracle")?
            .2[..2];
        if luts.len() != 2
            || luts
                .iter()
                .zip(want.iter())
                .any(|(g, w)| g.0 != w.0 || g.1 != w.1 || g.2 != w.2 || g.3[..w.3.len()] != *w.3)
        {
            return Err("EAPOL bypass CTLF rows differ from Linux");
        }
        // Without CAPS_LO_MACSEC the request is -EOPNOTSUPP.
        fake.st.lock().mif.insert(FAKE_CAPS_LO, 0);
        let mut resp = [0u8; 4];
        let fw = &crate::hw_atl::fw2x::AQ_FW_2X_OPS;
        if crate::hw::FwOps::send_macsec_req(fw, &mut nic.lock().hw, &[0u8; 24], &mut resp)
            != Err(NicError::NotSupported)
        {
            return Err("send_macsec_req without CAPS_LO_MACSEC not refused");
        }
        Ok(())
    })();
    finish(&name, r)
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc107_macsec_fw_mailbox_request);

fn smoke_aqc107_macsec_sc_sa_record_images() -> TestResult {
    let fake = FakeMss::new();
    let (nic, name) = match fake_nic(&fake) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let r = (|| {
        // TX SC + SA (128-bit), RX SC + SA, a 256-bit TX SA, an RX SC with
        // CHECK validation, the XPN refusal, the link-up re-apply.
        let s = setup_secys(&nic, &fake, &name, true)?;
        let Secys { mut s0, mut s1 } = s;

        // Keys never reach Debug output.
        {
            let g = nic.lock();
            let cfg = g.macsec_cfg.as_deref().ok_or("cfg")?;
            let dbg = alloc::format!("{:?}", cfg);
            if dbg.contains("16, 17, 18") || dbg.contains("0x11") || dbg.contains("32, 33, 34") {
                return Err("SA key bytes in the macsec_cfg Debug output");
            }
            let key = aq_mss_egress_sakey_record {
                key: [0x0c0d_0e0f; 8],
            };
            if alloc::format!("{:?}", key).contains("202182159") {
                return Err("key record printed its key");
            }
        }

        check_step(&fake, "upd_txsa0", s0.upd_txsa(0, Some(100), Some(false)))?;
        // next_pn_halves.lower: only the low 32 PN bits reach the record.
        let tx = TxSa::new(&k1(), 16, 0x1_0000_0005, false).map_err(|_| "TX SA")?;
        let y = s0.secy();
        let ctx = MacsecContext {
            iface: &name,
            offload: OffloadKind::Mac,
            secy: &y,
            rx_sc: None,
            sa: SaContext {
                update_pn: true,
                assoc_num: 0,
                key: None,
                rx_sa: None,
                tx_sa: Some(&tx),
            },
            live: Some(s0.handle()),
        };
        let ops = narf_net::macsec::macsec_offload(&name).ok_or("ops")?;
        check_step(&fake, "upd_txsa0_pn64", ops.upd_txsa(&ctx))?;

        // Deletes write a fresh SA record and all-zero key records.
        check_step(&fake, "del_txsa0", s0.del_txsa(0))?;
        if nic.lock().macsec_cfg.as_deref().ok_or("cfg")?.aq_txsc[0].tx_sa_key[0].is_some() {
            return Err("TX SA key kept after delete");
        }
        check_step(
            &fake,
            "upd_rxsa0",
            s0.upd_rxsa(peer(), 0, None, Some(false)),
        )?;
        check_step(&fake, "del_rxsa0", s0.del_rxsa(peer(), 0))?;
        if nic.lock().macsec_cfg.as_deref().ok_or("cfg")?.aq_rxsc[0].rx_sa_key[0].is_some() {
            return Err("RX SA key kept after delete");
        }
        check_step(&fake, "del_rxsc0", s0.del_rxsc(peer()))?;
        // dev_stop clears the hardware of every SecY (macsec1's too).
        s0.stop();
        check_step(&fake, "dev_stop0", Ok(()))?;
        // aq_mdo_upd_secy while the SecY's device is down: 0, no write.
        if s0.update_secy(|y| y.replay_window = 64).is_err() || !fake.take_luts().is_empty() {
            return Err("upd_secy programmed a stopped SecY");
        }
        // `macsec_dellink` of a running device runs `mdo_dev_stop` after
        // `mdo_del_secy` (the queued unregister's `dev_close`); the oracle
        // drove the ops directly, so macsec1 stops first (its own step).
        s1.stop();
        fake.take_luts();
        s1.destroy();
        check_step(&fake, "del_secy1", Ok(()))?;
        s0.destroy();
        check_step(&fake, "del_secy0", Ok(()))?;

        let g = nic.lock();
        let cnt = [
            aq_macsec_tx_sc_cnt(&g),
            aq_macsec_tx_sa_cnt(&g),
            aq_macsec_rx_sa_cnt(&g),
        ];
        if cnt != ORACLE_CNT_END {
            return Err("SC / SA counts after teardown differ from Linux");
        }
        let cfg = g.macsec_cfg.as_deref().ok_or("cfg")?;
        if cfg.aq_txsc.iter().any(|t| t.sw_secy.is_some())
            || cfg.aq_rxsc.iter().any(|r| r.sw_secy.is_some())
            || cfg.txsc_idx_busy != 0
            || cfg.rxsc_idx_busy != 0
        {
            return Err("SecY bookkeeping left behind after teardown");
        }
        Ok(())
    })();
    finish(&name, r)
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc107_macsec_sc_sa_record_images
);

fn smoke_aqc107_macsec_stats_counter_mapping() -> TestResult {
    let fake = FakeMss::new();
    let (nic, name) = match fake_nic(&fake) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let r = (|| {
        let mut s = setup_secys(&nic, &fake, &name, false)?;
        fake.st.lock().counters = true;
        // Stale next PNs in the live SecY: the stats ops below write the
        // hardware's back (`tx_sa->next_pn` / `rx_sa->next_pn`).
        {
            let y = s.s0.secy();
            y.tx_sc.sa[0].as_ref().ok_or("TX SA 0")?.set_next_pn(999);
            y.rx_sc(peer())
                .and_then(|sc| sc.sa[0].as_ref())
                .ok_or("RX SA 0")?
                .set_next_pn(999);
            if s.s0.secy().tx_sc.sa[0].as_ref().map(|a| a.next_pn()) != Some(999) {
                return Err("a view's PN write missed the live SA");
            }
        }

        let d = s.s0.dev_stats();
        let got = [
            d.out_pkts_untagged,
            d.in_pkts_untagged,
            d.out_pkts_too_long,
            d.in_pkts_no_tag,
            d.in_pkts_bad_tag,
            d.in_pkts_unknown_sci,
            d.in_pkts_no_sci,
            d.in_pkts_overrun,
        ];
        if ORACLE_DEV.0 != 0 || got != ORACLE_DEV.1 {
            return Err("mdo_get_dev_stats mapping differs from Linux");
        }
        let t = s.s0.tx_sc_stats();
        let got = [
            t.out_pkts_protected,
            t.out_pkts_encrypted,
            t.out_octets_protected,
            t.out_octets_encrypted,
        ];
        if got != ORACLE_TXSC.1 {
            return Err("mdo_get_tx_sc_stats mapping differs from Linux");
        }
        let ta = s.s0.tx_sa_stats(0).map_err(|_| "tx sa stats")?;
        if (ta.out_pkts_protected, ta.out_pkts_encrypted) != (ORACLE_TXSA.1, ORACLE_TXSA.2) {
            return Err("mdo_get_tx_sa_stats mapping differs from Linux");
        }
        let rs = s.s0.rx_sc_stats(peer()).map_err(|_| "rx sc stats")?;
        let got = [
            rs.in_octets_validated,
            rs.in_octets_decrypted,
            rs.in_pkts_unchecked,
            rs.in_pkts_delayed,
            rs.in_pkts_ok,
            rs.in_pkts_invalid,
            rs.in_pkts_late,
            rs.in_pkts_not_valid,
            rs.in_pkts_not_using_sa,
            rs.in_pkts_unused_sa,
        ];
        if got != ORACLE_RXSC.1 {
            return Err("mdo_get_rx_sc_stats mapping differs from Linux");
        }
        let ra = s.s0.rx_sa_stats(peer(), 0).map_err(|_| "rx sa stats")?;
        let got = [
            ra.in_pkts_ok,
            ra.in_pkts_invalid,
            ra.in_pkts_not_valid,
            ra.in_pkts_not_using_sa,
            ra.in_pkts_unused_sa,
        ];
        if got != ORACLE_RXSA.1 {
            return Err("mdo_get_rx_sa_stats mapping differs from Linux");
        }
        {
            let y = s.s0.secy();
            if y.tx_sc.sa[0].as_ref().map(|a| a.next_pn()) != Some(ORACLE_TXSA.3)
                || y.rx_sc(peer())
                    .and_then(|sc| sc.sa[0].as_ref())
                    .map(|a| a.next_pn())
                    != Some(ORACLE_RXSA.2)
            {
                return Err("next PN not written back into the live SecY");
            }
        }

        let mut g = nic.lock();
        let cnt = [
            aq_macsec_tx_sc_cnt(&g),
            aq_macsec_tx_sa_cnt(&g),
            aq_macsec_rx_sa_cnt(&g),
        ];
        if cnt != ORACLE_CNT {
            return Err("aq_macsec_*_cnt differ from Linux");
        }
        let mut data = Vec::new();
        aq_macsec_get_stats(&mut g, &mut data);
        if data[..] != ORACLE_ETHTOOL[..] {
            return Err("aq_macsec_get_stats values / order differ from Linux");
        }
        // aq_ethtool's names: the MACsec block ends the list (no PTP).
        let names = crate::ethtool::aq_ethtool_get_strings(&g);
        if crate::ethtool::aq_ethtool_n_stats(&g) as usize != names.len()
            || names.len() < data.len()
        {
            return Err("ethtool string count disagrees with n_stats");
        }
        let names = &names[names.len() - data.len()..];
        let want = [
            (0, "MACSec InCtlPackets"),
            (21, "MACSec OutUnctrlHitDropRedir"),
            (22, "MACSecTXSC0 ProtectedPkts"),
            (26, "MACSecTXSC0SA0 HitDropRedirect"),
            (29, "MACSecTXSC0SA0 EncryptedPkts"),
            (30, "MACSecTXSC1 ProtectedPkts"),
            (34, "MACSecTXSC1SA3 HitDropRedirect"),
            (38, "MACSecRXSC0SA0 UntaggedHitPkts"),
            (39, "MACSecRXSC0SA0 CtrlHitDrpRedir"),
            (49, "MACSecRXSC0SA0 DecryptedOctets"),
        ];
        if want
            .iter()
            .any(|(i, n)| names.get(*i).map(String::as_str) != Some(*n))
        {
            return Err("ethtool MACsec names do not line up with aq_macsec_get_stats");
        }
        drop(g);
        drop(s);
        Ok(())
    })();
    finish(&name, r)
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc107_macsec_stats_counter_mapping
);

fn smoke_aqc107_macsec_sa_expiry_pn_wrap() -> TestResult {
    let fake = FakeMss::new();
    let (nic, name) = match fake_nic(&fake) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let r = (|| {
        let s = setup_secys(&nic, &fake, &name, false)?;
        if !s.s0.secy().operational() {
            return Err("macsec0 not operational after setup");
        }
        {
            let mut st = fake.st.lock();
            // SA 0 (TX SC 0, AN 0) and SA 23 (an idle TX SC) expired.
            st.phy.insert(0x5060, 0x0001);
            st.phy.insert(0x5061, 0x0080);
            st.phy.insert(0x5062, 0x0003);
            st.phy.insert(0x5063, 0x0000);
            st.mdio_writes.clear();
            st.mdio_reads.clear();
        }
        // No carrier: nothing is read.
        nic.lock().link_status.mbps = 0;
        aq_macsec_work(&mut nic.lock());
        if !fake.st.lock().mdio_reads.is_empty() {
            return Err("aq_macsec_work ran without carrier");
        }
        nic.lock().link_status.mbps = 1000;
        aq_macsec_work(&mut nic.lock());
        let w1c: Vec<(u16, u16)> = fake
            .st
            .lock()
            .mdio_writes
            .iter()
            .copied()
            .filter(|(a, _)| (0x5060..=0x5063).contains(a))
            .collect();
        if w1c[..] != ORACLE_EXPIRY_W1C[..] {
            return Err("expired-status write-back differs from Linux");
        }
        // __macsec_pn_wrapped in the live SecY: the SA inactive and, as
        // macsec0 protects frames, the SecY no longer operational.
        {
            let y = s.s0.secy();
            if y.tx_sc.sa[0].as_ref().map(|a| a.active()) != Some(false) || y.operational() {
                return Err("macsec_pn_wrapped did not reach the live SecY");
            }
        }
        // The next link-up re-apply writes the SA as not valid.
        fake.take_luts();
        let r = aq_macsec_enable(&mut nic.lock()).map_err(|e| e.errno());
        check_step(&fake, "enable2", r)?;
        drop(s);
        Ok(())
    })();
    finish(&name, r)
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc107_macsec_sa_expiry_pn_wrap);

// ---- generated by oracle2rs.py from the Linux oracle (harness_mdo.c) ----
/// `(step, Linux return, LUT row writes)`; a LUT write is
/// `(egress, table select, row, data words with trailing zeros trimmed)`.
const ORACLE_STEPS: &[(&str, i32, &[Lut])] = &[
    ("add_secy0", 0, &[]),
    (
        "dev_open0",
        0,
        &[
            (
                true,
                1,
                0,
                &[
                    0x0000, 0x0000, 0x0000, 0x0100, 0x5500, 0x3344, 0x1122, 0x0002, 0x0000, 0x0000,
                    0x0000, 0x0000, 0x5500, 0x3344, 0x1122, 0x0002, 0x0000, 0x0000, 0x0000, 0x0000,
                    0x0000, 0x0000, 0x0000, 0x0000, 0x00fc, 0x0000, 0x0008,
                ],
            ),
            (
                true,
                2,
                0,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0058, 0x000a, 0x0000, 0x8000,
                ],
            ),
        ],
    ),
    (
        "add_txsa0",
        0,
        &[
            (
                true,
                2,
                32,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0x0002, 0x8000,
                ],
            ),
            (
                true,
                2,
                96,
                &[
                    0x0e0f, 0x0c0d, 0x0a0b, 0x0809, 0x0607, 0x0405, 0x0203, 0x0001,
                ],
            ),
            (true, 2, 64, &[]),
        ],
    ),
    (
        "add_rxsc0",
        0,
        &[
            (
                false,
                1,
                1,
                &[
                    0x0001, 0xddee, 0xbbcc, 0x02aa, 0x0000, 0x88e5, 0x0000, 0x0000, 0x0000, 0x0000,
                    0xddee, 0xbbcc, 0x02aa, 0x0000, 0x0000, 0x0000, 0xfe00, 0xf007, 0x0003, 0x0080,
                ],
            ),
            (
                false,
                1,
                0,
                &[
                    0x0001, 0xddee, 0xbbcc, 0x02aa, 0x0000, 0x88e5, 0x0000, 0x0000, 0x0000, 0x0000,
                    0xddee, 0xbbcc, 0x02aa, 0x0000, 0x0000, 0x0000, 0x0000, 0xf006, 0x0003, 0x0084,
                ],
            ),
            (
                false,
                3,
                0,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0104, 0x0000, 0x0010, 0x8000,
                ],
            ),
        ],
    ),
    (
        "add_rxsa0",
        0,
        &[
            (
                false,
                3,
                32,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0x0004, 0x8000,
                ],
            ),
            (
                false,
                2,
                0,
                &[
                    0x1e1f, 0x1c1d, 0x1a1b, 0x1819, 0x1617, 0x1415, 0x1213, 0x1011,
                ],
            ),
        ],
    ),
    ("add_secy1", 0, &[]),
    (
        "dev_open1",
        0,
        &[
            (
                true,
                1,
                1,
                &[
                    0x0000, 0x0000, 0x0000, 0x0100, 0xaa00, 0x8899, 0x6677, 0x0002, 0x0000, 0x0000,
                    0x0000, 0x0000, 0xaa00, 0x8899, 0x6677, 0x0002, 0x0000, 0x0000, 0x0000, 0x0000,
                    0x0000, 0x0000, 0x0000, 0x0000, 0x00fc, 0x0100, 0x0008,
                ],
            ),
            (
                true,
                2,
                4,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x00a3, 0x002a, 0x0000, 0x8000,
                ],
            ),
        ],
    ),
    (
        "add_txsa1",
        0,
        &[
            (
                true,
                2,
                39,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x5678, 0x1234, 0x0002, 0x8000,
                ],
            ),
            (
                true,
                2,
                103,
                &[
                    0x3e3f, 0x3c3d, 0x3a3b, 0x3839, 0x3637, 0x3435, 0x3233, 0x3031,
                ],
            ),
            (
                true,
                2,
                71,
                &[
                    0x2e2f, 0x2c2d, 0x2a2b, 0x2829, 0x2627, 0x2425, 0x2223, 0x2021,
                ],
            ),
        ],
    ),
    (
        "add_rxsc1",
        0,
        &[
            (
                false,
                1,
                3,
                &[
                    0x0002, 0x0405, 0x0203, 0x0201, 0x0000, 0x88e5, 0x0000, 0x0000, 0x0000, 0x0000,
                    0x0405, 0x0203, 0x0201, 0x0000, 0x0000, 0x0000, 0xfe00, 0xf007, 0x0803, 0x0080,
                ],
            ),
            (
                false,
                1,
                2,
                &[
                    0x0002, 0x0405, 0x0203, 0x0201, 0x0000, 0x88e5, 0x0000, 0x0000, 0x0000, 0x0000,
                    0x0405, 0x0203, 0x0201, 0x0000, 0x0000, 0x0000, 0x0000, 0xf006, 0x0803, 0x0084,
                ],
            ),
            (
                false,
                3,
                4,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0x0010, 0x8000,
                ],
            ),
        ],
    ),
    ("add_secy_xpn", -95, &[]),
    (
        "enable",
        0,
        &[
            (
                true,
                0,
                23,
                &[0x0000, 0x0000, 0x0000, 0x888e, 0x000f, 0x0004],
            ),
            (
                false,
                0,
                23,
                &[0x0000, 0x0000, 0x0000, 0x888e, 0x000f, 0x0004],
            ),
            (
                true,
                1,
                0,
                &[
                    0x0000, 0x0000, 0x0000, 0x0100, 0x5500, 0x3344, 0x1122, 0x0002, 0x0000, 0x0000,
                    0x0000, 0x0000, 0x5500, 0x3344, 0x1122, 0x0002, 0x0000, 0x0000, 0x0000, 0x0000,
                    0x0000, 0x0000, 0x0000, 0x0000, 0x00fc, 0x0000, 0x0008,
                ],
            ),
            (
                true,
                2,
                0,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0058, 0x000a, 0x0000, 0x8000,
                ],
            ),
            (
                true,
                2,
                32,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0x0002, 0x8000,
                ],
            ),
            (
                true,
                2,
                96,
                &[
                    0x0e0f, 0x0c0d, 0x0a0b, 0x0809, 0x0607, 0x0405, 0x0203, 0x0001,
                ],
            ),
            (true, 2, 64, &[]),
            (
                true,
                1,
                1,
                &[
                    0x0000, 0x0000, 0x0000, 0x0100, 0xaa00, 0x8899, 0x6677, 0x0002, 0x0000, 0x0000,
                    0x0000, 0x0000, 0xaa00, 0x8899, 0x6677, 0x0002, 0x0000, 0x0000, 0x0000, 0x0000,
                    0x0000, 0x0000, 0x0000, 0x0000, 0x00fc, 0x0100, 0x0008,
                ],
            ),
            (
                true,
                2,
                4,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x00a3, 0x002a, 0x0000, 0x8000,
                ],
            ),
            (
                true,
                2,
                39,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x5678, 0x1234, 0x0002, 0x8000,
                ],
            ),
            (
                true,
                2,
                103,
                &[
                    0x3e3f, 0x3c3d, 0x3a3b, 0x3839, 0x3637, 0x3435, 0x3233, 0x3031,
                ],
            ),
            (
                true,
                2,
                71,
                &[
                    0x2e2f, 0x2c2d, 0x2a2b, 0x2829, 0x2627, 0x2425, 0x2223, 0x2021,
                ],
            ),
            (
                false,
                1,
                1,
                &[
                    0x0001, 0xddee, 0xbbcc, 0x02aa, 0x0000, 0x88e5, 0x0000, 0x0000, 0x0000, 0x0000,
                    0xddee, 0xbbcc, 0x02aa, 0x0000, 0x0000, 0x0000, 0xfe00, 0xf007, 0x0003, 0x0080,
                ],
            ),
            (
                false,
                1,
                0,
                &[
                    0x0001, 0xddee, 0xbbcc, 0x02aa, 0x0000, 0x88e5, 0x0000, 0x0000, 0x0000, 0x0000,
                    0xddee, 0xbbcc, 0x02aa, 0x0000, 0x0000, 0x0000, 0x0000, 0xf006, 0x0003, 0x0084,
                ],
            ),
            (
                false,
                3,
                0,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0104, 0x0000, 0x0010, 0x8000,
                ],
            ),
            (
                false,
                3,
                32,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0x0004, 0x8000,
                ],
            ),
            (
                false,
                2,
                0,
                &[
                    0x1e1f, 0x1c1d, 0x1a1b, 0x1819, 0x1617, 0x1415, 0x1213, 0x1011,
                ],
            ),
            (
                false,
                1,
                3,
                &[
                    0x0002, 0x0405, 0x0203, 0x0201, 0x0000, 0x88e5, 0x0000, 0x0000, 0x0000, 0x0000,
                    0x0405, 0x0203, 0x0201, 0x0000, 0x0000, 0x0000, 0xfe00, 0xf007, 0x0803, 0x0080,
                ],
            ),
            (
                false,
                1,
                2,
                &[
                    0x0002, 0x0405, 0x0203, 0x0201, 0x0000, 0x88e5, 0x0000, 0x0000, 0x0000, 0x0000,
                    0x0405, 0x0203, 0x0201, 0x0000, 0x0000, 0x0000, 0x0000, 0xf006, 0x0803, 0x0084,
                ],
            ),
            (
                false,
                3,
                4,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0x0010, 0x8000,
                ],
            ),
        ],
    ),
    ("stats", 0, &[]),
    ("work", 0, &[]),
    (
        "enable2",
        0,
        &[
            (
                true,
                0,
                23,
                &[0x0000, 0x0000, 0x0000, 0x888e, 0x000f, 0x0004],
            ),
            (
                false,
                0,
                23,
                &[0x0000, 0x0000, 0x0000, 0x888e, 0x000f, 0x0004],
            ),
            (
                true,
                1,
                0,
                &[
                    0x0000, 0x0000, 0x0000, 0x0100, 0x5500, 0x3344, 0x1122, 0x0002, 0x0000, 0x0000,
                    0x0000, 0x0000, 0x5500, 0x3344, 0x1122, 0x0002, 0x0000, 0x0000, 0x0000, 0x0000,
                    0x0000, 0x0000, 0x0000, 0x0000, 0x00fc, 0x0000, 0x0008,
                ],
            ),
            (
                true,
                2,
                0,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0058, 0x000a, 0x0000, 0x8000,
                ],
            ),
            (
                true,
                2,
                32,
                &[0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0x0002],
            ),
            (
                true,
                2,
                96,
                &[
                    0x0e0f, 0x0c0d, 0x0a0b, 0x0809, 0x0607, 0x0405, 0x0203, 0x0001,
                ],
            ),
            (true, 2, 64, &[]),
            (
                true,
                1,
                1,
                &[
                    0x0000, 0x0000, 0x0000, 0x0100, 0xaa00, 0x8899, 0x6677, 0x0002, 0x0000, 0x0000,
                    0x0000, 0x0000, 0xaa00, 0x8899, 0x6677, 0x0002, 0x0000, 0x0000, 0x0000, 0x0000,
                    0x0000, 0x0000, 0x0000, 0x0000, 0x00fc, 0x0100, 0x0008,
                ],
            ),
            (
                true,
                2,
                4,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x00a3, 0x002a, 0x0000, 0x8000,
                ],
            ),
            (
                true,
                2,
                39,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x5678, 0x1234, 0x0002, 0x8000,
                ],
            ),
            (
                true,
                2,
                103,
                &[
                    0x3e3f, 0x3c3d, 0x3a3b, 0x3839, 0x3637, 0x3435, 0x3233, 0x3031,
                ],
            ),
            (
                true,
                2,
                71,
                &[
                    0x2e2f, 0x2c2d, 0x2a2b, 0x2829, 0x2627, 0x2425, 0x2223, 0x2021,
                ],
            ),
            (
                false,
                1,
                1,
                &[
                    0x0001, 0xddee, 0xbbcc, 0x02aa, 0x0000, 0x88e5, 0x0000, 0x0000, 0x0000, 0x0000,
                    0xddee, 0xbbcc, 0x02aa, 0x0000, 0x0000, 0x0000, 0xfe00, 0xf007, 0x0003, 0x0080,
                ],
            ),
            (
                false,
                1,
                0,
                &[
                    0x0001, 0xddee, 0xbbcc, 0x02aa, 0x0000, 0x88e5, 0x0000, 0x0000, 0x0000, 0x0000,
                    0xddee, 0xbbcc, 0x02aa, 0x0000, 0x0000, 0x0000, 0x0000, 0xf006, 0x0003, 0x0084,
                ],
            ),
            (
                false,
                3,
                0,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0104, 0x0000, 0x0010, 0x8000,
                ],
            ),
            (
                false,
                3,
                32,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0x0004, 0x8000,
                ],
            ),
            (
                false,
                2,
                0,
                &[
                    0x1e1f, 0x1c1d, 0x1a1b, 0x1819, 0x1617, 0x1415, 0x1213, 0x1011,
                ],
            ),
            (
                false,
                1,
                3,
                &[
                    0x0002, 0x0405, 0x0203, 0x0201, 0x0000, 0x88e5, 0x0000, 0x0000, 0x0000, 0x0000,
                    0x0405, 0x0203, 0x0201, 0x0000, 0x0000, 0x0000, 0xfe00, 0xf007, 0x0803, 0x0080,
                ],
            ),
            (
                false,
                1,
                2,
                &[
                    0x0002, 0x0405, 0x0203, 0x0201, 0x0000, 0x88e5, 0x0000, 0x0000, 0x0000, 0x0000,
                    0x0405, 0x0203, 0x0201, 0x0000, 0x0000, 0x0000, 0x0000, 0xf006, 0x0803, 0x0084,
                ],
            ),
            (
                false,
                3,
                4,
                &[
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0x0010, 0x8000,
                ],
            ),
        ],
    ),
    (
        "upd_txsa0",
        0,
        &[(
            true,
            2,
            32,
            &[0x0000, 0x0000, 0x0000, 0x0000, 0x0064, 0x0000, 0x0002],
        )],
    ),
    (
        "upd_txsa0_pn64",
        0,
        &[(
            true,
            2,
            32,
            &[0x0000, 0x0000, 0x0000, 0x0000, 0x0005, 0x0000, 0x0002],
        )],
    ),
    (
        "del_txsa0",
        0,
        &[
            (
                true,
                2,
                32,
                &[0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0002],
            ),
            (true, 2, 96, &[]),
            (true, 2, 64, &[]),
        ],
    ),
    (
        "upd_rxsa0",
        0,
        &[(
            false,
            3,
            32,
            &[0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0x0004],
        )],
    ),
    (
        "del_rxsa0",
        0,
        &[
            (
                false,
                3,
                32,
                &[0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0004],
            ),
            (false, 2, 0, &[]),
        ],
    ),
    (
        "del_rxsc0",
        0,
        &[
            (false, 1, 0, &[]),
            (false, 1, 1, &[]),
            (
                false,
                3,
                0,
                &[0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0010],
            ),
        ],
    ),
    (
        "dev_stop0",
        0,
        &[
            (true, 1, 0, &[]),
            (
                true,
                2,
                0,
                &[0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0008],
            ),
            (
                true,
                2,
                39,
                &[0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0002],
            ),
            (true, 2, 103, &[]),
            (true, 2, 71, &[]),
            (true, 1, 1, &[]),
            (
                true,
                2,
                4,
                &[0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0008],
            ),
            (false, 1, 2, &[]),
            (false, 1, 3, &[]),
            (
                false,
                3,
                4,
                &[0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0010],
            ),
        ],
    ),
    (
        "del_secy1",
        0,
        &[
            (
                true,
                2,
                39,
                &[0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0002],
            ),
            (true, 2, 103, &[]),
            (true, 2, 71, &[]),
            (true, 1, 1, &[]),
            (
                true,
                2,
                4,
                &[0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0008],
            ),
            (false, 1, 2, &[]),
            (false, 1, 3, &[]),
            (
                false,
                3,
                4,
                &[0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0010],
            ),
        ],
    ),
    (
        "del_secy0",
        0,
        &[
            (true, 1, 0, &[]),
            (
                true,
                2,
                0,
                &[0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0008],
            ),
        ],
    ),
];
/// `mdo_get_dev_stats` (ret, then the eight `macsec_dev_stats` fields).
const ORACLE_DEV: (i32, [u64; 8]) = (
    0,
    [
        4034721875360232069,
        1217113308613707913,
        4048514359675663030,
        1192624611972024370,
        1241602005255391456,
        1290579398538758542,
        1266090701897074999,
        0,
    ],
);
const ORACLE_TXSC: (i32, [u64; 4]) = (
    0,
    [
        531430859240767975,
        545223343556198936,
        559015827871629897,
        572808312187060858,
    ],
);
/// `(ret, OutPktsProtected, OutPktsEncrypted, next_pn written back)`.
pub(crate) const ORACLE_TXSA: (i32, u32, u32, u64) = (0, 56099205, 59310518, 1);
const ORACLE_RXSC: (i32, [u64; 10]) = (
    0,
    [
        1159410057906292668,
        1183898754547976211,
        1134921361264609125,
        1110432664622925582,
        1061455271339558496,
        1036966574697874953,
        1085943967981242039,
        1012477878056191410,
        963500484772824324,
        987989181414507867,
    ],
);
/// `(ret, the five `macsec_rx_sa_stats` fields, next_pn written back)`.
const ORACLE_RXSA: (i32, [u32; 5], u64) = (
    0,
    [153683552, 147981833, 142280114, 130876676, 136578395],
    1,
);
/// `aq_macsec_{tx_sc,tx_sa,rx_sa}_cnt` after setup / at the end.
const ORACLE_CNT: [u32; 3] = [2, 2, 1];
const ORACLE_CNT_END: [u32; 3] = [0, 0, 0];
/// `aq_macsec_get_stats` (50 values).
const ORACLE_ETHTOOL: [u64; 50] = [
    1119158522046973741,
    1143647218688657284,
    1168135915330340827,
    1192624611972024370,
    1217113308613707913,
    1241602005255391456,
    1266090701897074999,
    1290579398538758542,
    1315068095180442085,
    1339556791822125628,
    1364045488463809171,
    1388534185105492714,
    1413022881747176257,
    1437511578388859800,
    1462000275030543343,
    1486488971672226886,
    4007136906729370147,
    4020929391044801108,
    4034721875360232069,
    4048514359675663030,
    4062306843991093991,
    4076099328306524952,
    531430859240767975,
    545223343556198936,
    559015827871629897,
    572808312187060858,
    476260921979044131,
    490053406294475092,
    503845890609906053,
    517638374925337014,
    972790357334558727,
    986582841649989688,
    1000375325965420649,
    1014167810280851610,
    1248640043643177947,
    1262432527958608908,
    1276225012274039869,
    1290017496589470830,
    914523091489457238,
    939011788131140781,
    963500484772824324,
    987989181414507867,
    1012477878056191410,
    1036966574697874953,
    1061455271339558496,
    1085943967981242039,
    1110432664622925582,
    1134921361264609125,
    1159410057906292668,
    1183898754547976211,
];
/// The expired-status write-backs of `aq_check_txsa_expiration` (MDIO address, value).
const ORACLE_EXPIRY_W1C: [(u16, u16); 4] = [
    (0x5060, 0x0001),
    (0x5061, 0x0080),
    (0x5062, 0x0003),
    (0x5063, 0x0000),
];
// ---- end of generated block ----
