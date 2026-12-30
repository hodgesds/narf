// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

#![cfg(target_arch = "x86_64")]
//! Fixture tests for the firmware / ethtool lane: FW 1.x RPC + stats,
//! FW 2.x control words, A2 shared-buffer ops, the B0 loopback / MAC
//! temperature / SMBus EEPROM ops, MDIO, and the `aq_ethtool.c`
//! encodings behind `NicControl`.
//!
//! The fake below models the MCP firmware's side of each conversation
//! from Linux's register contract (`hw_atl_utils.c`,
//! `hw_atl_utils_fw2x.c`, `hw_atl2_utils_fw.c`, `hw_atl_b0.c`,
//! `aq_phy.c`, 7.4-rc5). Every address and every expected value is a
//! literal transcribed from those sources (or computed by hand from
//! their struct layouts), not taken from the driver's constants.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::nic::NicControl;

use crate::hw::{AqHw, AqHwCaps, AqHwPriv, FwOps, HwOps, NicError, RegIo};
use crate::hw_atl::fw2x::AQ_FW_2X_OPS;
use crate::hw_atl::utils::AQ_FW_1X_OPS;
use crate::hw_atl2::fw::AQ_A2_FW_OPS;
use crate::netdev::AqNetIf;
use crate::nic::AqNic;
use narf_lib::tcb_arena::TcbArc;

// ── Linux literals ──────────────────────────────────────────────────

const MIF_CMD: u64 = 0x200;
const MIF_ADDR: u64 = 0x208;
const MIF_VAL: u64 = 0x20C;
const B1_MBOX_DATA: u64 = 0x328;
const B1_MBOX_CTRL: u64 = 0x32C;
const RPC_CONTROL: u64 = 0x338;
const RPC_STATE: u64 = 0x33C;
pub(crate) const MPI_CONTROL: u64 = 0x368;
pub(crate) const MPI_CONTROL2: u64 = 0x36C;
const MPI_STATE: u64 = 0x370;
const MPI_STATE2: u64 = 0x374;
const FW3X_EXT_CONTROL: u64 = 0x378;
const FW3X_EXT_STATE: u64 = 0x37C;
const FW2X_LED: u64 = 0x31C;
const PTP_ADJ_LSW: u64 = 0x50A0;
const PTP_ADJ_MSW: u64 = 0x50A4;
const MDIO_IFACE2: u64 = 0x284;
const MDIO_IFACE3: u64 = 0x288;
const MDIO_IFACE4: u64 = 0x28C;
const MDIO_IFACE5: u64 = 0x290;
const SEM_MDIO: u64 = 0x3A0;
const SMB0_PROV2: u64 = 0x604;
const SMB0_TX: u64 = 0x608;
const SMB0_STATUS: u64 = 0x744;
const SMB0_RX: u64 = 0x748;
const TS_CTRL: u64 = 0x3100;
const TS_STATUS: u64 = 0x3120;
const RX_DMA_DROP: u64 = 0x6818;
const RX_DMA_PKT: u64 = 0x6800;
const RX_DMA_OCT: u64 = 0x6808;
const TX_DMA_PKT: u64 = 0x8800;
const TX_DMA_OCT: u64 = 0x8808;
const SH_IN: u64 = 0x12000;
const SH_OUT: u64 = 0x13000;
const HOST_FINISHED_WRITE: u64 = 0xE00;

/// Mailbox / RPC / settings bases the fake firmware reports.
pub(crate) const MBOX: u32 = 0x0010_0000;
const RPC: u32 = 0x0020_0000;
const SETTINGS: u32 = 0x0030_0000;

/// `ATL_HW_CHIP_*` sets of `hw_atl_utils_hw_chip_features_init`.
const CHIP_B1: u32 = 0x0480_0017;
const CHIP_B0: u32 = 0x0280_0017;
const CHIP_A0: u32 = 0x0180_0011;

const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

#[derive(Default)]
struct SmbState {
    dev: u32,
    reg: u32,
    ptr: u32,
    /// 0 idle, 1 address sent (awaiting register), 2 register set, 3 reading.
    phase: u32,
    nack: bool,
    status: u32,
    rx: u32,
}

/// The device side: registers, MCP memory (mailbox / RPC / settings),
/// a firmware that answers RPC posts and echoes MPI toggles, an SFP
/// EEPROM behind both the firmware SMBus request and SMBus0, a Clause-45
/// PHY on MDIO, the AFE temperature sensor and the A2 shared buffer.
pub(crate) struct FwFake {
    regs: IrqSafeSpinLock<BTreeMap<u64, u32>>,
    writes: IrqSafeSpinLock<Vec<(u64, u32)>>,
    mem: IrqSafeSpinLock<BTreeMap<u32, u32>>,
    /// Firmware `len` answers for successive RPC posts (default 0).
    rpc_resp_len: IrqSafeSpinLock<Vec<u32>>,
    /// Words the firmware writes back to the RPC area on a post.
    rpc_resp_words: IrqSafeSpinLock<Vec<u32>>,
    /// `(control word, uploaded dwords)` per RPC post.
    rpc_log: IrqSafeSpinLock<Vec<(u32, Vec<u32>)>>,
    /// Control2 bits the firmware mirrors into state2.
    echo2: u32,
    /// Control bits the firmware mirrors into state.
    echo1: u32,
    /// The firmware's SMBus result word (0 = success).
    smbus_result: u32,
    /// SFP EEPROM: A0h at 0..256, A2h at 256..512.
    eeprom: Vec<u8>,
    smb: IrqSafeSpinLock<SmbState>,
    /// The PHY's MDIO address and its (mmd, register) file.
    phy_addr: Option<u16>,
    phy: IrqSafeSpinLock<BTreeMap<(u16, u16), u16>>,
    mdio_latch: IrqSafeSpinLock<u16>,
    /// AFE temperature sensor code.
    ts_code: u32,
    sh_in: IrqSafeSpinLock<Vec<u32>>,
    sh_out: IrqSafeSpinLock<Vec<u32>>,
}

impl FwFake {
    pub(crate) fn new() -> Self {
        let mut eeprom = vec![0u8; 512];
        for (i, b) in eeprom.iter_mut().enumerate() {
            *b = if i < 256 {
                i as u8
            } else {
                0x80 | (i - 256) as u8
            };
        }
        let mut sh_out = vec![0u32; 1024];
        // transaction_cnt_a == transaction_cnt_b: a settled snapshot.
        sh_out[0] = 0x0001_0001;
        Self {
            regs: IrqSafeSpinLock::new(BTreeMap::new()),
            writes: IrqSafeSpinLock::new(Vec::new()),
            mem: IrqSafeSpinLock::new(BTreeMap::new()),
            rpc_resp_len: IrqSafeSpinLock::new(Vec::new()),
            rpc_resp_words: IrqSafeSpinLock::new(Vec::new()),
            rpc_log: IrqSafeSpinLock::new(Vec::new()),
            echo2: 0xFFFF_FFFF,
            echo1: 0xFFFF_FFFF,
            smbus_result: 0,
            eeprom,
            smb: IrqSafeSpinLock::new(SmbState::default()),
            phy_addr: None,
            phy: IrqSafeSpinLock::new(BTreeMap::new()),
            mdio_latch: IrqSafeSpinLock::new(0),
            ts_code: 2000,
            sh_in: IrqSafeSpinLock::new(vec![0u32; 663]),
            sh_out: IrqSafeSpinLock::new(sh_out),
        }
    }

    pub(crate) fn reg(&self, off: u64) -> u32 {
        self.regs.lock().get(&off).copied().unwrap_or(0)
    }

    pub(crate) fn set_reg(&self, off: u64, v: u32) {
        self.regs.lock().insert(off, v);
    }

    fn mem(&self, a: u32) -> u32 {
        self.mem.lock().get(&a).copied().unwrap_or(0)
    }

    pub(crate) fn set_mem(&self, a: u32, v: u32) {
        self.mem.lock().insert(a, v);
    }

    /// Every value written to `off`, in order.
    pub(crate) fn writes_to(&self, off: u64) -> Vec<u32> {
        self.writes
            .lock()
            .iter()
            .filter(|(a, _)| *a == off)
            .map(|(_, v)| *v)
            .collect()
    }

    pub(crate) fn clear_writes(&self) {
        self.writes.lock().clear();
    }

    fn smb_byte(&self, dev: u32, at: u32) -> u32 {
        let base = if dev == 0x51 { 256 } else { 0 };
        u32::from(*self.eeprom.get((base + at) as usize).unwrap_or(&0xEE))
    }

    fn eeprom_present(&self, dev: u32) -> bool {
        dev == 0x50 || dev == 0x51
    }
}

impl RegIo for FwFake {
    fn read32(&self, off: u64) -> u32 {
        match off {
            // Every CPU semaphore (MDIO, RAM, reset1/2) is free.
            0x3A0..=0x3BC => 1,
            // MIF never busy.
            MIF_CMD => 0,
            // The firmware consumed the B1 mailbox word (area tag gone).
            B1_MBOX_CTRL => self.reg(off) & 0x0FFF_FFFF,
            // MDIO never busy.
            MDIO_IFACE2 => self.reg(off) & 0x7FFF_FFFF,
            SMB0_STATUS => self.smb.lock().status,
            SMB0_RX => self.smb.lock().rx,
            TS_STATUS => {
                if self.reg(TS_CTRL) & 1 == 0 {
                    0xC000_0000 | (self.ts_code & 0xFFF)
                } else {
                    0
                }
            }
            // The MCP finished reading the shared IN buffer.
            0xE04 => 0,
            o if (SH_IN..SH_IN + 663 * 4).contains(&o) => {
                self.sh_in.lock()[((o - SH_IN) / 4) as usize]
            }
            o if (SH_OUT..SH_OUT + 1024 * 4).contains(&o) => {
                self.sh_out.lock()[((o - SH_OUT) / 4) as usize]
            }
            _ => self.reg(off),
        }
    }

    fn write32(&self, off: u64, v: u32) {
        self.writes.lock().push((off, v));
        match off {
            MIF_CMD => {
                let a = self.reg(MIF_ADDR);
                if v == 0x8000 {
                    // Download step: MIF_VAL = mem[MIF_ADDR], address moves.
                    let w = self.mem(a);
                    self.set_reg(MIF_VAL, w);
                    self.set_reg(MIF_ADDR, a.wrapping_add(4));
                } else if v == 0xC000 {
                    // B0 upload step.
                    let w = self.reg(MIF_VAL);
                    self.set_mem(a, w);
                    self.set_reg(MIF_ADDR, a.wrapping_add(4));
                }
                self.set_reg(off, v);
            }
            B1_MBOX_CTRL => {
                let area = v & 0xF000_0000;
                let base = if area == 0x8000_0000 { RPC } else { SETTINGS };
                let data = self.reg(B1_MBOX_DATA);
                self.set_mem(base + (v & 0xFFFF), data);
                self.set_reg(off, v);
            }
            RPC_CONTROL => {
                self.set_reg(off, v);
                let len = v >> 16;
                let words = len.div_ceil(4).min(22);
                let posted = (0..words).map(|i| self.mem(RPC + i * 4)).collect();
                self.rpc_log.lock().push((v, posted));
                let resp = {
                    let mut q = self.rpc_resp_len.lock();
                    if q.is_empty() {
                        0
                    } else {
                        q.remove(0)
                    }
                };
                if resp != 0 && resp != 0xFFFF {
                    let w: Vec<u32> = self.rpc_resp_words.lock().clone();
                    for (i, x) in w.iter().enumerate() {
                        self.set_mem(RPC + 4 * i as u32, *x);
                    }
                }
                self.set_reg(RPC_STATE, (v & 0xFFFF) | (resp << 16));
            }
            MPI_CONTROL2 => {
                self.set_reg(off, v);
                let s2 = (self.reg(MPI_STATE2) & !self.echo2) | (v & self.echo2);
                self.set_reg(MPI_STATE2, s2);
            }
            MPI_CONTROL => {
                let old = self.reg(off);
                self.set_reg(off, v);
                let s = (self.reg(MPI_STATE) & !self.echo1) | (v & self.echo1);
                self.set_reg(MPI_STATE, s);
                if (old ^ v) & (1 << 13) != 0 {
                    // The firmware runs the posted smbus_request.
                    let dev = self.mem(RPC + 4);
                    let addr = self.mem(RPC + 8);
                    let len = self.mem(RPC + 12);
                    self.set_mem(RPC + 4, self.smbus_result);
                    for i in 0..len.div_ceil(4) {
                        let mut w = 0u32;
                        for b in 0..4 {
                            w |= self.smb_byte(dev, addr + i * 4 + b) << (8 * b);
                        }
                        self.set_mem(RPC + 8 + i * 4, w);
                    }
                }
            }
            MDIO_IFACE2 if v & 0x8000 != 0 => {
                self.set_reg(off, v);
                let op = (v >> 12) & 3;
                let prtad = ((v & 0x3FF) >> 5) as u16;
                let mmd = (v & 0x1F) as u16;
                match op {
                    3 => *self.mdio_latch.lock() = (self.reg(MDIO_IFACE4) & 0xFFFF) as u16,
                    1 => {
                        let at = *self.mdio_latch.lock();
                        let val = if Some(prtad) == self.phy_addr {
                            self.phy.lock().get(&(mmd, at)).copied().unwrap_or(0)
                        } else {
                            0xFFFF
                        };
                        self.set_reg(MDIO_IFACE5, u32::from(val));
                    }
                    2 => {
                        let at = *self.mdio_latch.lock();
                        if Some(prtad) == self.phy_addr {
                            let d = (self.reg(MDIO_IFACE3) & 0xFFFF) as u16;
                            self.phy.lock().insert((mmd, at), d);
                        }
                    }
                    _ => {}
                }
            }
            SMB0_PROV2 => {
                let tx = self.reg(SMB0_TX);
                let mut s = self.smb.lock();
                // Byte transfer complete; ACK (bit 8 clear) unless NACKed.
                let mut status = 0x2;
                match v {
                    0x5001 => {
                        s.dev = tx >> 1;
                        s.phase = 1;
                        if !self.eeprom_present(s.dev) {
                            status |= 0x100;
                        }
                    }
                    0x5101 => {
                        s.dev = tx >> 1;
                        s.phase = 3;
                        s.ptr = 0;
                        status |= 0x4;
                    }
                    0x1001 if s.phase == 1 => {
                        s.reg = tx;
                        s.phase = 2;
                    }
                    0x1001 if s.phase == 3 => {
                        s.rx = self.smb_byte(s.dev, s.reg + s.ptr);
                        s.ptr += 1;
                    }
                    0x1011 => {
                        s.rx = self.smb_byte(s.dev, s.reg + s.ptr);
                        s.ptr += 1;
                        s.nack = true;
                        status |= 0x100;
                    }
                    0x3001 => s.phase = 0,
                    _ => {}
                }
                s.status = status;
            }
            o if (SH_IN..SH_IN + 663 * 4).contains(&o) => {
                self.sh_in.lock()[((o - SH_IN) / 4) as usize] = v;
            }
            // The MCP takes the "host finished write" strobe (self-clearing).
            HOST_FINISHED_WRITE => {}
            _ => self.set_reg(off, v),
        }
    }
}

fn atl_hw(fake: &Arc<FwFake>, caps: &'static AqHwCaps, chip: u32) -> AqHw {
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let mut hw = AqHw::new(regs, caps);
    hw.chip_features = chip;
    hw.mbox_addr = MBOX;
    hw.rpc_addr = RPC;
    hw.settings_addr = SETTINGS;
    hw
}

fn b1_hw(fake: &Arc<FwFake>) -> AqHw {
    atl_hw(fake, &crate::pci::HW_ATL_B0_CAPS_AQC107, CHIP_B1)
}

fn a2_hw(fake: &Arc<FwFake>) -> AqHw {
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    AqHw::new(regs, &crate::pci::HW_ATL2_CAPS_AQC113)
}

/// The mailbox / RPC dword `i` of a posted RPC, `0` past its length.
fn posted(fake: &FwFake, n: usize) -> (u32, Vec<u32>) {
    fake.rpc_log
        .lock()
        .get(n)
        .cloned()
        .unwrap_or((0xDEAD_BEEF, Vec::new()))
}

// ── FW 1.x ──────────────────────────────────────────────────────────

fn smoke_aqc_fw1x_rpc_wol_power() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let mut hw = b1_hw(&fake);
    hw.cfg.wol = 0x20; // WAKE_MAGIC
    kt_assert!(AQ_FW_1X_OPS.set_power(&mut hw, 3, &MAC).is_ok());

    // aq_fw1x_set_wake_magic: msg_id WOL_ADD 4, priority 0x10000000,
    // packet_type MAG_PKT 2, pattern_id 1, next 0, the MAC from byte 20;
    // rpc_size = 4 + 22 = 26 → tid 1, len 26.
    let (ctl, words) = posted(&fake, 0);
    kt_assert_eq!(ctl, 0x001A_0001);
    kt_assert_eq!(
        words,
        vec![4, 0x1000_0000, 2, 1, 0, 0x1200_5452, 0x0000_5634]
    );
    // B1 mailbox upload: area CONFIG | byte offset per dword.
    kt_assert_eq!(
        fake.writes_to(B1_MBOX_CTRL)[..7].to_vec(),
        vec![
            0x8000_0000,
            0x8000_0004,
            0x8000_0008,
            0x8000_000C,
            0x8000_0010,
            0x8000_0014,
            0x8000_0018
        ]
    );
    // ENABLE_WAKEUP 6 with pattern mask 2: 12 bytes, tid 2.
    let (ctl, words) = posted(&fake, 1);
    kt_assert_eq!(ctl, 0x000C_0002);
    kt_assert_eq!(words, vec![6, 2, 0]);
    // Speed 0, then MPI_POWER (4) with dirty wake (bit 25).
    kt_assert_eq!(fake.reg(MPI_CONTROL), 0x0200_0004);

    // WOL_DEL: 8 bytes (msg_id 5 + one dword); Linux sets
    // msg_wol_add.pattern_id (dword 3) outside the posted length.
    kt_assert!(crate::hw_atl::utils::aq_fw1x_set_wake_magic(&mut hw, false, &MAC).is_ok());
    let (ctl, words) = posted(&fake, 2);
    kt_assert_eq!(ctl, 0x0008_0003);
    kt_assert_eq!(words, vec![5, 0]);
    kt_assert_eq!(hw.rpc.0[3], 1);

    // No WoL: only speed 0 + MPI_POWER, no RPC.
    let fake = Arc::new(FwFake::new());
    let mut hw = b1_hw(&fake);
    hw.cfg.wol = 0;
    fake.set_reg(MPI_CONTROL, 0x0011_0002);
    kt_assert!(AQ_FW_1X_OPS.set_power(&mut hw, 3, &MAC).is_ok());
    kt_assert!(fake.rpc_log.lock().is_empty());
    kt_assert_eq!(fake.reg(MPI_CONTROL), 0x0200_0004);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_fw1x_rpc_wol_power);

fn smoke_aqc_fw1x_rpc_rerequest_and_response() -> TestResult {
    use crate::hw_atl::utils::{hw_atl_utils_fw_rpc_call, hw_atl_utils_fw_rpc_wait};
    // The firmware asks for the request again (len 0xFFFF): the driver
    // re-posts the 26 bytes under tid 6; the answer carries 8 bytes.
    let fake = Arc::new(FwFake::new());
    fake.set_reg(RPC_CONTROL, 0x001A_0005);
    fake.set_reg(RPC_STATE, 0xFFFF_0005);
    fake.rpc_resp_len.lock().push(8);
    *fake.rpc_resp_words.lock() = vec![0xAAAA_0001, 0xBBBB_0002];
    let mut hw = b1_hw(&fake);
    kt_assert!(hw_atl_utils_fw_rpc_wait(&mut hw, true).is_ok());
    kt_assert_eq!(fake.writes_to(RPC_CONTROL), vec![0x001A_0006]);
    kt_assert_eq!(hw.rpc_tid, 6);
    kt_assert_eq!(hw.rpc.0[0], 0xAAAA_0001);
    kt_assert_eq!(hw.rpc.0[1], 0xBBBB_0002);

    // A firmware length past sizeof(rpc) (88) is -EINVAL.
    let fake = Arc::new(FwFake::new());
    fake.set_reg(RPC_CONTROL, 0x0000_0007);
    fake.set_reg(RPC_STATE, 0x0060_0007);
    let mut hw = b1_hw(&fake);
    kt_assert_eq!(
        hw_atl_utils_fw_rpc_wait(&mut hw, true),
        Err(NicError::Invalid)
    );
    // So is a re-request of an over-long posted length.
    let fake = Arc::new(FwFake::new());
    fake.set_reg(RPC_CONTROL, 0x0060_0008);
    fake.set_reg(RPC_STATE, 0xFFFF_0008);
    let mut hw = b1_hw(&fake);
    kt_assert_eq!(
        hw_atl_utils_fw_rpc_wait(&mut hw, false),
        Err(NicError::Invalid)
    );
    // Without ATL_HW_CHIP_MIPS the call is refused with -1.
    let fake = Arc::new(FwFake::new());
    let mut hw = atl_hw(&fake, &crate::pci::HW_ATL_B0_CAPS_AQC107, 0x0080_0000);
    kt_assert_eq!(hw_atl_utils_fw_rpc_call(&mut hw, 8), Err(NicError::Perm));
    kt_assert_eq!(NicError::Perm.errno(), 1);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_fw1x_rpc_rerequest_and_response
);

/// Load the mailbox statistics (`hw_atl_stats_s` at mailbox + 12, in
/// its member order).
fn load_mbox_stats(fake: &FwFake, s: [u32; 15]) {
    for (i, v) in s.iter().enumerate() {
        fake.set_mem(MBOX + 12 + 4 * i as u32, *v);
    }
}

fn smoke_aqc_fw1x_update_stats_deltas() -> TestResult {
    let fake = Arc::new(FwFake::new());
    fake.set_reg(RX_DMA_DROP, 9);
    fake.set_reg(RX_DMA_PKT, 0x10);
    fake.set_reg(RX_DMA_PKT + 4, 0x1);
    fake.set_reg(TX_DMA_PKT, 0x20);
    fake.set_reg(RX_DMA_OCT, 0x30);
    fake.set_reg(TX_DMA_OCT, 0x40);
    let mut hw = b1_hw(&fake);
    hw.aq_link_status.mbps = 1000;
    // uprc mprc bprc erpt uptc mptc bptc erpr mbtc bbtc mbrc bbrc ubrc ubtc dpc
    load_mbox_stats(
        &fake,
        [
            10, 20, 30, 1, 40, 50, 60, 2, 700, 800, 900, 1000, 1100, 1200, 0,
        ],
    );
    kt_assert!(AQ_FW_1X_OPS.update_stats(&mut hw).is_ok());
    let c = hw.curr_stats;
    kt_assert_eq!(
        [c.uprc, c.mprc, c.bprc, c.erpt, c.uptc, c.mptc, c.bptc, c.erpr],
        [10, 20, 30, 1, 40, 50, 60, 2]
    );
    kt_assert_eq!(
        [c.mbtc, c.bbtc, c.mbrc, c.bbrc, c.ubrc, c.ubtc, c.dpc],
        [700, 800, 900, 1000, 1100, 1200, 9]
    );
    kt_assert_eq!(c.dma_pkt_rc, 0x1_0000_0010);
    kt_assert_eq!(c.dma_pkt_tc, 0x20);
    kt_assert_eq!(c.dma_oct_rc, 0x30);
    kt_assert_eq!(c.dma_oct_tc, 0x40);

    // A counter that went backwards adds its 32-bit wrap (the u32
    // difference widened to s64 is never negative).
    load_mbox_stats(
        &fake,
        [
            5, 21, 31, 2, 41, 51, 61, 3, 701, 801, 901, 1001, 1101, 1201, 0,
        ],
    );
    kt_assert!(AQ_FW_1X_OPS.update_stats(&mut hw).is_ok());
    let c = hw.curr_stats;
    kt_assert_eq!(c.uprc, 10 + 0xFFFF_FFFB);
    kt_assert_eq!([c.mprc, c.ubtc, c.dpc], [21, 1201, 9]);

    // Link down: nothing accumulates, but last_stats follows the
    // mailbox, so the next link-up delta starts from it.
    hw.aq_link_status.mbps = 0;
    load_mbox_stats(
        &fake,
        [
            100, 21, 31, 2, 41, 51, 61, 3, 701, 801, 901, 1001, 1101, 1201, 0,
        ],
    );
    kt_assert!(AQ_FW_1X_OPS.update_stats(&mut hw).is_ok());
    kt_assert_eq!(hw.curr_stats.uprc, 10 + 0xFFFF_FFFB);
    hw.aq_link_status.mbps = 1000;
    load_mbox_stats(
        &fake,
        [
            101, 21, 31, 2, 41, 51, 61, 3, 701, 801, 901, 1001, 1101, 1201, 0,
        ],
    );
    kt_assert!(AQ_FW_1X_OPS.update_stats(&mut hw).is_ok());
    kt_assert_eq!(hw.curr_stats.uprc, 10 + 0xFFFF_FFFB + 1);

    // A0: the unicast octets are uprc * mtu / uptc * mtu, dpc is the
    // driver's counter.
    let fake = Arc::new(FwFake::new());
    let mut hw = atl_hw(&fake, &crate::pci::HW_ATL_A0_CAPS_AQC107, CHIP_A0);
    hw.cfg.mtu = 1514;
    hw.aq_link_status.mbps = 1000;
    hw.dpc.store(3, core::sync::atomic::Ordering::Relaxed);
    load_mbox_stats(&fake, [10, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0]);
    kt_assert!(AQ_FW_1X_OPS.update_stats(&mut hw).is_ok());
    kt_assert_eq!(hw.curr_stats.ubrc, 15140);
    kt_assert_eq!(hw.curr_stats.ubtc, 10598);
    kt_assert_eq!(hw.curr_stats.dpc, 3);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_fw1x_update_stats_deltas);

// ── FW 2.x ──────────────────────────────────────────────────────────

fn smoke_aqc_fw2x_control_words() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let mut hw = b1_hw(&fake);
    hw.fw_ver_actual = 0x0301_0060;
    let fw: &dyn FwOps = &AQ_FW_2X_OPS;

    // aq_fw2x_renegotiate: CTRL_FORCE_RECONNECT (bit 31).
    kt_assert!(fw.renegotiate(&mut hw).is_ok());
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 0x8000_0000);

    // Flow control: FULL (3) and RX (2) → PAUSE | ASYM (bits 3, 4),
    // TX (1) → ASYM (`enum aq_fc_mode`: OFF 0, TX 1, RX 2, FULL 3).
    for (req, want) in [(3u32, 0x18u32), (2, 0x18), (1, 0x10), (0, 0)] {
        fake.set_reg(MPI_CONTROL2, 0);
        hw.cfg.fc.req = req;
        kt_assert!(fw.set_flow_control(&mut hw).is_ok());
        kt_assert_eq!(fake.reg(MPI_CONTROL2), want);
    }

    // EEE: AQ_NIC_RATE_EEE_10G (bit 9) | _1G (bit 12) → CAPS_HI bits
    // 11 and 8; the old EEE bits (8..11) are cleared first.
    fake.set_reg(MPI_CONTROL2, 0x0000_0F01);
    kt_assert!(fw.set_eee_rate(&mut hw, (1 << 9) | (1 << 12)).is_ok());
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 0x0000_0901);

    // PHY loopback: internal bit 27, external bit 26, others -EINVAL.
    fake.set_reg(MPI_CONTROL2, 0);
    kt_assert!(fw.set_phyloopback(&mut hw, 3, true).is_ok());
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 0x0800_0000);
    kt_assert!(fw.set_phyloopback(&mut hw, 4, true).is_ok());
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 0x0C00_0000);
    kt_assert!(fw.set_phyloopback(&mut hw, 3, false).is_ok());
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 0x0400_0000);
    kt_assert_eq!(fw.set_phyloopback(&mut hw, 0, true), Err(NicError::Invalid));

    // Downshift: the count to settings + 4 (B1 mailbox, area SETTINGS),
    // then CTRL_DOWNSHIFT (bit 19) iff nonzero.
    fake.set_reg(MPI_CONTROL2, 0);
    fake.clear_writes();
    kt_assert!(fw.set_downshift(&mut hw, 5).is_ok());
    kt_assert_eq!(fake.mem(SETTINGS + 4), 5);
    kt_assert_eq!(fake.writes_to(B1_MBOX_CTRL), vec![0x2000_0004]);
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 0x0008_0000);
    kt_assert!(fw.set_downshift(&mut hw, 0).is_ok());
    kt_assert_eq!(fake.mem(SETTINGS + 4), 0);
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 0);

    // Media detect: settings + 152 (0x98), gated on FW 3.1.90.
    fake.clear_writes();
    kt_assert!(fw.set_media_detect(&mut hw, true).is_ok());
    kt_assert_eq!(fake.mem(SETTINGS + 152), 1);
    kt_assert_eq!(fake.writes_to(B1_MBOX_CTRL), vec![0x2000_0098]);

    // LED: the mode word to 0x31C, gated on FW 3.1.38.
    kt_assert!(fw.led_control(&mut hw, 0x2A).is_ok());
    kt_assert_eq!(fake.reg(FW2X_LED), 0x2A);

    // PTP: ext state | PHY_PTP_EN (16) | PTP_GPIO_EN (20) → ext control.
    fake.set_reg(FW3X_EXT_STATE, 0x5);
    fw.enable_ptp(&mut hw, true);
    kt_assert_eq!(fake.reg(FW3X_EXT_CONTROL), 0x0011_0005);
    fake.set_reg(FW3X_EXT_STATE, 0x0011_000D);
    fw.enable_ptp(&mut hw, false);
    kt_assert_eq!(fake.reg(FW3X_EXT_CONTROL), 0x0000_000D);
    fw.adjust_ptp(&mut hw, 0x1122_3344_5566_7788);
    kt_assert_eq!(fake.reg(PTP_ADJ_LSW), 0x5566_7788);
    kt_assert_eq!(fake.reg(PTP_ADJ_MSW), 0x1122_3344);

    // Old firmware: LED and media detect are -EOPNOTSUPP.
    hw.fw_ver_actual = 0x0301_0025;
    kt_assert_eq!(fw.led_control(&mut hw, 0x2A), Err(NicError::NotSupported));
    kt_assert_eq!(
        fw.set_media_detect(&mut hw, true),
        Err(NicError::NotSupported)
    );
    hw.fw_ver_actual = 0x0301_0060;

    // Capabilities and EEE rates from the mailbox (caps_lo at +132,
    // caps_hi at +136) and state2.
    fake.set_mem(MBOX + 132, 0x0000_A000);
    kt_assert_eq!(fw.get_link_capabilities(&mut hw), 0xA000);
    fake.set_mem(MBOX + 136, 0x0000_0F00);
    fake.set_reg(MPI_STATE2, (1 << 11) | (1 << 8));
    kt_assert_eq!(fw.get_eee_rate(&mut hw), Ok((0x1200, 0x1E00)));

    // PHY temperature: CTRL_TEMPERATURE (bit 18) toggled, the s16 at
    // mailbox + 80 in 1/256 °C → millidegrees.
    fake.set_reg(MPI_CONTROL2, 0);
    fake.set_mem(MBOX + 80, 0x0000_1A80);
    kt_assert_eq!(fw.get_phy_temp(&mut hw), Ok(26500));
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 1 << 18);
    fake.set_mem(MBOX + 80, 0x0000_FF00);
    kt_assert_eq!(fw.get_phy_temp(&mut hw), Ok(-1000));
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 0);

    // Statistics: CAPS_HI_STATISTICS (bit 30) toggled per update.
    fake.set_reg(MPI_CONTROL2, 0x0000_0010);
    kt_assert!(fw.update_stats(&mut hw).is_ok());
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 0x4000_0010);

    // FW request: 5 bytes → 2 dwords to the RPC area, then
    // CAPS_HI_FW_REQUEST (bit 12) toggled.
    fake.clear_writes();
    fake.set_reg(MPI_CONTROL2, 0);
    kt_assert!(fw.send_fw_request(&mut hw, &[1, 2, 3, 4, 5]).is_ok());
    kt_assert_eq!(fake.mem(RPC), 0x0403_0201);
    kt_assert_eq!(fake.mem(RPC + 4), 0x0000_0005);
    kt_assert_eq!(fake.writes_to(B1_MBOX_CTRL), vec![0x8000_0000, 0x8000_0004]);
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 1 << 12);

    // Settings address from mailbox + 268 (info.setting_address).
    fake.set_mem(MBOX + 268, 0x0044_0000);
    kt_assert!(crate::hw_atl::fw2x::aq_fw2x_settings_get(&mut hw).is_ok());
    kt_assert_eq!(hw.settings_addr, 0x0044_0000);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_fw2x_control_words);

fn smoke_aqc_fw2x_wol_power() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let mut hw = b1_hw(&fake);
    hw.cfg.wol = 0x21; // WAKE_MAGIC | WAKE_PHY
    kt_assert!(AQ_FW_2X_OPS.set_power(&mut hw, 3, &MAC).is_ok());
    // WAKE_PHY first writes the whole control2 word = CTRL_LINK_DROP.
    // The final word: WAKE_ON_LINK (16) | SLEEP_PROXY (23) | WOL (24).
    kt_assert_eq!(fake.writes_to(MPI_CONTROL2), vec![0x0040_0000, 0x0181_0000]);
    // The offload_info RPC: 88 bytes (4 + 84), msg_id 0, version 0,
    // len 84, the MAC at byte 12.
    let (ctl, words) = posted(&fake, 0);
    kt_assert_eq!(ctl, 0x0058_0001);
    kt_assert_eq!(words.len(), 22);
    kt_assert_eq!(
        words[..5].to_vec(),
        vec![0, 0, 84, 0x1200_5452, 0x0000_5634]
    );
    kt_assert!(words[5..].iter().all(|w| *w == 0));

    // No WoL configured: nothing is written.
    let fake = Arc::new(FwFake::new());
    let mut hw = b1_hw(&fake);
    hw.cfg.wol = 0;
    kt_assert!(AQ_FW_2X_OPS.set_power(&mut hw, 3, &MAC).is_ok());
    kt_assert!(fake.writes.lock().is_empty());
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_fw2x_wol_power);

fn smoke_aqc_fw2x_module_eeprom_smbus() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let mut hw = b1_hw(&fake);
    // No CAPS_LO_SMBUS_READ (bit 13): -EOPNOTSUPP.
    let mut data = [0u8; 6];
    kt_assert_eq!(
        AQ_FW_2X_OPS.read_module_eeprom(&mut hw, 0x50, 0x10, &mut data),
        Err(NicError::NotSupported)
    );
    fake.set_mem(MBOX + 132, 1 << 13);
    fake.clear_writes();
    kt_assert!(AQ_FW_2X_OPS
        .read_module_eeprom(&mut hw, 0x50, 0x10, &mut data)
        .is_ok());
    // smbus_request {msg_id 0, device 0x50, address 0x10, length 6},
    // uploaded through the B1 mailbox to the RPC area.
    kt_assert_eq!(fake.writes_to(B1_MBOX_DATA), vec![0, 0x50, 0x10, 6]);
    kt_assert_eq!(
        fake.writes_to(B1_MBOX_CTRL),
        vec![0x8000_0000, 0x8000_0004, 0x8000_0008, 0x8000_000C]
    );
    kt_assert_eq!(fake.reg(MPI_CONTROL), 1 << 13);
    kt_assert_eq!(data, [0x10, 0x11, 0x12, 0x13, 0x14, 0x15]);
    // A2h through the same request; 4 bytes = one whole dword.
    let mut d2 = [0u8; 4];
    kt_assert!(AQ_FW_2X_OPS
        .read_module_eeprom(&mut hw, 0x51, 0x02, &mut d2)
        .is_ok());
    kt_assert_eq!(d2, [0x82, 0x83, 0x84, 0x85]);
    // A nonzero result word is -EIO.
    let mut fake2 = FwFake::new();
    fake2.smbus_result = 1;
    let fake2 = Arc::new(fake2);
    let mut hw = b1_hw(&fake2);
    fake2.set_mem(MBOX + 132, 1 << 13);
    kt_assert_eq!(
        AQ_FW_2X_OPS.read_module_eeprom(&mut hw, 0x50, 0, &mut data),
        Err(NicError::Io)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_fw2x_module_eeprom_smbus);

// ── A2 firmware (shared buffer) ─────────────────────────────────────

fn smoke_aqc_a2_fw_shared_buffer_ops() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let mut hw = a2_hw(&fake);
    let fw: &dyn FwOps = &AQ_A2_FW_OPS;
    let lo = |f: &FwFake| f.sh_in.lock()[6];

    // Renegotiate: link_options (IN dword 6) bit 1 up, one finish-ack,
    // then back down.
    fake.sh_in.lock()[6] = 0x0300_FF01;
    fake.clear_writes();
    kt_assert!(fw.renegotiate(&mut hw).is_ok());
    kt_assert_eq!(fake.writes_to(SH_IN + 24), vec![0x0300_FF03, 0x0300_FF01]);
    kt_assert_eq!(fake.writes_to(HOST_FINISHED_WRITE), vec![1]);

    // EEE 10G | 1G | 100M → link_options bits 20, 17, 16.
    kt_assert!(fw
        .set_eee_rate(&mut hw, (1 << 9) | (1 << 12) | (1 << 13))
        .is_ok());
    kt_assert_eq!(lo(&fake), 0x0313_FF01);

    // Flow control: RX → pause_rx (24), TX → pause_tx (25)
    // (AQ_NIC_FC_TX 1, AQ_NIC_FC_RX 2).
    fake.sh_in.lock()[6] = 0x0000_FF01;
    hw.cfg.fc.req = 2;
    kt_assert!(fw.set_flow_control(&mut hw).is_ok());
    kt_assert_eq!(lo(&fake), 0x0100_FF01);
    hw.cfg.fc.req = 1;
    kt_assert!(fw.set_flow_control(&mut hw).is_ok());
    kt_assert_eq!(lo(&fake), 0x0200_FF01);

    // PHY loopback: internal bit 3, external bit 4.
    fake.sh_in.lock()[6] = 0x1;
    kt_assert!(fw.set_phyloopback(&mut hw, 3, true).is_ok());
    kt_assert!(fw.set_phyloopback(&mut hw, 4, true).is_ok());
    kt_assert_eq!(lo(&fake), 0x19);
    kt_assert_eq!(fw.set_phyloopback(&mut hw, 2, true), Err(NicError::Invalid));

    // Downshift 5: bit 27 + retry 5 in bits 28..31.
    fake.sh_in.lock()[6] = 0x1;
    kt_assert!(fw.set_downshift(&mut hw, 5).is_ok());
    kt_assert_eq!(lo(&fake), 0x5800_0001);

    // Sleep proxy WoL: MAC to IN 2..3, wake_on_lan (sleep_proxy, IN 10)
    // magic (bit 0) + link up (bit 2), link_control mode SLEEP_PROXY 2.
    fake.sh_in.lock()[4] = 0x0000_1231;
    hw.cfg.wol = 0x21;
    kt_assert!(fw.set_power(&mut hw, 3, &MAC).is_ok());
    {
        let sh = fake.sh_in.lock();
        kt_assert_eq!([sh[2], sh[3]], [0x1200_5452, 0x0000_5634]);
        kt_assert_eq!([sh[10], sh[11], sh[12], sh[13]], [0x5, 0, 0, 0]);
        kt_assert_eq!(sh[4], 0x0000_1232);
    }

    // Temperatures: phy_health_monitor (OUT 392) byte 1, signed °C.
    fake.sh_out.lock()[392] = 0x0000_2D01;
    kt_assert_eq!(fw.get_phy_temp(&mut hw), Ok(45000));
    fake.sh_out.lock()[392] = 0x0000_F601;
    kt_assert_eq!(fw.get_mac_temp(&mut hw), Ok(-10000));

    // EEE rates: device_link_caps (OUT 402) eee bits 17,18,19,21,23 →
    // every EEE rate; the partner mask from lkp_link_caps (OUT 408):
    // rate_10G (15) + eee_10G (23) → AQ_NIC_RATE_10G | _EEE_10G.
    fake.sh_out.lock()[402] = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 21) | (1 << 23);
    fake.sh_out.lock()[408] = (1 << 15) | (1 << 23);
    kt_assert_eq!(fw.get_eee_rate(&mut hw), Ok((0x0201, 0x3E00)));
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_a2_fw_shared_buffer_ops);

/// Store a 64-bit counter at OUT dwords `at`, `at + 1` (stats at 448).
fn out64(fake: &FwFake, at: usize, v: u64) {
    let mut o = fake.sh_out.lock();
    o[448 + at] = v as u32;
    o[448 + at + 1] = (v >> 32) as u32;
}

fn smoke_aqc_a2_fw_update_stats() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let mut hw = a2_hw(&fake);
    hw.aq_link_status.mbps = 1000;
    fake.set_reg(RX_DMA_DROP, 7);
    fake.set_reg(TX_DMA_OCT, 0x99);
    // version.drv_iface_ver (OUT 4, bits 0..3) = 1: the B0 layout.
    fake.sh_out.lock()[4] = 1;
    out64(&fake, 0, 0x1_0000_0005); // rx_good_octets
    out64(&fake, 6, 3); // rx_errors
    out64(&fake, 8, 10); // rx_unicast_frames
    out64(&fake, 10, 11); // rx_multicast_frames
    out64(&fake, 12, 12); // rx_broadcast_frames
    out64(&fake, 14, 9000); // tx_good_octets
    out64(&fake, 20, 4); // tx_errors
    out64(&fake, 22, 20); // tx_unicast_frames
    out64(&fake, 24, 21); // tx_multicast_frames
    out64(&fake, 26, 22); // tx_broadcast_frames
    kt_assert!(AQ_A2_FW_OPS.update_stats(&mut hw).is_ok());
    let c = hw.curr_stats;
    kt_assert_eq!(
        [c.uprc, c.mprc, c.bprc, c.erpr, c.brc],
        [10, 11, 12, 3, 0x1_0000_0005]
    );
    kt_assert_eq!(
        [c.uptc, c.mptc, c.bptc, c.erpt, c.btc],
        [20, 21, 22, 4, 9000]
    );
    kt_assert_eq!([c.dpc, c.dma_oct_tc], [7, 0x99]);

    // A 64-bit counter going backwards corrupts the whole snapshot:
    // nothing is committed, but last_stats moves on.
    out64(&fake, 8, 9);
    out64(&fake, 10, 15);
    kt_assert!(AQ_A2_FW_OPS.update_stats(&mut hw).is_ok());
    kt_assert_eq!([hw.curr_stats.uprc, hw.curr_stats.mprc], [10, 11]);
    out64(&fake, 8, 10);
    out64(&fake, 10, 16);
    kt_assert!(AQ_A2_FW_OPS.update_stats(&mut hw).is_ok());
    kt_assert_eq!([hw.curr_stats.uprc, hw.curr_stats.mprc], [11, 12]);
    if let AqHwPriv::Atl2(p) = &hw.priv_data {
        kt_assert_eq!(p.last_stats.0[8], 10);
    } else {
        return TestResult::Fail("AQC113 hw has no hw_atl2_priv");
    }

    // The A0 layout (drv_iface_ver 0): 64-bit octets at dwords 2..13,
    // 32-bit frame counters at 14..22.
    let fake = Arc::new(FwFake::new());
    let mut hw = a2_hw(&fake);
    hw.aq_link_status.mbps = 1000;
    {
        let mut o = fake.sh_out.lock();
        o[4] = 0;
        o[448 + 8] = 0x500; // rx_unicast_octets
        o[448 + 2] = 0x600; // tx_unicast_octets
        o[448 + 14] = 6; // tx_unicast_frames
        o[448 + 17] = 2; // tx_errors
        o[448 + 18] = 5; // rx_unicast_frames
        o[448 + 22] = 1; // rx_error_frames
    }
    kt_assert!(AQ_A2_FW_OPS.update_stats(&mut hw).is_ok());
    let c = hw.curr_stats;
    kt_assert_eq!(
        [c.ubrc, c.ubtc, c.uptc, c.erpt, c.uprc, c.erpr],
        [0x500, 0x600, 6, 2, 5, 1]
    );
    // A 32-bit frame counter going backwards wraps instead.
    fake.sh_out.lock()[448 + 18] = 4;
    kt_assert!(AQ_A2_FW_OPS.update_stats(&mut hw).is_ok());
    kt_assert_eq!(hw.curr_stats.uprc, 5 + 0xFFFF_FFFF);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_a2_fw_update_stats);

// ── B0 misc ─────────────────────────────────────────────────────────

fn smoke_aqc_b0_loopback_and_mac_temp() -> TestResult {
    use crate::hw_atl::b0::misc::{hw_atl_b0_get_mac_temp, hw_atl_b0_set_loopback};
    let fake = Arc::new(FwFake::new());
    let mut hw = atl_hw(&fake, &crate::pci::HW_ATL_B0_CAPS_AQC107, CHIP_B0);
    // DMA system loopback: TPB 0x7000 bit 6, RPB 0x5000 bit 6.
    kt_assert!(hw_atl_b0_set_loopback(&mut hw, 0, true).is_ok());
    kt_assert_eq!([fake.reg(0x7000), fake.reg(0x5000)], [0x40, 0x40]);
    kt_assert!(hw_atl_b0_set_loopback(&mut hw, 0, false).is_ok());
    kt_assert_eq!([fake.reg(0x7000), fake.reg(0x5000)], [0, 0]);
    // Packet system loopback: TPO 0x7000 bit 7, RPF 0x5000 bit 8.
    kt_assert!(hw_atl_b0_set_loopback(&mut hw, 1, true).is_ok());
    kt_assert_eq!([fake.reg(0x7000), fake.reg(0x5000)], [0x80, 0x100]);
    let _ = hw_atl_b0_set_loopback(&mut hw, 1, false);
    // DMA network loopback: VLAN promisc 0x5280 bit 1, L2 promisc
    // 0x5100 bit 3, TX clock gating 0x7900 bit 4 off, TPB / RPB bit 4.
    fake.set_reg(0x7900, 0x10);
    kt_assert!(hw_atl_b0_set_loopback(&mut hw, 2, true).is_ok());
    kt_assert_eq!(
        [
            fake.reg(0x5280),
            fake.reg(0x5100),
            fake.reg(0x7900),
            fake.reg(0x7000),
            fake.reg(0x5000)
        ],
        [0x2, 0x8, 0x0, 0x10, 0x10]
    );
    kt_assert_eq!(
        hw_atl_b0_set_loopback(&mut hw, 3, true),
        Err(NicError::Invalid)
    );

    // MAC temperature: the sensor was powered down (0x3100 bit 0) —
    // power up, reset pulse (bit 2), read, power down again.
    // ts 2000: 2000*2000*16/100000 + 60*2000 - 83410 = 37230.
    fake.set_reg(TS_CTRL, 0x1);
    fake.clear_writes();
    kt_assert_eq!(hw_atl_b0_get_mac_temp(&mut hw), Ok(37230));
    kt_assert_eq!(fake.writes_to(TS_CTRL), vec![0x0, 0x4, 0x0, 0x1]);
    // Already powered: no sensor writes.
    fake.set_reg(TS_CTRL, 0x0);
    fake.clear_writes();
    kt_assert_eq!(hw_atl_b0_get_mac_temp(&mut hw), Ok(37230));
    kt_assert!(fake.writes_to(TS_CTRL).is_empty());
    // A cold code wraps like Linux's u32 arithmetic.
    kt_assert_eq!(
        crate::hw_atl::b0::misc::hw_atl_b0_ts_to_millideg(1000),
        (1000u32 * 1000 * 16 / 100000 + 60 * 1000).wrapping_sub(83410)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_b0_loopback_and_mac_temp);

fn smoke_aqc_b0_module_eeprom_smbus0() -> TestResult {
    use crate::hw_atl::b0::misc::hw_atl_b0_read_module_eeprom;
    let fake = Arc::new(FwFake::new());
    let mut hw = atl_hw(&fake, &crate::pci::HW_ATL_B0_CAPS_AQC100, CHIP_B1);
    let mut data = [0u8; 3];
    kt_assert!(hw_atl_b0_read_module_eeprom(&mut hw, 0x50, 0x5C, &mut data).is_ok());
    kt_assert_eq!(data, [0x5C, 0x5D, 0x5E]);
    // START write, register byte, START read, two ACKed reads, the
    // NACKed last read, STOP.
    kt_assert_eq!(
        fake.writes_to(SMB0_PROV2),
        vec![0x5001, 0x1001, 0x5101, 0x1001, 0x1001, 0x1011, 0x3001]
    );
    kt_assert_eq!(fake.writes_to(SMB0_TX), vec![0xA0, 0x5C, 0xA1]);
    // A2h (diagnostics) device.
    let mut d = [0u8; 1];
    kt_assert!(hw_atl_b0_read_module_eeprom(&mut hw, 0x51, 0x07, &mut d).is_ok());
    kt_assert_eq!(d, [0x87]);
    // No device at 0x52: the address is NACKed (-EIO), STOP still sent.
    fake.clear_writes();
    kt_assert_eq!(
        hw_atl_b0_read_module_eeprom(&mut hw, 0x52, 0, &mut d),
        Err(NicError::Io)
    );
    kt_assert_eq!(fake.writes_to(SMB0_PROV2), vec![0x5001, 0x3001]);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_b0_module_eeprom_smbus0);

// ── MDIO (aq_phy.c) ─────────────────────────────────────────────────

fn smoke_aqc_phy_mdio_scan_and_ptp_disable() -> TestResult {
    use crate::aq_phy::{aq_phy_disable_ptp, aq_phy_init};
    let mut fake = FwFake::new();
    fake.phy_addr = Some(3);
    {
        let mut phy = fake.phy.lock();
        phy.insert((1, 2), 0x03A1);
        phy.insert((1, 3), 0xB662);
        for r in [0x31E, 0x31D, 0x31C, 0x31B] {
            phy.insert((30, r), 0xFFFF);
        }
    }
    let fake = Arc::new(fake);
    let mut hw = b1_hw(&fake);
    hw.phy_id = 32;
    kt_assert!(aq_phy_init(&mut hw));
    kt_assert_eq!(hw.phy_id, 3);
    // Address command for PHY 3 / PMA (mmd 1): exec 0x8000 | op 3 << 12 |
    // (3 << 5 | 1); read command op 1.
    let cmds = fake.writes_to(MDIO_IFACE2);
    kt_assert!(cmds.contains(&0xB061));
    kt_assert!(cmds.contains(&0x9061));
    // The MDIO semaphore is released (0x3A0 = 1) after each access.
    kt_assert!(fake.writes_to(SEM_MDIO).iter().all(|v| *v == 1));

    fake.clear_writes();
    aq_phy_disable_ptp(&mut hw);
    for r in [0x31E, 0x31D, 0x31C, 0x31B] {
        kt_assert_eq!(fake.phy.lock().get(&(30, r)).copied(), Some(0xFBFF));
    }
    // Write command for PHY 3 / VEND1 (mmd 30): op 2, phy addr 0x7E.
    kt_assert!(fake.writes_to(MDIO_IFACE2).contains(&0xA07E));
    kt_assert!(fake.writes_to(MDIO_IFACE3).iter().all(|v| *v == 0xFBFF));

    // No PHY answers: the scan gives up at HW_ATL_PHY_ID_MAX.
    let fake = Arc::new(FwFake::new());
    let mut hw = b1_hw(&fake);
    hw.phy_id = 32;
    kt_assert!(!aq_phy_init(&mut hw));
    kt_assert_eq!(hw.phy_id, 32);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_phy_mdio_scan_and_ptp_disable
);

// ── ethtool (aq_ethtool.c) ──────────────────────────────────────────

/// An `AqNetIf` for the board at PCI device `did` over `fake`, with
/// FW 2.x bound.
pub(crate) fn fake_netif(fake: &Arc<FwFake>, did: u16) -> Option<AqNetIf> {
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let board = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, did, 0)?;
    let nic = TcbArc::new(AqNic::new(board, AqHw::new(regs, board.caps), None, 1));
    nic.disable_timer_tasks();
    nic.aq_nic_cfg_start();
    nic.aq_nic_ndev_init();
    {
        let mut g = nic.lock();
        g.hw.fw_ops = Some(&AQ_FW_2X_OPS);
        g.hw.fw_ver_actual = 0x0301_0060;
        g.hw.chip_features = CHIP_B1;
        g.hw.mbox_addr = MBOX;
        g.hw.rpc_addr = RPC;
        g.hw.settings_addr = SETTINGS;
    }
    Some(AqNetIf { nic })
}

fn smoke_aqc_ethtool_link_pause_wol_eee() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let Some(nif) = fake_netif(&fake, 0x07B1) else {
        return TestResult::Fail("board entry");
    };
    // AQC107: 10G / 5G / 2.5G / 1G / 100M full.
    kt_assert_eq!(nif.supported_link_modes(), 0xF8);
    {
        let mut g = nif.nic.lock();
        g.hw.aq_link_status.lp_link_speed_msk = (1 << 3) | (1 << 4); // 1G | 100M
        g.hw.aq_link_status.lp_flow_control = 2; // AQ_NIC_FC_RX
        g.hw.cfg.fc.cur = 0;
    }
    let ks = match nif.link_ksettings() {
        Ok(k) => k,
        Err(_) => return TestResult::Fail("link_ksettings"),
    };
    // 10000baseT 12, 5000 48, 2500 47, 1000 5, 100 3, Autoneg 6, TP 7,
    // Pause 13, Asym 14. The partner's RX pause gives Pause (FC_RX) and
    // Asym_Pause (FC_TX xor FC_RX).
    let rates: u128 = (1 << 12) | (1 << 48) | (1 << 47) | (1 << 5) | (1 << 3);
    kt_assert_eq!(
        ks.supported,
        rates | (1 << 6) | (1 << 7) | (1 << 13) | (1 << 14)
    );
    kt_assert_eq!(ks.advertising, rates | (1 << 6) | (1 << 7));
    kt_assert_eq!(
        ks.lp_advertising,
        (1 << 5) | (1 << 3) | (1 << 13) | (1 << 14)
    );
    kt_assert_eq!(ks.port, 0);
    kt_assert!(ks.autoneg);
    kt_assert_eq!(ks.speed_mbps, Some(0)); // no carrier
    kt_assert_eq!(ks.full_duplex, None);

    // Pause: the request, never autonegotiated.
    let s = match nif.settings() {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("settings"),
    };
    kt_assert_eq!(
        s.pause,
        narf_net::nic::Pause {
            autoneg: false,
            rx: true,
            tx: true
        }
    );
    kt_assert_eq!(s.wake, 0x20);
    kt_assert_eq!(s.channels, 1);
    kt_assert_eq!(s.rss.key.len(), 40);
    kt_assert_eq!(s.rss.indirection.len(), 64);
    // Each `aq_ethtool_ops` set member is its own op (`set_pauseparam`,
    // `set_wol`, `set_eee`); the whole-settings commit is gone.
    let mut pause = s.pause;
    pause.tx = false;
    fake.set_reg(MPI_CONTROL2, 0);
    kt_assert!(nif.set_pauseparam(pause).is_ok());
    // FULL with AQ_NIC_FC_TX (1) cleared: AQ_NIC_FC_RX (2).
    kt_assert_eq!(nif.nic.lock().hw.cfg.fc.req, 2);
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 0x18);
    pause.autoneg = true;
    kt_assert_eq!(nif.set_pauseparam(pause), Err(95));
    kt_assert_eq!(nif.set_settings(s.clone()), Err(95));

    // WoL: MAGIC | PHY accepted, anything else -EOPNOTSUPP.
    let wol = |wolopts| narf_net::nic::WolInfo {
        supported: crate::hw::AQ_NIC_WOL_MODES,
        wolopts,
        sopass: [0; 6],
    };
    kt_assert!(nif.set_wol(wol(0x21)).is_ok());
    kt_assert_eq!(nif.nic.lock().hw.cfg.wol, 0x21);
    kt_assert_eq!(nif.set_wol(wol(0x02)), Err(95));

    // EEE: supported 10G + 1G (caps_hi 11, 8), partner 1G (state2 8).
    fake.set_mem(MBOX + 136, (1 << 11) | (1 << 8));
    fake.set_reg(MPI_STATE2, 1 << 8);
    kt_assert_eq!(nif.eee_supported(), (1 << 7) | (1 << 4));
    let st = match nif.eee_status() {
        Ok(st) => st,
        Err(_) => return TestResult::Fail("eee_status"),
    };
    kt_assert_eq!(st.advertised, 0);
    kt_assert_eq!(st.partner, 1 << 4);
    kt_assert!(st.active);
    kt_assert!(!st.tx_lpi);
    kt_assert!(nif.check_eee(false, false, true, 5).is_ok());
    kt_assert!(!nif.settings().unwrap_or(s.clone()).eee);
    fake.set_reg(MPI_CONTROL2, 0);
    kt_assert!(nif
        .set_eee(narf_net::nic::KeeeSet {
            eee_enabled: true,
            ..Default::default()
        })
        .is_ok());
    // eee_speeds = the supported rates (EEE_10G bit 9 | EEE_1G bit 12),
    // control2 EEE bits 11 and 8.
    kt_assert_eq!(nif.nic.lock().hw.cfg.eee_speeds, (1 << 9) | (1 << 12));
    kt_assert_eq!(fake.reg(MPI_CONTROL2) & 0xF00, 0x900);
    kt_assert!(nif
        .eee_status()
        .is_ok_and(|st| st.advertised == ((1 << 7) | (1 << 4))));

    // nway_reset on a stopped device: nothing to renegotiate.
    fake.set_reg(MPI_CONTROL2, 0);
    kt_assert!(nif.restart_link().is_ok());
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 0);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_ethtool_link_pause_wol_eee);

fn smoke_aqc_ethtool_device_ops() -> TestResult {
    use narf_net::nic::{Coalesce, PhysIdState};
    let fake = Arc::new(FwFake::new());
    let Some(nif) = fake_netif(&fake, 0x07B1) else {
        return TestResult::Fail("board entry");
    };

    // Coalesce: usecs while moderation is on.
    {
        let mut g = nif.nic.lock();
        g.hw.cfg.itr = 1;
        g.hw.cfg.rx_itr = 0x100;
        g.hw.cfg.tx_itr = 0x80;
    }
    kt_assert_eq!(
        nif.coalesce(),
        Ok(Coalesce {
            rx_usecs: 0x100,
            rx_max_frames: 0,
            tx_usecs: 0x80,
            tx_max_frames: 0
        })
    );
    kt_assert_eq!(nif.coalesce_supported(), Some(0x33));
    let bad_frames = Coalesce {
        rx_usecs: 0,
        rx_max_frames: 2,
        tx_usecs: 0,
        tx_max_frames: 1,
    };
    kt_assert_eq!(nif.set_coalesce(bad_frames), Err(95));
    let mixed = Coalesce {
        rx_usecs: 10,
        rx_max_frames: 1,
        tx_usecs: 0,
        tx_max_frames: 1,
    };
    kt_assert_eq!(nif.set_coalesce(mixed), Err(95));
    let too_long = Coalesce {
        rx_usecs: 1023,
        rx_max_frames: 0,
        tx_usecs: 0,
        tx_max_frames: 1,
    };
    kt_assert_eq!(nif.set_coalesce(too_long), Err(22));
    kt_assert!(nif
        .set_coalesce(Coalesce {
            rx_usecs: 0,
            rx_max_frames: 1,
            tx_usecs: 0,
            tx_max_frames: 1,
        })
        .is_ok());
    kt_assert_eq!(nif.nic.lock().hw.cfg.rx_itr, 0);

    // Private flags: one loopback at a time, loopback bits only.
    kt_assert_eq!(nif.priv_flag_names().len(), 5);
    kt_assert_eq!(nif.priv_flag_names()[3], "PHYInternalLoopback");
    fake.set_reg(MPI_CONTROL2, 0);
    kt_assert!(nif.set_priv_flags(1 << 3).is_ok());
    kt_assert_eq!(fake.reg(MPI_CONTROL2), 1 << 27);
    kt_assert_eq!(nif.set_priv_flags((1 << 3) | (1 << 4)), Err(22));
    kt_assert_eq!(nif.set_priv_flags(1 << 5), Err(95));
    kt_assert_eq!(nif.priv_flags(), Ok(1 << 3));

    // PHY tunables: downshift through the settings area, EDPD 0 / 6000.
    kt_assert_eq!(nif.phy_tunable(1), Ok(0));
    kt_assert!(nif.set_phy_tunable(1, 5).is_ok());
    kt_assert_eq!(fake.mem(SETTINGS + 4), 5);
    kt_assert_eq!(nif.phy_tunable(1), Ok(5));
    kt_assert_eq!(nif.set_phy_tunable(1, 16), Err(22));
    kt_assert!(nif.set_phy_tunable(3, 6000).is_ok());
    kt_assert_eq!(nif.phy_tunable(3), Ok(6000));
    kt_assert_eq!(nif.set_phy_tunable(3, 100), Err(22));
    kt_assert_eq!(nif.phy_tunable(2), Err(95));

    // Identify LED: blink all three in firmware, then the default.
    kt_assert_eq!(nif.set_phys_id(PhysIdState::Active), Ok(0));
    kt_assert_eq!(fake.reg(FW2X_LED), 0x2A);
    kt_assert_eq!(nif.set_phys_id(PhysIdState::Inactive), Ok(0));
    kt_assert_eq!(fake.reg(FW2X_LED), 0);

    // Register dump: 88 words, the first is 0x5580.
    fake.set_reg(0x5580, 0x1234);
    kt_assert_eq!(nif.registers_len(), Ok(352));
    let regs = nif.registers().unwrap_or_default();
    kt_assert_eq!(regs.len(), 88);
    kt_assert_eq!(regs[0], 0x1234);
    // aq_nic_get_regs: `regs->version = 1`.
    kt_assert_eq!(nif.registers_version(), 1);

    // Bounds and caps.
    let b = nif.bounds();
    kt_assert_eq!(b.rx_ring.multiple, 8);
    kt_assert_eq!(b.coalesce_max, 1022);
    kt_assert_eq!([b.rss_key_len, b.rss_indirection_len], [40, 64]);
    kt_assert_eq!(b.wake_modes, 0x21);
    kt_assert_eq!(b.other_channels, None);
    kt_assert!(!b.forced_rejects_eee);
    let caps = nif.rxnfc_caps();
    kt_assert_eq!(caps.max_rules, 40);
    kt_assert!(caps.extended);
    kt_assert!(!caps.table_size_in_data);

    // No PTP: hardware timestamping refused, software only in ts_info.
    kt_assert_eq!(nif.hwtstamp_get(), Err(95));
    kt_assert_eq!(nif.hwtstamp_set(Default::default()), Err(95));
    kt_assert_eq!(nif.timestamp_info(), (0x1A, 0, 0));
    kt_assert_eq!(nif.clock_index(), -1);

    // Features: no LRO without RX checksum (NETIF_F_LRO 15, RXCSUM 40).
    kt_assert_eq!(nif.fix_features(1 << 15), 0);
    kt_assert_eq!(
        nif.fix_features((1 << 15) | (1 << 40)),
        (1 << 15) | (1 << 40)
    );
    kt_assert_eq!(nif.fix_features(1 << 62), 1 << 62);

    // mqprio: not a power of two / too many TCs / min rate without
    // Antigua are -EOPNOTSUPP; a delete while QoS is off is a no-op.
    let mut m = narf_net::nic::Mqprio {
        num_tc: 3,
        ..Default::default()
    };
    kt_assert_eq!(nif.setup_tc_mqprio(&mut m), Err(95));
    m.num_tc = 16;
    kt_assert_eq!(nif.setup_tc_mqprio(&mut m), Err(95));
    m.num_tc = 2;
    m.flags = narf_net::nic::TC_MQPRIO_F_MIN_RATE;
    kt_assert_eq!(nif.setup_tc_mqprio(&mut m), Err(95));
    let mut m = narf_net::nic::Mqprio::default();
    kt_assert!(nif.setup_tc_mqprio(&mut m).is_ok());
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_ethtool_device_ops);

fn smoke_aqc_ethtool_stat_strings() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let Some(nif) = fake_netif(&fake, 0x07B1) else {
        return TestResult::Fail("board entry");
    };
    {
        let mut g = nif.nic.lock();
        g.hw.cfg.vecs = 2;
        g.hw.cfg.tcs = 1;
        g.hw.cfg.is_qos = false;
    }
    let names = |n: &AqNetIf| -> Vec<String> {
        n.statistics()
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.name)
            .collect()
    };
    // 22 + (16 + 2) * vecs * tcs.
    let v = names(&nif);
    kt_assert_eq!(v.len(), 22 + 18 * 2);
    kt_assert_eq!(v[0].as_str(), "InPackets");
    kt_assert_eq!(v[21].as_str(), "InDroppedDma");
    kt_assert_eq!(v[22].as_str(), "Queue[0] InPackets");
    kt_assert_eq!(v[37].as_str(), "Queue[0] XdpRedirect");
    kt_assert_eq!(v[38].as_str(), "Queue[0] OutPackets");
    kt_assert_eq!(v[39].as_str(), "Queue[0] Restarts");
    kt_assert_eq!(v[40].as_str(), "Queue[1] InPackets");
    kt_assert_eq!(v[57].as_str(), "Queue[1] Restarts");

    // QoS with 2 TCs in 8-TC mode: ring = tc * 4 + vec, "TC%u " prefix.
    {
        let mut g = nif.nic.lock();
        g.hw.cfg.tcs = 2;
        g.hw.cfg.is_qos = true;
        g.hw.cfg.tc_mode = crate::hw::AqTcMode::Tcs8;
    }
    let v = names(&nif);
    kt_assert_eq!(v.len(), 22 + 18 * 2 * 2);
    kt_assert_eq!(v[22].as_str(), "TC0 Queue[0] InPackets");
    kt_assert_eq!(v[22 + 36].as_str(), "TC1 Queue[4] InPackets");
    kt_assert_eq!(v[22 + 36 + 18].as_str(), "TC1 Queue[5] InPackets");

    // MACsec: the global block, then TXSC / TXSA / RXSA for busy entries.
    {
        let mut g = nif.nic.lock();
        g.hw.cfg.tcs = 1;
        g.hw.cfg.vecs = 1;
        g.hw.cfg.is_qos = false;
        let mut cfg = alloc::boxed::Box::<crate::macsec::AqMacsecCfg>::default();
        cfg.txsc_idx_busy = 1 << 2;
        cfg.aq_txsc[2].tx_sa_idx_busy = 1 << 1;
        cfg.rxsc_idx_busy = 1;
        cfg.aq_rxsc[0].rx_sa_idx_busy = 1 << 3;
        g.macsec_cfg = Some(cfg);
    }
    let v = names(&nif);
    let base = 22 + 18;
    kt_assert_eq!(v[base].as_str(), "MACSec InCtlPackets");
    kt_assert_eq!(v[base + 22].as_str(), "MACSecTXSC2 ProtectedPkts");
    kt_assert_eq!(v[base + 26].as_str(), "MACSecTXSC2SA1 HitDropRedirect");
    kt_assert_eq!(v[base + 30].as_str(), "MACSecRXSC0SA3 UntaggedHitPkts");
    kt_assert_eq!(v[base + 41].as_str(), "MACSecRXSC0SA3 DecryptedOctets");
    kt_assert_eq!(v.len(), base + 42);
    nif.nic.lock().macsec_cfg = None;
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_ethtool_stat_strings);

fn smoke_aqc_ethtool_module_eeprom() -> TestResult {
    // AQC100 is the fibre board.
    let fake = Arc::new(FwFake::new());
    let Some(nif) = fake_netif(&fake, 0x00B1) else {
        return TestResult::Fail("board entry");
    };
    fake.set_mem(MBOX + 132, 1 << 13); // CAPS_LO_SMBUS_READ
                                       // Compliance 0x5E = 0x5E (non-zero), DOM type 0x5C = 0x5C (bit 2
                                       // set): an address change is required → SFF-8079.
    kt_assert_eq!(
        nif.module_info(),
        Ok(narf_net::nic::ModuleInfo {
            kind: 1,
            eeprom_len: 256
        })
    );
    // Bytes 250..262: A0h 250..255 then A2h 0..5.
    let d = nif.module_eeprom(250, 12).unwrap_or_default();
    kt_assert_eq!(
        d,
        vec![250, 251, 252, 253, 254, 255, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85]
    );

    // Without the firmware SMBus capability the MAC's SMBus0 is used.
    fake.set_mem(MBOX + 132, 0);
    fake.clear_writes();
    let d = nif.module_eeprom(0x10, 2).unwrap_or_default();
    kt_assert_eq!(d, vec![0x10, 0x11]);
    kt_assert_eq!(
        fake.writes_to(SMB0_PROV2),
        vec![0x5001, 0x1001, 0x5101, 0x1001, 0x1011, 0x3001]
    );

    // A twisted-pair board has no module.
    let fake = Arc::new(FwFake::new());
    let Some(nif) = fake_netif(&fake, 0x07B1) else {
        return TestResult::Fail("board entry");
    };
    kt_assert_eq!(nif.module_info(), Err(95));
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_ethtool_module_eeprom);

fn smoke_aqc_fw_strings_and_mbox_offsets() -> TestResult {
    use crate::hw_atl::utils_defs::hw_atl_utils_mbox;
    // The info offsets used for mailbox downloads match the struct:
    // encode a mailbox with known members and look for them.
    let mut m = hw_atl_utils_mbox::ZERO;
    m.info.phy_temperature = 0x1A80;
    m.info.caps_lo = 0x1111_1111;
    m.info.caps_hi = 0x2222_2222;
    m.info.setting_address = 0x3333_3333;
    let mut w = vec![0u32; hw_atl_utils_mbox::DWORDS];
    m.put_le(&mut w, 0);
    kt_assert_eq!(w[80 / 4] & 0xFFFF, 0x1A80);
    kt_assert_eq!(w[132 / 4], 0x1111_1111);
    kt_assert_eq!(w[136 / 4], 0x2222_2222);
    kt_assert_eq!(w[268 / 4], 0x3333_3333);
    // "%u.%u.%u" of ver >> 24, (ver >> 16) & 0xFF, ver & 0xFFFF.
    kt_assert_eq!(
        crate::ethtool::aq_fw_version_string(0x0301_005A).as_str(),
        "3.1.90"
    );
    kt_assert_eq!(
        crate::hw_atl::fw2x::fw2x_phy_temp_millideg(0x0000_0080),
        500
    );
    kt_assert_eq!(
        crate::hw_atl::utils::hw_atl_utils_mbps_2_speed_index(2500),
        3
    );
    kt_assert_eq!(crate::hw_atl::utils::hw_atl_utils_mbps_2_speed_index(10), 0);
    let _: &dyn HwOps = &crate::hw_atl::b0::HW_ATL_OPS_B0;
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_fw_strings_and_mbox_offsets);
