// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

#![cfg(target_arch = "x86_64")]
//! Fixture tests for the AQC1xx older generations (`hw_atl`).
//!
//! The fake here carries its own `FAKE_*` literals transcribed from the
//! Linux atlantic sources (`drivers/net/ethernet/aquantia/atlantic/`,
//! 7.4-rc5), independent of the driver constants, so a shared
//! transcription error cannot hide behind both sides. The fake models a
//! device conversation, not the driver: register writes have side
//! effects (MIF download steps, MPI state transitions, RBL/FLB boot
//! paths, the A0 register-reset dance).
//!
//! The conversation tests drive the real `hw_atl_ops_b0` /
//! `hw_atl_ops_a0` and `aq_fw_1x_ops` / `aq_fw_2x_ops` through an
//! `AqHw` over the fake. Assertions are panic-free (`kt_assert!` /
//! `kt_assert_eq!`).

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, kt_assert_ne, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use crate::hw::{AqHw, AqHwCaps, FwOps, HwOps, RegIo};
use crate::hw_atl::a0::{sample_a0_wb, HW_ATL_OPS_A0, REG_TX_DMA_DEBUG_CTL};
use crate::hw_atl::b0::ring::{
    program_rings, set_rx_tail, start_hw, RxCsumResult, RxDecode, RxdWb,
};
use crate::hw_atl::b0::{
    reg_rpf_uc_ctl, reg_rpf_uc_daflsw, reg_rx_dma_ctl, reg_rx_dma_head_ptr, reg_rx_dma_stat,
    reg_rx_dma_tail, HW_ATL_OPS_B0, REG_GEN_IRQ_MAP_BASE, REG_IRQ_GLB_CTL, REG_ITR_IAMRLSW,
    REG_PCI_REG_CONTROL6, REG_RPB_RX_BUF, REG_RPF2_CTL, REG_RX_FLR_RSS_CONTROL1, REG_TPO2_CTL,
    REG_TX_DMA_TOTAL_REQ_LIMIT,
};
use crate::hw_atl::fw2x::fw2x_state_to_mbps;
use crate::hw_atl::utils::*;
use crate::nic::AqNicInner;

// ---------------------------------------------------------------------------
// Fake device (Linux-literal register model)
// ---------------------------------------------------------------------------

const FAKE_MIF_CMD: u64 = 0x200;
const FAKE_MIF_CMD_START: u32 = 0x8000;
const FAKE_MIF_ADDR: u64 = 0x208;
const FAKE_MIF_VAL: u64 = 0x20C;
const FAKE_MIF_ID: u64 = 0x1C;
const FAKE_FW_VER: u64 = 0x18;
const FAKE_MPI_RPC_ADDR: u64 = 0x334;
const FAKE_MPI_CONTROL: u64 = 0x368;
const FAKE_MPI_STATE_1X: u64 = 0x36C;
const FAKE_MPI_STATE_2X: u64 = 0x370;
const FAKE_UCP_0X370: u64 = 0x370;
/// FW 1.x efuse address; in FW 2.x the same address is
/// `HW_ATL_FW2X_MPI_STATE2_ADDR`.
const FAKE_EFUSE_1X: u64 = 0x374;
const FAKE_EFUSE_2X: u64 = 0x364;
/// `HW_ATL_FW2X_MPI_CONTROL2_ADDR` (FW 1.x: the MPI state word).
const FAKE_MPI_CONTROL2_2X: u64 = 0x36C;
const FAKE_MBOX_ADDR: u64 = 0x360;
const FAKE_BOOT_EXIT_CODE: u64 = 0x388;
const FAKE_DAISY_CHAIN: u64 = 0x704;
const FAKE_BOOT_MARKER: u32 = 0xDEAD;
const FAKE_GLB_SOFT_RES: u64 = 0x0;
const FAKE_ITR_RES: u64 = 0x2300;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FakeBoot {
    /// Flashless boot: 0x704 gains bit 0x10 when 0x404 is written 0x180e0.
    Flb,
    /// ROM boot: 0x388 reads back this status once the marker is written.
    Rbl(u32),
    /// Neither RBL nor FLB: 0x704 reads 0x06000000, 0x388 reads 0.
    Neither,
}

struct FakeRegs {
    bank: IrqSafeSpinLock<Vec<(u64, u32)>>,
    log: IrqSafeSpinLock<Vec<(u64, u32)>>,
    mif_mem: IrqSafeSpinLock<Vec<(u32, u32)>>,
    mif_addr: IrqSafeSpinLock<u32>,
    mif_val: IrqSafeSpinLock<u32>,
    mif_cmd: IrqSafeSpinLock<u32>,
    fw_version: u32,
    mif_id: u32,
    mbox_addr: u32,
    rpc_addr: u32,
    efuse_addr: u32,
    /// FW1x MPI state word (0x36C): low byte state, bits[23:16] HAL speed.
    mpi_state: IrqSafeSpinLock<u32>,
    /// FW2x MPI state word (0x370): FW2X_RATE_* bits.
    mpi_state_2x: IrqSafeSpinLock<u32>,
    /// HAL speed code the fake firmware reports after MPI_INIT (FW1x).
    negotiated_hal: u32,
    ucp370: IrqSafeSpinLock<u32>,
    boot: FakeBoot,
    daisy: IrqSafeSpinLock<bool>,
    /// When set, MPI_CONTROL writes never move the MPI state (DEINIT hangs).
    mpi_state_frozen: bool,
    /// When set, MIF downloads never complete.
    mif_stuck: bool,
    fw2x_mode: bool,
}

impl FakeRegs {
    fn new() -> Self {
        Self::with_boot(FakeBoot::Flb)
    }

    fn with_boot(boot: FakeBoot) -> Self {
        let fake = Self {
            bank: IrqSafeSpinLock::new(Vec::new()),
            log: IrqSafeSpinLock::new(Vec::new()),
            mif_mem: IrqSafeSpinLock::new(Vec::new()),
            mif_addr: IrqSafeSpinLock::new(0),
            mif_val: IrqSafeSpinLock::new(0),
            mif_cmd: IrqSafeSpinLock::new(0),
            fw_version: 0x01050006,
            mif_id: 0x0000000A,
            mbox_addr: 0x0010_0000,
            rpc_addr: 0x0020_0000,
            efuse_addr: 0x0000_1000,
            mpi_state: IrqSafeSpinLock::new(0),
            mpi_state_2x: IrqSafeSpinLock::new(0),
            negotiated_hal: 8,
            ucp370: IrqSafeSpinLock::new(0x12345678),
            boot,
            daisy: IrqSafeSpinLock::new(false),
            mpi_state_frozen: false,
            mif_stuck: false,
            fw2x_mode: false,
        };
        // Mailbox header at mbox_addr: [version=1, tid=7, error=0].
        fake.mif_write(fake.mbox_addr, 1);
        fake.mif_write(fake.mbox_addr + 4, 7);
        fake.mif_write(fake.mbox_addr + 8, 0);
        fake
    }

    fn mif_read(&self, addr: u32) -> u32 {
        self.mif_mem
            .lock()
            .iter()
            .find(|(a, _)| *a == addr)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }

    fn mif_write(&self, addr: u32, value: u32) {
        let mut mem = self.mif_mem.lock();
        if let Some(slot) = mem.iter_mut().find(|(a, _)| *a == addr) {
            slot.1 = value;
        } else {
            mem.push((addr, value));
        }
    }

    /// Preload the two efuse MAC dwords at `efuse_addr + 160`.
    /// Linux's `hw_atl_utils_get_mac_permanent` byte-swaps each
    /// downloaded dword and copies the bytes in order, so the MAC
    /// is the big-endian bytes of the first dword followed by
    /// the big-endian bytes of the second: word 0 holds bytes
    /// 0..4, word 1 holds bytes 4..6 in its top half.
    fn preload_efuse_mac(&self, mac: [u8; 6]) {
        let lo = ((mac[0] as u32) << 24)
            | ((mac[1] as u32) << 16)
            | ((mac[2] as u32) << 8)
            | mac[3] as u32;
        let hi = ((mac[4] as u32) << 24) | ((mac[5] as u32) << 16);
        self.mif_write(self.efuse_addr + 160, lo);
        self.mif_write(self.efuse_addr + 164, hi);
    }

    fn bank_read(&self, off: u64) -> u32 {
        self.bank
            .lock()
            .iter()
            .rev()
            .find(|(a, _)| *a == off)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }

    fn bank_write(&self, off: u64, value: u32) {
        let mut bank = self.bank.lock();
        if let Some(slot) = bank.iter_mut().rev().find(|(a, _)| *a == off) {
            slot.1 = value;
        } else {
            bank.push((off, value));
        }
    }

    fn observed(&self, off: u64) -> u32 {
        self.read32(off)
    }

    fn logged(&self, off: u64, value: u32) -> bool {
        self.log
            .lock()
            .iter()
            .any(|(a, v)| *a == off && *v == value)
    }

    fn logged_any(&self, off: u64) -> bool {
        self.log.lock().iter().any(|(a, _)| *a == off)
    }

    fn set_fw2x(&mut self) {
        self.fw2x_mode = true;
    }
}

impl RegIo for FakeRegs {
    fn read32(&self, off: u64) -> u32 {
        match off {
            FAKE_FW_VER => self.fw_version,
            FAKE_MIF_ID => self.mif_id,
            FAKE_MIF_CMD => *self.mif_cmd.lock(),
            FAKE_MIF_ADDR => *self.mif_addr.lock(),
            FAKE_MIF_VAL => *self.mif_val.lock(),
            FAKE_MPI_RPC_ADDR => self.rpc_addr,
            FAKE_MBOX_ADDR => self.mbox_addr,
            FAKE_EFUSE_1X => {
                if self.fw2x_mode {
                    // FW 2.x: 0x374 is MPI_STATE2, where the firmware
                    // acknowledges the MPI_CONTROL2 requests it handled
                    // (Linux polls it for the statistics, temperature,
                    // FW-request and link-drop bits). The fake handles
                    // every request at once, so it mirrors control2.
                    self.bank_read(FAKE_MPI_CONTROL2_2X)
                } else {
                    self.efuse_addr
                }
            }
            FAKE_EFUSE_2X => self.efuse_addr,
            FAKE_MPI_STATE_1X => {
                if self.fw2x_mode {
                    self.bank_read(off)
                } else {
                    *self.mpi_state.lock()
                }
            }
            FAKE_MPI_STATE_2X => {
                if self.fw2x_mode {
                    *self.mpi_state_2x.lock()
                } else {
                    *self.ucp370.lock()
                }
            }
            FAKE_BOOT_EXIT_CODE => match self.boot {
                FakeBoot::Rbl(status) => status,
                _ => 0,
            },
            FAKE_DAISY_CHAIN => match self.boot {
                FakeBoot::Neither => 0x06000000,
                FakeBoot::Flb => {
                    if *self.daisy.lock() {
                        0x10
                    } else {
                        0
                    }
                }
                FakeBoot::Rbl(_) => 0,
            },
            0x3A0 | 0x3A8 | 0x3AC | 0x3B0 => 1,
            _ => self.bank_read(off),
        }
    }

    fn write32(&self, off: u64, value: u32) {
        self.log.lock().push((off, value));
        match off {
            FAKE_MIF_ADDR => *self.mif_addr.lock() = value,
            FAKE_MIF_CMD => {
                *self.mif_cmd.lock() = value;
                if value & FAKE_MIF_CMD_START != 0 && !self.mif_stuck {
                    // One download step: the firmware loads MIF_VAL from the
                    // device memory at MIF_ADDR, advances MIF_ADDR by 4 and
                    // clears the busy bit. The mailbox transaction id at
                    // mbox_addr + 4 advances on every host read, modelling
                    // the firmware processing the mailbox continuously.
                    let a = *self.mif_addr.lock();
                    let v = self.mif_read(a);
                    if a == self.mbox_addr.wrapping_add(4) {
                        self.mif_write(a, v.wrapping_add(1));
                    }
                    *self.mif_val.lock() = v;
                    *self.mif_addr.lock() = a.wrapping_add(4);
                    *self.mif_cmd.lock() = 0;
                }
            }
            FAKE_MPI_CONTROL => {
                self.bank_write(off, value);
                if !self.fw2x_mode && !self.mpi_state_frozen {
                    let state = value & 0xFF;
                    if state == 2 {
                        *self.mpi_state.lock() = (self.negotiated_hal << 16) | 2;
                    } else {
                        let cur = *self.mpi_state.lock();
                        *self.mpi_state.lock() = (cur & !0xFF) | state;
                    }
                }
            }
            FAKE_UCP_0X370 => {
                if !self.fw2x_mode {
                    *self.ucp370.lock() = value;
                }
            }
            0x404 => {
                if value == 0x180E0 && self.boot == FakeBoot::Flb {
                    *self.daisy.lock() = true;
                }
            }
            FAKE_GLB_SOFT_RES => {
                // The GLB soft-reset bit clears itself (the A0 reset poll
                // completes immediately).
                self.bank_write(off, value & !0x8000);
            }
            FAKE_ITR_RES => {
                // The ITR reset bit clears itself (the A0 reset poll
                // completes immediately).
                self.bank_write(off, value & !0x8000_0000);
            }
            _ => self.bank_write(off, value),
        }
    }
}

// ---------------------------------------------------------------------------
// Pure decode / constant tests

/// An `aq_hw_s` over `fake` with `caps` and the `aq_nic_cfg_start`
/// defaults for one CPU / one MSI-X vector.
fn fake_hw(fake: &Arc<FakeRegs>, caps: &'static AqHwCaps) -> AqHw {
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let mut inner = AqNicInner::new(AqHw::new(regs, caps), &HW_ATL_OPS_B0, 1);
    inner.aq_nic_cfg_start(3, 1, (0xFFFF, 0, 0), false);
    inner.hw
}

// ---------------------------------------------------------------------------
// Pure decode / constant tests
// ---------------------------------------------------------------------------

fn smoke_aqc100_pci_match_table() -> TestResult {
    kt_assert_eq!(ALL_DEV_IDS.len(), 17);
    kt_assert!(ALL_DEV_IDS.contains(&0x00B1));
    kt_assert!(ALL_DEV_IDS.contains(&0x07B1));
    kt_assert!(ALL_DEV_IDS.contains(&0x08B1));
    kt_assert!(ALL_DEV_IDS.contains(&0x09B1));
    kt_assert!(ALL_DEV_IDS.contains(&0x11B1));
    kt_assert!(ALL_DEV_IDS.contains(&0x12B1));
    kt_assert!(ALL_DEV_IDS.contains(&0x80B1));
    kt_assert!(ALL_DEV_IDS.contains(&0x87B1));
    kt_assert!(ALL_DEV_IDS.contains(&0x88B1));
    kt_assert!(ALL_DEV_IDS.contains(&0x89B1));
    kt_assert!(ALL_DEV_IDS.contains(&0x91B1));
    kt_assert!(ALL_DEV_IDS.contains(&0x92B1));
    kt_assert!(ALL_DEV_IDS.contains(&0x0001));
    kt_assert!(ALL_DEV_IDS.contains(&0xD100));
    kt_assert!(ALL_DEV_IDS.contains(&0xD107));
    kt_assert!(ALL_DEV_IDS.contains(&0xD108));
    kt_assert!(ALL_DEV_IDS.contains(&0xD109));
    kt_assert!(!ALL_DEV_IDS.contains(&0x04C0));
    kt_assert!(!ALL_DEV_IDS.contains(&0x00C0));
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_pci_match_table);

fn smoke_aqc100_name_and_speed_for_known_ids() -> TestResult {
    kt_assert_eq!(name_for(0x00B1), "aqc100");
    kt_assert_eq!(name_for(0x07B1), "aqc107");
    kt_assert_eq!(name_for(0x08B1), "aqc108");
    kt_assert_eq!(name_for(0x09B1), "aqc109");
    kt_assert_eq!(name_for(0x11B1), "aqc111");
    kt_assert_eq!(name_for(0x12B1), "aqc112");
    kt_assert_eq!(name_for(0x80B1), "aqc100");
    kt_assert_eq!(name_for(0xD100), "aqc100");
    kt_assert_eq!(name_for(0xD107), "aqc107");
    kt_assert_eq!(name_for(0xD108), "aqc108");
    kt_assert_eq!(name_for(0xD109), "aqc109");
    kt_assert_eq!(name_for(0x0001), "aqc107");
    kt_assert_eq!(name_for(0xFFFF), "aqc100");
    // B1 caps: aqc100 10G|5G|2G5|1G|100M = 0x1F; aqc108 0x1E; aqc109 0x1C.
    kt_assert_eq!(speed_mask_for(0x00B1, 0), 0x1F);
    kt_assert_eq!(speed_mask_for(0x07B1, 0), 0x1F);
    kt_assert_eq!(speed_mask_for(0x08B1, 0), 0x1E);
    kt_assert_eq!(speed_mask_for(0x09B1, 0), 0x1C);
    kt_assert_eq!(speed_mask_for(0x11B1, 0), 0x1E);
    kt_assert_eq!(speed_mask_for(0x12B1, 0), 0x1C);
    kt_assert_eq!(speed_mask_for(0x87B1, 0), 0x1F);
    kt_assert_eq!(speed_mask_for(0x92B1, 0), 0x1C);
    // A0 caps differ only for aqc100: no 10G (0x1E, not 0x1F).
    kt_assert_eq!(speed_mask_for(0xD100, 1), 0x1E);
    kt_assert_eq!(speed_mask_for(0xD107, 1), 0x1F);
    kt_assert_eq!(speed_mask_for(0xD108, 1), 0x1E);
    kt_assert_eq!(speed_mask_for(0xD109, 1), 0x1C);
    kt_assert_eq!(speed_mask_for(0x0001, 1), 0x1F);
    // B0 caps match B1 caps.
    kt_assert_eq!(speed_mask_for(0xD100, 2), 0x1F);
    kt_assert_eq!(speed_mask_for(0xD109, 2), 0x1C);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc100",
    smoke_aqc100_name_and_speed_for_known_ids
);

fn smoke_aqc100_fw_gen_for_version() -> TestResult {
    // hw_atl_utils_initfw: hw_atl_utils_ver_match against
    // HW_ATL_FW_VER_1X 0x01050006 / 2X 0x02000000 / 3X / 4X.
    let ops = |v: u32| fw_ops_for_version(v).map(|o| o.name());
    kt_assert_eq!(ops(0x01050006), Some("aq_fw_1x_ops"));
    kt_assert_eq!(ops(0x01060000), Some("aq_fw_1x_ops"));
    kt_assert_eq!(ops(0x01050005), None);
    kt_assert_eq!(ops(0x02000000), Some("aq_fw_2x_ops"));
    kt_assert_eq!(ops(0x03010026), Some("aq_fw_2x_ops"));
    kt_assert_eq!(ops(0x04000000), Some("aq_fw_2x_ops"));
    kt_assert_eq!(ops(0), None);
    kt_assert_eq!(ops(0x05000000), None);
    kt_assert!(hw_atl_utils_ver_match(0x01050006, 0x01050006));
    kt_assert!(!hw_atl_utils_ver_match(0x02000000, 0x01FFFFFF));
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_fw_gen_for_version);

fn smoke_aqc100_chip_features() -> TestResult {
    // hw_atl_utils_hw_chip_features_init: ATLANTIC 0x00800000 always;
    // rev 1: A0 0x01000000 | MPI_AQ 0x10 | MIPS 0x1; rev 2: B0
    // 0x02000000 | MPI_AQ | MIPS | TPO2 0x2 | RPF2 0x4; rev 0xA: B1
    // 0x04000000 | the same.
    kt_assert_eq!(hw_atl_utils_hw_chip_features(0x1), 0x0180_0011);
    kt_assert_eq!(hw_atl_utils_hw_chip_features(0x2), 0x0280_0017);
    kt_assert_eq!(hw_atl_utils_hw_chip_features(0xA), 0x0480_0017);
    kt_assert_eq!(hw_atl_utils_hw_chip_features(0x3), 0x0080_0000);
    kt_assert_eq!(hw_atl_utils_hw_chip_features(0x0), 0x0080_0000);
    // Only the low nibble of the low byte selects the revision.
    kt_assert_eq!(hw_atl_utils_hw_chip_features(0xDEAD_BEEA), 0x0480_0017);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_chip_features);

fn smoke_aqc100_mac_efuse_and_fallback() -> TestResult {
    // The efuse words are the MAC's big-endian bytes: word 0
    // holds bytes 0..4, word 1 holds bytes 4..6 in its top half
    // (Linux byte-swaps each downloaded dword, then copies the
    // bytes in order — see `decode_mac_efuse`).
    let mac = decode_mac_efuse(&[0x525400AB, 0xCDEF0000]);
    kt_assert_eq!(mac, [0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF]);
    // All-zero efuse words decode to an all-zero MAC.
    kt_assert_eq!(decode_mac_efuse(&[0, 0]), [0; 6]);
    // Multicast efuse MACs are invalid.
    kt_assert!(mac_needs_fallback([0x53, 0x54, 0x00, 0xAB, 0xCD, 0xEF]));
    // A zero OUI is invalid.
    kt_assert!(mac_needs_fallback([0, 0, 0, 0xAB, 0xCD, 0xEF]));
    kt_assert!(!mac_needs_fallback([0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF]));
    // Fallback MAC: 30:0E:E3:00:XX:XX from the low 16 bits of UCP 0x370.
    kt_assert_eq!(
        fallback_mac(0x12345678),
        [0x30, 0x0E, 0xE3, 0x00, 0x56, 0x78]
    );
    kt_assert_eq!(
        fallback_mac(0x0000_ABCD),
        [0x30, 0x0E, 0xE3, 0x00, 0xAB, 0xCD]
    );
    // A valid efuse MAC must not be replaced by the fallback.
    kt_assert!(!mac_needs_fallback(decode_mac_efuse(&[
        0x525400AB, 0xCDEF0000
    ])));
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_mac_efuse_and_fallback);

fn smoke_aqc100_fw2x_rate_mask() -> TestResult {
    kt_assert_eq!(fw2x_rate_mask(0x1F), 0xF20);
    kt_assert_eq!(fw2x_rate_mask(0x1E), 0x720);
    kt_assert_eq!(fw2x_rate_mask(0x1C), 0x320);
    kt_assert_eq!(fw2x_rate_mask(0), 0);
    kt_assert_eq!(fw2x_rate_mask(0x20), 0);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_fw2x_rate_mask);

fn smoke_aqc100_link_status_decode() -> TestResult {
    // FW1x hw_atl_utils_mpi_get_link_status: speed = state >> 16 as a
    // HAL_ATLANTIC_RATE_* code; an unknown code is -EBUSY.
    kt_assert_eq!(hal_rate_to_mbps(1), Some(10000));
    kt_assert_eq!(hal_rate_to_mbps(2), Some(5000));
    kt_assert_eq!(hal_rate_to_mbps(4), Some(5000));
    kt_assert_eq!(hal_rate_to_mbps(8), Some(2500));
    kt_assert_eq!(hal_rate_to_mbps(16), Some(1000));
    kt_assert_eq!(hal_rate_to_mbps(32), Some(100));
    kt_assert_eq!(hal_rate_to_mbps(0), Some(0));
    kt_assert_eq!(hal_rate_to_mbps(64), None);
    // FW2x aq_fw2x_update_link_status: highest rate wins.
    kt_assert_eq!(fw2x_state_to_mbps(0x800), 10000);
    kt_assert_eq!(fw2x_state_to_mbps(0x400), 5000);
    kt_assert_eq!(fw2x_state_to_mbps(0x200), 2500);
    kt_assert_eq!(fw2x_state_to_mbps(0x100), 1000);
    kt_assert_eq!(fw2x_state_to_mbps(0x020), 100);
    kt_assert_eq!(fw2x_state_to_mbps(0xF20), 10000);
    kt_assert_eq!(fw2x_state_to_mbps(0x220), 2500);
    kt_assert_eq!(fw2x_state_to_mbps(0x0), 0);
    // The op itself: a DEINIT state with a valid speed code still reads
    // up (Linux never looks at the state field); 64 is -EBUSY and the
    // previous status stands.
    let fake = Arc::new(FakeRegs::new());
    let mut hw = fake_hw(&fake, &crate::pci::HW_ATL_B0_CAPS_AQC107);
    *fake.mpi_state.lock() = 1 << 16;
    kt_assert!(AQ_FW_1X_OPS.update_link_status(&mut hw).is_ok());
    kt_assert_eq!(hw.aq_link_status.mbps, 10000);
    *fake.mpi_state.lock() = (64 << 16) | 2;
    kt_assert_eq!(
        AQ_FW_1X_OPS.update_link_status(&mut hw),
        Err(NicError::Busy)
    );
    kt_assert_eq!(hw.aq_link_status.mbps, 10000);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_link_status_decode);

fn smoke_aqc100_register_offsets() -> TestResult {
    kt_assert_eq!(REG_MPI_FW_VERSION, 0x18);
    kt_assert_eq!(REG_MIF_ID, 0x1C);
    kt_assert_eq!(REG_MIF_CMD, 0x200);
    kt_assert_eq!(REG_MIF_ADDR, 0x208);
    kt_assert_eq!(REG_MIF_VAL, 0x20C);
    kt_assert_eq!(REG_MIF_RESET_TIMEOUT, 0x348);
    kt_assert_eq!(REG_MPI_RPC_ADDR, 0x334);
    kt_assert_eq!(REG_MPI_CONTROL, 0x368);
    kt_assert_eq!(REG_MPI_STATE, 0x36C);
    kt_assert_eq!(REG_FW2X_MBOX_ADDR, 0x360);
    kt_assert_eq!(REG_EFUSE_ADDR_2X, 0x364);
    kt_assert_eq!(REG_EFUSE_ADDR_1X, 0x374);
    kt_assert_eq!(REG_UCP_0X370, 0x370);
    kt_assert_eq!(REG_GLB_CPU_SEM_BASE, 0x3A0);
    kt_assert_eq!(reg_glb_cpu_sem(2), 0x3A8);
    kt_assert_eq!(reg_glb_cpu_sem(3), 0x3AC);
    kt_assert_eq!(reg_glb_cpu_sem(4), 0x3B0);
    kt_assert_eq!(REG_GLB_CPU_SCRATCH_BASE, 0x300);
    // Scratchpad index n is at 0x300 + n*4 — and Linux's
    // `hw_atl_scrpad25_get` / `hw_atl_scrpad12_get` names are
    // 1-based, so they read indices 24 (0x360, the mailbox
    // address) and 11 (0x32C, the RPC completion flag), not
    // indices 25/12.
    kt_assert_eq!(reg_glb_cpu_scratch(25), 0x364);
    kt_assert_eq!(reg_glb_cpu_scratch(24), 0x360);
    kt_assert_eq!(reg_glb_cpu_scratch(12), 0x330);
    kt_assert_eq!(reg_glb_cpu_scratch(11), 0x32C);
    kt_assert_eq!(REG_SCRPAD_MBOX_ADDR, 0x360);
    kt_assert_eq!(REG_MPI_BOOT_EXIT_CODE, 0x388);
    kt_assert_eq!(REG_MPI_DAISY_CHAIN_STATUS, 0x704);
    kt_assert_eq!(REG_MAC_PHY_CONTROL, 0x4000);
    kt_assert_eq!(REG_RPB_RX_BUF, 0x5700);
    kt_assert_eq!(REG_RX_FLR_RSS_CONTROL1, 0x54C0);
    kt_assert_eq!(REG_PCI_REG_CONTROL6, 0x1014);
    kt_assert_eq!(REG_TX_DMA_TOTAL_REQ_LIMIT, 0x7B20);
    kt_assert_eq!(REG_TX_DMA_DEBUG_CTL, 0x8920);
    kt_assert_eq!(REG_TPO2_CTL, 0x7040);
    kt_assert_eq!(REG_RPF2_CTL, 0x5040);
    kt_assert_eq!(REG_ITR_RES, 0x2300);
    kt_assert_eq!(REG_IRQ_GLB_CTL, 0x2300);
    kt_assert_eq!(REG_ITR_IAMRLSW, 0x2090);
    kt_assert_eq!(REG_GEN_IRQ_MAP_BASE, 0x2180);
    kt_assert_eq!(reg_rx_dma_stat(0), 0x5B14);
    kt_assert_eq!(reg_rx_dma_stat(3), 0x5B14 + 3 * 0x20);
    kt_assert_eq!(reg_rx_dma_ctl(0), 0x5B08);
    kt_assert_eq!(reg_rx_dma_head_ptr(0), 0x5B0C);
    kt_assert_eq!(reg_rx_dma_head_ptr(3), 0x5B0C + 3 * 0x20);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_register_offsets);

fn a0_wb(status: u16, type_: u32, pkt_len: u16) -> RxdWb {
    RxdWb {
        type_,
        rss_hash: 0,
        status,
        pkt_len,
        next_desc_ptr: 0,
        vlan: 0,
    }
}

fn smoke_aqc100_decode_rx_wb_a0() -> TestResult {
    // frame_max 2048 = RX_BUF_LEN. EOP is status bit 1 (0x2);
    // the A0 completion test is status & 0x5.
    // Plain frame, no EOP: length is min(pkt_len, frame_max).
    kt_assert_eq!(
        decode_rx_wb_a0(&a0_wb(0x5, 0, 5), 2048),
        RxDecode {
            len: 5,
            csum: RxCsumResult::None,
            error: false,
            is_eop: false,
        }
    );
    // EOP set: length is pkt_len mod frame_max.
    kt_assert_eq!(
        decode_rx_wb_a0(&a0_wb(0x3, 0, 5), 2048),
        RxDecode {
            len: 5,
            csum: RxCsumResult::None,
            error: false,
            is_eop: true,
        }
    );
    // L4 checksum trusted: csum_en bit 1 (type_ bit 20), TCP
    // pkt_type 0x04, rx_stat bit 2 clear.
    kt_assert_eq!(
        decode_rx_wb_a0(&a0_wb(0x3, 0x100040, 5), 2048),
        RxDecode {
            len: 5,
            csum: RxCsumResult::Ok,
            error: false,
            is_eop: true,
        }
    );
    // Same frame with rx_stat bit 2 set (status bit 4): L4 verdict
    // is not trusted, but the frame itself is fine.
    kt_assert_eq!(
        decode_rx_wb_a0(&a0_wb(0x13, 0x100040, 5), 2048),
        RxDecode {
            len: 5,
            csum: RxCsumResult::None,
            error: false,
            is_eop: true,
        }
    );
    // UDP (pkt_type 0x00) with csum_en bit 1: also trusted.
    kt_assert_eq!(
        decode_rx_wb_a0(&a0_wb(0x3, 0x100000, 100), 2048),
        RxDecode {
            len: 100,
            csum: RxCsumResult::Ok,
            error: false,
            is_eop: true,
        }
    );
    // DMA error bit (type_ 0x1000) flags the frame.
    kt_assert_eq!(
        decode_rx_wb_a0(&a0_wb(0x3, 0x1000, 5), 2048),
        RxDecode {
            len: 5,
            csum: RxCsumResult::None,
            error: true,
            is_eop: true,
        }
    );
    // Non-EOP oversize frame clamps to frame_max.
    kt_assert_eq!(
        decode_rx_wb_a0(&a0_wb(0x1, 0, 3000), 2048),
        RxDecode {
            len: 2048,
            csum: RxCsumResult::None,
            error: false,
            is_eop: false,
        }
    );
    // EOP with pkt_len == frame_max wraps to frame_max, not 0.
    kt_assert_eq!(
        decode_rx_wb_a0(&a0_wb(0x3, 0, 2048), 2048),
        RxDecode {
            len: 2048,
            csum: RxCsumResult::None,
            error: false,
            is_eop: true,
        }
    );
    // EOP with pkt_len == frame_max + 1 wraps to 1.
    kt_assert_eq!(
        decode_rx_wb_a0(&a0_wb(0x3, 0, 2049), 2048),
        RxDecode {
            len: 1,
            csum: RxCsumResult::None,
            error: false,
            is_eop: true,
        }
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_decode_rx_wb_a0);

fn smoke_aqc100_sample_a0_completion() -> TestResult {
    // Dword 2 carries status (low 16) + pkt_len (high 16); the
    // other dwords pass through untouched.
    let d = [0x1111_1111u32, 0x2222_2222, 0x001E_0005, 0x3333_4444];
    let wb = match sample_a0_wb(|i| d[i]) {
        Some(w) => w,
        None => return TestResult::Fail("sample 0x5"),
    };
    kt_assert_eq!(wb.type_, 0x1111_1111);
    kt_assert_eq!(wb.rss_hash, 0x2222_2222);
    kt_assert_eq!(wb.status, 0x5);
    kt_assert_eq!(wb.pkt_len, 0x1E);
    kt_assert_eq!(wb.next_desc_ptr, 0x4444);
    kt_assert_eq!(wb.vlan, 0x3333);
    // The A0 completion test is status & 0x5 != 0: DD alone and
    // bit 2 alone both complete; EOP alone (bit 1) does not.
    kt_assert!(sample_a0_wb(|_| 0x0000_0001).is_some());
    kt_assert!(sample_a0_wb(|_| 0x0000_0004).is_some());
    kt_assert!(sample_a0_wb(|_| 0x0000_0003).is_some());
    kt_assert!(sample_a0_wb(|_| 0x0000_0002).is_none());
    kt_assert!(sample_a0_wb(|_| 0x0000_0000).is_none());
    // Length comes from the high half of dword 2.
    let wb = match sample_a0_wb(|i| [0, 0, 0x002C_0005, 0][i]) {
        Some(w) => w,
        None => return TestResult::Fail("sample 0x2c05"),
    };
    kt_assert_eq!(wb.pkt_len, 0x2C);
    kt_assert_eq!(wb.status, 0x5);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_sample_a0_completion);

// ---------------------------------------------------------------------------
// Conversation tests: hw_atl_ops_* + aq_fw_*_ops over the fake
// ---------------------------------------------------------------------------

/// `aq_nic_hw_prepare` + `get_mac_permanent` + `aq_nic_init`'s
/// `hw_reset` / `hw_init` for `ops` against the fake.
fn fake_bringup(
    fake: &Arc<FakeRegs>,
    ops: &dyn HwOps,
    caps: &'static AqHwCaps,
) -> Result<(AqHw, &'static dyn FwOps), &'static str> {
    let mut hw = fake_hw(fake, caps);
    ops.hw_soft_reset(&mut hw).map_err(|_| "hw_soft_reset")?;
    let fw = ops.hw_prepare(&mut hw).map_err(|_| "hw_prepare")?;
    let mac = fw
        .get_mac_permanent(&mut hw)
        .map_err(|_| "get_mac_permanent")?;
    if mac != [0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF] {
        return Err("permanent MAC wrong");
    }
    ops.hw_reset(&mut hw).map_err(|_| "hw_reset")?;
    ops.hw_init(&mut hw, &mac).map_err(|_| "hw_init")?;
    Ok((hw, fw))
}

fn smoke_aqc100_fake_bringup_fw1x_b1() -> TestResult {
    let fake = Arc::new(FakeRegs::new());
    fake.preload_efuse_mac([0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF]);
    let (mut hw, fw) = match fake_bringup(&fake, &HW_ATL_OPS_B0, &crate::pci::HW_ATL_B0_CAPS_AQC107)
    {
        Ok(x) => x,
        Err(e) => return TestResult::Fail(e),
    };
    kt_assert_eq!(fw.name(), "aq_fw_1x_ops");
    kt_assert_eq!(hw.fw_ver_actual, 0x01050006);
    kt_assert_eq!(hw.chip_features, 0x0480_0017);
    kt_assert_eq!(hw.mbox_addr, 0x0010_0000);
    kt_assert_eq!(hw.rpc_addr, 0x0020_0000);
    // MPI_CONTROL: speed mask 0x1F << 16, state INIT (2).
    kt_assert_eq!(fake.observed(FAKE_MPI_CONTROL), 0x001F0002);
    // The fake firmware negotiated 2G5 (HAL code 8) on MPI_INIT.
    kt_assert!(fw.update_link_status(&mut hw).is_ok());
    kt_assert_eq!(hw.aq_link_status.mbps, 2500);
    // TPO2 / RPF2 chip features are wired.
    kt_assert_eq!(fake.observed(0x7040), 0x10000);
    kt_assert_eq!(fake.observed(0x5040), 0xF0000);
    // RX flow control mode = 1 (bits [5:4] of 0x5700), RSS off.
    kt_assert_eq!(fake.observed(0x5700) & 0x30, 0x10);
    kt_assert_eq!(fake.observed(0x54C0), 0);
    // Unicast filters: only filter 0 enabled; every filter acts HOST.
    kt_assert_eq!(fake.observed(reg_rpf_uc_ctl(1)), 0x00010000);
    kt_assert_eq!(fake.observed(reg_rpf_uc_ctl(32)), 0x00010000);
    // MAC filter words at filter 0, with NO tag field (hw_atl2-only).
    kt_assert_eq!(fake.observed(reg_rpf_uc_daflsw(0)), 0x00ABCDEF);
    kt_assert_eq!(fake.observed(reg_rpf_uc_ctl(0)), 0x80015254);
    kt_assert_eq!(fake.observed(0x5270), 0);
    kt_assert_eq!(fake.observed(0x5250), 0x10FFF);
    kt_assert_eq!(fake.observed(0x5284), 0x88A88100);
    kt_assert_eq!(fake.observed(0x5280), 0xE);
    kt_assert_eq!(fake.observed(0x5A30), 0x4);
    kt_assert_eq!(fake.observed(0x7B40), 0x2);
    kt_assert_eq!(fake.observed(0x5100), 0xFFFF1000);
    kt_assert_eq!(fake.observed(0x1014), 0x404);
    kt_assert_eq!(fake.observed(0x7B20), 24);
    kt_assert_eq!(fake.observed(0x2300), 0x20000022);
    kt_assert_eq!(fake.observed(0x2090), 0xFFFF_FFFF);
    kt_assert_eq!(fake.observed(0x2180), 0x88880000);

    // Rings (aq_vec_init for vector 0) + start.
    let tx_base: u64 = 0x0000_1000_0000;
    let rx_base: u64 = 0x0000_2000_0000;
    program_rings(&*fake, tx_base, rx_base, 256);
    kt_assert_eq!(fake.observed(0x7C00), tx_base as u32);
    kt_assert_eq!(fake.observed(0x7C04), (tx_base >> 32) as u32);
    kt_assert_eq!(fake.observed(0x5B00), rx_base as u32);
    kt_assert_eq!(fake.observed(0x5B04), (rx_base >> 32) as u32);
    kt_assert_eq!(fake.observed(0x7C08), 0x100);
    kt_assert_eq!(fake.observed(0x5B08), 0x100);
    kt_assert_eq!(fake.observed(0x7C10), 0);
    kt_assert_eq!(fake.observed(0x5B18), 2);
    kt_assert_eq!(fake.observed(0x2100), 0x80008000);
    set_rx_tail(&*fake, 0, 255);
    kt_assert_eq!(fake.observed(reg_rx_dma_tail(0)), 255);
    start_hw(&*fake);
    kt_assert_eq!(fake.observed(0x7C08), 0x80000100);
    kt_assert_eq!(fake.observed(0x5B08), 0x80000100);
    kt_assert_eq!(fake.observed(0x5700) & 0x1, 0x1);
    kt_assert_eq!(fake.observed(0x7900) & 0x1, 0x1);
    // hw_atl_fw1x_deinit: speed 0 then MPI_DEINIT (dirty wake set).
    kt_assert!(fw.deinit(&mut hw).is_ok());
    kt_assert_eq!(fake.observed(FAKE_MPI_CONTROL), 0x0200_0000);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_fake_bringup_fw1x_b1);

fn smoke_aqc100_fake_bringup_fw2x_b1() -> TestResult {
    let mut fake = FakeRegs::new();
    fake.set_fw2x();
    fake.fw_version = 0x02000005;
    fake.mpi_state_2x = IrqSafeSpinLock::new(0x200); // Firmware reports 2G5.
    fake.preload_efuse_mac([0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF]);
    let fake = Arc::new(fake);
    let (mut hw, fw) = match fake_bringup(&fake, &HW_ATL_OPS_B0, &crate::pci::HW_ATL_B0_CAPS_AQC107)
    {
        Ok(x) => x,
        Err(e) => return TestResult::Fail(e),
    };
    kt_assert_eq!(fw.name(), "aq_fw_2x_ops");
    kt_assert_eq!(hw.mbox_addr, 0x0010_0000);
    kt_assert_eq!(hw.rpc_addr, 0x0020_0000);
    // FW2x: MPI_CONTROL carries the rate mask, CONTROL2 the FC bits
    // (PAUSE | ASYM_PAUSE from set_state(MPI_INIT), fc FULL) plus
    // CAPS_HI_STATISTICS (bit 30), toggled by hw_init's update_stats.
    kt_assert_eq!(fake.observed(FAKE_MPI_CONTROL), 0xF20);
    kt_assert_eq!(fake.observed(0x36C), 0x4000_0018);
    kt_assert!(fw.update_link_status(&mut hw).is_ok());
    kt_assert_eq!(hw.aq_link_status.mbps, 2500);
    kt_assert_eq!(fake.observed(0x7040), 0x10000);
    kt_assert_eq!(fake.observed(0x5040), 0xF0000);
    kt_assert_eq!(fake.observed(0x5280), 0xE);
    kt_assert_eq!(fake.observed(0x1014), 0x404);
    kt_assert_eq!(fake.observed(0x7B20), 24);
    // aq_fw2x_deinit: rate mask 0, LINK_DROP (bit 22) raised.
    kt_assert!(fw.deinit(&mut hw).is_ok());
    kt_assert_eq!(fake.observed(FAKE_MPI_CONTROL), 0);
    kt_assert_eq!(fake.observed(0x36C) & (1 << 22), 1 << 22);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_fake_bringup_fw2x_b1);

fn smoke_aqc100_fake_bringup_a0() -> TestResult {
    let mut fake = FakeRegs::new();
    fake.fw_version = 0x01050006;
    fake.mif_id = 0x00000001;
    fake.preload_efuse_mac([0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF]);
    let fake = Arc::new(fake);
    let (hw, _fw) = match fake_bringup(&fake, &HW_ATL_OPS_A0, &crate::pci::HW_ATL_A0_CAPS_AQC107) {
        Ok(x) => x,
        Err(e) => return TestResult::Fail(e),
    };
    kt_assert_eq!(hw.chip_features, 0x0180_0011);
    // A0 TX DMA debug ctl writes: 0x800000b8 then 0xb8.
    kt_assert!(fake.logged(0x8920, 0x800000B8));
    kt_assert!(fake.logged(0x8920, 0x000000B8));
    // A0 interrupts use the all-8s general map.
    kt_assert_eq!(fake.observed(0x2180), 0x88888888);
    // A0: 0x7040 zero, no 0x5040 write, VLAN ctl 0x2.
    kt_assert_eq!(fake.observed(0x7040), 0);
    kt_assert!(!fake.logged_any(0x5040));
    kt_assert_eq!(fake.observed(0x5280), 0x2);
    // A0 writes neither PCI_CONTROL6 nor the TX DMA request limit.
    kt_assert!(!fake.logged_any(0x1014));
    kt_assert!(!fake.logged_any(0x7B20));
    kt_assert_eq!(fake.observed(0x54C0), 0);
    kt_assert_eq!(fake.observed(reg_rpf_uc_ctl(0)), 0x80015254);
    kt_assert_eq!(fake.observed(0x5284), 0x88A88100);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_fake_bringup_a0);

/// The legacy interrupt of an A0 also re-enables the error interrupt, of no
/// other chip. The tables have no size, so the linker may give all of them one
/// address: which one it is does not follow from that.
fn smoke_aqc100_a0_is_told_by_type() -> TestResult {
    use crate::hw_atl::b0::HwAtlB0;
    kt_assert_eq!(core::mem::size_of::<HwAtlB0>(), 0);
    kt_assert_eq!(core::mem::align_of::<HwAtlB0>(), 1);
    // SAFETY: a unit struct, without a size or an alignment to keep: any
    // non-null address is a valid reference to one.
    let b0: &'static HwAtlB0 = unsafe { &*core::ptr::from_ref(&HW_ATL_OPS_A0).cast::<HwAtlB0>() };
    let (a0, b0, a2): (&dyn HwOps, &dyn HwOps, &dyn HwOps) =
        (&HW_ATL_OPS_A0, b0, &crate::hw_atl2::hw::HW_ATL2_OPS);
    kt_assert!(a0.is_a0());
    kt_assert!(!b0.is_a0());
    kt_assert!(!a2.is_a0());
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_a0_is_told_by_type);

fn smoke_aqc100_fake_rbl_boot() -> TestResult {
    // ROM boot with a valid exit code boots through the RBL path.
    let fake = FakeRegs::with_boot(FakeBoot::Rbl(0x0001));
    kt_assert!(soft_reset_regs(&fake).is_ok());
    kt_assert!(fake.logged(FAKE_BOOT_EXIT_CODE, FAKE_BOOT_MARKER));
    let fake = Arc::new(FakeRegs::with_boot(FakeBoot::Rbl(0x0001)));
    fake.preload_efuse_mac([0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF]);
    let (hw, _) = match fake_bringup(&fake, &HW_ATL_OPS_B0, &crate::pci::HW_ATL_B0_CAPS_AQC107) {
        Ok(x) => x,
        Err(e) => return TestResult::Fail(e),
    };
    kt_assert!(hw.rbl_enabled);
    // ROM boot with exit code 0xF1A7 means no firmware was detected.
    let fake = FakeRegs::with_boot(FakeBoot::Rbl(0xF1A7));
    kt_assert!(matches!(soft_reset_regs(&fake), Err(NicError::NoFirmware)));
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_fake_rbl_boot);

fn smoke_aqc100_fake_boot_failures() -> TestResult {
    // Neither RBL nor FLB: "Neither RBL nor FLB firmware started",
    // -EOPNOTSUPP.
    let fake = FakeRegs::with_boot(FakeBoot::Neither);
    kt_assert!(matches!(
        soft_reset_regs(&fake),
        Err(NicError::NotSupported)
    ));

    // FW1x DEINIT never lands: the 10 ms poll times out. Park the MPI
    // state at INIT so the frozen transition has to time out.
    let mut fake = FakeRegs::new();
    fake.mpi_state_frozen = true;
    *fake.mpi_state.lock() = 2;
    kt_assert!(matches!(soft_reset_regs(&fake), Err(NicError::FwTimeout)));

    // An unknown firmware generation: initfw refuses (-EOPNOTSUPP).
    let mut fake = FakeRegs::new();
    fake.fw_version = 0x0500_0000;
    let fake = Arc::new(fake);
    let mut hw = fake_hw(&fake, &crate::pci::HW_ATL_B0_CAPS_AQC107);
    kt_assert!(matches!(
        HW_ATL_OPS_B0.hw_prepare(&mut hw),
        Err(NicError::NotSupported)
    ));

    // MIF downloads never complete: the FW2x MAC fetch fails, FW1x
    // falls back to 30:0E:E3:00:XX:XX.
    let mut fake = FakeRegs::new();
    fake.set_fw2x();
    fake.fw_version = 0x02000005;
    fake.mif_stuck = true;
    let fake = Arc::new(fake);
    let mut hw = fake_hw(&fake, &crate::pci::HW_ATL_B0_CAPS_AQC107);
    hw.chip_features = hw_atl_utils_hw_chip_features(0xA);
    kt_assert!(matches!(
        crate::hw_atl::fw2x::AQ_FW_2X_OPS.get_mac_permanent(&mut hw),
        Err(NicError::FwTimeout)
    ));
    let mut fake = FakeRegs::new();
    fake.mif_stuck = true;
    *fake.ucp370.lock() = 0x0000_ABCD;
    let fake = Arc::new(fake);
    let mut hw = fake_hw(&fake, &crate::pci::HW_ATL_B0_CAPS_AQC107);
    hw.chip_features = hw_atl_utils_hw_chip_features(0xA);
    let mac = match AQ_FW_1X_OPS.get_mac_permanent(&mut hw) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("fallback mac"),
    };
    kt_assert_eq!(mac, [0x30, 0x0E, 0xE3, 0x00, 0xAB, 0xCD]);

    // UCP 0x370 zero seeds a fresh value satisfying the seed mask.
    let fake = Arc::new(FakeRegs::new());
    *fake.ucp370.lock() = 0;
    fake.preload_efuse_mac([0, 0, 0, 0, 0, 0]);
    let mut hw = fake_hw(&fake, &crate::pci::HW_ATL_B0_CAPS_AQC107);
    hw.chip_features = hw_atl_utils_hw_chip_features(0xA);
    let mac = match AQ_FW_1X_OPS.get_mac_permanent(&mut hw) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("seeded mac"),
    };
    let seed = *fake.ucp370.lock();
    kt_assert_ne!(seed, 0);
    kt_assert_eq!(seed & 0x02020202, 0x02020202);
    kt_assert_eq!(seed & 0x01010101, 0);
    kt_assert_eq!(mac, fallback_mac(seed));
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_fake_boot_failures);

fn smoke_aqc100_board_table() -> TestResult {
    // aq_pci_probe_get_hw_by_id: D-series rev 1 → hw_atl_ops_a0,
    // rev 2 → hw_atl_ops_b0, B1 parts any revision → hw_atl_ops_b1
    // (= b0); an unknown revision of a D-series part matches nothing.
    let b =
        |d: u16, r: u32| crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, d, r).map(|b| b.ops.name());
    kt_assert_eq!(b(0xD107, 1), Some("hw_atl_ops_a0"));
    kt_assert_eq!(b(0xD107, 2), Some("hw_atl_ops_b0"));
    kt_assert_eq!(b(0xD107, 3), None);
    kt_assert_eq!(b(0x07B1, 0x7F), Some("hw_atl_ops_b0"));
    kt_assert_eq!(b(0x04C0, 0), Some("hw_atl2_ops"));
    kt_assert!(crate::pci::aq_pci_probe_get_hw_by_id(0x8086, 0x07B1, 0).is_none());
    // Caps: A0 MTU 9014 / 4 MSI-X / 1 TC; B0 16352 / 8 / 8, 88 regs;
    // A2 16352, op64bit, 72 regs, priv 1000 bytes; AQC111/112 quirk.
    let a0 = &crate::pci::HW_ATL_A0_CAPS_AQC107;
    kt_assert_eq!(
        (a0.mtu, a0.msix_irqs, a0.tcs_max, a0.txds_min),
        (9014, 4, 1, 40)
    );
    let b0 = &crate::pci::HW_ATL_B0_CAPS_AQC111;
    kt_assert_eq!(
        (
            b0.mtu,
            b0.msix_irqs,
            b0.tcs_max,
            b0.mac_regs_count,
            b0.quirks
        ),
        (16352, 8, 8, 88, 1)
    );
    kt_assert_eq!(crate::pci::HW_ATL_B0_CAPS_AQC100.media_type, 2);
    let a2 = &crate::pci::HW_ATL2_CAPS_AQC113;
    kt_assert_eq!(
        (a2.mtu, a2.op64bit, a2.mac_regs_count, a2.priv_data_len),
        (16352, true, 72, 1000)
    );
    kt_assert_eq!(
        (a2.rxds_max, a2.rxds_min, a2.hw_alive_check_addr),
        (8184, 40, 0x10)
    );
    kt_assert_eq!(crate::pci::AQ_PCI_TBL.len(), 25);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc100", smoke_aqc100_board_table);

// ---------------------------------------------------------------------------
// Multi-instance cookie dispatch (no-silicon branch in CI)
// ---------------------------------------------------------------------------

fn smoke_aqc100_multi_instance_cookie_dispatch() -> TestResult {
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{devices, BusKind};
    // SAFETY: the kernel-test runner executes post-boot; the enumerator
    // only reads config words of the standard MMCONFIG window.
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let n = devices()
        .iter()
        .filter(|d| {
            matches!(&d.kind, BusKind::Pcie { .. })
                && d.id.vendor == 0x1D6A
                && ALL_DEV_IDS.contains(&d.id.device)
        })
        .count();
    if n == 0 {
        kt_assert_eq!(instance_count(), 0);
        kt_assert!(controller(0).is_none());
        kt_assert!(!is_probed());
        kt_assert!(with_controller(0, |c| c.ifname()).is_none());
        aqc100_detach(0);
        aqc100_detach(usize::MAX);
        kt_assert_eq!(instance_count(), 0);
        let frame = [0u8; 64];
        kt_assert!(aqc100_send_frame(0, &frame, narf_net::TxMeta::plain()).is_err());
        return TestResult::Pass;
    }
    // Live silicon: the aqc113 smoke exercises the shared probe /
    // routing / remove path; here only the family view is checked.
    narf_bus::driver_match::__reset_for_test();
    register_pci_driver();
    let _ = narf_bus::probe_all_pci(&narf_bus::bootstrap_registry_authority());
    kt_assert_eq!(instance_count(), n);
    let names: Vec<&str> = (0..n)
        .filter_map(|i| controller(i).map(|c| c.ifname()))
        .collect();
    kt_assert_eq!(names.len(), n);
    aqc100_detach(0);
    kt_assert_eq!(instance_count(), n - 1);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc100",
    smoke_aqc100_multi_instance_cookie_dispatch
);
