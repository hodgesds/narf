// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.
// Linux sources for portions of this file:
// - drivers/net/ethernet/aquantia/atlantic/aq_nic.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_nic.c
//   Original authors: aQuantia Corporation, Marvell International Ltd
// Modified for NARF. Attribution updated 2026-12-04.

//! aqc113 driver smokes — co-located per project convention.
//!
//! Fixture discipline: every expected value below is transcribed
//! from the Linux atlantic sources (`drivers/net/ethernet/aquantia/
//! atlantic/`, 7.4-rc5), never from the implementation's constants.
//! The fake device carries its own address table and bit definitions
//! (`FAKE_*` literals, each cited), and the pure tests assert
//! hand-computed literals. A driver bug in an address or bit therefore
//! fails the test instead of passing against a mirror of itself.
//!
//! The conversation tests drive the real `hw_atl2_ops` /
//! `aq_a2_fw_ops` through an `AqHw` over the fake, and the
//! state-machine tests drive `aq_nic.c`'s
//! `cfg_start → ndev_prepare → init → start → service_task → stop →
//! deinit` cycle the same way.

#![cfg(target_arch = "x86_64")]

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{
    build_link_options, build_rx_desc, build_tx_desc, decode_fw_version, decode_mac_from_shared,
    decode_rx_wb, fw_version_word, link_rate_to_mbps, link_sample, mac_is_invalid, name_for,
    speed_mask_for, FilterCaps, LinkStatus, RxCsumResult, RxDesc, RxdWb, TxDesc, AQC_DEV_113,
    AQC_DEV_113C, AQC_DEV_113CA, AQC_DEV_113CS, AQC_DEV_113DEV, AQC_DEV_114CS, AQC_DEV_115C,
    AQC_DEV_116C, AQC_VENDOR, RING_LEN, RX_BUF_LEN,
};
use crate::hw::{AqHw, FwState, HwOps, NicError, RegIo};
use crate::hw_atl::b0;
use crate::hw_atl::b0::ring as b0ring;
use crate::hw_atl2::hw::HW_ATL2_OPS;
use crate::nic::{AqNic, AqNicInner, CarrierEvent};
use narf_lib::tcb_arena::TcbArc;

// ── Spec literals (transcribed from Linux atlantic; independent ────
// of the driver's constants — a mismatch between the two sides is
// a test failure, by design.

/// `HW_ATL2_MIF_BOOT_REG_ADR` (`hw_atl2_llh_internal.h`).
const FAKE_MIF_BOOT: u64 = 0x3040;
/// `HW_ATL2_MCP_HOST_REQ_INT_ADR`.
const FAKE_MIF_HOST_REQ_INT: u64 = 0x0F00;
/// `HW_ATL2_MCP_HOST_REQ_INT_CLR_ADR`.
const FAKE_MIF_HOST_REQ_INT_CLR: u64 = 0x0F08;
/// `HW_ATL2_MIF_SHARED_BUFFER_IN_ADR(dword)`.
const FAKE_MIF_SHARED_IN: u64 = 0x12000;
/// `HW_ATL2_MIF_SHARED_BUFFER_OUT_ADR(dword)`.
const FAKE_MIF_SHARED_OUT: u64 = 0x13000;
/// `HW_ATL2_MIF_HOST_FINISHED_WRITE_ADR`.
const FAKE_MIF_HOST_FINISHED_WRITE: u64 = 0x0E00;
/// `HW_ATL2_MIF_MCP_FINISHED_READ_ADR`.
const FAKE_MIF_MCP_FINISHED_READ: u64 = 0x0E04;
/// Boot bits (`hw_atl2_utils.c`): REBOOT 0, STARTED 24,
/// CRASH 27, CODE_FAILED 28, FW_INIT_FAILED 29, COMPLETE 31.
const FAKE_BOOT_REQ_REBOOT: u32 = 1 << 0;
const FAKE_BOOT_STARTED: u32 = 1 << 24;
const FAKE_BOOT_CODE_FAILED: u32 = 1 << 28;
const FAKE_BOOT_COMPLETE: u32 = 1 << 31;
/// `HW_ATL2_MCP_HOST_REQ_INT_READY`.
const FAKE_HOST_REQ_READY: u32 = 1 << 0;
/// TX DMA q0 regs (`hw_atl_llh_internal.h`).
const FAKE_TX_BASE_LSW: u64 = 0x7C00;
const FAKE_TX_BASE_MSW: u64 = 0x7C04;
const FAKE_TX_CTL: u64 = 0x7C08;
const FAKE_TX_TAIL: u64 = 0x7C10;
const FAKE_TX_WRB_THRESH: u64 = 0x7C18;
/// RX DMA q0 regs.
const FAKE_RX_BASE_LSW: u64 = 0x5B00;
const FAKE_RX_BASE_MSW: u64 = 0x5B04;
const FAKE_RX_CTL: u64 = 0x5B08;
const FAKE_RX_TAIL: u64 = 0x5B10;
const FAKE_RX_BUF_SIZE: u64 = 0x5B18;
/// Writeback-IRQ enables.
const FAKE_TDM_WRB_EN: u64 = 0x7B40;
const FAKE_RDM_WRB_EN: u64 = 0x5A30;
/// Packet-buffer enables.
const FAKE_TPB_TX_BUF: u64 = 0x7900;
const FAKE_RPB_RX_BUF: u64 = 0x5700;
/// Interrupt block.
const FAKE_IRQ_GLB_CTL: u64 = 0x2300;
const FAKE_ITR_IAMRLSW: u64 = 0x2090;
const FAKE_GEN_IRQ_MAP0: u64 = 0x2180;
const FAKE_ITR_MAP_Q0: u64 = 0x2100;
/// RPF registers.
const FAKE_RPF_MCST_MSK: u64 = 0x5270;
const FAKE_RPF_MCST_FLR0: u64 = 0x5250;
const FAKE_RPF_VLAN_TPID: u64 = 0x5284;
const FAKE_RPF_VLAN_CTL: u64 = 0x5280;
const FAKE_RPF_BC: u64 = 0x5100;
const FAKE_RPF_NEW_EN: u64 = 0x5104;
/// `HW_ATL_GLB_CPU_SEM_ADR(HW_ATL2_FW_SM_ACT_RSLVR = 3)`: the Action
/// Resolver Table semaphore; the fake firmware always grants it (reads 1).
const FAKE_SEM_ACT_RSLVR: u64 = 0x3AC;
/// RPF L2 unicast filter `f`: DAFLSW `0x5110 + f*8`, CTL `0x5114 + f*8`.
const fn fake_rpf_uc_daflsw(f: u64) -> u64 {
    0x5110 + f * 8
}
const fn fake_rpf_uc_ctl(f: u64) -> u64 {
    0x5114 + f * 8
}

// ── Stage 1: PCI match table ───────────────────────────────────────

fn smoke_aqc113_pci_match_table() -> TestResult {
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    super::register_pci_driver();
    let registered = registered_pci_drivers();
    for did in [
        AQC_DEV_113DEV,
        AQC_DEV_113,
        AQC_DEV_116C,
        AQC_DEV_115C,
        AQC_DEV_113C,
        AQC_DEV_113CA,
        AQC_DEV_114CS,
        AQC_DEV_113CS,
    ] {
        let matched = registered.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor: AQC_VENDOR, device,
            } if device == did)
        });
        if !matched {
            return TestResult::Fail("aqc113 PCI match table missing a device id");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_pci_match_table);

fn smoke_aqc113_name_and_speed_for_known_ids() -> TestResult {
    if name_for(AQC_DEV_113) != "aqc113" {
        return TestResult::Fail("aqc113 name");
    }
    if name_for(AQC_DEV_113CS) != "aqc113cs" {
        return TestResult::Fail("aqc113cs name");
    }
    if name_for(AQC_DEV_115C) != "aqc115c" {
        return TestResult::Fail("aqc115c name");
    }
    if name_for(0xFFFF) != "aqc113" {
        return TestResult::Fail("default name");
    }
    // Caps from hw_atl2.c: 113 = 10G/5G/2.5G/1G/100M/10M (0x3F),
    // 115C = 2.5G max (0x3C), 116C = 1G max (0x38).
    if speed_mask_for(AQC_DEV_113) != 0x3F {
        return TestResult::Fail("aqc113 speed mask != 0x3F");
    }
    if speed_mask_for(AQC_DEV_115C) != 0x3C {
        return TestResult::Fail("aqc115c speed mask != 0x3C");
    }
    if speed_mask_for(AQC_DEV_116C) != 0x38 {
        return TestResult::Fail("aqc116c speed mask != 0x38");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc113_name_and_speed_for_known_ids
);

// ── Stage 2: firmware mailbox decode ───────────────────────────────

fn smoke_aqc113_mac_decode_from_shared() -> TestResult {
    // MAC 52:54:00:AB:CD:EF in the IN buffer's MAC dwords:
    // dword0 LE bytes [52,54,00,AB] = 0xAB005452,
    // dword1 LE bytes [CD,EF,00,00] = 0x0000EFCD (Linux copies the
    // dwords in memory order: ether_addr_copy of mac_address[2]).
    let mac = match decode_mac_from_shared(&[0xAB00_5452, 0x0000_EFCD]) {
        Some(m) => m,
        None => return TestResult::Fail("decode_mac_from_shared returned None"),
    };
    if mac != [0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF] {
        return TestResult::Fail("MAC bytes did not match shared-buffer input");
    }
    if mac_is_invalid(mac) {
        return TestResult::Fail("valid MAC flagged as invalid");
    }
    if !mac_is_invalid([0; 6]) || !mac_is_invalid([0xFF; 6]) {
        return TestResult::Fail("invalid MAC sentinels not flagged");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_mac_decode_from_shared);

fn smoke_aqc113_fw_version_decode() -> TestResult {
    // Version dword 0: bundle major 1, minor 2, build 0x0345 →
    // LE bytes [01,02,45,03] = 0x03450201.
    let (major, minor, build) = decode_fw_version(&[0x0345_0201, 0, 0, 0]);
    if major != 1 || minor != 2 || build != 0x0345 {
        return TestResult::Fail("fw version fields wrong");
    }
    // Linux's get_fw_version returns major<<24|minor<<16|build.
    if fw_version_word(&[0x0345_0201, 0, 0, 0]) != 0x0102_0345 {
        return TestResult::Fail("fw version word != 0x01020345");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_fw_version_decode);

fn smoke_aqc113_filter_caps_decode() -> TestResult {
    // filter_caps_s bytes: [l2_base|flex, l2_count, etht_base,
    // etht_count, vlan_base, vlan_count, l3_ip4, l3_ip6, l4,
    // l4_flex, rslv_base, rslv_count]. l2_base 2, l2_count 38,
    // rslv_base 5, rslv_count 8 →
    // dword0 = 0x00002602, dword1 = 0, dword2 = 0x08050000.
    let caps = FilterCaps::decode(&[0x0000_2602, 0x0000_0000, 0x0805_0000]);
    if caps.l2_base_index != 2 {
        return TestResult::Fail("l2_base_index != 2");
    }
    if caps.l2_count != 38 {
        return TestResult::Fail("l2_count != 38");
    }
    if caps.rslv_base_index != 5 || caps.rslv_count != 8 {
        return TestResult::Fail("rslv base/count wrong");
    }
    if caps.art_base_index() != 40 || caps.art_count() != 64 {
        return TestResult::Fail("ART base/count != 40/64");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_filter_caps_decode);

fn smoke_aqc113_link_status_decode() -> TestResult {
    // 2.5G full duplex: byte0 = rate 4 << 4 = 0x40, byte1 = duplex
    // bit 3 = 0x08 → word 0x00000840.
    let up = LinkStatus::decode(0x0000_0840);
    if !up.carrier || up.mbps != 2500 || !up.full_duplex {
        return TestResult::Fail("2.5G full-duplex decode wrong");
    }
    // 10G half duplex: byte0 = 0x60, byte1 = 0x00.
    let ten = LinkStatus::decode(0x0000_0060);
    if !ten.carrier || ten.mbps != 10000 || ten.full_duplex {
        return TestResult::Fail("10G half-duplex decode wrong");
    }
    // Down: rate 0 → no carrier, 0 Mbps.
    let down = LinkStatus::decode(0x0000_0000);
    if down.carrier || down.mbps != 0 {
        return TestResult::Fail("down link decoded as up");
    }
    // Tampered: undefined rate 7 → 0 Mbps, no carrier.
    if link_rate_to_mbps(7) != 0 || LinkStatus::decode(0x0000_0070).carrier {
        return TestResult::Fail("undefined rate 7 decoded as up");
    }
    // Publication: up sample carries speed + duplex, down drops them.
    let sample = link_sample(up);
    if !sample.carrier || sample.speed_mbps != Some(2500) {
        return TestResult::Fail("link sample wrong");
    }
    if link_sample(down).carrier {
        return TestResult::Fail("down sample reports carrier");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_link_status_decode);

fn smoke_aqc113_link_options_build() -> TestResult {
    // Full mask 0x3F: byte0 link_up = 0x01, byte1 all rates = 0xFF,
    // byte2 EEE = 0x00, byte3 pause_rx|pause_tx = 0x03.
    if build_link_options(0x3F) != 0x0300_FF01 {
        return TestResult::Fail("full-mask link_options != 0x0300FF01");
    }
    // AQC116C mask 0x38 (1G/100M/10M): byte1 = 0x07.
    if build_link_options(0x38) != 0x0300_0701 {
        return TestResult::Fail("116C link_options != 0x03000701");
    }
    // 10G-only: byte1 = 0x80.
    if build_link_options(0x01) != 0x0300_8001 {
        return TestResult::Fail("10G-only link_options != 0x03008001");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_link_options_build);

// ── Stage 3: descriptor layout (byte-exact) ────────────────────────

fn smoke_aqc113_tx_desc_layout() -> TestResult {
    if core::mem::size_of::<TxDesc>() != 16 {
        return TestResult::Fail("TxDesc not 16 bytes");
    }
    if core::mem::align_of::<TxDesc>() != 16 {
        return TestResult::Fail("TxDesc not 16-byte aligned");
    }
    // Frame 1514 bytes at phys 0x0000123456789ABC.
    // ctl = (1514<<4 & 0xFFFF0) | TYPE_TXD | EOP | WB
    //     = 0x5EA0 | 0x1 | 0x200000 | 0x8000000 = 0x08205EA1.
    // ctl2 = (1514<<14) & 0xFFFFC000 = 0x017A8000.
    let d = build_tx_desc(0, 0x0000_1234_5678_9ABC, 1514);
    let mut bytes = [0u8; 16];
    // SAFETY: TxDesc is 16 bytes; copying it out is a plain read.
    unsafe {
        core::ptr::copy_nonoverlapping(&d as *const TxDesc as *const u8, bytes.as_mut_ptr(), 16);
    }
    let expected: [u8; 16] = [
        0xBC, 0x9A, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, // buf_addr LE
        0xA1, 0x5E, 0x20, 0x08, // ctl LE
        0x00, 0x80, 0x7A, 0x01, // ctl2 LE
    ];
    if bytes != expected {
        return TestResult::Fail("TxDesc bytes do not match the spec layout");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_tx_desc_layout);

fn smoke_aqc113_rx_desc_layout() -> TestResult {
    // RXD: buf_addr + hdr_addr 0, no flags (availability is the
    // tail pointer, not an OWN bit).
    let d = build_rx_desc(3, 0x0000_0000_ABCD_1000);
    let mut bytes = [0u8; 16];
    // SAFETY: RxDesc is 16 bytes; copying it out is a plain read.
    unsafe {
        core::ptr::copy_nonoverlapping(&d as *const RxDesc as *const u8, bytes.as_mut_ptr(), 16);
    }
    let expected: [u8; 16] = [
        0x00, 0x10, 0xCD, 0xAB, 0x00, 0x00, 0x00, 0x00, // buf_addr LE
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // hdr_addr
    ];
    if bytes != expected {
        return TestResult::Fail("RxDesc bytes do not match the spec layout");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_rx_desc_layout);

fn smoke_aqc113_rx_wb_decode() -> TestResult {
    // (a) TCP checksum OK: type L4-enable (bit 20) = 0x100000,
    // pkt_type TCP (0); status DD|EOP = 0x3, rx_stat bit 3 set
    // (L4 verified) → status = 0x3 | (0x8 << 2) = 0x23.
    let ok = decode_rx_wb(
        &RxdWb {
            type_: 0x0010_0000,
            rss_hash: 0,
            status: 0x0023,
            pkt_len: 100,
            next_desc_ptr: 0,
            vlan: 0,
        },
        RX_BUF_LEN as u32,
    );
    if ok.len != 100 || ok.csum != RxCsumResult::Ok || ok.error || !ok.is_eop {
        return TestResult::Fail("TCP-OK writeback misdecoded");
    }
    // (b) UDP checksum fail: pkt_type UDP (4 << 4), rx_stat bit 2
    // set → status = 0x3 | (0x4 << 2) = 0x13.
    let fail = decode_rx_wb(
        &RxdWb {
            type_: 0x0010_0040,
            rss_hash: 0,
            status: 0x0013,
            pkt_len: 200,
            next_desc_ptr: 0,
            vlan: 0,
        },
        RX_BUF_LEN as u32,
    );
    if fail.csum != RxCsumResult::Fail || fail.error {
        return TestResult::Fail("UDP-fail writeback misdecoded");
    }
    // (c) MAC error: rx_stat bit 0 → status = 0x3 | (0x1 << 2).
    let mac_err = decode_rx_wb(
        &RxdWb {
            type_: 0,
            rss_hash: 0,
            status: 0x0007,
            pkt_len: 64,
            next_desc_ptr: 0,
            vlan: 0,
        },
        RX_BUF_LEN as u32,
    );
    if !mac_err.error {
        return TestResult::Fail("MAC-error writeback not flagged");
    }
    // (d) Small packet (60 B) with IP+TCP error bits set: the
    // Linux workaround clears the error verdict → None.
    let small = decode_rx_wb(
        &RxdWb {
            type_: 0x0010_0000,
            rss_hash: 0,
            status: 0x001B, // DD|EOP + rx_stat 0x6
            pkt_len: 60,
            next_desc_ptr: 0,
            vlan: 0,
        },
        RX_BUF_LEN as u32,
    );
    if small.csum != RxCsumResult::None {
        return TestResult::Fail("small-packet workaround not applied");
    }
    // (e) EOP length wrap: pkt_len == frame_max → len = frame_max.
    let wrap = decode_rx_wb(
        &RxdWb {
            type_: 0,
            rss_hash: 0,
            status: 0x0003,
            pkt_len: 2048,
            next_desc_ptr: 0,
            vlan: 0,
        },
        RX_BUF_LEN as u32,
    );
    if wrap.len != 2048 || !wrap.is_eop {
        return TestResult::Fail("EOP length wrap wrong");
    }
    // (f) Non-EOP fragment: len capped at frame_max, not EOP.
    let frag = decode_rx_wb(
        &RxdWb {
            type_: 0,
            rss_hash: 0,
            status: 0x0001,
            pkt_len: 2048,
            next_desc_ptr: 7,
            vlan: 0,
        },
        RX_BUF_LEN as u32,
    );
    if frag.is_eop || frag.len != 2048 {
        return TestResult::Fail("non-EOP fragment misdecoded");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_rx_wb_decode);

fn smoke_aqc113_register_offsets() -> TestResult {
    // TX DMA q0/q1 strides (0x40) and RX DMA q0/q2 strides (0x20).
    if b0::reg_tx_dma_base_lsw(0) != 0x7C00 || b0::reg_tx_dma_base_lsw(1) != 0x7C40 {
        return TestResult::Fail("TX base LSW stride wrong");
    }
    if b0::reg_tx_dma_tail(0) != 0x7C10 || b0::reg_tx_dma_head(0) != 0x7C0C {
        return TestResult::Fail("TX tail/head wrong");
    }
    if b0::reg_rx_dma_base_lsw(2) != 0x5B40 || b0::reg_rx_dma_tail(3) != 0x5B70 {
        return TestResult::Fail("RX base/tail stride wrong");
    }
    if b0::reg_rx_dma_buf_size(0) != 0x5B18 {
        return TestResult::Fail("RX buf-size reg wrong");
    }
    // RPF L2 unicast filter stride (0x8).
    if b0::reg_rpf_uc_daflsw(5) != 0x5138 || b0::reg_rpf_uc_ctl(5) != 0x513C {
        return TestResult::Fail("RPF UC stride wrong");
    }
    // ITR map fields for queue 0 (even) and queue 1 (odd).
    if b0ring::itr_map_tx_field(0) != (0x2100, 0x1F00_0000, 24) {
        return TestResult::Fail("ITR TX field q0 wrong");
    }
    if b0ring::itr_map_rx_field(1) != (0x2100, 0x0000_001F, 0) {
        return TestResult::Fail("ITR RX field q1 wrong");
    }
    if b0ring::itr_map_tx_en_bit(0) != (1 << 31) || b0ring::itr_map_rx_en_bit(1) != (1 << 7) {
        return TestResult::Fail("ITR map-enable bits wrong");
    }
    // MAC filter words: h = mac[0]<<8|mac[1], l = mac[2..5] BE.
    let (l, h) = b0::mac_filter_words([0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF]);
    if h != 0x5254 || l != 0x00AB_CDEF {
        return TestResult::Fail("MAC filter words wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_register_offsets);

// ── Stage 4: the hw_atl2_ops conversation ──────────────────────────
// The fake models the device side of the Atlantic conversation from
// the Linux sources: MIF boot handshake, shared-buffer mailbox with
// transaction counters, RPF filter registers, descriptor ring
// registers. It answers only on its own `FAKE_*` addresses — if the
// driver writes a wrong address, the handshake times out and the
// test fails.

/// Fake boot outcomes.
const FAKE_BOOT_OK: u32 = 0;
const FAKE_BOOT_FAIL: u32 = 1;
const FAKE_BOOT_NO_FW: u32 = 2;

struct FakeRegs {
    regs: IrqSafeSpinLock<Vec<(u64, u32)>>,
    sh_in: IrqSafeSpinLock<Vec<u32>>,
    sh_out: IrqSafeSpinLock<Vec<u32>>,
    log: IrqSafeSpinLock<Vec<(u64, u32)>>,
    boot_mode: IrqSafeSpinLock<u32>,
    /// Every read returns all-ones (surprise removal).
    unplugged: IrqSafeSpinLock<bool>,
}

impl FakeRegs {
    fn new() -> Self {
        Self {
            regs: IrqSafeSpinLock::new(Vec::new()),
            sh_in: IrqSafeSpinLock::new(alloc::vec![0; 16]),
            sh_out: IrqSafeSpinLock::new(alloc::vec![0; 512]),
            log: IrqSafeSpinLock::new(Vec::new()),
            boot_mode: IrqSafeSpinLock::new(FAKE_BOOT_OK),
            unplugged: IrqSafeSpinLock::new(false),
        }
    }

    fn set_boot_mode(&self, mode: u32) {
        *self.boot_mode.lock() = mode;
    }

    /// Preload the firmware's shared OUT buffer the way a booted
    /// AQC113 would present it (transaction counter stable at 1,
    /// FW 1.0 build 0x1234, 2.5G full-duplex link, filter caps
    /// l2_base 2 / 38 filters / rslv base 5 / count 8).
    fn preload_fw_out(&self) {
        let mut out = self.sh_out.lock();
        out[0] = 0x0001_0001;
        out[1] = 0x1234_0001;
        out[5] = 0x0000_0840;
        out[477] = 0x0000_2602;
        out[478] = 0;
        out[479] = 0x0805_0000;
    }

    /// Preload the firmware's shared IN buffer with the permanent
    /// MAC 52:54:00:AB:CD:EF (dwords 2–3).
    fn preload_fw_in_mac(&self) {
        let mut sh_in = self.sh_in.lock();
        sh_in[2] = 0xAB00_5452;
        sh_in[3] = 0x0000_EFCD;
    }

    fn bank_read(&self, off: u64) -> u32 {
        self.regs
            .lock()
            .iter()
            .find(|(a, _)| *a == off)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }

    fn bank_write(&self, off: u64, value: u32) {
        let mut regs = self.regs.lock();
        if let Some(slot) = regs.iter_mut().find(|(a, _)| *a == off) {
            slot.1 = value;
        } else {
            regs.push((off, value));
        }
    }

    /// Current value of a register as the driver would observe it.
    fn observed(&self, off: u64) -> u32 {
        self.read32(off)
    }

    /// True when the write log contains exactly this write.
    fn logged(&self, off: u64, value: u32) -> bool {
        self.log
            .lock()
            .iter()
            .any(|(a, v)| *a == off && *v == value)
    }
}

impl RegIo for FakeRegs {
    fn read32(&self, off: u64) -> u32 {
        if *self.unplugged.lock() {
            return 0xFFFF_FFFF;
        }
        if (FAKE_MIF_SHARED_IN..FAKE_MIF_SHARED_IN + 16 * 4).contains(&off) {
            let idx = ((off - FAKE_MIF_SHARED_IN) / 4) as usize;
            return self.sh_in.lock()[idx];
        }
        if (FAKE_MIF_SHARED_OUT..FAKE_MIF_SHARED_OUT + 512 * 4).contains(&off) {
            let idx = ((off - FAKE_MIF_SHARED_OUT) / 4) as usize;
            return self.sh_out.lock()[idx];
        }
        if off == FAKE_SEM_ACT_RSLVR {
            return 1;
        }
        self.bank_read(off)
    }

    fn write32(&self, off: u64, value: u32) {
        self.log.lock().push((off, value));
        if (FAKE_MIF_SHARED_IN..FAKE_MIF_SHARED_IN + 16 * 4).contains(&off) {
            let idx = ((off - FAKE_MIF_SHARED_IN) / 4) as usize;
            self.sh_in.lock()[idx] = value;
            return;
        }
        if off == FAKE_MIF_BOOT && value & FAKE_BOOT_REQ_REBOOT != 0 {
            // Fake firmware boots instantly on a REBOOT request.
            let boot = match *self.boot_mode.lock() {
                FAKE_BOOT_FAIL => FAKE_BOOT_STARTED | FAKE_BOOT_CODE_FAILED,
                FAKE_BOOT_NO_FW => FAKE_BOOT_STARTED,
                _ => FAKE_BOOT_STARTED | FAKE_BOOT_COMPLETE,
            };
            self.bank_write(FAKE_MIF_BOOT, boot);
            if *self.boot_mode.lock() == FAKE_BOOT_NO_FW {
                self.bank_write(FAKE_MIF_HOST_REQ_INT, FAKE_HOST_REQ_READY);
            }
            return;
        }
        self.bank_write(off, value);
    }
}

/// `fw_interface_in.link_control` mode (bits [3:0]) after
/// `aq_a2_fw_deinit`: `AQ_HOST_MODE_SHUTDOWN` = 4.
const FAKE_HOST_MODE_SHUTDOWN: u32 = 4;
/// `HW_ATL_ITR_IMSRLSW_ADR` / `HW_ATL_ITR_IMCRLSW_ADR`.
const FAKE_ITR_IMSR: u64 = 0x2060;
const FAKE_ITR_IMCR: u64 = 0x2070;
/// `HW_ATL_TDM_DESCDHD_ADR(0)`.
const FAKE_TX_HEAD: u64 = 0x7C0C;

/// The `hw_atl_boards[]` entry for an AQC113.
fn aqc113_board() -> &'static crate::pci::AqBoardRevision {
    crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x04C0, 0).expect("AQC113 board entry")
}

/// An `aq_hw_s` over `fake` with the AQC113 caps and the
/// `aq_nic_cfg_start` defaults for one CPU / one IRQ vector.
fn fake_hw(fake: &Arc<FakeRegs>) -> AqHw {
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let mut inner = AqNicInner::new(AqHw::new(regs, aqc113_board().caps), &HW_ATL2_OPS, 1);
    inner.aq_nic_cfg_start(3, 1, (0xFFFF, 0, 0), false);
    inner.hw
}

fn smoke_aqc113_fake_bringup_conversation() -> TestResult {
    let fake = Arc::new(FakeRegs::new());
    fake.preload_fw_out();
    fake.preload_fw_in_mac();
    let mut hw = fake_hw(&fake);
    let ops: &dyn HwOps = &HW_ATL2_OPS;

    // 1. aq_nic_hw_prepare: MIF reboot, then initfw → aq_a2_fw_init
    //    (filter caps + ACTIVE + jumbo MTU).
    if ops.hw_soft_reset(&mut hw).is_err() {
        return TestResult::Fail("hw_soft_reset failed against the fake firmware");
    }
    let fw = match ops.hw_prepare(&mut hw) {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("hw_prepare failed against the fake firmware"),
    };
    if fw.name() != "aq_a2_fw_ops" {
        return TestResult::Fail("hw_prepare did not bind aq_a2_fw_ops");
    }
    match &hw.priv_data {
        crate::hw::AqHwPriv::Atl2(p) => {
            if p.l2_filters_base_index != 2 || p.l2_filter_count != 38 {
                return TestResult::Fail("filter caps misread from the fake");
            }
            if p.art_base_index != 40 || p.art_count != 64 {
                return TestResult::Fail("ART base/count misread from the fake");
            }
        }
        _ => return TestResult::Fail("AQC113 hw has no hw_atl2_priv"),
    }
    if fake.observed(FAKE_MIF_SHARED_IN) != 16352 {
        return TestResult::Fail("FW MTU != 16352 in the shared IN buffer");
    }
    if fake.observed(FAKE_MIF_SHARED_IN + 4 * 4) & 0xF != 1 {
        return TestResult::Fail("link_control.mode != ACTIVE");
    }
    // 2. Version (bundle 1.0 build 0x1234) + ANTIGUA + MAC.
    if hw.fw_ver_actual != 0x0100_1234 {
        return TestResult::Fail("fw version != 0x01001234");
    }
    if hw.chip_features & 0x0800_0000 == 0 {
        return TestResult::Fail("ATL_HW_CHIP_ANTIGUA not set by initfw");
    }
    let mac = match fw.get_mac_permanent(&mut hw) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("get_mac_permanent failed"),
    };
    if mac != [0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF] {
        return TestResult::Fail("permanent MAC misread from the fake");
    }
    // 3. aq_nic_init: hw_reset (MIF reboot + fw init + MPI_RESET), then
    //    hw_init (TX/RX path, MAC filter, link speed + MPI_INIT,
    //    interrupts).
    if ops.hw_reset(&mut hw).is_err() {
        return TestResult::Fail("hw_reset failed against the fake firmware");
    }
    if ops.hw_init(&mut hw, &mac).is_err() {
        return TestResult::Fail("hw_init failed against the fake firmware");
    }
    // 4. Rings (aq_vec_init for vector 0, fake phys addresses) + start.
    b0ring::program_rings(
        &*fake,
        0x0000_0001_0000_0000,
        0x0000_0002_0000_0000,
        RING_LEN as u32,
    );
    b0ring::set_rx_tail(&*fake, 0, (RING_LEN - 1) as u32);
    b0ring::start_hw(&*fake);

    // ── Assert the exact conversation (hand-computed literals) ──
    if fake.observed(FAKE_TX_BASE_LSW) != 0x0000_0000
        || fake.observed(FAKE_TX_BASE_MSW) != 0x0000_0001
    {
        return TestResult::Fail("TX ring base wrong");
    }
    if fake.observed(FAKE_RX_BASE_LSW) != 0x0000_0000
        || fake.observed(FAKE_RX_BASE_MSW) != 0x0000_0002
    {
        return TestResult::Fail("RX ring base wrong");
    }
    // Ring controls: LEN field (256/8)<<3 = 0x100, EN set by start.
    if fake.observed(FAKE_TX_CTL) != 0x8000_0100 {
        return TestResult::Fail("TX ctl != EN|LEN(0x80000100)");
    }
    if fake.observed(FAKE_RX_CTL) != 0x8000_0100 {
        return TestResult::Fail("RX ctl != EN|LEN(0x80000100)");
    }
    if fake.observed(FAKE_TX_TAIL) != 0 {
        return TestResult::Fail("TX tail != 0");
    }
    if fake.observed(FAKE_RX_TAIL) != 255 {
        return TestResult::Fail("RX tail != 255 (reserve-one violated)");
    }
    if fake.observed(FAKE_RX_BUF_SIZE) != 2 {
        return TestResult::Fail("RX buf-size != 2");
    }
    if fake.observed(FAKE_TDM_WRB_EN) != 0x2 || fake.observed(FAKE_RDM_WRB_EN) != 0x4 {
        return TestResult::Fail("TX/RX writeback-IRQ enables wrong");
    }
    // 0x7900: TX buffer enable bit 0 (hw_atl_b0_hw_start), scope insert
    // bit 2 (hw_atl2_hw_init_tx_path's hw_atl_tpb_tx_path_scp_ins_en_set)
    // and TC→queue random map bit 9 (hw_atl2_hw_queue_to_tc_map_set);
    // TC mode bit 8 is 0 (8 TCs) and the clock gate bit 5 is written 0.
    // 0x5700: RX buffer enable bit 0 plus RX flow control mode 1 in
    // bits [5:4] (hw_atl_rpb_rx_flow_ctl_mode_set); RX TC mode bit 8 is 0.
    if fake.observed(FAKE_TPB_TX_BUF) != 0x205 || fake.observed(FAKE_RPB_RX_BUF) != 0x11 {
        return TestResult::Fail("TX/RX packet-buffer enables wrong");
    }
    // Interrupt block: IGCR[MSIX][single vector] 0x20000022, auto-mask
    // all ones, GEN map0 0x88880000, ITR map q0 TX-en bit 31 + RX-en 15.
    if fake.observed(FAKE_IRQ_GLB_CTL) != 0x2000_0022 {
        return TestResult::Fail("IRQ global ctl != 0x20000022");
    }
    if fake.observed(FAKE_ITR_IAMRLSW) != 0xFFFF_FFFF {
        return TestResult::Fail("IRQ auto-mask != all ones");
    }
    if fake.observed(FAKE_GEN_IRQ_MAP0) != 0x8888_0000 {
        return TestResult::Fail("GEN IRQ map0 != 0x88880000");
    }
    if fake.observed(FAKE_ITR_MAP_Q0) != ((1 << 31) | (1 << 15)) {
        return TestResult::Fail("ITR map q0 != TX-en|RX-en");
    }
    if fake.observed(FAKE_RPF_MCST_MSK) != 0 || fake.observed(FAKE_RPF_MCST_FLR0) != 0x10FFF {
        return TestResult::Fail("multicast filter wrong");
    }
    if fake.observed(FAKE_RPF_VLAN_TPID) != 0x88A8_8100 {
        return TestResult::Fail("VLAN TPID != 0x88A88100");
    }
    if fake.observed(FAKE_RPF_VLAN_CTL) != 0xE {
        return TestResult::Fail("VLAN ctl != 0xE");
    }
    if fake.observed(FAKE_RPF_BC) != 0xFFFF_1000 {
        return TestResult::Fail("broadcast filter != 0xFFFF1000");
    }
    if fake.observed(FAKE_RPF_NEW_EN) != (1 << 11) {
        return TestResult::Fail("RPF new-enable != bit 11");
    }
    // MAC filter 2: DAFLSW 0x00ABCDEF, CTL = EN | DAFMSW 0x5254 |
    // ACT HOST<<16 | TAG 1<<22 = 0x80415254.
    if fake.observed(fake_rpf_uc_daflsw(2)) != 0x00AB_CDEF {
        return TestResult::Fail("MAC filter LSW wrong");
    }
    if fake.observed(fake_rpf_uc_ctl(2)) != 0x8041_5254 {
        return TestResult::Fail("MAC filter CTL != 0x80415254");
    }
    for i in 0..38u64 {
        let ctl = fake.observed(fake_rpf_uc_ctl(i));
        if (ctl & (1 << 31) != 0) != (i == 2) {
            return TestResult::Fail("L2 filter enable map wrong (not only index 2)");
        }
        if ctl & (0x7 << 16) != (1 << 16) {
            return TestResult::Fail("L2 filter action != HOST");
        }
    }
    // link_options after set_link_speed(0x3F) + set_state(MPI_INIT):
    // link_up 0x01, all rates 0xFF00, EEE off, pause_rx|pause_tx
    // (AQ_CFG_FC_MODE FULL) 0x03000000.
    if fake.observed(FAKE_MIF_SHARED_IN + 6 * 4) != 0x0300_FF01 {
        return TestResult::Fail("link_options != 0x0300FF01");
    }
    // aq_a2_fw_update_link_status: 2.5G full duplex.
    if fw.update_link_status(&mut hw).is_err()
        || hw.aq_link_status.mbps != 2500
        || !hw.aq_link_status.full_duplex
    {
        return TestResult::Fail("link status misread from the fake");
    }
    // The TX writeback threshold landed at 0 (field bits [14:8]).
    if fake.observed(0x7C18) & 0x7F00 != 0 {
        return TestResult::Fail("TX writeback threshold not 0");
    }
    // aq_a2_fw_deinit: link_control mode SHUTDOWN.
    if fw.deinit(&mut hw).is_err()
        || fake.observed(FAKE_MIF_SHARED_IN + 4 * 4) & 0xF != FAKE_HOST_MODE_SHUTDOWN
    {
        return TestResult::Fail("aq_a2_fw_deinit did not request SHUTDOWN");
    }
    // set_state(MPI_DEINIT) clears link_up only.
    if fw.set_state(&mut hw, FwState::Deinit).is_err()
        || fake.observed(FAKE_MIF_SHARED_IN + 6 * 4) != 0x0300_FF00
    {
        return TestResult::Fail("MPI_DEINIT link_options != 0x0300FF00");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_fake_bringup_conversation);

fn smoke_aqc113_fake_boot_failure() -> TestResult {
    // Tampered firmware: boot reports a code failure → -EIO.
    let fake = Arc::new(FakeRegs::new());
    fake.set_boot_mode(FAKE_BOOT_FAIL);
    let mut hw = fake_hw(&fake);
    if HW_ATL2_OPS.hw_soft_reset(&mut hw) != Err(NicError::FwFailed) {
        return TestResult::Fail("soft reset accepted a failed boot");
    }
    // Host-req READY with no firmware → "No FW detected" (-EIO).
    let fake = Arc::new(FakeRegs::new());
    fake.set_boot_mode(FAKE_BOOT_NO_FW);
    let mut hw = fake_hw(&fake);
    if HW_ATL2_OPS.hw_soft_reset(&mut hw) != Err(NicError::Io) {
        return TestResult::Fail("soft reset accepted a firmware-less device");
    }
    // Torn mailbox: transaction counter halves disagree → the guarded
    // filter-caps read fails, so hw_prepare (aq_a2_fw_init) fails.
    let fake = Arc::new(FakeRegs::new());
    fake.preload_fw_out();
    fake.sh_out.lock()[0] = 0x0002_0001;
    let mut hw = fake_hw(&fake);
    if HW_ATL2_OPS.hw_prepare(&mut hw).is_ok() {
        return TestResult::Fail("hw_prepare accepted a torn filter-caps transaction");
    }
    if crate::hw_atl2::fw::hw_atl2_utils_get_fw_version(&*fake) != 0 {
        return TestResult::Fail("torn version read returned a version");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_fake_boot_failure);

fn smoke_aqc113_unplug_detection() -> TestResult {
    // aq_hw_read_reg: an all-ones read whose hw_alive_check_addr
    // (0x10) re-read is also all-ones sets AQ_HW_FLAG_ERR_UNPLUG, and
    // aq_hw_err_from_flags then reports -ENXIO.
    let fake = Arc::new(FakeRegs::new());
    let hw = fake_hw(&fake);
    if hw.err_from_flags().is_err() {
        return TestResult::Fail("fresh hw reports an error");
    }
    let _ = hw.read32(0x7C0C);
    if hw.err_from_flags().is_err() {
        return TestResult::Fail("a normal read marked the device unplugged");
    }
    *fake.unplugged.lock() = true;
    let _ = hw.read32(0x7C0C);
    if hw.err_from_flags() != Err(NicError::Unplugged) {
        return TestResult::Fail("all-ones read did not mark the device unplugged");
    }
    if crate::hw::NicError::Unplugged.errno() != 6 {
        return TestResult::Fail("ERR_UNPLUG is not -ENXIO");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_unplug_detection);

// ── Stage 5: aq_nic_cfg_start (aq_nic.c) ───────────────────────────

fn smoke_aqc113_nic_cfg_start() -> TestResult {
    let fake = Arc::new(FakeRegs::new());
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let caps = aqc113_board().caps;
    // One allocated IRQ vector: vecs 1, 8-TC mode, RSS off, no link
    // vector, polling (no vector wired).
    let mut n = AqNicInner::new(AqHw::new(regs.clone(), caps), &HW_ATL2_OPS, 1);
    n.aq_nic_cfg_start(3, 8, (0xFFFF, 0, 0), false);
    let c = &n.hw.cfg;
    if c.vecs != 1 || c.is_rss || c.link_irq_vec != 0 || !c.is_polling {
        return TestResult::Fail("1-vector cfg: vecs/is_rss/link_irq_vec/is_polling wrong");
    }
    if c.tc_mode != crate::hw::AqTcMode::Tcs8 || c.tcs != 1 {
        return TestResult::Fail("1-vector cfg: tc mode / tcs wrong");
    }
    // AQ_CFG_SPEED_MSK 0xFFFF & hw_atl2_caps_aqc113 (0x3F).
    if c.link_speed_msk != 0x3F {
        return TestResult::Fail("link_speed_msk != caps 0x3F");
    }
    // AQ_CFG_FC_MODE FULL, AQ_CFG_WOL_MODES WAKE_MAGIC, AQ_CFG_MTU_DEF.
    if c.fc.req != 3 || c.wol != 1 << 5 || c.mtu != 1514 || !c.is_autoneg || !c.is_lro {
        return TestResult::Fail("cfg defaults wrong");
    }
    // min(caps 8184, AQ_CFG_RXDS_DEF 2048 / AQ_CFG_TXDS_DEF 4096).
    if c.rxds != 2048 || c.txds != 4096 {
        return TestResult::Fail("ring sizes != 2048 / 4096");
    }
    // RSS key word 0 = LE bytes 1e ad 71 87; one queue → table all 0.
    if c.aq_rss.hash_secret_key[0] != 0x8771_AD1E || c.aq_rss.hash_secret_key_size != 40 {
        return TestResult::Fail("RSS key wrong");
    }
    if c.aq_rss.indirection_table_size != 64 || c.aq_rss.indirection_table.iter().any(|&q| q != 0) {
        return TestResult::Fail("RSS indirection table wrong for one queue");
    }
    // Ten vectors on eight CPUs: min(8, 8, 10 - 1 - 1) = 8 → 4-TC
    // mode, RSS on, 8 RSS queues (table i & 7), link vector = vecs.
    let mut n = AqNicInner::new(AqHw::new(regs.clone(), caps), &HW_ATL2_OPS, 10);
    n.aq_nic_cfg_start(3, 8, (0xFFFF, 0, 0), true);
    let c = &n.hw.cfg;
    if c.vecs != 8 || c.tc_mode != crate::hw::AqTcMode::Tcs4 || !c.is_rss || c.num_rss_queues != 8 {
        return TestResult::Fail("10-vector cfg wrong");
    }
    if c.link_irq_vec != 8 || c.is_polling {
        return TestResult::Fail("10-vector cfg: link_irq_vec != 8 or polling");
    }
    if c.aq_rss.indirection_table[13] != 13 & 7 {
        return TestResult::Fail("RSS table not i & (queues - 1)");
    }
    // Four vectors: min(8, 8, 4 - 2) = 2 → 8-TC mode.
    let mut n = AqNicInner::new(AqHw::new(regs.clone(), caps), &HW_ATL2_OPS, 4);
    n.aq_nic_cfg_start(3, 8, (0xFFFF, 0, 0), true);
    if n.hw.cfg.vecs != 2 || n.hw.cfg.tc_mode != crate::hw::AqTcMode::Tcs8 {
        return TestResult::Fail("4-vector cfg wrong");
    }
    // INTx forces one vector and no RSS.
    let mut n = AqNicInner::new(AqHw::new(regs, caps), &HW_ATL2_OPS, 10);
    n.aq_nic_cfg_start(1, 8, (0xFFFF, 0, 0), true);
    if n.hw.cfg.vecs != 1 || n.hw.cfg.is_rss {
        return TestResult::Fail("INTx cfg did not force one vector without RSS");
    }
    // aq_nic_ndev_init: mtu 1514 - 14, max_mtu 16352 - 4 - 14.
    n.aq_nic_ndev_init();
    if n.ndev.mtu != 1500 || n.ndev.max_mtu != 16334 {
        return TestResult::Fail("ndev mtu / max_mtu wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_nic_cfg_start);

// ── Stage 6: the aq_nic state machine over the fake ────────────────

/// Build an AQC113 `AqNic` over `fake` with 64-slot rings.
fn fake_nic(fake: &Arc<FakeRegs>) -> TcbArc<AqNic> {
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let board = aqc113_board();
    let nic = TcbArc::new(AqNic::new(board, AqHw::new(regs, board.caps), None, 1));
    nic.disable_timer_tasks();
    nic.aq_nic_cfg_start();
    {
        let mut g = nic.lock();
        g.hw.cfg.rxds = 64;
        g.hw.cfg.txds = 64;
    }
    nic.aq_nic_ndev_init();
    nic
}

fn nic_state_machine(fake: &Arc<FakeRegs>, nic: &TcbArc<AqNic>) -> TestResult {
    // ndev_register's hardware half: prepare, MAC, one vector.
    if nic.aq_nic_ndev_prepare().is_err() {
        return TestResult::Fail("aq_nic_ndev_prepare failed");
    }
    if nic.lock().ndev.dev_addr != [0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF] || nic.lock().aq_vecs() != 1
    {
        return TestResult::Fail("ndev_register: MAC or vector count wrong");
    }
    // aq_nic_init: rings programmed at their DMA addresses with the
    // 64-slot length ((64/8) << 3 = 0x40), RX filled to 63.
    if nic.aq_nic_init().is_err() {
        return TestResult::Fail("aq_nic_init failed");
    }
    let tx_pa = nic.with_ring0(true, |r| r.dx_ring_pa).unwrap_or(0);
    let rx_pa = nic.with_ring0(false, |r| r.dx_ring_pa).unwrap_or(0);
    if tx_pa == 0 || rx_pa == 0 {
        return TestResult::Fail("rings not allocated by aq_nic_init");
    }
    if fake.observed(FAKE_TX_BASE_LSW) != tx_pa as u32
        || fake.observed(FAKE_TX_BASE_MSW) != (tx_pa >> 32) as u32
    {
        return TestResult::Fail("TX ring base != allocated ring");
    }
    if fake.observed(FAKE_RX_BASE_LSW) != rx_pa as u32
        || fake.observed(FAKE_RX_BASE_MSW) != (rx_pa >> 32) as u32
    {
        return TestResult::Fail("RX ring base != allocated ring");
    }
    // RX also carries the VLAN-strip bit 29 (is_vlan_rx_strip from
    // NETIF_F_HW_VLAN_CTAG_RX, aq_nic_cfg_start).
    if fake.observed(FAKE_TX_CTL) != 0x40 || fake.observed(FAKE_RX_CTL) != 0x2000_0040 {
        return TestResult::Fail("ring LEN != 0x40 before start");
    }
    if fake.observed(FAKE_RX_TAIL) != 63 {
        return TestResult::Fail("RX tail != 63 after aq_ring_rx_fill");
    }
    // RX descriptor 5 points at slot 5's buffer, no header buffer.
    let (d5, pa5) = nic
        .with_ring0(false, |r| (r.read_desc_dword(5, 0), r.buf_pa(5)))
        .unwrap_or((0, 1));
    if d5 != pa5 as u32 {
        return TestResult::Fail("RX descriptor 5 buf_addr != slot buffer");
    }
    // aq_nic_start (polling mode): rings + packet buffers on.
    if nic.aq_nic_start().is_err() {
        return TestResult::Fail("aq_nic_start failed");
    }
    if fake.observed(FAKE_TX_CTL) != 0x8000_0040 || fake.observed(FAKE_RX_CTL) != 0xA000_0040 {
        return TestResult::Fail("ring EN not set by aq_vec_start");
    }
    if fake.observed(FAKE_TPB_TX_BUF) & 1 != 1 || fake.observed(FAKE_RPB_RX_BUF) & 1 != 1 {
        return TestResult::Fail("hw_start did not enable the packet buffers");
    }
    if crate::netdev::netif_carrier_ok(nic) {
        return TestResult::Fail("carrier on before the first service pass");
    }
    // Service pass: firmware reports 2.5G FD → carrier on, STARTED,
    // LINK_DOWN clear.
    let gen = nic.service_generation();
    if !nic.aq_nic_service_task(gen) {
        return TestResult::Fail("service task stopped while running");
    }
    if !crate::netdev::netif_carrier_ok(nic) || nic.lock().link_status.mbps != 2500 {
        return TestResult::Fail("link up not observed by the service task");
    }
    if !nic.flags_test(0x4) || nic.flags_test(0x0400_0000) {
        return TestResult::Fail("STARTED / LINK_DOWN flags wrong after link up");
    }
    // Link down: carrier off, AQ_NIC_LINK_DOWN set.
    fake.sh_out.lock()[5] = 0;
    let _ = nic.aq_nic_service_task(gen);
    if crate::netdev::netif_carrier_ok(nic) || !nic.flags_test(0x0400_0000) {
        return TestResult::Fail("link down not observed by the service task");
    }
    // Link back at 1G half duplex (rate 3 << 4, duplex clear).
    fake.sh_out.lock()[5] = 0x30;
    let _ = nic.aq_nic_service_task(gen);
    let ls = nic.lock().link_status;
    if !crate::netdev::netif_carrier_ok(nic) || ls.mbps != 1000 || ls.full_duplex {
        return TestResult::Fail("1G half-duplex relink not observed");
    }
    // ethtool view: caps rates + pause + autoneg + TP supported,
    // advertising = autoneg + cfg rates; half duplex reported.
    let ks = nic.lock().aq_nic_get_link_ksettings();
    use crate::nic::link_mode as lm;
    let rates = lm::T10000_FULL
        | lm::T5000_FULL
        | lm::T2500_FULL
        | lm::T1000_FULL
        | lm::T100_FULL
        | lm::T10_FULL;
    if ks.supported != rates | lm::PAUSE | lm::ASYM_PAUSE | lm::AUTONEG | lm::TP {
        return TestResult::Fail("supported link modes wrong");
    }
    if ks.advertising != rates | lm::AUTONEG | lm::TP || ks.duplex != crate::nic::AqDuplex::Half {
        return TestResult::Fail("advertising / duplex wrong");
    }
    // TX: one frame → descriptor 0 (ctl = len << 4 | TXD | EOP | WB,
    // ctl2 = len << 14), tail 1.
    let frame = [0xA5u8; 60];
    if crate::netdev::aq_ndev_start_xmit(nic, &frame, &narf_net::TxMeta::plain()).is_err() {
        return TestResult::Fail("ndo_start_xmit refused a frame on a started NIC");
    }
    if fake.observed(FAKE_TX_TAIL) != 1 {
        return TestResult::Fail("TX tail != 1 after one frame");
    }
    let (w, pa0) = nic
        .with_ring0(true, |r| {
            ([0, 1, 2, 3].map(|i| r.read_desc_dword(0, i)), r.buf_pa(0))
        })
        .unwrap_or(([0; 4], 0));
    if w[0] != pa0 as u32 || w[2] != (60 << 4) | 0x1 | 0x0020_0000 | (1 << 27) || w[3] != 60 << 14 {
        return TestResult::Fail("TX descriptor 0 does not match hw_atl_b0_hw_ring_tx_xmit");
    }
    // RX: the NIC completes descriptor 0 (DD|EOP, 60 bytes) and the
    // TX head moves to 1; one polling pass delivers one frame, cleans
    // TX, and re-enables vector 0's interrupt.
    nic.with_ring0(false, |r| {
        r.write_desc_dword(0, 0, 0);
        r.write_desc_dword(0, 1, 0);
        r.write_desc_dword(0, 3, 0);
        r.write_desc_dword(0, 2, 0x3 | (60 << 16));
    });
    fake.bank_write(FAKE_TX_HEAD, 1);
    let mut frames = Vec::new();
    if nic.lock().aq_nic_poll(None, &mut frames).is_err()
        || frames.len() != 1
        || frames[0].len() != 60
    {
        return TestResult::Fail("polling pass did not deliver the completed frame");
    }
    if nic.with_ring0(true, |r| r.sw_head) != Some(1) || fake.observed(FAKE_ITR_IMSR) != 1 {
        return TestResult::Fail("TX not cleaned or vector 0 IRQ not re-enabled");
    }
    // Refill is batched (min(32, size/2) free slots): tail stays 63.
    if fake.observed(FAKE_RX_TAIL) != 63 {
        return TestResult::Fail("RX tail moved before the refill threshold");
    }
    // aq_nic_stop: IRQs masked (AQ_CFG_IRQ_MASK then the full mask),
    // rings off, the timers' generations bumped, carrier off.
    let (sg, pg) = (nic.service_generation(), nic.polling_generation());
    if nic.aq_nic_stop().is_err() {
        return TestResult::Fail("aq_nic_stop failed");
    }
    if !fake.logged(FAKE_ITR_IMCR, 0x3FF) || fake.observed(FAKE_ITR_IMCR) != 0xFFFF_FFFF {
        return TestResult::Fail("stop did not mask the interrupts");
    }
    if fake.observed(FAKE_TX_CTL) & (1 << 31) != 0 || fake.observed(FAKE_RX_CTL) & (1 << 31) != 0 {
        return TestResult::Fail("stop left a ring enabled");
    }
    if nic.service_generation() == sg
        || nic.polling_generation() == pg
        || nic.aq_nic_service_task(sg)
    {
        return TestResult::Fail("stop did not cancel the service / polling timers");
    }
    if crate::netdev::netif_carrier_ok(nic) {
        return TestResult::Fail("carrier still on after stop");
    }
    // aq_nic_deinit(link down): rings freed, firmware SHUTDOWN.
    nic.aq_nic_deinit(true);
    if nic.with_ring0(true, |r| r.size).is_some() {
        return TestResult::Fail("deinit left the rings allocated");
    }
    if fake.observed(FAKE_MIF_SHARED_IN + 4 * 4) & 0xF != FAKE_HOST_MODE_SHUTDOWN {
        return TestResult::Fail("deinit did not request firmware SHUTDOWN");
    }
    // Re-open: init + start work again from the deinit state.
    fake.sh_out.lock()[5] = 0x0840;
    if nic.aq_nic_init().is_err() || nic.aq_nic_start().is_err() {
        return TestResult::Fail("re-init / re-start after deinit failed");
    }
    if fake.observed(FAKE_MIF_SHARED_IN + 4 * 4) & 0xF != 1 {
        return TestResult::Fail("re-init did not return the firmware to ACTIVE");
    }
    let _ = nic.aq_nic_stop();
    nic.aq_nic_deinit(true);
    TestResult::Pass
}

fn smoke_aqc113_nic_state_machine() -> TestResult {
    let fake = Arc::new(FakeRegs::new());
    fake.preload_fw_out();
    fake.preload_fw_in_mac();
    let nic = fake_nic(&fake);
    let r = nic_state_machine(&fake, &nic);
    // Whatever failed, stop the timers so no task keeps polling a fake.
    let _ = nic.aq_nic_stop();
    nic.aq_nic_deinit(false);
    r
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_nic_state_machine);

fn smoke_aqc113_nic_open_error_path() -> TestResult {
    // aq_ndev_open over firmware that fails its reboot: aq_nic_init
    // fails in hw_reset, the open deinitialises, nothing is running.
    let fake = Arc::new(FakeRegs::new());
    fake.preload_fw_out();
    fake.preload_fw_in_mac();
    let nic = fake_nic(&fake);
    if nic.aq_nic_ndev_prepare().is_err() {
        return TestResult::Fail("ndev_prepare failed on healthy firmware");
    }
    fake.set_boot_mode(FAKE_BOOT_FAIL);
    let r = crate::netdev::aq_ndev_open(&nic);
    if r != Err(NicError::FwFailed) {
        let _ = nic.aq_nic_stop();
        nic.aq_nic_deinit(false);
        return TestResult::Fail("aq_ndev_open did not report the failed reboot");
    }
    if crate::netdev::netif_running(&nic) || nic.with_ring0(true, |r| r.size).is_some() {
        return TestResult::Fail("failed open left the device running or rings allocated");
    }
    // A failed prepare (torn filter caps) fails ndev_register's half.
    let fake = Arc::new(FakeRegs::new());
    fake.preload_fw_out();
    fake.sh_out.lock()[0] = 0x0003_0001;
    let nic = fake_nic(&fake);
    if nic.aq_nic_ndev_prepare().is_ok() {
        return TestResult::Fail("ndev_prepare accepted a torn filter-caps read");
    }
    // Downshift: > 15 is -EINVAL (aq_nic_set_downshift).
    let fake = Arc::new(FakeRegs::new());
    fake.preload_fw_out();
    let nic = fake_nic(&fake);
    let _ = nic.aq_nic_ndev_prepare();
    if nic.lock().aq_nic_set_downshift(16) != Err(NicError::Invalid) {
        return TestResult::Fail("downshift 16 accepted");
    }
    if nic.lock().aq_nic_set_downshift(4).is_err()
        || fake.observed(FAKE_MIF_SHARED_IN + 6 * 4) & 0xF800_0000 != 0x4800_0000
    {
        return TestResult::Fail("downshift 4 not written (downshift bit 27, retry 4 << 28)");
    }
    // Media detect has no A2 firmware op: -EOPNOTSUPP.
    if nic.lock().aq_nic_set_media_detect(0) != Err(NicError::NotSupported) {
        return TestResult::Fail("A2 media detect not -EOPNOTSUPP");
    }
    let _ = CarrierEvent::None;
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc113_nic_open_error_path);

// ── Multi-instance (issue #795) ────────────────────────────────────

/// Two AQC113-family devices probe through the shared
/// `aq_pci_probe`; a transmit on the second routes to the second
/// instance; removing one leaves the other functional. The QEMU test VM
/// has no AQC silicon, so only the no-silicon branch runs in CI.
///
/// Routing is proven by the posted frame itself: `aq_nic_xmit` copies
/// the frame into ring 0's `sw_tail` slot and advances `sw_tail` when
/// the descriptor is posted, so the bytes land exactly on the instance
/// that was addressed.
fn smoke_aqc113_multi_instance_cookie_dispatch() -> TestResult {
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: the kernel-test runner executes post-boot, so the memory
    // map and allocator are online; `ECAM_DEFAULT_BASE` is the standard
    // MMCONFIG window and the enumerator only reads 4-byte config words,
    // rejecting all-1s for unpopulated slots.
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let aqc_addrs: Vec<narf_bus::BusAddr> = devs
        .iter()
        .filter(|d| {
            matches!(&d.kind, BusKind::Pcie { .. })
                && d.id.vendor == super::AQC_VENDOR
                && super::ALL_DEV_IDS.contains(&d.id.device)
        })
        .map(|d| d.addr)
        .collect();
    let n = aqc_addrs.len();
    if n == 0 {
        if super::instance_count() != 0 {
            return TestResult::Fail("instance_count != 0 with no aqc113 silicon");
        }
        if super::controller(0).is_some() || super::controller(usize::MAX).is_some() {
            return TestResult::Fail("controller() Some with no aqc113 silicon");
        }
        if super::is_probed() || super::with_controller(0, |c| c.ifname()).is_some() {
            return TestResult::Fail("is_probed / with_controller with no aqc113 silicon");
        }
        super::aqc113_detach(0);
        super::aqc113_detach(usize::MAX);
        if super::instance_count() != 0 {
            return TestResult::Fail("detach conjured an instance with no silicon");
        }
        let frame = [0u8; 64];
        if super::aqc113_send_frame(0, &frame, narf_net::TxMeta::plain()).is_ok()
            || super::aqc113_send_frame(1, &frame, narf_net::TxMeta::plain()).is_ok()
        {
            return TestResult::Fail("aqc113_send_frame resolved a cookie with no silicon");
        }
        if narf_net::iface::send_on("eth999", &frame).is_ok() {
            return TestResult::Fail("send_on resolved a nonexistent iface");
        }
        return TestResult::Pass;
    }
    __reset_for_test();
    super::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if super::instance_count() != n {
        return TestResult::Fail("instance_count != enumerated AQC device count after probe");
    }
    if super::controller(n).is_some() {
        return TestResult::Fail("controller(n) Some with n NICs");
    }
    let mut names: Vec<&str> = Vec::new();
    let mut ctrls: Vec<TcbArc<AqNic>> = Vec::new();
    for (i, addr) in aqc_addrs.iter().enumerate().take(n) {
        let Some(ctrl) = super::controller(i) else {
            return TestResult::Fail("controller(i) None after probe");
        };
        if ctrl.pci_addr() != Some(*addr) {
            return TestResult::Fail("controller(i) bound to the wrong PCI address");
        }
        let name = ctrl.ifname();
        if name.is_empty() || names.contains(&name) || narf_net::iface::lookup(name).is_none() {
            return TestResult::Fail("published names empty, shared or unregistered");
        }
        names.push(name);
        ctrls.push(ctrl);
    }
    // The interfaces register down, as in Linux: an admin up runs
    // ndo_open (the admin pass is applied here rather than awaited).
    for (ctrl, name) in ctrls.iter().zip(names.iter()) {
        narf_net::iface::set_link_state(name, true);
        if crate::netdev::aq_ndev_admin_work(ctrl).is_err() || !crate::netdev::netif_running(ctrl) {
            return TestResult::Fail("admin up did not open the interface");
        }
    }
    // Re-probe keeps the same controllers (same-function dedup).
    let _ = probe_all_pci(&bootstrap_registry_authority());
    for (i, ctrl) in ctrls.iter().enumerate() {
        match super::controller(i) {
            Some(c) if TcbArc::ptr_eq(&c, ctrl) => {}
            _ => return TestResult::Fail("re-probe replaced controller(i)"),
        }
    }
    // The registry adapter borrows the NIC's own rings.
    let ring_ptr =
        narf_net::registry().with_interface(names[0], |i| i.rx_ring() as *const _ as usize);
    if ring_ptr != Some(&ctrls[0].ndev.rx_ipc_ring as *const _ as usize)
        || ctrls[0].ndev.rx_ipc_ring.lock().is_none()
    {
        return TestResult::Fail("adapter rx_ring is not the NIC's own ring");
    }
    let mut frame = [0u8; 64];
    frame[..6].fill(0xFF);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    frame[12] = 0xFF;
    frame[13] = 0xFF;
    let tails = |cs: &[TcbArc<AqNic>]| -> Vec<u32> {
        cs.iter()
            .map(|c| c.with_ring0(true, |r| r.sw_tail).unwrap_or(0))
            .collect()
    };
    let posted = |c: &AqNic, slot: u32| -> bool {
        c.with_ring0(true, |r| r.copy_from_slot(slot, 14) == frame[..14])
            .unwrap_or(false)
    };
    for (i, name) in names.iter().enumerate() {
        let before = tails(&ctrls);
        let _ = narf_net::iface::send_on(name, &frame);
        for (j, c) in ctrls.iter().enumerate() {
            if (j == i) != posted(c, before[j]) {
                return TestResult::Fail("send_on posted to the wrong port (or not at all)");
            }
        }
    }
    if n >= 2 {
        let before = tails(&ctrls);
        let _ = super::aqc113_send_frame(1, &frame, narf_net::TxMeta::plain());
        if !posted(&ctrls[1], before[1]) || posted(&ctrls[0], before[0]) {
            return TestResult::Fail("cookie-1 send did not route to the second controller");
        }
    }
    // aq_pci_remove on port 0; idempotent; the survivor still sends.
    super::aqc113_detach(0);
    super::aqc113_detach(0);
    if super::instance_count() != n - 1 || super::controller(0).is_some() {
        return TestResult::Fail("detach(0) did not remove port 0");
    }
    if n >= 2 {
        let before = ctrls[1].with_ring0(true, |r| r.sw_tail).unwrap_or(0);
        let _ = narf_net::iface::send_on(names[1], &frame);
        if !posted(&ctrls[1], before) {
            return TestResult::Fail("surviving port stopped transmitting after detach(0)");
        }
    }
    // Hot re-bind reclaims the removed function.
    let _ = probe_all_pci(&bootstrap_registry_authority());
    if super::instance_count() != n {
        return TestResult::Fail("instance_count did not recover after re-probe");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc113_multi_instance_cookie_dispatch
);

fn smoke_aqc113_rxd_wb_sample_never_mixes_occupants() -> TestResult {
    // An armed RX slot holds the read format (buffer address, zero header
    // address) until the NIC overwrites it with the write-back, and the
    // host may be sampling the slot at that moment. Model the NIC posting
    // the WHOLE write-back after each possible number of host loads.
    // Whatever the interleaving, a sample that reports DD must be the
    // write-back in full: with the armed slot's address bits read as
    // `type` under a fresh DD the frame is dropped or its checksum
    // verdict is wrong.
    //
    // `hw_atl_rxd_wb_s`: type at bytes 0..4, rss_hash 4..8, status 8..10
    // (DD bit 0, EOP bit 1), pkt_len 10..12, next_desc_ptr 12..14, vlan
    // 14..16.
    let old = [0x2345_6000u32, 0x0000_0001, 0, 0];
    let new = [
        0x0008_0045u32,
        0x5EED_CAFE,
        0x0003 | (0x05EA << 16),
        0x0007 | (0x0123 << 16),
    ];

    for post_after in 0..=4usize {
        let slot = core::cell::Cell::new(old);
        let loads = core::cell::Cell::new(0usize);
        let sampled = RxdWb::sample(|dword| {
            if loads.get() == post_after {
                slot.set(new);
            }
            loads.set(loads.get() + 1);
            slot.get()[dword]
        });
        let Some(wb) = sampled else {
            // Not completed yet: the driver polls again.
            if post_after == 0 {
                return TestResult::Fail("a write-back posted before the sample read as armed");
            }
            if loads.get() != 1 {
                return TestResult::Fail("an incomplete slot was read past its status dword");
            }
            continue;
        };
        if loads.get() != 4 {
            return TestResult::Fail("a completed sample is not exactly four dword loads");
        }
        if wb.status != 0x0003 || wb.pkt_len != 0x05EA {
            return TestResult::Fail("fresh DD sampled with a stale packet length");
        }
        if wb.type_ != 0x0008_0045 || wb.rss_hash != 0x5EED_CAFE {
            return TestResult::Fail("fresh DD sampled with the armed slot's address as type");
        }
        if wb.next_desc_ptr != 0x0007 || wb.vlan != 0x0123 {
            return TestResult::Fail("fresh DD sampled with a stale VLAN dword");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc113_rxd_wb_sample_never_mixes_occupants
);
