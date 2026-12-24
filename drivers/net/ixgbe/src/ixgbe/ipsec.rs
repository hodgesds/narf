// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 2017 Oracle and/or its affiliates. All rights reserved.
// Copyright(c) 1999 - 2024 Intel Corporation.
// Linux sources for portions of this file:
// - drivers/net/ethernet/intel/ixgbe/ixgbe_ipsec.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_ipsec.c
//   Original authors: Oracle and/or its affiliates
// - drivers/net/ethernet/intel/ixgbe/ixgbe_ipsec.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_ipsec.h
//   Original authors: Oracle and/or its affiliates
// - drivers/net/ethernet/intel/ixgbe/ixgbe_main.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_main.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_sriov.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_sriov.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_type.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_type.h
//   Original authors: Intel Corporation
// Modified for NARF. Attribution updated 2026-12-17.

//! IPsec crypto offload on the 82599 / X540 / X550 / E610 security block.
//!
//! The device encrypts and authenticates ESP transport-mode packets with
//! `rfc4106(gcm(aes))` (128-bit key, 32-bit salt, 128-bit ICV). It holds
//! 1024 TX SAs, 1024 RX SAs, and a 128-entry table of RX destination
//! addresses the RX SAs share (`ixgbe_ipsec.c`):
//!
//! - **SA tables.** Software stages a row in the `IPSTX*` / `IPSRX*`
//!   registers and latches it with the table index and `WRITE` in
//!   `IPSTXIDX` / `IPSRXIDX`. The driver keeps a copy of every row
//!   ([`IpsecTables`]) to reload after a reset ([`IpsecTables::restore`]).
//!   A deleted row is rewritten with zeros, so no key stays in the device.
//! - **TX.** A frame whose `TxMeta::xfrm` names a TX SA gets a context
//!   descriptor with the SA index (`fceof_saidx`), `IPSEC_TYPE_ESP`,
//!   `ENCRYPT_EN` and the ESP trailer length, and a data descriptor with
//!   `POPTS_IPSEC | CC` ([`TxData`], Linux `ixgbe_ipsec_tx`).
//! - **RX.** The device decrypts in place and flags the descriptor with
//!   `SECP`. The driver finds the SA by SPI, destination and protocol and
//!   hands the frame up with a `CRYPTO_SUCCESS` mark ([`IpsecTables::rx_mark`],
//!   Linux `ixgbe_ipsec_rx`). An ICV failure sets the IPsec error code, which
//!   overlaps the frame-error bits: the frame is dropped
//!   (`IXGBE_RXDADV_ERR_FRAME_ERR_MASK`, `ixgbe_cleanup_headers`).
//! - **VFs.** A trusted VF may add RX SAs through the PF mailbox
//!   (`IXGBE_VF_IPSEC_ADD` / `_DEL`) once the administrator allows it
//!   (Linux private flag `vf-ipsec`, here [`IpsecTables::vf_ipsec`]).
//!
//! NARF deviations from Linux:
//! - A UDP-encapsulated SA is refused with `EOPNOTSUPP` (it stays in
//!   software). Linux accepts it, but the engine only recognises ESP
//!   straight after the IP header.
//! - A VF's SA request is a crypto-offload request. Linux v7.3-rc4 builds
//!   the VF's `xfrm_state` without `xso.type`, so `ixgbe_ipsec_add_sa`
//!   refuses every VF request with `EINVAL`.
//! - Table indices are bounds-checked on delete.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_net::ktls::Zeroizing;
use narf_net::xfrm::device::{
    DevOffload, XfrmDevOps, XfrmRxOffload, XfrmTxOffload, CRYPTO_SUCCESS, XFRM_DEV_OFFLOAD_CRYPTO,
    XFRM_DEV_OFFLOAD_IN, XFRM_DEV_OFFLOAD_OUT,
};
use narf_net::xfrm::state::XfrmState;
use narf_net::xfrm::uapi::{AF_INET6, IPPROTO_AH, IPPROTO_ESP, XFRM_MODE_TRANSPORT};

use super::queues::RegBank;
use super::AdvTxCtxtDesc;

// ── errno (positive, as `XfrmDevOps` returns them) ──────────────────

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ENOSPC: i32 = 28;
const EOPNOTSUPP: i32 = 95;

// ── registers (ixgbe_type.h) ─────────────────────────────────────────

/// `IXGBE_STATUS`, read to flush posted writes (`IXGBE_WRITE_FLUSH`).
const REG_STATUS: u64 = 0x00008;
/// `IXGBE_SECTXCTRL`.
pub const REG_SECTXCTRL: u64 = 0x08800;
/// `IXGBE_SECTXSTAT`.
pub const REG_SECTXSTAT: u64 = 0x08804;
/// `IXGBE_SECTXBUFFAF`.
pub const REG_SECTXBUFFAF: u64 = 0x08808;
/// `IXGBE_SECTXMINIFG`.
pub const REG_SECTXMINIFG: u64 = 0x08810;
/// `IXGBE_SECRXCTRL`.
pub const REG_SECRXCTRL: u64 = 0x08D00;
/// `IXGBE_SECRXSTAT`.
pub const REG_SECRXSTAT: u64 = 0x08D04;
/// `IXGBE_IPSTXIDX`.
pub const REG_IPSTXIDX: u64 = 0x08900;
/// `IXGBE_IPSTXSALT`.
pub const REG_IPSTXSALT: u64 = 0x08904;
/// `IXGBE_IPSTXKEY(0)`; four registers.
pub const REG_IPSTXKEY: u64 = 0x08908;
/// `IXGBE_IPSRXIDX`.
pub const REG_IPSRXIDX: u64 = 0x08E00;
/// `IXGBE_IPSRXIPADDR(0)`; four registers.
pub const REG_IPSRXIPADDR: u64 = 0x08E04;
/// `IXGBE_IPSRXSPI`.
pub const REG_IPSRXSPI: u64 = 0x08E14;
/// `IXGBE_IPSRXIPIDX`.
pub const REG_IPSRXIPIDX: u64 = 0x08E18;
/// `IXGBE_IPSRXKEY(0)`; four registers.
pub const REG_IPSRXKEY: u64 = 0x08E1C;
/// `IXGBE_IPSRXSALT`.
pub const REG_IPSRXSALT: u64 = 0x08E2C;
/// `IXGBE_IPSRXMOD`.
pub const REG_IPSRXMOD: u64 = 0x08E30;
/// `IXGBE_HLREG0`.
const REG_HLREG0: u64 = 0x04240;
/// `IXGBE_MACC`.
const REG_MACC: u64 = 0x04330;
/// `IXGBE_MANC`.
const REG_MANC: u64 = 0x05820;
/// `IXGBE_MFVAL`.
const REG_MFVAL: u64 = 0x05824;
/// `IXGBE_MIPAF`: management IP filters, `MIPAF_ARR(m, n)` = base +
/// 0x10 m + 4 n.
const REG_MIPAF: u64 = 0x058B0;
/// `IXGBE_BMCIP(0)` (`ixgbe_ipsec.c`).
const REG_BMCIP: u64 = 0x05050;
/// `IXGBE_BMCIPVAL`.
const REG_BMCIPVAL: u64 = 0x05060;

pub const SECTXCTRL_SECTX_DIS: u32 = 0x1;
pub const SECTXCTRL_TX_DIS: u32 = 0x2;
pub const SECTXCTRL_STORE_FORWARD: u32 = 0x4;
pub const SECTXSTAT_SECTX_RDY: u32 = 0x1;
pub const SECTXSTAT_SECTX_OFF_DIS: u32 = 0x2;
pub const SECRXCTRL_SECRX_DIS: u32 = 0x1;
pub const SECRXCTRL_RX_DIS: u32 = 0x2;
pub const SECRXSTAT_SECRX_RDY: u32 = 0x1;
pub const SECRXSTAT_SECRX_OFF_DIS: u32 = 0x2;
const HLREG0_LPBK: u32 = 0x8000;
const MACC_FLU: u32 = 0x1;
const MANC_EN_IPV4_FILTER: u32 = 1 << 24;
const MFVAL_IPV4_FILTER_SHIFT: u32 = 16;
const MFVAL_IPV6_FILTER_SHIFT: u32 = 24;
const BMCIP_V4: u32 = 0x2;
const BMCIP_V6: u32 = 0x3;
const BMCIP_MASK: u32 = 0x3;

/// `IXGBE_RXTXIDX_IPS_EN`: SA lookup enabled.
pub const RXTXIDX_IPS_EN: u32 = 0x1;
/// `IXGBE_RXIDX_TBL_SHIFT`: the RX table selector.
pub const RXIDX_TBL_SHIFT: u32 = 1;
/// `IXGBE_RXTXIDX_IDX_SHIFT`.
pub const RXTXIDX_IDX_SHIFT: u32 = 3;
/// `IXGBE_RXTXIDX_READ`.
pub const RXTXIDX_READ: u32 = 0x4000_0000;
/// `IXGBE_RXTXIDX_WRITE`.
pub const RXTXIDX_WRITE: u32 = 0x8000_0000;
/// `ips_rx_ip_tbl`.
pub const RX_TBL_IP: u32 = 1;
/// `ips_rx_spi_tbl`.
pub const RX_TBL_SPI: u32 = 2;
/// `ips_rx_key_tbl`.
pub const RX_TBL_KEY: u32 = 3;

/// `IXGBE_RXMOD_VALID`.
pub const RXMOD_VALID: u32 = 0x01;
/// `IXGBE_RXMOD_PROTO_ESP`.
pub const RXMOD_PROTO_ESP: u32 = 0x04;
/// `IXGBE_RXMOD_DECRYPT`.
pub const RXMOD_DECRYPT: u32 = 0x08;
/// `IXGBE_RXMOD_IPV6`.
pub const RXMOD_IPV6: u32 = 0x10;

/// `IXGBE_IPSEC_MAX_SA_COUNT`, per direction.
pub const MAX_SA: usize = 1024;
/// `IXGBE_IPSEC_MAX_RX_IP_COUNT`.
pub const MAX_RX_IP: usize = 128;
/// `IXGBE_IPSEC_BASE_RX_INDEX`: RX handles are the table index.
pub const BASE_RX_INDEX: u32 = 0;
/// `IXGBE_IPSEC_BASE_TX_INDEX`: TX handles are the index plus 1024.
pub const BASE_TX_INDEX: u32 = MAX_SA as u32;
/// `IXGBE_IPSEC_AUTH_BITS`.
pub const AUTH_BITS: u32 = 128;
/// `IXGBE_IPSEC_KEY_BITS`: a 128-bit key and the 32-bit salt.
pub const KEY_BITS: u32 = 160;
/// The one algorithm the engine runs.
pub const AES_GCM_NAME: &str = "rfc4106(gcm(aes))";

// ── descriptor bits (ixgbe_type.h) ──────────────────────────────────

/// `IXGBE_RXDADV_STAT_SECP`: the security block processed the frame.
pub const RXDADV_STAT_SECP: u32 = 0x0002_0000;
/// `IXGBE_RXDADV_PKTTYPE_IPV4` (write-back `pkt_info`).
pub const RXDADV_PKTTYPE_IPV4: u32 = 0x0010;
/// `IXGBE_RXDADV_PKTTYPE_IPV6`.
pub const RXDADV_PKTTYPE_IPV6: u32 = 0x0040;
/// `IXGBE_RXDADV_PKTTYPE_IPSEC_ESP`.
pub const RXDADV_PKTTYPE_IPSEC_ESP: u32 = 0x1000;
/// `IXGBE_RXDADV_PKTTYPE_IPSEC_AH`.
pub const RXDADV_PKTTYPE_IPSEC_AH: u32 = 0x2000;
/// `IXGBE_RXDADV_ERR_IPSEC_INV_PROTOCOL` (the same bit as `ERR_PE`).
pub const RXDADV_ERR_IPSEC_INV_PROTOCOL: u32 = 0x0800_0000;
/// `IXGBE_RXDADV_ERR_IPSEC_INV_LENGTH` (the same bit as `ERR_OSE`).
pub const RXDADV_ERR_IPSEC_INV_LENGTH: u32 = 0x1000_0000;
/// `IXGBE_RXDADV_ERR_IPSEC_AUTH_FAILED`.
pub const RXDADV_ERR_IPSEC_AUTH_FAILED: u32 = 0x1800_0000;

/// `IXGBE_ADVTXD_POPTS_IPSEC` (data descriptor `olinfo_status`).
pub const ADVTXD_POPTS_IPSEC: u32 = 0x400;
/// `IXGBE_ADVTXD_CC`: check context (data descriptor `olinfo_status`).
pub const ADVTXD_CC: u32 = 0x80;
/// `IXGBE_ADVTXD_TUCMD_IPSEC_TYPE_ESP`.
pub const ADVTXD_TUCMD_IPSEC_TYPE_ESP: u32 = 0x2000;
/// `IXGBE_ADVTXD_TUCMD_IPSEC_ENCRYPT_EN`.
pub const ADVTXD_TUCMD_IPSEC_ENCRYPT_EN: u32 = 0x4000;
/// `IXGBE_ADVTXD_IPSEC_SA_INDEX_MASK` (context `fceof_saidx`).
pub const ADVTXD_IPSEC_SA_INDEX_MASK: u32 = 0x3FF;
/// `IXGBE_ADVTXD_IPSEC_ESP_LEN_MASK` (context `type_tucmd_mlhl`).
pub const ADVTXD_IPSEC_ESP_LEN_MASK: u32 = 0x1FF;
/// `IXGBE_ADVTXD_TUCMD_IPV4`.
const ADVTXD_TUCMD_IPV4: u32 = 0x400;
/// `IXGBE_ADVTXD_TUCMD_L4T_TCP`.
const ADVTXD_TUCMD_L4T_TCP: u32 = 0x800;

/// The data descriptor's IPsec bits (`ixgbe_tx_olinfo_status` with
/// `IXGBE_TX_FLAGS_IPSEC | IXGBE_TX_FLAGS_CC`).
pub const TX_OLINFO: u32 = ADVTXD_POPTS_IPSEC | ADVTXD_CC;

/// `IXGBE_ESP_FEATURES` less `NETIF_F_GSO_ESP`, which the NARF stack does
/// not generate.
pub const ESP_FEATURES: u64 =
    narf_net::xfrm::device::NETIF_F_HW_ESP | narf_net::xfrm::device::NETIF_F_HW_ESP_TX_CSUM;

const ETH_HLEN: usize = 14;

// ── engine ───────────────────────────────────────────────────────────

/// What an engine operation needs to know about the device.
#[derive(Copy, Clone, Debug)]
pub struct Env {
    /// `adapter->link_up`: without link, draining the security block's
    /// FIFOs needs MAC loopback (`ixgbe_ipsec_stop_data`).
    pub link_up: bool,
    /// Busy-wait this many microseconds.
    pub udelay: fn(u32),
    /// SR-IOV VFs are active and the switch is in VEB mode (Linux
    /// `adapter->num_vfs && adapter->bridge_mode != BRIDGE_MODE_VEPA`;
    /// NARF has no VEPA mode): TX SAs are refused.
    pub vfs_veb: bool,
}

/// Whether the part has the security block (`ixgbe_init_ipsec_offload`:
/// neither `SECTX_OFF_DIS` nor `SECRX_OFF_DIS` set).
pub fn supported<B: RegBank + ?Sized>(bank: &B) -> bool {
    bank.read32(REG_SECTXSTAT) & SECTXSTAT_SECTX_OFF_DIS == 0
        && bank.read32(REG_SECRXSTAT) & SECRXSTAT_SECRX_OFF_DIS == 0
}

fn flush<B: RegBank + ?Sized>(bank: &B) {
    let _ = bank.read32(REG_STATUS);
}

fn ipstxkey(i: usize) -> u64 {
    REG_IPSTXKEY + 4 * i as u64
}

fn ipsrxkey(i: usize) -> u64 {
    REG_IPSRXKEY + 4 * i as u64
}

fn ipsrxipaddr(i: usize) -> u64 {
    REG_IPSRXIPADDR + 4 * i as u64
}

/// Key words in register order (`IPS*KEY(i)` takes word `i`) plus the
/// salt in word 4. Scrubbed on drop.
type SaKey = Zeroizing<[u32; 5]>;

/// `ixgbe_ipsec_set_tx_sa`.
fn set_tx_sa<B: RegBank + ?Sized>(bank: &mut B, idx: usize, key: &[u32; 5]) {
    for (i, w) in key[..4].iter().enumerate() {
        bank.write32(ipstxkey(i), *w);
    }
    bank.write32(REG_IPSTXSALT, key[4]);
    flush(bank);
    let reg = bank.read32(REG_IPSTXIDX) & RXTXIDX_IPS_EN;
    bank.write32(
        REG_IPSTXIDX,
        reg | ((idx as u32) << RXTXIDX_IDX_SHIFT) | RXTXIDX_WRITE,
    );
    flush(bank);
}

/// `ixgbe_ipsec_set_rx_item`: latch the staged row into table `tbl`.
fn set_rx_item<B: RegBank + ?Sized>(bank: &mut B, idx: usize, tbl: u32) {
    let reg = bank.read32(REG_IPSRXIDX) & RXTXIDX_IPS_EN;
    bank.write32(
        REG_IPSRXIDX,
        reg | (tbl << RXIDX_TBL_SHIFT) | ((idx as u32) << RXTXIDX_IDX_SHIFT) | RXTXIDX_WRITE,
    );
    flush(bank);
}

/// `ixgbe_ipsec_set_rx_sa`: `spi` is the register value.
fn set_rx_sa<B: RegBank + ?Sized>(
    bank: &mut B,
    idx: usize,
    spi: u32,
    key: &[u32; 5],
    mode: u32,
    ip_idx: u32,
) {
    bank.write32(REG_IPSRXSPI, spi);
    bank.write32(REG_IPSRXIPIDX, ip_idx);
    flush(bank);
    set_rx_item(bank, idx, RX_TBL_SPI);
    for (i, w) in key[..4].iter().enumerate() {
        bank.write32(ipsrxkey(i), *w);
    }
    bank.write32(REG_IPSRXSALT, key[4]);
    bank.write32(REG_IPSRXMOD, mode);
    flush(bank);
    set_rx_item(bank, idx, RX_TBL_KEY);
}

/// `ixgbe_ipsec_set_rx_ip`: `addr` holds the register values.
fn set_rx_ip<B: RegBank + ?Sized>(bank: &mut B, idx: usize, addr: &[u32; 4]) {
    for (i, w) in addr.iter().enumerate() {
        bank.write32(ipsrxipaddr(i), *w);
    }
    flush(bank);
    set_rx_item(bank, idx, RX_TBL_IP);
}

/// `ixgbe_ipsec_clear_hw_tables`: some tables survive a reset.
fn clear_hw_tables<B: RegBank + ?Sized>(bank: &mut B) {
    let zero = [0u32; 5];
    bank.write32(REG_IPSRXIDX, 0);
    bank.write32(REG_IPSTXIDX, 0);
    for idx in 0..MAX_SA {
        set_tx_sa(bank, idx, &zero);
        set_rx_sa(bank, idx, 0, &zero, 0, 0);
        if idx < MAX_RX_IP {
            set_rx_ip(bank, idx, &[0; 4]);
        }
    }
}

/// `ixgbe_ipsec_stop_data`: halt both data paths and wait for the
/// security block to drain.
fn stop_data<B: RegBank + ?Sized>(bank: &mut B, env: Env) {
    bank.set_bits(REG_SECTXCTRL, SECTXCTRL_TX_DIS);
    bank.set_bits(REG_SECRXCTRL, SECRXCTRL_RX_DIS);
    let ready = |bank: &B| {
        bank.read32(REG_SECTXSTAT) & SECTXSTAT_SECTX_RDY != 0
            && bank.read32(REG_SECRXSTAT) & SECRXSTAT_SECRX_RDY != 0
    };
    if ready(bank) {
        return;
    }
    // Without link the TX FIFO cannot drain: loop the MAC back first.
    if !env.link_up {
        bank.set_bits(REG_MACC, MACC_FLU);
        bank.set_bits(REG_HLREG0, HLREG0_LPBK);
        flush(bank);
        (env.udelay)(3_000);
    }
    // `do { mdelay(10); ... } while (!ready && limit--)`, limit 20.
    let mut limit = 20u32;
    loop {
        (env.udelay)(10_000);
        if ready(bank) || limit == 0 {
            break;
        }
        limit -= 1;
    }
    if !env.link_up {
        bank.clear_bits(REG_MACC, MACC_FLU);
        bank.clear_bits(REG_HLREG0, HLREG0_LPBK);
        flush(bank);
    }
}

/// `ixgbe_ipsec_stop_engine`.
fn stop_engine<B: RegBank + ?Sized>(bank: &mut B, env: Env) {
    stop_data(bank, env);
    bank.write32(REG_IPSTXIDX, 0);
    bank.write32(REG_IPSRXIDX, 0);
    let tx = (bank.read32(REG_SECTXCTRL) | SECTXCTRL_SECTX_DIS) & !SECTXCTRL_STORE_FORWARD;
    bank.write32(REG_SECTXCTRL, tx);
    bank.set_bits(REG_SECRXCTRL, SECRXCTRL_SECRX_DIS);
    // TX security buffer almost-full threshold back to 0x250.
    bank.write32(REG_SECTXBUFFAF, 0x250);
    // Minimum IFG back to the default 1.
    let ifg = (bank.read32(REG_SECTXMINIFG) & 0xffff_fff0) | 0x1;
    bank.write32(REG_SECTXMINIFG, ifg);
    bank.write32(REG_SECTXCTRL, SECTXCTRL_SECTX_DIS);
    bank.write32(REG_SECRXCTRL, SECRXCTRL_SECRX_DIS);
    flush(bank);
}

/// `ixgbe_ipsec_start_engine`.
fn start_engine<B: RegBank + ?Sized>(bank: &mut B, env: Env) {
    stop_data(bank, env);
    let ifg = (bank.read32(REG_SECTXMINIFG) & 0xffff_fff0) | 0x3;
    bank.write32(REG_SECTXMINIFG, ifg);
    // Almost-full only once a whole jumbo frame is buffered.
    let af = (bank.read32(REG_SECTXBUFFAF) & 0xffff_fc00) | 0x15;
    bank.write32(REG_SECTXBUFFAF, af);
    bank.write32(REG_SECRXCTRL, 0);
    bank.write32(REG_SECTXCTRL, SECTXCTRL_STORE_FORWARD);
    bank.write32(REG_IPSTXIDX, RXTXIDX_IPS_EN);
    bank.write32(REG_IPSRXIDX, RXTXIDX_IPS_EN);
    flush(bank);
}

/// The raw `__be32` word of `b[0..4]` as a little-endian host loads it
/// (Linux `(__force u32)` on a `__be32`).
fn raw_be32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// `ixgbe_ipsec_check_mgmt_ip`: whether `daddr` is one of the management
/// controller's filter addresses.
fn check_mgmt_ip<B: RegBank + ?Sized>(bank: &B, family: u16, daddr: &[u8; 16]) -> bool {
    let mipaf = |m: u64, n: u64| REG_MIPAF + m * 0x10 + n * 4;
    let manc_ipv4 = bank.read32(REG_MANC) & MANC_EN_IPV4_FILTER != 0;
    let mfval = bank.read32(REG_MFVAL);
    let bmcipval = bank.read32(REG_BMCIPVAL);
    if family != AF_INET6 {
        let a4 = raw_be32(&daddr[0..4]);
        if manc_ipv4 {
            for i in 0..4u32 {
                if mfval & (1 << (MFVAL_IPV4_FILTER_SHIFT + i)) == 0 {
                    continue;
                }
                if bank.read32(mipaf(3, u64::from(i))) == a4 {
                    return true;
                }
            }
        }
        return bmcipval & BMCIP_MASK == BMCIP_V4 && bank.read32(REG_BMCIP + 3 * 4) == a4;
    }
    let a6 = |j: usize| raw_be32(&daddr[4 * j..4 * j + 4]);
    // With IPv4 filters on, they occupy the last IPv6 slot.
    let num = if manc_ipv4 { 3 } else { 4 };
    for i in 0..num {
        if mfval & (1 << (MFVAL_IPV6_FILTER_SHIFT + i)) == 0 {
            continue;
        }
        if (0..4).all(|j| bank.read32(mipaf(u64::from(i), j as u64)) == a6(j)) {
            return true;
        }
    }
    bmcipval & BMCIP_MASK == BMCIP_V6
        && (0..4).all(|j| bank.read32(REG_BMCIP + 4 * j as u64) == a6(j))
}

// ── SA requests ──────────────────────────────────────────────────────

/// The AEAD of an SA request (`xs->aead`).
#[derive(Copy, Clone)]
pub struct Aead<'a> {
    pub name: &'a str,
    pub icv_bits: u32,
    pub key_bits: u32,
    pub key: &'a [u8],
}

/// Never prints the key.
impl core::fmt::Debug for Aead<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Aead")
            .field("name", &self.name)
            .field("icv_bits", &self.icv_bits)
            .field("key_bits", &self.key_bits)
            .finish_non_exhaustive()
    }
}

/// What [`IpsecTables::add_sa`] programs: an `xfrm_state` bound to this
/// device, or a VF's mailbox request.
#[derive(Debug)]
pub struct SaReq<'a> {
    /// `xso.dir`.
    pub dir: u8,
    /// `xso.type`.
    pub ty: u8,
    pub proto: u8,
    pub mode: u8,
    pub family: u16,
    /// Host order.
    pub spi: u32,
    /// `id.daddr` (IPv4 in the first four bytes).
    pub daddr: [u8; 16],
    pub aead: Option<Aead<'a>>,
    /// `xs->calg`.
    pub comp: bool,
    /// `xs->encap`.
    pub encap: bool,
    /// The SA the RX path reports (none for a VF's SA).
    pub xs: Option<Arc<XfrmState>>,
}

impl<'a> SaReq<'a> {
    /// The request for SA `x` with offload binding `xso`.
    pub fn from_state(x: &'a Arc<XfrmState>, xso: &DevOffload) -> Self {
        Self {
            dir: xso.dir,
            ty: xso.ty,
            proto: x.proto,
            mode: x.mode,
            family: x.family,
            spi: x.spi(),
            daddr: x.daddr,
            aead: x.aead.as_ref().map(|a| Aead {
                name: &a.name,
                icv_bits: a.icv_bits,
                key_bits: a.key_bits,
                key: &a.key,
            }),
            comp: x.comp.is_some(),
            encap: x.dynm.lock().encap.is_some(),
            xs: Some(x.clone()),
        }
    }
}

/// `ixgbe_ipsec_parse_proto_keys`: the key words in register order and
/// the salt (zero for a 128-bit key without one).
fn parse_proto_keys(aead: Option<&Aead<'_>>) -> Result<SaKey, i32> {
    let a = aead.ok_or(EINVAL)?;
    if a.icv_bits != AUTH_BITS {
        return Err(EINVAL);
    }
    if a.name != AES_GCM_NAME {
        return Err(EINVAL);
    }
    let mut out: SaKey = Zeroizing::new([0; 5]);
    if a.key_bits == KEY_BITS {
        let s = a.key.get(16..20).ok_or(EINVAL)?;
        // `cpu_to_be32(((u32 *)key)[4])`: the salt bytes in wire order.
        out[4] = u32::from_be_bytes([s[0], s[1], s[2], s[3]]);
    } else if a.key_bits != KEY_BITS - 32 {
        return Err(EINVAL);
    }
    let k = a.key.get(..16).ok_or(EINVAL)?;
    // `IPS*KEY(i) = cpu_to_be32(key[3 - i])`: register 0 holds the last
    // four key bytes.
    for i in 0..4 {
        let w = &k[4 * (3 - i)..4 * (3 - i) + 4];
        out[i] = u32::from_be_bytes([w[0], w[1], w[2], w[3]]);
    }
    Ok(out)
}

/// The IP-table words of `daddr` (`rsa.ipaddr`: an IPv4 address goes in
/// the last word).
fn ip_words(family: u16, daddr: &[u8; 16]) -> [u32; 4] {
    if family == AF_INET6 {
        core::array::from_fn(|i| raw_be32(&daddr[4 * i..4 * i + 4]))
    } else {
        [0, 0, 0, raw_be32(&daddr[0..4])]
    }
}

// ── tables ───────────────────────────────────────────────────────────

/// `struct rx_sa`.
#[derive(Default)]
struct RxSa {
    used: bool,
    xs: Option<Arc<XfrmState>>,
    /// Host order.
    spi: u32,
    proto: u8,
    family: u16,
    daddr: [u8; 16],
    key: SaKey,
    mode: u32,
    ip_idx: u8,
    /// The owning VF (Linux `IXGBE_RXTXMOD_VF` + `vf`).
    vf: Option<u8>,
}

/// `struct tx_sa`.
#[derive(Default)]
struct TxSa {
    used: bool,
    proto: u8,
    key: SaKey,
    encrypt: bool,
    vf: Option<u8>,
}

/// `struct rx_ip_sa`.
#[derive(Copy, Clone, Default)]
struct RxIpSa {
    used: bool,
    addr: [u32; 4],
    ref_cnt: u32,
}

/// The driver's copy of the device's SA tables (`struct ixgbe_ipsec`).
/// Every key is scrubbed when its row is cleared or the tables dropped.
pub struct IpsecTables {
    rx: Vec<RxSa>,
    tx: Vec<TxSa>,
    ip: Vec<RxIpSa>,
    num_rx: usize,
    num_tx: usize,
    /// `IXGBE_FLAG2_IPSEC_ENABLED`: the engine is running.
    enabled: bool,
    /// RX rows by SPI (`rx_sa_list`).
    by_spi: BTreeMap<u32, Vec<u16>>,
    /// `IXGBE_FLAG2_VF_IPSEC_ENABLED` (private flag `vf-ipsec`, off by
    /// default): trusted VFs may add SAs.
    pub vf_ipsec: bool,
    /// `adapter->rx_ipsec`: frames delivered with a decrypted mark.
    pub rx_ipsec: u64,
    /// `adapter->tx_ipsec`: frames posted for encryption.
    pub tx_ipsec: u64,
}

impl core::fmt::Debug for IpsecTables {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IpsecTables")
            .field("num_rx", &self.num_rx)
            .field("num_tx", &self.num_tx)
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

impl Default for IpsecTables {
    fn default() -> Self {
        Self::new()
    }
}

/// A TX frame's IPsec context (`struct ixgbe_ipsec_tx_data`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TxData {
    /// TX table index (`fceof_saidx`).
    pub sa_idx: u32,
    /// `IPSEC_TYPE_ESP | L4T_TCP | IPV4 | ENCRYPT_EN` as they apply.
    pub flags: u32,
    /// ESP trailer: ICV, pad length, next header, and the padding.
    pub trailer_len: u32,
}

impl TxData {
    /// Add the IPsec fields to a checksum or TSO context descriptor
    /// (`ixgbe_tx_csum` / `ixgbe_tso`).
    pub fn apply(&self, ctxt: &mut AdvTxCtxtDesc) {
        ctxt.seqnum_seed |= self.sa_idx & ADVTXD_IPSEC_SA_INDEX_MASK;
        ctxt.type_tucmd_mlhl |= self.flags | (self.trailer_len & ADVTXD_IPSEC_ESP_LEN_MASK);
    }

    /// The context descriptor of a frame with no checksum context
    /// (`ixgbe_tx_csum`'s `no_csum` path, which `CC` forces): MACLEN is
    /// the bytes before the IP header.
    pub fn bare_ctxt(&self, mac_len: u8) -> AdvTxCtxtDesc {
        let mut c = AdvTxCtxtDesc {
            vlan_macip_lens: u32::from(mac_len) << super::ADVTXD_MACLEN_SHIFT,
            seqnum_seed: 0,
            type_tucmd_mlhl: super::ADVTXD_DCMD_DEXT | super::ADVTXD_DTYP_CTXT,
            mss_l4len_idx: 0,
        };
        self.apply(&mut c);
        c
    }
}

impl IpsecTables {
    /// Empty tables (`kzalloc` of `rx_tbl`, `tx_tbl`, `ip_tbl`).
    pub fn new() -> Self {
        Self {
            rx: (0..MAX_SA).map(|_| RxSa::default()).collect(),
            tx: (0..MAX_SA).map(|_| TxSa::default()).collect(),
            ip: alloc::vec![RxIpSa::default(); MAX_RX_IP],
            num_rx: 0,
            num_tx: 0,
            enabled: false,
            by_spi: BTreeMap::new(),
            vf_ipsec: false,
            rx_ipsec: 0,
            tx_ipsec: 0,
        }
    }

    /// `ixgbe_init_ipsec_offload` after allocation: stop the engine and
    /// scrub the device tables.
    pub fn init<B: RegBank + ?Sized>(&mut self, bank: &mut B, env: Env) {
        stop_engine(bank, env);
        clear_hw_tables(bank);
    }

    /// RX and TX SAs in use.
    pub fn counts(&self) -> (usize, usize) {
        (self.num_rx, self.num_tx)
    }

    /// Whether the engine is running.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// `ixgbe_ipsec_find_empty_idx`.
    fn find_empty(&self, rx: bool) -> Result<usize, i32> {
        let pos = if rx {
            if self.num_rx == MAX_SA {
                return Err(ENOSPC);
            }
            self.rx.iter().position(|s| !s.used)
        } else {
            if self.num_tx == MAX_SA {
                return Err(ENOSPC);
            }
            self.tx.iter().position(|s| !s.used)
        };
        pos.ok_or(ENOSPC)
    }

    /// `ixgbe_ipsec_add_sa`: program `req` and return its offload handle.
    pub fn add_sa<B: RegBank + ?Sized>(
        &mut self,
        bank: &mut B,
        env: Env,
        req: SaReq<'_>,
    ) -> Result<u32, i32> {
        self.add_sa_for(bank, env, req, None)
    }

    fn add_sa_for<B: RegBank + ?Sized>(
        &mut self,
        bank: &mut B,
        env: Env,
        req: SaReq<'_>,
        vf: Option<u8>,
    ) -> Result<u32, i32> {
        if req.proto != IPPROTO_ESP && req.proto != IPPROTO_AH {
            return Err(EINVAL);
        }
        if req.mode != XFRM_MODE_TRANSPORT {
            return Err(EINVAL);
        }
        if check_mgmt_ip(bank, req.family, &req.daddr) {
            return Err(EINVAL);
        }
        if req.ty != XFRM_DEV_OFFLOAD_CRYPTO {
            return Err(EINVAL);
        }
        if req.encap {
            return Err(EOPNOTSUPP);
        }
        let handle = if req.dir == XFRM_DEV_OFFLOAD_IN {
            if req.comp {
                return Err(EINVAL);
            }
            let idx = self.find_empty(true)?;
            let key = parse_proto_keys(req.aead.as_ref())?;
            let ip_idx = self.ip_ref(bank, ip_words(req.family, &req.daddr))?;
            let esp = req.proto == IPPROTO_ESP;
            let mut mode = RXMOD_VALID;
            if esp {
                mode |= RXMOD_PROTO_ESP;
            }
            // `rsa.decrypt = xs->ealg || xs->aead`: the key parse
            // required the AEAD.
            if esp && req.aead.is_some() {
                mode |= RXMOD_DECRYPT;
            }
            if req.family == AF_INET6 {
                mode |= RXMOD_IPV6;
            }
            set_rx_sa(bank, idx, spi_reg(req.spi), &key, mode, u32::from(ip_idx));
            self.rx[idx] = RxSa {
                used: true,
                xs: req.xs,
                spi: req.spi,
                proto: req.proto,
                family: req.family,
                daddr: req.daddr,
                key,
                mode,
                ip_idx,
                vf,
            };
            self.num_rx += 1;
            self.by_spi.entry(req.spi).or_default().push(idx as u16);
            idx as u32 + BASE_RX_INDEX
        } else {
            if env.vfs_veb {
                return Err(EOPNOTSUPP);
            }
            let idx = self.find_empty(false)?;
            let key = parse_proto_keys(req.aead.as_ref())?;
            set_tx_sa(bank, idx, &key);
            self.tx[idx] = TxSa {
                used: true,
                proto: req.proto,
                encrypt: req.proto == IPPROTO_ESP && req.aead.is_some(),
                key,
                vf,
            };
            self.num_tx += 1;
            idx as u32 + BASE_TX_INDEX
        };
        if !self.enabled {
            start_engine(bank, env);
            self.enabled = true;
        }
        Ok(handle)
    }

    /// Find the IP-table row for `addr` or take a free one (the row
    /// search in `ixgbe_ipsec_add_sa`).
    fn ip_ref<B: RegBank + ?Sized>(&mut self, bank: &mut B, addr: [u32; 4]) -> Result<u8, i32> {
        let mut checked = 0;
        let mut first: Option<usize> = None;
        let mut matched: Option<usize> = None;
        for (i, e) in self.ip.iter().enumerate() {
            if !(checked < self.num_rx || first.is_none()) {
                break;
            }
            if e.used {
                if e.addr == addr {
                    matched = Some(i);
                    break;
                }
                checked += 1;
            } else if first.is_none() {
                first = Some(i);
            }
        }
        if self.num_rx == 0 {
            first = Some(0);
        }
        if let Some(i) = matched {
            self.ip[i].ref_cnt += 1;
            return Ok(i as u8);
        }
        let i = first.ok_or(ENOSPC)?;
        self.ip[i] = RxIpSa {
            used: true,
            addr,
            ref_cnt: 1,
        };
        set_rx_ip(bank, i, &addr);
        Ok(i as u8)
    }

    /// `ixgbe_ipsec_del_sa` for the SA with direction `dir` and `handle`.
    /// Its device row is rewritten with zeros.
    pub fn del_sa<B: RegBank + ?Sized>(&mut self, bank: &mut B, env: Env, dir: u8, handle: u32) {
        let zero = [0u32; 5];
        if dir == XFRM_DEV_OFFLOAD_IN {
            let idx = handle.wrapping_sub(BASE_RX_INDEX) as usize;
            if self.rx.get(idx).is_none_or(|r| !r.used) {
                return;
            }
            set_rx_sa(bank, idx, 0, &zero, 0, 0);
            let spi = self.rx[idx].spi;
            if let Some(v) = self.by_spi.get_mut(&spi) {
                v.retain(|&i| usize::from(i) != idx);
                if v.is_empty() {
                    self.by_spi.remove(&spi);
                }
            }
            let ipi = usize::from(self.rx[idx].ip_idx);
            if self.ip[ipi].ref_cnt > 0 {
                self.ip[ipi].ref_cnt -= 1;
                if self.ip[ipi].ref_cnt == 0 {
                    self.ip[ipi] = RxIpSa::default();
                    set_rx_ip(bank, ipi, &[0; 4]);
                }
            }
            self.rx[idx] = RxSa::default();
            self.num_rx -= 1;
        } else {
            let idx = handle.wrapping_sub(BASE_TX_INDEX) as usize;
            if self.tx.get(idx).is_none_or(|t| !t.used) {
                return;
            }
            set_tx_sa(bank, idx, &zero);
            self.tx[idx] = TxSa::default();
            self.num_tx -= 1;
        }
        // No SAs left: stop the engine to save power.
        if self.num_rx == 0 && self.num_tx == 0 {
            self.enabled = false;
            stop_engine(bank, env);
        }
    }

    /// `ixgbe_ipsec_restore`: reload the device tables after a reset. VF
    /// SAs are dropped (the VF is reset too and asks again).
    pub fn restore<B: RegBank + ?Sized>(&mut self, bank: &mut B, env: Env) {
        if !self.enabled {
            return;
        }
        stop_engine(bank, env);
        clear_hw_tables(bank);
        start_engine(bank, env);
        for i in 0..MAX_SA {
            if self.rx[i].used {
                if self.rx[i].vf.is_some() {
                    self.del_sa(bank, env, XFRM_DEV_OFFLOAD_IN, i as u32 + BASE_RX_INDEX);
                } else {
                    let r = &self.rx[i];
                    set_rx_sa(bank, i, spi_reg(r.spi), &r.key, r.mode, u32::from(r.ip_idx));
                }
            }
            if self.tx[i].used {
                if self.tx[i].vf.is_some() {
                    self.del_sa(bank, env, XFRM_DEV_OFFLOAD_OUT, i as u32 + BASE_TX_INDEX);
                } else {
                    set_tx_sa(bank, i, &self.tx[i].key);
                }
            }
        }
        for i in 0..MAX_RX_IP {
            if self.ip[i].used {
                set_rx_ip(bank, i, &self.ip[i].addr);
            }
        }
    }

    /// `ixgbe_ipsec_tx`: the context for a frame carrying `xo`. `ipv4`
    /// is the frame's network protocol; `padlen` is the ESP trailer's
    /// pad-length byte (16 + 2 bytes before the end). `None` drops the
    /// frame: the handle names no TX SA.
    pub fn tx_data(
        &mut self,
        xo: &XfrmTxOffload,
        ipv4: bool,
        padlen: Option<u8>,
    ) -> Option<TxData> {
        let sa_idx = xo.handle.checked_sub(BASE_TX_INDEX)?;
        let tsa = self.tx.get(sa_idx as usize).filter(|t| t.used)?;
        let mut d = TxData {
            sa_idx,
            flags: 0,
            trailer_len: 0,
        };
        if tsa.proto == IPPROTO_ESP {
            d.flags |= ADVTXD_TUCMD_IPSEC_TYPE_ESP | ADVTXD_TUCMD_L4T_TCP;
            if ipv4 {
                d.flags |= ADVTXD_TUCMD_IPV4;
            }
            d.trailer_len = AUTH_BITS / 8 + 2 + u32::from(padlen?);
        }
        if tsa.encrypt {
            d.flags |= ADVTXD_TUCMD_IPSEC_ENCRYPT_EN;
        }
        self.tx_ipsec += 1;
        Some(d)
    }

    /// `ixgbe_ipsec_rx`: the SA of a frame the device flagged `SECP`.
    /// `pkt_info` is the write-back packet-type field; `frame` starts at
    /// the Ethernet header (the device does not parse IPsec behind a VLAN
    /// tag).
    pub fn rx_mark(&mut self, pkt_info: u32, frame: &[u8]) -> Option<XfrmRxOffload> {
        let ip = frame.get(ETH_HLEN..)?;
        let (v4, daddr, c_hdr) = if pkt_info & RXDADV_PKTTYPE_IPV4 != 0 {
            let ihl = usize::from(*ip.first()? & 0xf) * 4;
            (true, ip.get(16..20)?, ip.get(ihl..)?)
        } else if pkt_info & RXDADV_PKTTYPE_IPV6 != 0 {
            (false, ip.get(24..40)?, ip.get(40..)?)
        } else {
            return None;
        };
        let (proto, spi) = match pkt_info & (RXDADV_PKTTYPE_IPSEC_AH | RXDADV_PKTTYPE_IPSEC_ESP) {
            RXDADV_PKTTYPE_IPSEC_AH => (IPPROTO_AH, c_hdr.get(4..8)?),
            RXDADV_PKTTYPE_IPSEC_ESP => (IPPROTO_ESP, c_hdr.get(0..4)?),
            _ => return None,
        };
        let spi = u32::from_be_bytes([spi[0], spi[1], spi[2], spi[3]]);
        let rows = self.by_spi.get(&spi)?;
        let xs = rows.iter().find_map(|&i| {
            let r = &self.rx[usize::from(i)];
            let addr_ok = if v4 {
                r.family != AF_INET6 && r.daddr[0..4] == daddr[..]
            } else {
                r.family == AF_INET6 && r.daddr[..] == daddr[..]
            };
            (r.vf.is_none() && r.spi == spi && addr_ok && r.proto == proto)
                .then(|| r.xs.clone())
                .flatten()
        })?;
        self.rx_ipsec += 1;
        Some(XfrmRxOffload {
            state: xs,
            status: CRYPTO_SUCCESS,
        })
    }

    // ── VF mailbox (ixgbe_ipsec_vf_*) ────────────────────────────────

    /// `ixgbe_ipsec_vf_add_sa`: words 1.. of `msg` are `struct
    /// sa_mbx_msg`, and `msg` becomes the reply. On success word 1 is the
    /// handle; on failure it is the negative errno, which is also
    /// returned. Unlike Linux, the reply does not echo the key back into
    /// the mailbox: its words are zeroed.
    pub fn vf_add_sa<B: RegBank + ?Sized>(
        &mut self,
        bank: &mut B,
        env: Env,
        trusted: bool,
        vf: u8,
        msg: &mut [u32; 16],
    ) -> Result<(), i32> {
        let r = self.vf_add_sa_inner(bank, env, trusted, vf, msg);
        msg[7..12].fill(0);
        msg[1] = match r {
            Ok(h) => h,
            Err(e) => (-e) as u32,
        };
        r.map(|_| ())
    }

    fn vf_add_sa_inner<B: RegBank + ?Sized>(
        &mut self,
        bank: &mut B,
        env: Env,
        trusted: bool,
        vf: u8,
        msg: &[u32; 16],
    ) -> Result<u32, i32> {
        if !trusted || !self.vf_ipsec {
            return Err(EACCES);
        }
        // `struct sa_mbx_msg { __be32 spi; u8 dir; u8 proto; u16 family;
        // __be32 addr[4]; u32 key[5]; }` laid over little-endian words.
        let spi = u32::from_be_bytes(msg[1].to_le_bytes());
        let w2 = msg[2].to_le_bytes();
        let (dir, proto) = (w2[0], w2[1]);
        let family = u16::from_le_bytes([w2[2], w2[3]]);
        // TX offload does not work from a VF.
        if dir != XFRM_DEV_OFFLOAD_IN {
            return Err(EOPNOTSUPP);
        }
        let mut daddr = [0u8; 16];
        if family == AF_INET6 {
            for i in 0..4 {
                daddr[4 * i..4 * i + 4].copy_from_slice(&msg[3 + i].to_le_bytes());
            }
        } else {
            daddr[..4].copy_from_slice(&msg[3].to_le_bytes());
        }
        let mut key = Zeroizing::new([0u8; 20]);
        for i in 0..5 {
            key[4 * i..4 * i + 4].copy_from_slice(&msg[7 + i].to_le_bytes());
        }
        let req = SaReq {
            dir,
            ty: XFRM_DEV_OFFLOAD_CRYPTO,
            proto,
            mode: XFRM_MODE_TRANSPORT,
            family,
            spi,
            daddr,
            aead: Some(Aead {
                name: AES_GCM_NAME,
                icv_bits: AUTH_BITS,
                key_bits: KEY_BITS,
                key: &key[..],
            }),
            comp: false,
            encap: false,
            xs: None,
        };
        self.add_sa_for(bank, env, req, Some(vf))
    }

    /// `ixgbe_ipsec_vf_del_sa`: word 1 of `msg` is the handle.
    pub fn vf_del_sa<B: RegBank + ?Sized>(
        &mut self,
        bank: &mut B,
        env: Env,
        trusted: bool,
        vf: u8,
        msg: &[u32; 16],
    ) -> Result<(), i32> {
        if !trusted {
            return Err(EPERM);
        }
        let pfsa = msg[1];
        let (dir, owner) = if pfsa < BASE_TX_INDEX {
            let r = &self.rx[(pfsa - BASE_RX_INDEX) as usize];
            if !r.used {
                return Ok(());
            }
            (XFRM_DEV_OFFLOAD_IN, r.vf)
        } else {
            let t = self.tx.get((pfsa - BASE_TX_INDEX) as usize).ok_or(EINVAL)?;
            if !t.used {
                return Ok(());
            }
            (XFRM_DEV_OFFLOAD_OUT, t.vf)
        };
        if owner != Some(vf) {
            return Err(ENOENT);
        }
        self.del_sa(bank, env, dir, pfsa);
        Ok(())
    }

    /// `ixgbe_ipsec_vf_clear`: drop every SA VF `vf` added.
    pub fn vf_clear<B: RegBank + ?Sized>(&mut self, bank: &mut B, env: Env, vf: u8) {
        for i in 0..MAX_SA {
            if self.rx[i].used && self.rx[i].vf == Some(vf) {
                self.del_sa(bank, env, XFRM_DEV_OFFLOAD_IN, i as u32 + BASE_RX_INDEX);
            }
            if self.tx[i].used && self.tx[i].vf == Some(vf) {
                self.del_sa(bank, env, XFRM_DEV_OFFLOAD_OUT, i as u32 + BASE_TX_INDEX);
            }
        }
    }
}

/// `IPSRXSPI`: `cpu_to_le32((__force u32)spi)`, the wire-order SPI as a
/// little-endian host loads it.
fn spi_reg(spi: u32) -> u32 {
    u32::from_le_bytes(spi.to_be_bytes())
}

/// The PF engine as the VF mailbox dispatcher sees it.
#[derive(Debug)]
pub struct VfIpsec<'a> {
    pub tables: &'a mut IpsecTables,
    pub env: Env,
}

// ── xfrmdev_ops ──────────────────────────────────────────────────────

/// Where [`IxgbeXfrmOps`] finds the engine: the live device, or a fixture.
pub trait IpsecPort: Send + Sync {
    /// Run `f` on the device's register window and its tables, or return
    /// `None` when the device or its engine is gone.
    fn with_engine<R>(
        &self,
        f: impl FnOnce(&mut dyn RegBank, &mut IpsecTables, Env) -> R,
    ) -> Option<R>;
}

/// `ixgbe_xfrmdev_ops`: `xdo_dev_state_add` and `xdo_dev_state_delete`
/// only (no ESN, no packet offload, no policies).
pub struct IxgbeXfrmOps<P> {
    port: P,
}

impl<P> core::fmt::Debug for IxgbeXfrmOps<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IxgbeXfrmOps").finish_non_exhaustive()
    }
}

impl<P: IpsecPort> IxgbeXfrmOps<P> {
    pub fn new(port: P) -> Self {
        Self { port }
    }

    /// The engine the ops drive.
    pub fn port(&self) -> &P {
        &self.port
    }
}

impl<P: IpsecPort> XfrmDevOps for IxgbeXfrmOps<P> {
    fn state_add(&self, x: &Arc<XfrmState>, xso: &DevOffload) -> Result<u32, i32> {
        // Built before the engine lock: it takes the SA's own lock.
        let req = SaReq::from_state(x, xso);
        self.port
            .with_engine(|bank, t, env| t.add_sa(bank, env, req))
            .unwrap_or(Err(ENODEV))
    }

    fn state_delete(&self, _x: &XfrmState, xso: &DevOffload) {
        let _ = self
            .port
            .with_engine(|bank, t, env| t.del_sa(bank, env, xso.dir, xso.handle));
    }
}
