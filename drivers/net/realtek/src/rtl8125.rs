// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2002 ShuChen <shuchen@realtek.com.tw>
// Copyright (c) 2003 - 2007 Francois Romieu <romieu@fr.zoreil.com>
// Copyright (c) a lot of people too. Please respect their work.
// Linux sources for portions of this file:
// - drivers/net/ethernet/realtek/r8169_main.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/realtek/r8169_main.c
//   Original authors: ShuChen, Francois Romieu
// Modified for NARF. Attribution updated 2026-12-04.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Realtek RTL8125 family: revision-specific firmware/PHY initialization,
//! bounded TX/RX rings, MSI-X polling, checksum/TSO/VLAN offloads, jumbo MTU,
//! negotiated link/pause/EEE and native/module device controls. Runtime and
//! system PM restore PCI/MSI-X, cached firmware and configured MAC/PHY policy.
//!
//! All supported revisions use the v2 descriptor layout. RX VLAN stripping
//! stays disabled because the shared receive API delivers complete Ethernet
//! frames. Linux also keeps RSS disabled for this family (RSS is VER_80).
//! Firmware runs first except on RTL8125A, whose PHY table contains the
//! firmware boundary; see [`phy_table_for`].
//!
//! ## Reference
//!
//! - Realtek **"RTL8125 Series 2.5 Gigabit Ethernet Controller —
//!   Registers Datasheet"** Rev. 1.0 (public). Defines the legacy
//!   RTL8169/8168 register floor (IDR0..5, CR, TCR, RCR, RDSAR,
//!   TNPDS at the same offsets) plus the 2.5 Gbps additions:
//!   IntrMask_8125 (32-bit) @ 0x38, IntrStatus_8125 (32-bit) @ 0x3c,
//!   TxPoll_8125 @ 0x90, INT_CFG0_8125 @ 0x34.
//! - Linux **`drivers/net/ethernet/realtek/r8169_main.c`** (GPL-2.0-only), including `enum rtl8125_registers`, `rtl_hw_start_8125_common`,
//!   `rtl_init_rxcfg` for `RX_FETCH_DFLT_8125`, descriptor `opts1`
//!   layout (identical to RTL8169 — `struct TxDesc`/`struct RxDesc`
//!   remain 16 bytes with `opts1`/`opts2`/`__le64 addr`).
//!
//! Like the RTL8169 driver in [`crate::r8169`], the on-wire descriptor
//! is 16 bytes — `RxDescV3`/`TxDescV3` exist only in the Linux source
//! for a different chip (RTL8125-side "new descriptor format" is
//! *disabled* by default and stays disabled here per the comment in
//! `rtl_hw_start_8125_common` line 3877 of r8169_main.c).
//!
//! ## Differences from RTL8169 / r8169 driver
//!
//! 1. `IntrMask` / `IntrStatus` widen to 32 bits and move from 0x3C
//!    / 0x3E to 0x38 / 0x3C respectively. The legacy 16-bit aliases
//!    at 0x3C/0x3E continue to function on the 8125 silicon but
//!    Realtek's own driver targets the 32-bit ports — we do too so
//!    we get the new high-half interrupt sources (8125-specific
//!    `RxRWT`/`RxRES`/`RxRUNT` in the RxStatusDesc bits).
//! 2. `TxPoll` doorbell moves from CR-adjacent 0x38 to 0x90 to free
//!    up the 32-bit IntrMask slot.
//! 3. `RxConfig` (0x44) uses `RX_FETCH_DFLT_8125 = 8 << 27` for the
//!    DMA prefetch threshold instead of the 8169's `RX128_INT_EN`
//!    block.
//! 4. `INT_CFG0_8125` (0x34) controls the new interrupt-aggregation
//!    enable bit + CLKREQ gate; we leave both off, matching the 8169
//!    no-coalescing default.
//! 5. The MAC chip XID lives at `(TxConfig >> 20) & 0xfcf` per
//!    `r8169_main.c`; classification masks bit 11 as Linux does and
//!    selects the revision-specific MAC/EPHY/PHY tables and firmware.

#![allow(dead_code)]

mod control;
mod link;
mod power;
#[cfg(not(feature = "builtin"))]
use alloc::sync::Arc as TcbArc;
use link::LinkState;
pub use link::{LinkInfo, LinkPhase};
#[cfg(feature = "builtin")]
use narf_lib::tcb_arena::TcbArc;

#[cfg(feature = "builtin")]
mod tests;

// ── PCI ids ─────────────────────────────────────────────────────────

/// Vendor: Realtek Semiconductor Corp.
pub const RTL_VENDOR: u16 = 0x10EC;
/// RTL8125 — original 2.5 GbE silicon.
pub const RTL_DEV_8125: u16 = 0x8125;
/// Killer E3000 PCI alias. The actual RTL8125 revision comes from XID.
pub const RTL_DEV_8125B: u16 = 0x3000;
/// OEM PCI alias from Linux r8169; XID still determines the actual revision.
pub const RTL_DEV_8125_OEM: u16 = 0x2502;

const ALL_DEV_IDS: &[u16] = &[RTL_DEV_8125, RTL_DEV_8125B, RTL_DEV_8125_OEM];

/// Human-readable name for a known device id; `"rtl8125"` falls back
/// for anything not on the match table.
pub const fn name_for(did: u16) -> &'static str {
    match did {
        RTL_DEV_8125 => "rtl8125",
        RTL_DEV_8125B => "rtl8125b",
        RTL_DEV_8125_OEM => "rtl8125-oem",
        _ => "rtl8125",
    }
}

// ── Register offsets (BAR0, MMIO) ───────────────────────────────────
// Datasheet §2 "MAC Configuration Registers". Offsets shared with
// RTL8168 are noted; RTL8125-specific extensions live ≥ 0x100.

/// IDR0..5 — MAC address (byte-readable). §2.1.
pub(crate) const REG_IDR0: u64 = 0x00;
/// MAR0..7 — multicast hash filter (8 bytes). §2.2.
pub(crate) const REG_MAR0: u64 = 0x08;
/// TNPDS — TX normal-priority descriptor base (64-bit). §2.3.
pub(crate) const REG_TNPDS: u64 = 0x20;
/// CR — Command (RST/RE/TE). §2.4.
pub(crate) const REG_CR: u64 = 0x37;
/// TPPoll — TX priority polling doorbell. §2.5.
pub(crate) const REG_TPPOLL: u64 = 0x38;
/// IMR — interrupt mask (16-bit legacy alias). §2.6.
///
/// Kept for documentation: the RTL8125's interrupt block is at the
/// 32-bit [`REG_IMR_8125`] (0x38) / [`REG_ISR_8125`] (0x3C) ports.
/// The legacy 16-bit alias at 0x3C/0x3E overlaps the low half of
/// the 32-bit ISR — writing it from a Stage-2 driver would clobber
/// the high-half status bits. Stage 2 uses the 32-bit ports
/// exclusively.
pub(crate) const REG_IMR: u64 = 0x3C;
/// ISR — interrupt status (write-1-clear, 16-bit legacy alias). §2.6.
/// See [`REG_ISR_8125`] for the 32-bit 8125 register (same offset,
/// different width).
pub(crate) const REG_ISR: u64 = 0x3E;
/// TCR — TX configuration. §2.7.
pub(crate) const REG_TCR: u64 = 0x40;
/// RCR — RX configuration. §2.8.
pub(crate) const REG_RCR: u64 = 0x44;
/// 9346CR — config-register write-lock latch. §2.9.
pub(crate) const REG_9346CR: u64 = 0x50;
/// PHYStatus — PHY status (LinkSts at bit 1). §2.10.
pub(crate) const REG_PHYSTAT: u64 = 0x6C;
/// RMS — RX max packet size (14-bit). §2.11.
pub(crate) const REG_RMS: u64 = 0xDA;
/// C+CR — VLAN/csum offload toggles. §2.12.
pub(crate) const REG_CPLUSCR: u64 = 0xE0;
/// RDSAR — RX descriptor base (64-bit, 256-byte aligned). §2.13.
pub(crate) const REG_RDSAR: u64 = 0xE4;
/// MTPS — Max TX packet size (units of 128 bytes). §2.14.
pub(crate) const REG_MTPS: u64 = 0xEC;

// ── RTL8125-specific register extensions ────────────────────────────
// Sourced from `enum rtl8125_registers` in Linux's r8169_main.c
// (GPL-2.0-or-later, lines 427–443). The legacy 8169 register floor
// continues to alias the old offsets; we target the new offsets
// because Realtek's reference driver does — that keeps us in step
// with their per-revision quirks.

/// INT_CFG0_8125 — interrupt-aggregation enable + CLKREQ gate. We
/// hold this at 0x00 to disable both: aggregation hides individual
/// TX completions behind a timer, and CLKREQEN is owned by the
/// ASPM path which Stage 2 doesn't enter.
pub(crate) const REG_INT_CFG0_8125: u64 = 0x34;
/// `INT_CFG0_ENABLE_8125` — aggregation enable. Off in Stage 2.
pub(crate) const INT_CFG0_ENABLE_8125: u8 = 1 << 0;
/// `INT_CFG0_CLKREQEN` — let the chip raise CLKREQ during IRQ
/// service. Off in Stage 2 (ASPM stays disabled).
pub(crate) const INT_CFG0_CLKREQEN: u8 = 1 << 3;

/// `IntrMask_8125` — 32-bit interrupt mask. Replaces the 16-bit IMR
/// at 0x3C for RTL8125 silicon.
pub(crate) const REG_IMR_8125: u64 = 0x38;
/// `IntrStatus_8125` — 32-bit interrupt status (write-1-clear).
pub(crate) const REG_ISR_8125: u64 = 0x3C;

/// INT_CFG1_8125 — secondary interrupt configuration. Reserved for
/// future MSI-X queue mapping; Stage 2 leaves the reset value.
pub(crate) const REG_INT_CFG1_8125: u64 = 0x7A;

/// TxPoll_8125 — new TX doorbell. Moves from 0x38 (now IMR_8125)
/// to 0x90 on the 8125. Write a 16-bit BIT(0), not legacy byte NPQ.
pub(crate) const REG_TPPOLL_8125: u64 = 0x90;

/// RSS_CTRL_8125 — receive-side scaling control. Held at 0 in
/// Stage 2 (single-queue).
pub(crate) const REG_RSS_CTRL_8125: u64 = 0x4500;

/// Q_NUM_CTRL_8125 — queue count selector. Held at 0 = single-queue.
pub(crate) const REG_Q_NUM_CTRL_8125: u64 = 0x4800;

// CR bits (§2.4).
pub(crate) const CR_TE: u8 = 1 << 2;
pub(crate) const CR_RE: u8 = 1 << 3;
pub(crate) const CR_RST: u8 = 1 << 4;

// TPPoll bits (§2.5). Same NPQ bit on both the legacy 0x38 doorbell
// doorbell. RTL8125 uses a distinct 16-bit BIT(0) write at 0x90.
pub(crate) const TPPOLL_NPQ: u8 = 1 << 6;

// 9346CR (config-write lock). Bits 7:6 = EEM. 00=normal, 11=write-en.
pub(crate) const EEM_NORMAL: u8 = 0x00;
pub(crate) const EEM_CONFIG_WRITE: u8 = 0xC0;

// RCR bits (§2.8).
pub(crate) const RCR_AAP: u32 = 1 << 0;
pub(crate) const RCR_APM: u32 = 1 << 1;
pub(crate) const RCR_AM: u32 = 1 << 2;
pub(crate) const RCR_AB: u32 = 1 << 3;
pub(crate) const RCR_MXDMA_UNLIMITED: u32 = 0b111 << 8;
pub(crate) const RCR_RXFTH_NONE: u32 = 0b111 << 13;

// TCR bits (§2.7).
pub(crate) const TCR_MXDMA_UNLIMITED: u32 = 0b111 << 8;
pub(crate) const TCR_IFG_STD: u32 = 0b11 << 24;
/// Linux `rtl_init_rxcfg`: RTL8125B and newer, not RTL8125A.
pub(crate) const RCR_RX_PAUSE_SLOT_ON: u32 = 1 << 11;

// ISR / IMR (16-bit alias) bits (§2.6).
pub(crate) const INT_ROK: u16 = 1 << 0;
pub(crate) const INT_TOK: u16 = 1 << 2;
pub(crate) const INT_RDU: u16 = 1 << 4;
pub(crate) const INT_LINKCHG: u16 = 1 << 5;
pub(crate) const INT_TDU: u16 = 1 << 7;

// RTL8125 32-bit IMR/ISR bit layout (REG_IMR_8125 / REG_ISR_8125).
// The low 8 bits match the 16-bit alias; higher bits are 8125-only
// (per `enum rtl_register_content` in Linux r8169_main.c lines 453–
// 466 — same bit numbers, just promoted to 32-bit). The widened port
// also exposes 8125-specific descriptor-status bits (RxRWT, RxRES,
// RxRUNT, RxCRC at bits 22..19) that the legacy 16-bit ISR window
// can't see.
pub(crate) const INT32_ROK: u32 = 1 << 0;
pub(crate) const INT32_RXERR: u32 = 1 << 1;
pub(crate) const INT32_TOK: u32 = 1 << 2;
pub(crate) const INT32_TXERR: u32 = 1 << 3;
pub(crate) const INT32_RDU: u32 = 1 << 4;
pub(crate) const INT32_LINKCHG: u32 = 1 << 5;
pub(crate) const INT32_RX_FIFO_OVER: u32 = 1 << 6;
pub(crate) const INT32_TDU: u32 = 1 << 7;
pub(crate) const INT32_SWINT: u32 = 1 << 8;
pub(crate) const INT32_PCS_TIMEOUT: u32 = 1 << 14;
pub(crate) const INT32_SYS_ERR: u32 = 1 << 15;

/// `RX_FETCH_DFLT_8125 = 8 << 27` — Linux's default RX-DMA prefetch
/// threshold for the 8125 RxConfig register. See
/// `rtl_init_rxcfg(RTL_GIGA_MAC_VER_61)` in r8169_main.c:2604–2605.
pub(crate) const RX_FETCH_DFLT_8125: u32 = 8 << 27;

// PHYStatus bits (§2.10).
// Bit layout per Linux `enum rtl_register_content` lines 557–565:
//   bit 7  TBI_Enable
//   bit 6  TxFlowCtrl
//   bit 5  RxFlowCtrl
//   bit 4  _1000bpsF
//   bit 3  _100bps
//   bit 2  _10bps
//   bit 1  LinkStatus
//   bit 0  FullDup
// RTL8125 negotiates 2.5 Gbps via PHY registers; the PHYStatus
// register only surfaces up to gigabit. A 2.5G link reads as
// "_1000bpsF | LinkStatus" here — the driver consults the PHY
// (via PHYAR) to learn the real speed once the link is up.
pub const PHYSTAT_LINKSTS: u8 = 1 << 1;
pub const PHYSTAT_FULLDUP: u8 = 1 << 0;
pub(crate) const PHYSTAT_10BPS: u8 = 1 << 2;
pub const PHYSTAT_100BPS: u8 = 1 << 3;
pub const PHYSTAT_1000BPSF: u8 = 1 << 4;
pub(crate) const PHYSTAT_RXFLOWCTRL: u8 = 1 << 5;
pub(crate) const PHYSTAT_TXFLOWCTRL: u8 = 1 << 6;

/// Decoded PHYStatus register. The RTL8125 PHYStatus mirrors the
/// 8169 layout — 2.5 Gbps negotiations surface as 1000bpsF here,
/// with the real speed available via PHY-register access. Stage 2
/// captures the byte-level info; speed-decoding lives in a future
/// PHY-config commit.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PhyStatus {
    pub link_up: bool,
    pub full_duplex: bool,
    pub speed_1000m: bool,
    pub speed_100m: bool,
    pub speed_10m: bool,
    pub rx_flow_control: bool,
    pub tx_flow_control: bool,
}

impl PhyStatus {
    /// Decode the PHYStatus byte returned by `mmio.read8(REG_PHYSTAT)`.
    pub const fn parse(byte: u8) -> Self {
        Self {
            link_up: byte & PHYSTAT_LINKSTS != 0,
            full_duplex: byte & PHYSTAT_FULLDUP != 0,
            speed_10m: byte & PHYSTAT_10BPS != 0,
            speed_100m: byte & PHYSTAT_100BPS != 0,
            speed_1000m: byte & PHYSTAT_1000BPSF != 0,
            rx_flow_control: byte & PHYSTAT_RXFLOWCTRL != 0,
            tx_flow_control: byte & PHYSTAT_TXFLOWCTRL != 0,
        }
    }

    /// Best-guess link speed string. "2.5G" requires a separate
    /// PHY-register read (a 2.5 Gbps link surfaces as "1000Mbps" in
    /// PHYStatus); the driver caller is expected to upgrade the
    /// label after talking to the PHY directly.
    pub const fn speed_label(&self) -> &'static str {
        if self.speed_1000m {
            "1000M-or-2.5G"
        } else if self.speed_100m {
            "100M"
        } else if self.speed_10m {
            "10M"
        } else {
            "down"
        }
    }
}

// ── MAC reset / MAC-address decode ──────────────────────────────────
// Stage 2: pure-data helpers. The live `bring_up` path lands later;
// these routines isolate the parts a unit test can exercise without
// touching MMIO.

/// Maximum number of polling iterations to spend waiting for CR.RST
/// to self-clear. RTL8125 datasheet §2.4 notes the reset typically
/// completes in << 1 ms; the cap is a watchdog on hung silicon.
pub const RESET_POLL_LIMIT: u32 = 1_000_000;

/// Decode a 6-byte MAC from the IDR0..5 register window. The
/// datasheet §2.1 specifies IDR is byte-readable and 4-byte writable;
/// the on-wire byte order is `IDR0` = first MAC octet, `IDR5` = last.
/// `bytes` must be a slice of length ≥ 6 starting at the IDR0 offset.
pub fn decode_mac(bytes: &[u8]) -> Option<[u8; 6]> {
    if bytes.len() < 6 {
        return None;
    }
    Some([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]])
}

/// `true` iff the MAC reads as either all-zero (no EEPROM image) or
/// all-FF (controller floor / disconnected). Used as a sanity gate
/// after `decode_mac`.
pub const fn mac_is_invalid(mac: [u8; 6]) -> bool {
    let mut all_zero = true;
    let mut all_ff = true;
    let mut i = 0;
    while i < 6 {
        if mac[i] != 0x00 {
            all_zero = false;
        }
        if mac[i] != 0xFF {
            all_ff = false;
        }
        i += 1;
    }
    all_zero || all_ff
}

/// Build the byte to write to CR (§2.4) to kick a software reset.
/// Provided as a helper so the test suite can assert the bit pattern
/// without poking MMIO. RST is self-clearing once the chip has
/// re-initialised the FIFOs + descriptor pointers.
pub const fn cr_reset_value() -> u8 {
    CR_RST
}

// ── MAC version (XID) decode ────────────────────────────────────────
// Linux's r8169_main.c extracts the chip XID from TxConfig:
//   xid = (RTL_R32(tp, TxConfig) >> 20) & 0xfcf   // line 5647
// and matches it against `rtl_chip_infos[]`. For the 8125 family the
// XIDs are:
//   0x609 → RTL8125A (MAC_VER_61)
//   0x641 → RTL8125B (MAC_VER_63)
//   0x688 → RTL8125D
//   0x689 → RTL8125D
//   0x68a → RTL8125K
//   0x68b → RTL9151A
//   0x681 → RTL8125BP (MAC_VER_66)
// We only need to distinguish 8125A vs 8125B vs everything-else for
// Stage 2 because the bring-up steps are 99% identical; later stages
// branch the PHY-config table here.

/// Sub-family classification. Drives the PHY-config table and
/// firmware-blob pick in [`phy_table_for`] / [`firmware_name_for`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChipKind {
    /// 0x609 / MAC_VER_61. Original RTL8125 silicon.
    Rtl8125A,
    /// 0x641 / MAC_VER_63. Refreshed RTL8125B silicon (most common
    /// laptop variant as of 2024).
    Rtl8125B,
    /// 0x688/0x689 / MAC_VER_64. RTL8125D.
    Rtl8125D,
    /// 0x68a / MAC_VER_64. RTL8125K (same PHY function as D,
    /// different blob).
    Rtl8125K,
    /// 0x68b / MAC_VER_64. RTL9151A (same PHY function as D,
    /// different blob).
    Rtl9151A,
    /// Extended XID 0 at TX_CONFIG_V2 (MAC_VER_64).
    Rtl9151As,
    /// 0x708 / MAC_VER_65. RTL8125CP.
    Rtl8125Cp,
    /// 0x681 / MAC_VER_66. RTL8125BP.
    Rtl8125Bp,
    /// 0x6c9 / MAC_VER_80. RTL8127A 10GBASE-T.
    Rtl8127A,
    /// Unknown silicon is rejected before any rings are allocated.
    Unknown(u32),
}

/// Extract the 12-bit chip XID from the 32-bit TxConfig (0x40) value.
/// The mask `0xfcf` mirrors Linux's `(txconfig >> 20) & 0xfcf`.
pub const fn decode_xid(txconfig: u32) -> u32 {
    (txconfig >> 20) & 0xfcf
}

/// Classify an XID into `ChipKind`.
pub const fn chip_kind_from_xid(xid: u32) -> ChipKind {
    match xid & 0x7cf {
        0x609 => ChipKind::Rtl8125A,
        0x641 => ChipKind::Rtl8125B,
        0x688 | 0x689 => ChipKind::Rtl8125D,
        0x68a => ChipKind::Rtl8125K,
        0x68b => ChipKind::Rtl9151A,
        0x708 => ChipKind::Rtl8125Cp,
        0x681 => ChipKind::Rtl8125Bp,
        0x7c8 => ChipKind::Rtl9151As,
        0x6c9 => ChipKind::Rtl8127A,
        _ => ChipKind::Unknown(xid),
    }
}

// ── TX descriptor ring layout (Stage 3) ────────────────────────────
// Datasheet §3.1.1 "Transmit Descriptor Format" — RTL8125 inherits
// the 16-byte descriptor of the RTL8169/8168 family unchanged on the
// normal-priority queue. Each descriptor is four little-endian 32-bit
// words:
//
//   word0:  flags (OWN/EOR/FS/LS/...) | frame_length[15:0]
//   word1:  VLAN tag bits             (Stage 3: always 0)
//   word2:  buffer phys addr  low  32 bits
//   word3:  buffer phys addr  high 32 bits

/// Descriptor count per ring. Datasheet §3.1 caps each ring at 1024
/// descriptors; 256 fills one 4 KiB page (256 × 16 = 4096) which is
/// the same Stage-4 ring sizing the r8169 driver uses.
pub const RING_LEN: usize = 256;
/// Total bytes occupied by one descriptor ring.
pub const RING_BYTES: usize = RING_LEN * 16;

// TX descriptor word0 flag bits (§3.1.1 Table 3-1).
pub(crate) const TXD_OWN: u32 = 1 << 31;
pub(crate) const TXD_EOR: u32 = 1 << 30;
pub(crate) const TXD_FS: u32 = 1 << 29;
pub(crate) const TXD_LS: u32 = 1 << 28;
/// word0 frame-length field mask (16 bits, §3.1.1).
pub(crate) const TXD_LEN_MASK: u32 = 0xFFFF;

/// In-memory shape of a single TX descriptor. `repr(C, align(16))`
/// matches the on-wire layout the chip DMAs from. `Default::default()`
/// produces a host-owned (OWN=0) descriptor, which is what
/// `alloc_coherent`-zeroed pages give us.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TxDesc {
    pub flags_len: u32,
    pub vlan: u32,
    pub addr_lo: u32,
    pub addr_hi: u32,
}
const _: () = assert!(core::mem::size_of::<TxDesc>() == 16);
const _: () = assert!(core::mem::align_of::<TxDesc>() == 16);

/// Build a single-buffer TX descriptor for a frame of `len` bytes
/// living at physical address `phys`. `slot` is the descriptor's
/// position within the ring; the EOR bit is set on slot
/// `RING_LEN - 1` so the controller's internal pointer wraps to slot
/// 0 instead of running off the end. FS+LS are always set since the
/// Stage-3 driver only emits single-segment packets.
///
/// `len` is masked to 16 bits per §3.1.1; values > 0xFFFF are silently
/// truncated (caller is expected to enforce ≤ 1518 / MTU).
pub const fn build_tx_desc(slot: usize, phys: u64, len: u32) -> TxDesc {
    let mut flags = TXD_OWN | TXD_FS | TXD_LS | (len & TXD_LEN_MASK);
    if slot == RING_LEN - 1 {
        flags |= TXD_EOR;
    }
    TxDesc {
        flags_len: flags,
        vlan: 0,
        addr_lo: phys as u32,
        addr_hi: (phys >> 32) as u32,
    }
}

// ── RX descriptor (§3.1.2 — same 16-byte shape) ─────────────────────

/// RX descriptor word0 flag bits — re-exported from `rtl_phy` for
/// driver-local use. The 8125's RX descriptor is identical to the
/// 8169's at the bit level (the "new descriptor format" that adds
/// 8 bytes is held disabled in `rtl_hw_start_8125_common`).
pub(crate) const RXD_OWN_LOCAL: u32 = 1 << 31;
pub(crate) const RXD_EOR_LOCAL: u32 = 1 << 30;
pub(crate) const RXD_LS_LOCAL: u32 = 1 << 28;
/// word0 length field mask — 14 bits per §3.1.2.
pub(crate) const RXD_LEN_MASK_LOCAL: u32 = 0x3FFF;

/// RX buffer size. Linux sizes every RX buffer on this family to
/// `R8169_RX_BUF_SIZE` (16 KiB − 1) and programs RMS to that size
/// plus one, independent of MTU; jumbo frames are therefore
/// receivable even while the interface MTU stays 1500.
pub const RX_BUF_LEN: usize = 16383;

/// TX slot buffer size: one slot must hold the largest frame this
/// driver will transmit — the 8125-family jumbo tagged frame
/// (16384 bytes), which is also the family buffer bound.
pub const TX_BUF_LEN: usize = 16384;

/// Build the 14-bit-length RX descriptor for slot `slot` pointing at
/// `phys` with buffer size `buf_size`. OWN is set so the chip owns it;
/// EOR is set on the wrap slot. Mirrors `prepare_rx_desc` in
/// `rtl_phy.rs` so we don't import the whole module just for this
/// const helper.
pub const fn build_rx_desc(slot: usize, phys: u64, buf_size: u32) -> TxDesc {
    let mut flags = RXD_OWN_LOCAL | (buf_size & RXD_LEN_MASK_LOCAL);
    if slot == RING_LEN - 1 {
        flags |= RXD_EOR_LOCAL;
    }
    // TxDesc and RxDesc share the same on-wire shape — both are
    // `repr(C, align(16))` 4-word structs. Reusing `TxDesc` here
    // saves a separate type but produces correct DMA layout.
    TxDesc {
        flags_len: flags,
        vlan: 0,
        addr_lo: phys as u32,
        addr_hi: (phys >> 32) as u32,
    }
}

// TX offload bits — canonical definitions live in
// `crate::features` (corrected placement: v2 GTSENV/GTTCPHO in
// word0, MSS/csum bits/TCPHO in word1). The previous in-tree
// comments placed the v2 bits in word1, which was wrong and
// would have corrupted the MSS field. Re-exported so existing
// users of these names keep compiling.
/// Historic spelling of [`TD1_IPV4_CS`].
pub use crate::features::TD1_IPV4_CS as TD1_IPv4_CS;
pub use crate::features::{
    TD1_GTSENV4, TD1_GTSENV6, TD1_IPV4_CS, TD1_IPV6_CS, TD1_MSS_SHIFT, TD1_TCP_CS, TD1_UDP_CS,
};

// RX status bits — see `crate::features::rx_csum_decode`. The
// previous in-tree "OK" bits (RX_IPOK / RX_TCPOK / RX_UDPOK,
// bits 5/6/7) were frame-length bits, not protocol bits, and are
// deleted; decode through [`TxDesc::rx_csum_result`].
pub use crate::features::{
    RX_FAIL_IP as RX_IPFAIL, RX_FAIL_TCP as RX_TCPFAIL, RX_FAIL_UDP as RX_UDPFAIL,
};
pub use crate::features::{RX_PID_TCP, RX_PID_UDP};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RxCsumResult {
    None,
    Ok,
    Fail,
}

impl TxDesc {
    /// Build a TX descriptor from pre-computed offload words (see
    /// `crate::features::v2_csum_words` / `v2_tso_words`).
    pub fn with_offload(
        addr_lo: u32,
        addr_hi: u32,
        len: u16,
        words: crate::features::OffloadWords,
    ) -> Self {
        TxDesc {
            flags_len: TXD_OWN | TXD_FS | TXD_LS | (len as u32 & TXD_LEN_MASK) | words.word0,
            vlan: words.word1,
            addr_lo,
            addr_hi,
        }
    }

    /// Decode the RX checksum result from a chip-returned
    /// descriptor, using the Linux PID/fail rule.
    pub fn rx_csum_result(&self) -> RxCsumResult {
        let decoded = crate::features::rx_csum_decode(self.flags_len);
        if decoded.l4_ok {
            RxCsumResult::Ok
        } else if self.flags_len & (RX_IPFAIL | RX_TCPFAIL | RX_UDPFAIL) != 0 {
            RxCsumResult::Fail
        } else {
            RxCsumResult::None
        }
    }
}

// ── Live driver state ───────────────────────────────────────────────
// Stage 2b: descriptor rings, MMIO-backed bring_up, polled TX/RX path.

use core::sync::atomic::{fence, AtomicBool, AtomicU64, Ordering};

const TX_TIMEOUT_MS: u64 = 5_000;

use alloc::sync::Arc;
#[cfg(all(feature = "builtin", target_arch = "x86_64"))]
use narf_driver_runtime::alloc_coherent;
#[cfg(feature = "builtin")]
use narf_driver_runtime::{BusDeviceCap, Cap, DomainId, Lock as IrqSafeSpinLock, Write};
#[cfg(feature = "builtin")]
use narf_ipc::{channel, Consumer, Producer};
#[cfg(feature = "builtin")]
use narf_net::{Frame, TxMeta, RX_RING_N, TX_RING_N};

use crate::platform::{alloc_dma, map_bar, BusDevice, DmaBuffer, MmioRegion};
#[cfg(feature = "module")]
use crate::platform::{
    console as narf_console, net as narf_net, scheduler as narf_scheduler, time as narf_time,
    Lock as IrqSafeSpinLock,
};
#[cfg(feature = "module")]
use narf_net::TxMeta;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NicError {
    ResetTimeout,
    Phy(crate::phy_access::PhyError),
    BarMapFailed,
    NoMemory,
    /// Frame outside [1, chip max frame].
    FrameTooLong,
    /// `transmit` couldn't find a free TX descriptor.
    TxRingFull,
    /// `transmit` polled too long for OWN to clear.
    TxTimeout,
    /// MSI-X table couldn't be brought up.
    MsixSetup,
    /// The device is suspended for system suspend (issue #793):
    /// the datapath gates refuse TX and RX while suspended.
    Suspended,
    /// The requested TX offload cannot be programmed for this
    /// frame (unparseable transport header, SCTP, MSS/offset
    /// overflow).
    UnsupportedOffload,
    /// Catch-all.
    Other(&'static str),
}

#[derive(Default)]
struct TxEntry {
    len: u32,
    deadline: Option<narf_time::Deadline>,
    #[cfg(feature = "builtin")]
    charge: Option<narf_net::txq::TxCharge>,
}

struct TxState {
    head: usize,
    tail: usize,
    used: usize,
    entries: alloc::vec::Vec<TxEntry>,
}
impl TxState {
    fn new() -> Result<Self, NicError> {
        let mut entries = alloc::vec::Vec::new();
        entries
            .try_reserve_exact(RING_LEN)
            .map_err(|_| NicError::NoMemory)?;
        entries.resize_with(RING_LEN, TxEntry::default);
        Ok(Self {
            head: 0,
            tail: 0,
            used: 0,
            entries,
        })
    }
}

pub(crate) struct TxCompletion {
    pub packets: u32,
    pub bytes: u64,
    #[cfg(feature = "module")]
    pub stalled: bool,
}

/// A live RTL8125 / RTL8125B 2.5 GbE controller. Holds the MMIO
/// mapping, the descriptor rings, and the RX/TX buffer pools.
///
/// On-wire layout matches the r8169 driver: per-direction 256-slot
/// 16-byte-descriptor rings, one DMA buffer per slot for RX, one DMA
/// buffer per slot for TX (persistent — see audit #4 in the r8169
/// driver for why this matters).
pub struct RtlNic {
    mmio: MmioRegion,
    /// TX descriptor ring (`RING_LEN * 16` bytes).
    tx_ring: DmaBuffer,
    /// Persistent per-slot TX frame buffers; indexed by slot.
    tx_pool: alloc::vec::Vec<DmaBuffer>,
    /// Producer/consumer cursors and outstanding completion records.
    tx: IrqSafeSpinLock<TxState>,
    /// RX descriptor ring (`RING_LEN * 16` bytes).
    rx_ring: DmaBuffer,
    /// One DMA buffer per RX descriptor. Kept alive for driver's
    /// lifetime — descriptor `i` always points at `rx_pool[i]`.
    rx_pool: alloc::vec::Vec<DmaBuffer>,
    /// Driver-side RX consumer cursor.
    rx_head: IrqSafeSpinLock<u32>,
    /// MAC address read from IDR0..5 at bring-up.
    pub mac: [u8; 6],
    /// Raw chip XID from TxConfig at bring-up (drives the
    /// firmware-blob pick for the D variants).
    pub xid: u32,
    /// Sub-family detected from TxConfig.XID at bring-up. Drives
    /// the PHY-config table pick in [`phy_table_for`].
    pub chip_kind: ChipKind,
    /// Programmed interface MTU, the source of truth for
    /// `Interface::mtu` / `HwNic::mtu` and the offload
    /// advertisement. The [`Rtl8125MtuControl`] hook is the only
    /// writer after bring-up.
    mtu: IrqSafeSpinLock<u32>,
    /// Last WoL option set programmed via [`RtlNic::set_wol_opts`].
    wol_opts: IrqSafeSpinLock<crate::features::WolOpts>,
    policy: IrqSafeSpinLock<control::Policy>,
    counter_dma: Option<DmaBuffer>,
    /// Historical bring-up snapshot; live carrier is in `link_info()`.
    pub link_up: bool,
    /// Set by `suspend`, cleared by `resume`: the datapath gates
    /// refuse TX and RX while this is set (issue #793).
    suspended: AtomicBool,
    io_gate: IrqSafeSpinLock<()>,
    firmware: IrqSafeSpinLock<Option<Arc<[u32]>>>,
    dash: AtomicBool,
    #[cfg(feature = "module")]
    device_token: u64,
    #[cfg(feature = "builtin")]
    pci_power: IrqSafeSpinLock<Option<Arc<narf_bus::pci::device_power::DevicePower>>>,
    #[cfg(feature = "builtin")]
    saved_msix: IrqSafeSpinLock<Option<narf_bus::msix::MsixSavedState>>,
    phy_ready: AtomicBool,
    irq_mode: AtomicBool,
    control: AtomicBool,
    link: IrqSafeSpinLock<LinkState>,
    pci_function: u8,
    tx_timeouts: AtomicU64,
    tx_resets: AtomicU64,
    recovering: AtomicBool,
    failed: AtomicBool,
    #[cfg(feature = "builtin")]
    tx_queue: TcbArc<narf_net::txq::TxQueue>,
    /// IDT vector wired to MSI-X entry 0, when MSI-X is enabled.
    irq_vector: core::sync::atomic::AtomicU16,
    /// Live MSI-X table — kept alive so the device's MSI-X enable
    /// stays sticky.
    #[cfg(feature = "builtin")]
    msix: IrqSafeSpinLock<Option<narf_bus::MsixTable>>,
    /// PCI address of the function this instance drives. Probe
    /// refuses a second bind of the same address (issue #1631): two
    /// `RtlNic`s for one chip would drive one set of rings.
    #[cfg(feature = "builtin")]
    pub addr: narf_bus::BusAddr,
    /// Interface name `publish_netdev_with_context` assigned this
    /// instance (`eth%d`). Per-instance (i40e/igc pattern): the old
    /// module-level `RTL8125_IFNAME` static could only name one NIC.
    #[cfg(feature = "builtin")]
    ifname: crate::publish::IfName,

    // IPC integration
    #[cfg(feature = "builtin")]
    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    #[cfg(feature = "builtin")]
    rx_producer: IrqSafeSpinLock<Option<Producer<Frame, RX_RING_N>>>,
    /// The TX ring's consumer, for the pump that [`spawn_pumps`] starts.
    #[cfg(feature = "builtin")]
    tx_consumer: IrqSafeSpinLock<Option<Consumer<Frame, TX_RING_N>>>,
    #[cfg(feature = "builtin")]
    draining: AtomicBool,
    #[cfg(feature = "builtin")]
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}

// SAFETY: `RtlNic` only owns an `MmioRegion` (identity-mapped BAR2 device
// window) and `DmaBuffer`s (identity-mapped DMA pages). Those raw pointers are
// the sole reason auto `Send` is not derived; the underlying device window is
// not thread-affine, so the struct may be moved between cores.
unsafe impl Send for RtlNic {}
// SAFETY: every interior-mutable field (`tx`, `rx_head`, the IPC rings) is
// guarded by `IrqSafeSpinLock`, so concurrent `&RtlNic` access is serialised.
// The MMIO/DMA windows are device registers/buffers safe for shared volatile
// access from multiple cores.
unsafe impl Sync for RtlNic {}

impl core::fmt::Debug for RtlNic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RtlNic")
            .field("mac", &self.mac)
            .field("chip_kind", &self.chip_kind)
            .field("link_up", &self.link_up)
            .field("irq_vector", &self.irq_vector())
            .finish_non_exhaustive()
    }
}

struct ControlGuard<'a>(&'a AtomicBool);
impl Drop for ControlGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
impl RtlNic {
    fn try_control(&self) -> Option<ControlGuard<'_>> {
        self.control
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| ControlGuard(&self.control))
    }
    /// Assigned MSI-X vector, or None while using the timer fallback.
    pub fn irq_vector(&self) -> Option<u8> {
        u8::try_from(self.irq_vector.load(Ordering::Acquire)).ok()
    }
    fn datapath_ready(&self) -> bool {
        self.phy_ready.load(Ordering::Acquire)
            && !self.suspended.load(Ordering::Acquire)
            && !self.recovering.load(Ordering::Acquire)
            && !self.failed.load(Ordering::Acquire)
    }

    fn reset_mac(&self) -> Result<(), NicError> {
        // An inaccessible device must never look like a successful reset.
        // SAFETY: controller owns this mapped register window.
        unsafe {
            if self.mmio.read32(REG_TCR) == u32::MAX {
                return Err(NicError::ResetTimeout);
            }
            self.mmio.write8(REG_CR, CR_RST);
        }
        if !narf_scheduler::responsive_spin_until(
            // SAFETY: same live BAR; reset is self-clearing.
            || unsafe { self.mmio.read8(REG_CR) } & CR_RST == 0,
            narf_time::Deadline::after_ms(100),
        ) {
            return Err(NicError::ResetTimeout);
        }
        Ok(())
    }

    fn finish_phy_setup(&self) -> Result<(), NicError> {
        // Linux rtl8169_up: PHY configuration, generic soft reset, MAC reset,
        // hardware start. DMA stays off while firmware/PHY setup is pending.
        let mut phy = crate::phy_access::PhyAccess::new(&self.mmio);
        let bmcr = phy.mdio_read(0).map_err(NicError::Phy)?;
        phy.mdio_write(0, bmcr | 0x8000).map_err(NicError::Phy)?;
        wait_phy_reset(&phy).map_err(NicError::Phy)?;
        self.apply_saved_policy()?;
        self.reset_mac()?;
        self.start_hardware()
    }

    /// Ordered, bounded reclaim. The poll owner reports completions before
    /// recovery and never calls the stack while holding the descriptor lock.
    pub(crate) fn reclaim_tx(&self) -> TxCompletion {
        let mut result = TxCompletion {
            packets: 0,
            bytes: 0,
            #[cfg(feature = "module")]
            stalled: false,
        };
        let mut tx = self.tx.lock();
        if !self.datapath_ready() {
            return result;
        }
        while tx.used != 0 {
            let slot = tx.tail;
            // SAFETY: ring slots and DMA buffers stay live until confirmed reset.
            let flags = unsafe {
                self.tx_ring
                    .cpu_ptr_at::<u32>((slot * 16) as u64)
                    .read_volatile()
            };
            if flags & TXD_OWN != 0 {
                break;
            }
            fence(Ordering::Acquire);
            let entry = core::mem::take(&mut tx.entries[slot]);
            result.bytes += u64::from(entry.len);
            // Dropping entry returns only TCP accounting; the wake pass is
            // outside the descriptor lock (TxCharge's driver contract).
            result.packets += 1;
            tx.tail = (slot + 1) % RING_LEN;
            tx.used -= 1;
        }
        if tx.used != 0 {
            #[cfg(feature = "module")]
            {
                result.stalled = tx.entries[tx.tail].deadline.is_some_and(|d| d.expired())
                    && self.phy_status() & PHYSTAT_LINKSTS != 0;
            }
            if result.packets != 0 {
                // Linux rtl_tx: re-ring after reclaim when descriptors remain.
                // SAFETY: RTL8125's 16-bit TX doorbell, live device.
                unsafe { self.mmio.write16(REG_TPPOLL_8125, 1) };
            }
        }
        #[cfg(feature = "builtin")]
        self.tx_queue.completed(
            result.packets,
            result.bytes,
            (RING_LEN - 1 - tx.used) as u32,
        );
        result
    }

    /// Linux cleanup/reset-work ordering. The caller must close the module
    /// host TX queue first. No pumped hardware wait holds a ring lock.
    pub fn recover(&self) -> Result<(), NicError> {
        let control = self.try_control().ok_or(NicError::Suspended)?;
        self.recover_locked(control)
    }

    /// Watchdog timeouts accepted for recovery.
    pub fn tx_timeouts(&self) -> u64 {
        self.tx_timeouts.load(Ordering::Relaxed)
    }

    #[cfg(feature = "module")]
    pub(crate) fn recover_module_tx_timeout(&self) -> Result<(), NicError> {
        let control = self.try_control().ok_or(NicError::Suspended)?;
        self.tx_timeouts.fetch_add(1, Ordering::Relaxed);
        self.recover_locked(control)
    }

    /// Successful MAC recoveries.
    pub fn tx_resets(&self) -> u64 {
        self.tx_resets.load(Ordering::Relaxed)
    }

    fn recover_locked(&self, _control: ControlGuard<'_>) -> Result<(), NicError> {
        if !self.datapath_ready() {
            return Err(NicError::Suspended);
        }
        if self.recovering.swap(true, Ordering::AcqRel) {
            return Err(NicError::Suspended);
        }
        // Drain admissions/receives that passed the gate before it closed.
        drop(self.tx.lock());
        drop(self.rx_head.lock());
        let result = self.recover_inner();
        if result.is_ok() {
            self.tx_resets.fetch_add(1, Ordering::Relaxed);
        } else {
            self.failed.store(true, Ordering::Release);
            self.phy_ready.store(false, Ordering::Release);
        }
        #[cfg(feature = "builtin")]
        {
            let mut tx = self.tx.lock();
            // Failed hardware retains DMA, not the TCP byte charges. Frames
            // were copied; releasing these cannot free a hardware buffer.
            if result.is_err() {
                for entry in &mut tx.entries {
                    entry.charge.take();
                }
            }
            self.tx_queue.reset();
            self.recovering.store(false, Ordering::Release);
            drop(tx);
            self.tx_queue.run_wakeups();
        }
        #[cfg(feature = "module")]
        self.recovering.store(false, Ordering::Release);
        result
    }

    fn recover_inner(&self) -> Result<(), NicError> {
        self.stop_hardware()?;
        self.clear_rings();
        self.start_hardware()
    }
    fn stop_hardware(&self) -> Result<(), NicError> {
        // SAFETY: admissions and RX are quiesced, registers are controller-owned.
        unsafe {
            self.mmio.write32(REG_IMR_8125, 0);
            self.mmio.write32(REG_ISR_8125, u32::MAX);
            self.mmio
                .write32(REG_RCR, self.mmio.read32(REG_RCR) & !0x3f);
            self.mmio.write32(0xf0, self.mmio.read32(0xf0) | (1 << 19));
        }
        let delay = narf_time::Deadline::after_ms(2);
        narf_scheduler::responsive_spin_until(|| delay.expired(), narf_time::Deadline::after_ms(3));
        if self.chip_kind != ChipKind::Rtl8125A {
            // SAFETY: Linux VER_63+ StopReq before FIFO status polling.
            unsafe { self.mmio.write8(REG_CR, self.mmio.read8(REG_CR) | 0x80) };
        }
        // Like Linux, a FIFO drain timeout still proceeds to MAC reset. Only a
        // confirmed reset permits descriptor reuse, even if FIFOs never drained.
        narf_scheduler::responsive_spin_until(
            // SAFETY: MCU RXTX_EMPTY (bits 4/5).
            || unsafe { self.mmio.read8(0xd3) } & 0x30 == 0x30,
            narf_time::Deadline::after_us(4200),
        );
        if self.chip_kind != ChipKind::Rtl8125A {
            narf_scheduler::responsive_spin_until(
                // SAFETY: RTL8125B second FIFO status register.
                || unsafe { self.mmio.read16(0xe2) } & 0x0103 == 0x0103,
                narf_time::Deadline::after_us(4200),
            );
        }
        let delay = narf_time::Deadline::after_ms(2);
        narf_scheduler::responsive_spin_until(|| delay.expired(), narf_time::Deadline::after_ms(3));
        self.reset_mac()
    }
    fn clear_rings(&self) {
        // Hardware stopped: no DMA can use the old descriptors now.
        {
            let mut tx = self.tx.lock();
            // SAFETY: confirmed reset, full live TX ring allocation.
            unsafe { core::ptr::write_bytes(self.tx_ring.cpu_mut_ptr_at::<u8>(0), 0, RING_BYTES) };
            for entry in &mut tx.entries {
                *entry = TxEntry::default();
            }
            tx.head = 0;
            tx.tail = 0;
            tx.used = 0;
        }
        *self.rx_head.lock() = 0;
    }

    /// Reset the controller, read MAC/XID and allocate rings. DMA remains
    /// disabled until the late firmware/PHY initialization succeeds.
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg windows exclusively for
    /// the duration of init.
    pub unsafe fn bring_up(device: &BusDevice) -> Result<TcbArc<Self>, NicError> {
        // RTL8125 ships its operational registers in BAR2 (MMIO).
        // BAR0/1 are the legacy I/O alias path we don't use.
        // SAFETY: caller-asserted exclusive ownership.
        let mmio = unsafe { map_bar(device, 2) }.map_err(|_| NicError::BarMapFailed)?;

        #[cfg(feature = "module")]
        device.enable().map_err(|_| NicError::BarMapFailed)?;

        // 1. Software reset. CR.RST self-clears once the chip has
        //    finished re-initialising the FIFOs + descriptor pointers
        //    (datasheet §2.4 + Linux `rtl_hw_reset`).
        // SAFETY: identity-mapped MMIO.
        unsafe {
            mmio.write8(REG_CR, CR_RST);
        }
        // 100 ms wedge threshold matches Linux's
        // `rtl_loop_wait_low(tp, &rtl_chipcmd_cond, 100, 100)` at
        // r8169_main.c:2675 (100 µs per poll × 100 polls = 10 ms
        // typical; bumped to 100 ms wall-clock for safety here).
        if !narf_scheduler::responsive_spin_until(
            // SAFETY: identity-mapped MMIO.
            || unsafe { mmio.read8(REG_CR) } & CR_RST == 0,
            narf_time::Deadline::after_ms(100),
        ) {
            return Err(NicError::ResetTimeout);
        }

        // 2. Read MAC from IDR0..5 (datasheet §2.1). Byte-readable
        //    despite the 4-byte write constraint.
        // SAFETY: identity-mapped.
        let mac = unsafe {
            [
                mmio.read8(REG_IDR0),
                mmio.read8(REG_IDR0 + 1),
                mmio.read8(REG_IDR0 + 2),
                mmio.read8(REG_IDR0 + 3),
                mmio.read8(REG_IDR0 + 4),
                mmio.read8(REG_IDR0 + 5),
            ]
        };

        // 3. Detect sub-family from TxConfig XID. Read BEFORE step
        //    6c writes TCR: the reset-default TCR carries the
        //    chip's XID in bits 29:20 (Linux `rtl_read_mac_version`
        //    reads the same register at probe).
        // SAFETY: identity-mapped MMIO.
        let txcfg = unsafe { mmio.read32(REG_TCR) };
        let xid = decode_xid(txcfg);
        let chip_kind = chip_kind_from_xid(xid);
        if txcfg == u32::MAX || matches!(chip_kind, ChipKind::Unknown(_)) {
            return Err(NicError::Other("unknown Realtek revision"));
        }
        #[cfg(feature = "module")]
        if (device.device == 0x8127) != (chip_kind == ChipKind::Rtl8127A) {
            return Err(NicError::Other("PCI ID and Realtek revision disagree"));
        }
        if chip_kind == ChipKind::Rtl9151As {
            // Linux's extended table currently contains only RTL9151AS.
            if crate::platform::mmio_len(&mmio).is_none_or(|len| len < 0x60b4)
                // SAFETY: length checked above; read-only extended chip ID.
                || unsafe { mmio.read32(0x60b0) } & 0x7fff_ffff != 0
            {
                return Err(NicError::Other("unknown extended RTL8125 revision"));
            }
        }
        // 4. Allocate descriptor rings + per-slot buffers. zeroed
        //    pages give us "host-owned (OWN=0)" descriptors, which
        //    is the correct initial state for TX; RX gets explicitly
        //    rearmed to NIC-owned in step 6.
        let tx_ring = alloc_dma(device, RING_BYTES).map_err(|_| NicError::NoMemory)?;
        let rx_ring = alloc_dma(device, RING_BYTES).map_err(|_| NicError::NoMemory)?;
        let mut rx_pool: alloc::vec::Vec<DmaBuffer> = alloc::vec::Vec::with_capacity(RING_LEN);
        for _ in 0..RING_LEN {
            rx_pool.push(alloc_dma(device, RX_BUF_LEN).map_err(|_| NicError::NoMemory)?);
        }
        let mut tx_pool: alloc::vec::Vec<DmaBuffer> = alloc::vec::Vec::with_capacity(RING_LEN);
        for _ in 0..RING_LEN {
            tx_pool.push(alloc_dma(device, TX_BUF_LEN).map_err(|_| NicError::NoMemory)?);
        }

        // 9. PHYStatus snapshot. The PHY runs auto-neg in the
        //    background; on a live cabled link LinkSts reads 1
        //    within ~3 seconds of reset. Stage 2 captures the
        //    current state — a later stage wires LinkChg-driven
        //    re-evaluation.
        // SAFETY: same.
        let phystat = unsafe { mmio.read8(REG_PHYSTAT) };
        let link_up = phystat & PHYSTAT_LINKSTS != 0;

        // 10. Lock the config registers back per datasheet §2.9.
        // SAFETY: same.
        unsafe {
            mmio.write8(REG_9346CR, EEM_NORMAL);
        }

        #[cfg(feature = "builtin")]
        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        #[cfg(feature = "builtin")]
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();

        let rtl = TcbArc::new(Self {
            mmio,
            tx_ring,
            tx_pool,
            tx: IrqSafeSpinLock::new(TxState::new()?),
            rx_ring,
            rx_pool,
            rx_head: IrqSafeSpinLock::new(0),
            mac,
            xid,
            chip_kind,
            mtu: IrqSafeSpinLock::new(1500),
            wol_opts: IrqSafeSpinLock::new(crate::features::WolOpts::NONE),
            policy: IrqSafeSpinLock::new(control::Policy::new(mac, chip_kind)),
            counter_dma: Some(alloc_dma(device, 256).map_err(|_| NicError::NoMemory)?),
            link_up,
            suspended: AtomicBool::new(false),
            io_gate: IrqSafeSpinLock::new(()),
            firmware: IrqSafeSpinLock::new(None),
            dash: AtomicBool::new(false),
            #[cfg(feature = "module")]
            device_token: device.token,
            #[cfg(feature = "builtin")]
            pci_power: IrqSafeSpinLock::new(None),
            #[cfg(feature = "builtin")]
            saved_msix: IrqSafeSpinLock::new(None),
            phy_ready: AtomicBool::new(false),
            irq_mode: AtomicBool::new(false),
            control: AtomicBool::new(false),
            link: IrqSafeSpinLock::new(LinkState::new()),
            #[cfg(feature = "module")]
            pci_function: device.function,
            #[cfg(feature = "builtin")]
            pci_function: match device.addr {
                narf_bus::BusAddr::Pcie(a) => a.function,
                _ => 0,
            },
            tx_timeouts: AtomicU64::new(0),
            tx_resets: AtomicU64::new(0),
            recovering: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            #[cfg(feature = "builtin")]
            tx_queue: narf_net::txq::TxQueue::new(narf_net::txq::TxQueueGeometry {
                ring_len: RING_LEN as u32,
                max_frame_descs: 1,
            }),
            irq_vector: core::sync::atomic::AtomicU16::new(u16::MAX),
            #[cfg(feature = "builtin")]
            msix: IrqSafeSpinLock::new(None),
            #[cfg(feature = "builtin")]
            addr: device.addr,
            #[cfg(feature = "builtin")]
            ifname: crate::publish::IfName::new(),
            #[cfg(feature = "builtin")]
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            #[cfg(feature = "builtin")]
            rx_producer: IrqSafeSpinLock::new(Some(rx_prod)),
            #[cfg(feature = "builtin")]
            tx_consumer: IrqSafeSpinLock::new(Some(tx_cons)),
            #[cfg(feature = "builtin")]
            draining: AtomicBool::new(false),
            #[cfg(feature = "builtin")]
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
        });

        // Probe starts the pumps, once it knows the interrupt they follow.
        Ok(rtl)
    }

    // Called only before PHY publication or with the datapath quiesced after
    // a confirmed MAC reset. Recovery and initial setup share the same writes.
    fn start_hardware(&self) -> Result<(), NicError> {
        let mmio = &self.mmio;
        let tx_ring = &self.tx_ring;
        let rx_ring = &self.rx_ring;
        let rx_pool = &self.rx_pool;
        let chip_kind = self.chip_kind;
        // 5. C+CR first per the Linux bring-up order. Enable RX
        //    checksum offload (the RX pump decodes it into
        //    `Frame::rx_meta`) and keep RX VLAN stripping OFF:
        //    NARF's `Frame::rx_meta` has no VLAN-tag field, so
        //    stripping would discard tags the stack needs. TX
        //    VLAN insertion is independent of this bit. Then
        //    program the EEE TX LPI idle timer (Linux's
        //    `rtl_set_eee_txidle_timer` VER_61..LAST arm: the whole
        //    8125 family takes the 0x6048 register).
        // SAFETY: bring_up owns the BAR exclusively.
        unsafe {
            mmio.write8(REG_9346CR, EEM_CONFIG_WRITE);
            let mut regs = crate::features::MmioRegs(mmio);
            crate::features::apply_cplus(&mut regs, false, true);
            crate::features::apply_eee_txidle(&mut regs, *self.mtu.lock());
        }
        if let Err(error) = self.program_aspm_latency() {
            // SAFETY: close the config-write window even on CSI failure.
            unsafe { mmio.write8(REG_9346CR, EEM_NORMAL) };
            return Err(error);
        }
        // Linux rtl_hw_start sets CPlusCmd/EEE before MAC/EPHY setup.
        if let Err(error) = start_mac(mmio, chip_kind) {
            // SAFETY: close configuration access on every failed revision path.
            unsafe { mmio.write8(REG_9346CR, EEM_NORMAL) };
            return Err(NicError::Phy(error));
        }

        if let Err(error) = self.program_aspm() {
            // SAFETY: close the config window before reporting failed startup.
            unsafe { mmio.write8(REG_9346CR, EEM_NORMAL) };
            return Err(error);
        }

        // 6a. Program the high word before the low word, as Linux's
        // rtl_set_rx_tx_desc_registers does. TCR is set after DMA enable.
        let tx_phys = tx_ring.dma_addr().raw();
        // Linux rtl_hw_start_8125 does not program the older MTPS register.

        // 6b. Pre-fill RX descriptors: each points at its pooled
        //     buffer + has BufferSize=RX_BUF_LEN + OWN=1 so the NIC
        //     can DMA into it. Slot RING_LEN-1 carries EOR.
        let rx_ring_phys = rx_ring.dma_addr().raw();
        for (i, buf) in rx_pool.iter().enumerate().take(RING_LEN) {
            let buf_phys = buf.dma_addr().raw();
            let mut flags = RXD_OWN_LOCAL | (RX_BUF_LEN as u32 & RXD_LEN_MASK_LOCAL);
            if i == RING_LEN - 1 {
                flags |= RXD_EOR_LOCAL;
            }
            let d = TxDesc {
                flags_len: flags,
                vlan: 0,
                addr_lo: buf_phys as u32,
                addr_hi: (buf_phys >> 32) as u32,
            };
            // SAFETY: identity-mapped DMA ring page; i < RING_LEN.
            unsafe {
                core::ptr::write_volatile(rx_ring.cpu_mut_ptr_at::<TxDesc>((i * 16) as u64), d);
            }
        }
        // Linux rtl_set_rx_max_size disables filtering with buffer size + 1.
        // Descriptor lengths remain limited to RX_BUF_LEN (14 bits).
        // SAFETY: identity-mapped MMIO.
        unsafe {
            mmio.write16(REG_RMS, (RX_BUF_LEN + 1) as u16);
            mmio.write32(REG_TNPDS + 4, (tx_phys >> 32) as u32);
            mmio.write32(REG_TNPDS, tx_phys as u32);
            mmio.write32(REG_RDSAR + 4, (rx_ring_phys >> 32) as u32);
            mmio.write32(REG_RDSAR, rx_ring_phys as u32);
        }

        // Publish initialized rings before enabling either DMA engine.
        core::sync::atomic::fence(Ordering::Release);
        // SAFETY: exclusive probe owns this mapped RTL8125 register window; offset and width follow Linux MAC_VER_63.
        unsafe {
            mmio.write8(REG_9346CR, EEM_NORMAL);
            // Linux rtl_pci_commit: flush posted configuration writes.
            let _ = mmio.read8(REG_CR);
            mmio.write8(REG_CR, CR_TE | CR_RE);
        }

        // 6c. RCR — 8125 variant uses `RX_FETCH_DFLT_8125 = 8 << 27`
        //     for the DMA-prefetch threshold (Linux
        //     `rtl_init_rxcfg(RTL_GIGA_MAC_VER_61)`; the 8169-era
        //     RX128_INT_EN / RX_EARLY_OFF bits are absent on 8125).
        //     We OR in the accept-mask (physical-match, multicast,
        //     broadcast) + MXDMA-unlimited so the chip can DMA
        //     without throttling on the 2.5 G PHY's burst rate.
        // SAFETY: same.
        unsafe {
            let rxcfg = RX_FETCH_DFLT_8125
                | RCR_MXDMA_UNLIMITED
                | if chip_kind == ChipKind::Rtl8125A {
                    0
                } else {
                    RCR_RX_PAUSE_SLOT_ON
                };
            mmio.write32(REG_RCR, rxcfg);
            // rtl_is_8168evl_up excludes VER_61+: AUTO_FIFO stays clear.
            mmio.write32(REG_TCR, TCR_MXDMA_UNLIMITED | TCR_IFG_STD);
            // All multicast hashes: IPv6 neighbor discovery requires multicast.
            mmio.write32(REG_MAR0, u32::MAX);
            mmio.write32(REG_MAR0 + 4, u32::MAX);
            mmio.write32(REG_RCR, rxcfg | RCR_APM | RCR_AM | RCR_AB);
        }

        let policy = *self.policy.lock();
        self.program_receive(policy);

        if chip_kind != ChipKind::Rtl8127A {
            // SAFETY: startup owns the interrupt configuration register.
            unsafe { mmio.write8(REG_INT_CFG0_8125, 0) };
        }

        // 8. Mask all interrupts at IMR for now. MSI-X bring-up
        //    enables the bits we care about (ROK|TOK|LinkChg). We
        //    write-1-clear any latched ISR bits so a stale event
        //    from before reset can't fire on first IRQ unmask.
        //    Use the 32-bit ports — the 8125 has them at 0x38/0x3C
        //    and Realtek's reference driver targets these.
        // SAFETY: same.
        unsafe {
            mmio.write32(REG_IMR_8125, 0);
            mmio.write32(REG_ISR_8125, 0xFFFF_FFFF);
        }

        let mut link = self.link.lock();
        link.next = None;
        link.applied_lpi = None;
        Ok(())
    }

    /// Poll owner masks before reading/acknowledging causes. The module's
    /// kernel hard stub also masks here before deferring work to task context.
    pub(crate) fn mask_interrupts(&self) {
        let _io = self.io_gate.lock();
        if self.suspended.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: live RTL8125 32-bit interrupt-mask register.
        unsafe { self.mmio.write32(REG_IMR_8125, 0) };
    }

    /// Linux rtl8169_poll completion: unmask only after a drained batch.
    /// Recheck latched causes after the posted write so a missed edge cannot
    /// strand packets until another arrival. True requests immediate repoll.
    pub(crate) fn rearm_interrupts(&self) -> bool {
        let _io = self.io_gate.lock();
        if !self.irq_mode.load(Ordering::Acquire) || !self.datapath_ready() {
            return false;
        }
        // Linux VER_63 uses RxOK|RxErr|TxOK|TxErr|LinkChg (0x2f).
        // SAFETY: mapped register pair with the RTL8125 32-bit layout.
        unsafe {
            self.mmio.write32(REG_IMR_8125, 0x2f);
            let pending = self.mmio.read32(REG_ISR_8125);
            if pending & 0x2f != 0 {
                self.mmio.write32(REG_IMR_8125, 0);
                // Linux treats an all-ones status as an inaccessible device,
                // not pending work. Leave it masked for the bounded fallback
                // instead of turning a PCI fault into an endless busy poll.
                return pending & 0xffff != 0xffff;
            }
        }
        false
    }

    #[cfg(feature = "module")]
    pub(crate) fn claim_module_irq(&self) -> Result<u16, i32> {
        self.mask_interrupts();
        let vector = self.mmio.claim_irq(REG_IMR_8125)?;
        self.irq_vector.store(vector, Ordering::Release);
        self.irq_mode.store(true, Ordering::Release);
        Ok(vector)
    }

    /// Install one masked MSI-X vector; the RX task rearms after draining.
    /// # Safety
    /// Caller retains this controller for the lifetime of its IRQ registration
    /// and owns the device's BAR and configuration grants.
    #[cfg(feature = "builtin")]
    pub unsafe fn enable_msix(
        &self,
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<u8, NicError> {
        let _control = self.try_control().ok_or(NicError::MsixSetup)?;
        if let Some(v) = self.irq_vector() {
            return Ok(v);
        }
        self.mask_interrupts();
        let mut table = narf_bus::enable_msix(cap, device).map_err(|_| NicError::MsixSetup)?;
        let _ = table.alloc_vector().ok_or(NicError::MsixSetup)?;
        let v = narf_interrupts::vector::alloc().map_err(|_| NicError::MsixSetup)?;
        let cookie = self as *const Self as u64;
        let result = (|| {
            // `rtl_alloc_irq` (r8169_main.c): `pci_alloc_irq_vectors` with no
            // affinity; the interrupt core places the vector.
            // SAFETY: caller owns device configuration.
            unsafe { table.activate_vector(0, v, None) }.map_err(|_| NicError::MsixSetup)?;
            narf_interrupts::install_handler_named_domain(v, "rtl8125", cookie, rtl8125_irq, 9);
            // SAFETY: handler is installed, NIC interrupts remain masked.
            unsafe { table.enable() }.map_err(|_| NicError::MsixSetup)
        })();
        if result.is_err() {
            narf_interrupts::disable_irq(v);
            let _ = narf_interrupts::remove_handler(v, "rtl8125", cookie);
            narf_interrupts::synchronize_irq(v);
            let _ = narf_interrupts::vector::free(v);
            return Err(NicError::MsixSetup);
        }
        *self.msix.lock() = Some(table);
        self.irq_mode.store(true, Ordering::Release);
        self.irq_vector.store(u16::from(v), Ordering::Release);
        Ok(v)
    }

    /// Queue a single Ethernet frame without waiting for DMA. Frames up to the
    /// family jumbo tagged frame (16384 bytes) are accepted; the
    /// chip pads frames < 64 bytes itself.
    pub fn transmit(&self, frame: &[u8], meta: &TxMeta) -> Result<(), NicError> {
        self.submit(
            frame,
            meta,
            #[cfg(feature = "builtin")]
            None,
        )
    }

    fn submit(
        &self,
        frame: &[u8],
        meta: &TxMeta,
        #[cfg(feature = "builtin")] charge: Option<narf_net::txq::TxCharge>,
    ) -> Result<(), NicError> {
        if frame.is_empty() || frame.len() > TX_BUF_LEN {
            return Err(NicError::FrameTooLong);
        }
        let (checksum, tso) = current_tx_offloads(self);
        if (meta.csum_l4.is_some() && !checksum) || (meta.tso_mss.is_some() && !tso) {
            return Err(NicError::UnsupportedOffload);
        }
        let transport = if meta.csum_l4.is_some() || meta.tso_mss.is_some() {
            let info =
                crate::features::parse_transport(frame).ok_or(NicError::UnsupportedOffload)?;
            let tcp =
                meta.tso_mss.is_some() || matches!(meta.csum_l4, Some(narf_net::L4CsumKind::Tcp));
            let protocol = if tcp { 6 } else { 17 };
            let off = usize::from(info.offset);
            if info.protocol != protocol
                || off + if tcp { 20 } else { 8 } > frame.len()
                || (tcp
                    && ((frame[off + 12] >> 4) < 5
                        || off + usize::from(frame[off + 12] >> 4) * 4 > frame.len()))
            {
                return Err(NicError::UnsupportedOffload);
            }
            Some(info)
        } else {
            None
        };
        let mut tx = self.tx.lock();
        if !self.datapath_ready() {
            if self.recovering.load(Ordering::Acquire) {
                #[cfg(feature = "builtin")]
                self.tx_queue.refused();
                return Err(NicError::TxRingFull);
            }
            return Err(NicError::Suspended);
        }
        if tx.used == RING_LEN - 1 {
            #[cfg(feature = "builtin")]
            self.tx_queue.refused();
            return Err(NicError::TxRingFull);
        }
        let slot = tx.head;
        let phys = self.tx_pool[slot].dma_addr().raw();
        let desc_offset = (slot * 16) as u64;

        // SAFETY: identity-mapped DMA ring; slot < RING_LEN.
        let cur_flags =
            unsafe { core::ptr::read_volatile(self.tx_ring.cpu_ptr_at::<u32>(desc_offset)) };
        if cur_flags & TXD_OWN != 0 {
            return Err(NicError::TxRingFull);
        }

        // SAFETY: identity-mapped DMA buffer; bounds-checked above.
        unsafe {
            for (i, b) in frame.iter().enumerate() {
                core::ptr::write_volatile(self.tx_pool[slot].cpu_mut_ptr_at::<u8>(i as u64), *b);
            }
        }

        if let Some(patch) = transport
            .filter(|_| meta.tso_mss.is_some())
            .and_then(|info| crate::features::ipv6_tso_csum_prep(frame, &info))
        {
            // Linux tcp_v6_gso_csum_prep: zero IPv6 payload length and
            // seed TCP with the zero-length pseudo-header (addresses + TCP).
            // Modify the private DMA copy, never the caller's borrowed frame.
            // SAFETY: `ipv6_tso_csum_prep` bounds every offset inside
            // `frame`, which this slot's buffer now holds.
            unsafe {
                for (off, value) in patch {
                    self.tx_pool[slot]
                        .cpu_mut_ptr_at::<u8>(off as u64)
                        .write_volatile(value);
                }
            }
        }

        // Select descriptor format based on offload request.
        // Every 8125-family chip is csum-v2, so only the v2
        // builders are used. Offload words are computed
        // driver-locally (frame parsing + `crate::features`
        // builders); no shared TX-path code is touched. An offload
        // the chip cannot take for this frame is
        // `UnsupportedOffload`, never a descriptor with a guessed
        // offset. Plain frames still get VLAN insertion.
        let mut d = if let Some(mss) = meta.tso_mss {
            if mss == 0 || mss > crate::features::MSS_MAX {
                return Err(NicError::UnsupportedOffload);
            }
            let info =
                crate::features::parse_transport(frame).ok_or(NicError::UnsupportedOffload)?;
            let words = crate::features::v2_tso_words(info.ip, mss, info.offset, meta.vlan_tag)
                .ok_or(NicError::UnsupportedOffload)?;
            TxDesc::with_offload(phys as u32, (phys >> 32) as u32, frame.len() as u16, words)
        } else if let Some(kind) = meta.csum_l4 {
            let info =
                crate::features::parse_transport(frame).ok_or(NicError::UnsupportedOffload)?;
            let words = crate::features::v2_csum_words(kind, info.ip, info.offset, meta.vlan_tag)
                .ok_or(NicError::UnsupportedOffload)?;
            TxDesc::with_offload(phys as u32, (phys >> 32) as u32, frame.len() as u16, words)
        } else {
            TxDesc {
                flags_len: TXD_OWN | TXD_FS | TXD_LS | (frame.len() as u32 & TXD_LEN_MASK),
                vlan: crate::features::tx_vlan_word(meta.vlan_tag),
                addr_lo: phys as u32,
                addr_hi: (phys >> 32) as u32,
            }
        };
        if slot == RING_LEN - 1 {
            d.flags_len |= TXD_EOR;
        }
        // The NIC sees OWN=1 once we publish word0; the addr / vlan
        // / length-without-OWN fields must already be visible. Write
        // them first, fence, then publish OWN.
        // SAFETY: identity-mapped DMA ring.
        unsafe {
            core::ptr::write_volatile(self.tx_ring.cpu_mut_ptr_at::<u32>(desc_offset + 4), d.vlan);
            core::ptr::write_volatile(
                self.tx_ring.cpu_mut_ptr_at::<u32>(desc_offset + 8),
                d.addr_lo,
            );
            core::ptr::write_volatile(
                self.tx_ring.cpu_mut_ptr_at::<u32>(desc_offset + 12),
                d.addr_hi,
            );
        }
        fence(Ordering::SeqCst);
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(self.tx_ring.cpu_mut_ptr_at::<u32>(desc_offset), d.flags_len);
        }
        fence(Ordering::SeqCst);

        // Ring the TX doorbell at TxPoll_8125 (0x90 on 8125, not
        // 0x38). RTL8125 uses a 16-bit BIT(0), unlike legacy byte NPQ.
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write16(REG_TPPOLL_8125, 1);
        }

        tx.entries[slot] = TxEntry {
            len: frame.len() as u32,
            deadline: Some(narf_time::Deadline::after_ms(TX_TIMEOUT_MS)),
            #[cfg(feature = "builtin")]
            charge,
        };
        tx.head = (slot + 1) % RING_LEN;
        tx.used += 1;
        #[cfg(feature = "builtin")]
        self.tx_queue
            .sent(frame.len() as u32, || (RING_LEN - 1 - tx.used) as u32);
        Ok(())
    }

    /// Pop one received frame off the RX ring. Returns `Some(buf)`
    /// when a descriptor's OWN bit reads 0 (NIC handed it back) and
    /// `None` when the ring head is still NIC-owned.
    pub fn receive(&self) -> Option<alloc::vec::Vec<u8>> {
        self.receive_with_meta().map(|(buf, _)| buf)
    }

    /// Like [`RtlNic::receive`], plus the chip's RX checksum
    /// verification result decoded from the returned descriptor. Valid frames
    /// exclude the four-byte FCS. An invalid consumed descriptor returns an
    /// empty buffer so bounded callers can keep draining; it must not be sent
    /// to the network stack. `None` means the next descriptor is still owned
    /// by the device (or the datapath is stopped).
    pub fn receive_with_meta(&self) -> Option<(alloc::vec::Vec<u8>, RxCsumResult)> {
        let mut head_g = self.rx_head.lock();
        if !self.datapath_ready() {
            return None;
        }
        let slot = (*head_g) as usize % RING_LEN;
        let desc_offset = (slot * 16) as u64;

        // SAFETY: identity-mapped DMA ring.
        let flags_len =
            unsafe { core::ptr::read_volatile(self.rx_ring.cpu_ptr_at::<u32>(desc_offset)) };
        if flags_len & RXD_OWN_LOCAL != 0 {
            return None;
        }

        core::sync::atomic::fence(Ordering::Acquire);
        // Decode the RX checksum result now, before rearming
        // overwrites the descriptor.
        let csum = TxDesc {
            flags_len,
            vlan: 0,
            addr_lo: 0,
            addr_hi: 0,
        }
        .rx_csum_result();

        // Linux rtl_rx: bits[13:0] include FCS; both FirstFrag and LastFrag
        // are required, and RxRES rejects the frame. Strip FCS here so every
        // caller, including the built-in pump, gets the same Ethernet bytes.
        let len = (flags_len & RXD_LEN_MASK_LOCAL) as usize;
        let copy_len = if flags_len & (RXD_LS_LOCAL | (1 << 29)) == (RXD_LS_LOCAL | (1 << 29))
            && flags_len & (1 << 21) == 0
            && (18..=RX_BUF_LEN).contains(&len)
        {
            len - 4
        } else {
            0
        };
        let mut out = alloc::vec::Vec::with_capacity(copy_len);
        if copy_len != 0 {
            // SAFETY: identity-mapped DMA buffer.
            for i in 0..copy_len {
                // SAFETY: `buf_phys` is the identity-mapped DMA buffer the NIC
                // just filled for this slot; `i < copy_len <= RX_BUF_LEN`, so
                // `buf_phys + i` stays inside the buffer.
                // SAFETY: Valid MMIO bounds or trusted driver environment
                out.push(unsafe {
                    core::ptr::read_volatile(self.rx_pool[slot].cpu_ptr_at::<u8>(i as u64))
                });
            }
        }

        // Rearm the descriptor: OWN=1, BufferSize=RX_BUF_LEN, EOR
        // preserved on the wrap slot.
        let mut new_flags = RXD_OWN_LOCAL | (RX_BUF_LEN as u32 & RXD_LEN_MASK_LOCAL);
        if slot == RING_LEN - 1 {
            new_flags |= RXD_EOR_LOCAL;
        }
        // Buffer address is unchanged. Reset opts2 before handing ownership
        // back; an aggregate struct store could publish OWN before opts2.
        // SAFETY: this consumed RX descriptor is CPU-owned and within the ring.
        unsafe {
            core::ptr::write_volatile(self.rx_ring.cpu_mut_ptr_at::<u32>(desc_offset + 4), 0);
        }
        fence(Ordering::Release);
        // SAFETY: publish only the ownership/length word after the DMA barrier.
        unsafe {
            core::ptr::write_volatile(self.rx_ring.cpu_mut_ptr_at::<u32>(desc_offset), new_flags);
        }

        *head_g = (*head_g + 1) % (RING_LEN as u32);
        Some((out, csum))
    }

    /// Largest frame this driver will transmit: the family jumbo
    /// tagged frame, which is also the TX slot buffer size.
    pub fn max_frame(&self) -> u32 {
        TX_BUF_LEN as u32
    }

    /// MAC version for a chip kind — shared by [`Self::eee_caps`]
    /// and the late PHY pass, so the two can never disagree
    /// about which caps a chip advertises.
    fn mac_version_for_kind(kind: ChipKind) -> u32 {
        match kind {
            ChipKind::Rtl8125A => 61,
            ChipKind::Rtl8125B => 63,
            ChipKind::Rtl8125D | ChipKind::Rtl8125K | ChipKind::Rtl9151A | ChipKind::Rtl9151As => {
                64
            }
            ChipKind::Rtl8125Cp => 65,
            ChipKind::Rtl8125Bp => 66,
            ChipKind::Rtl8127A => 80,
            ChipKind::Unknown(_) => 0,
        }
    }

    /// MAC version for MTU validation (`None` for an unknown
    /// XID). `Some(0)` would read as pre-06 to
    /// `mtu_transition` and keep TX offload at jumbo MTU, so
    /// the unknown case must be `None` (fail-closed: unknown
    /// versions are treated as modern).
    fn mac_version_opt(&self) -> Option<u32> {
        match self.chip_kind {
            ChipKind::Unknown(_) => None,
            kind => Some(Self::mac_version_for_kind(kind)),
        }
    }

    /// Program a validated MTU switch on live hardware (Linux
    /// `rtl8169_change_mtu` shape for the 8125 family): the
    /// jumbo Config bits via `apply_jumbo_config` under the
    /// 9346CR unlock — a no-op for VER_61..80, where Linux's
    /// `rtl_jumbo_config` takes the default arm — and the EEE
    /// TX LPI idle timer via `apply_eee_txidle` (Linux's
    /// `rtl_set_eee_txidle_timer` VER_61..LAST arm writes
    /// `EEE_TXIDLE_TIMER_8125` = mtu + ETH_HLEN + 0x20; the
    /// only live register write in `change_mtu` for this
    /// family). RMS is NOT touched: it stays at Linux's 16384
    /// filter threshold, which covers every MTU up to the version
    /// max, and Linux's change_mtu does not touch it either
    /// (`rtl_set_rx_max_size` runs at hw-start only). MTPS is
    /// NOT touched, matching Linux's RTL8125 startup and change_mtu.
    /// Rings are NOT resized:
    /// RX buffers (16383) and TX slots (16384) already cover
    /// the version max. The MTU control hook updates PHY pause advertisement
    /// separately; this helper does not change PCIe read-request size.
    fn program_mtu(&self, program: crate::features::MtuProgram) {
        // SAFETY: probe-time controller owns the BAR exclusively;
        // the hook runs on that same controller.
        unsafe {
            self.mmio.write8(REG_9346CR, EEM_CONFIG_WRITE);
            let mut regs = crate::features::MmioRegs(&self.mmio);
            crate::features::apply_jumbo_config(
                &mut regs,
                self.mac_version_opt().unwrap_or(0),
                program.jumbo,
            );
            crate::features::apply_eee_txidle(&mut regs, program.mtu);
            self.mmio.write8(REG_9346CR, EEM_NORMAL);
        }
    }

    /// EEE LPI capabilities for this chip's MAC version (Linux's
    /// `rtl8169_get_lpi_caps` shape; 8125A gets 100/1000 only,
    /// later variants add 2500FD).
    pub fn eee_caps(&self) -> crate::features::EeeCaps {
        crate::features::eee_lpi_caps(Self::mac_version_for_kind(self.chip_kind))
    }

    /// Program Wake-on-LAN options (Linux's `__rtl8169_set_wol`
    /// 8125-family shape). Config registers are unlocked for the
    /// sequence and re-locked after. Unlike the r8169 driver,
    /// nothing is left pending: the 8125 magic step (MAC-OCP
    /// 0xc0b6 bit 0) and the LinkUp step (MAC-OCP 0xe0c6, mask
    /// 0x3f, value 0x13 when PHY wake is on, else 0) are both
    /// performed here through the shared OCP accessor.
    pub fn set_wol_opts(&self, opts: crate::features::WolOpts) -> Result<(), NicError> {
        let _control = self.try_control().ok_or(NicError::Suspended)?;
        if self.suspended.load(Ordering::Acquire) {
            return Err(NicError::Suspended);
        }
        self.program_wol(opts)?;
        *self.wol_opts.lock() = opts;
        Ok(())
    }
    fn program_wol(&self, opts: crate::features::WolOpts) -> Result<(), NicError> {
        if !opts.is_valid() {
            return Err(NicError::UnsupportedOffload);
        }
        // SAFETY: bring_up owns the BAR; `set_wol_opts` is called
        // only on the live controller, whose MMIO is exclusively
        // owned by this instance.
        unsafe {
            self.mmio.write8(REG_9346CR, EEM_CONFIG_WRITE);
            let mut regs = crate::features::MmioRegs(&self.mmio);
            let pending = crate::features::apply_wol(
                &mut regs,
                opts,
                crate::features::WolMagic::MacOcpC0b6,
                crate::features::WolPmeReg::Config2PmeSignal,
            );
            if !self.dash.load(Ordering::Acquire) {
                let pll = self.mmio.read8(0x6f) | 0x40;
                self.mmio
                    .write8(0x6f, if opts.0 == 0 { pll & !0x80 } else { pll | 0x80 });
            }
            self.mmio.write8(REG_9346CR, EEM_NORMAL);

            // Consume the pending 8125-family steps. The OCP
            // window is not a config register, so it stays usable
            // after the lock.
            let access = crate::phy_access::PhyAccess::new(&self.mmio);
            let linkup_val: u16 = if opts.contains(crate::features::WolOpts::PHY) {
                0x13
            } else {
                0
            };
            let cur_e0c6 = access
                .mac_ocp_read(0xe0c6)
                .map_err(|_| NicError::Other("OCP read failed"))?;
            access
                .mac_ocp_write(0xe0c6, (cur_e0c6 & !0x3f) | linkup_val)
                .map_err(|_| NicError::Other("OCP write failed"))?;
            if let crate::features::WolPendingMagic::MacOcpC0b6(magic_on) = pending {
                let cur_c0b6 = access
                    .mac_ocp_read(0xc0b6)
                    .map_err(|_| NicError::Other("OCP read failed"))?;
                let new_c0b6 = if magic_on {
                    cur_c0b6 | 0x0001
                } else {
                    cur_c0b6 & !0x0001
                };
                access
                    .mac_ocp_write(0xc0b6, new_c0b6)
                    .map_err(|_| NicError::Other("OCP write failed"))?;
            }
            Ok(())
        }
    }

    /// Last WoL option set programmed via [`RtlNic::set_wol_opts`].
    pub fn wol_opts(&self) -> crate::features::WolOpts {
        *self.wol_opts.lock()
    }

    /// Read the PHY-status register. Useful for tests; bit 1 = link.
    pub fn phy_status(&self) -> u8 {
        let _io = self.io_gate.lock();
        if !self.datapath_ready() {
            return 0;
        }
        // SAFETY: identity-mapped MMIO.
        unsafe { self.mmio.read8(REG_PHYSTAT) }
    }

    /// Read + write-1-clear the ISR_8125 (32-bit port). The IRQ
    /// handler / async waiter path uses this to drain pending events
    /// before re-arming.
    pub fn ack_isr(&self) -> u32 {
        let _io = self.io_gate.lock();
        if self.suspended.load(Ordering::Acquire) {
            return 0;
        }
        // SAFETY: identity-mapped MMIO.
        let s = unsafe { self.mmio.read32(REG_ISR_8125) };
        // 8125 ISR: write 1 to clear.
        // SAFETY: same.
        unsafe {
            self.mmio.write32(REG_ISR_8125, s);
        }
        s
    }

    /// Re-evaluate the link state from PHYStatus. Returns the new
    /// `link_up` value and stamps it into `self.link_up`.
    pub fn refresh_link_state(&mut self) -> bool {
        // SAFETY: identity-mapped MMIO.
        let phystat = unsafe { self.mmio.read8(REG_PHYSTAT) };
        let up = phystat & PHYSTAT_LINKSTS != 0;
        self.link_up = up;
        up
    }
}

#[cfg(feature = "builtin")]
impl narf_net::watchdog::NetdevWatchdog for RtlNic {
    fn tx_timed_out(&self, now: u64) -> bool {
        let tx = self.tx.lock();
        if !self.datapath_ready() || tx.used == 0 {
            return false;
        }
        let tail = tx.tail;
        if tx.entries[tail]
            .deadline
            .is_none_or(|d| now <= d.as_instant().as_cycles())
        {
            return false;
        }
        // SAFETY: tail is an outstanding descriptor in the live coherent ring.
        // Hardware can have completed it before the poller updates our cursor.
        let flags = unsafe {
            self.tx_ring
                .cpu_ptr_at::<u32>((tail * 16) as u64)
                .read_volatile()
        };
        flags & TXD_OWN != 0 && self.phy_status() & PHYSTAT_LINKSTS != 0
    }

    fn tx_timeout(&self) {
        self.recover_timeout_at(narf_time::now_cycles());
    }
}

#[cfg(feature = "builtin")]
impl RtlNic {
    fn recover_timeout_at(&self, now: u64) {
        use narf_net::watchdog::NetdevWatchdog;
        let Some(control) = self.try_control() else {
            return;
        };
        // Deferred work may run after completion, suspend or another reset.
        if self.tx_timed_out(now) {
            self.tx_timeouts.fetch_add(1, Ordering::Relaxed);
            let _ = self.recover_locked(control);
        }
    }
}

#[cfg(feature = "builtin")]
impl narf_net::txq::TxBackpressure for RtlNic {
    fn tx_queue_count(&self) -> u16 {
        1
    }
    fn tx_queue(&self, q: u16) -> Option<TcbArc<narf_net::txq::TxQueue>> {
        (q == 0).then(|| self.tx_queue.clone())
    }
    fn tx_select_queue(&self, _: &[u8]) -> u16 {
        0
    }
    fn tx_link_speed_mbps(&self) -> u32 {
        self.link_info().speed_mbps
    }
    fn try_xmit(
        &self,
        q: u16,
        mut frame: Frame,
        meta: TxMeta,
    ) -> Result<(), narf_net::txq::TxRefusal> {
        let charge = frame.take_tx_charge();
        self.try_xmit_copy(q, frame.payload(), meta, charge)
    }
    fn try_xmit_copy(
        &self,
        q: u16,
        frame: &[u8],
        meta: TxMeta,
        charge: Option<narf_net::txq::TxCharge>,
    ) -> Result<(), narf_net::txq::TxRefusal> {
        use narf_net::txq::TxRefusal;
        if q != 0 || self.failed.load(Ordering::Acquire) {
            return Err(TxRefusal::Dropped);
        }
        if self.tx_queue.is_stopped() {
            return Err(TxRefusal::Busy);
        }
        self.submit(frame, &meta, charge).map_err(|e| match e {
            NicError::TxRingFull => TxRefusal::Busy,
            _ => TxRefusal::Dropped,
        })
    }
}

// ── PHY-config tables ────────────────────────────────────────────────
// Transcriptions of the `rtl8125*_hw_phy_config` functions in
// Linux `drivers/net/ethernet/realtek/r8169_phy_config.c`, in
// source order, with the helper calls expanded inline. Entry
// constructors: `mp` = `phy_modify_paged`, `wp` =
// `phy_write_paged`, `gp` = `r8168g_phy_param`, `rp` =
// `rtl8125_phy_param` (see `crate::phy_access` for the exact
// register each form touches).

use crate::phy_access::{PhyConfigEntry, PhyConfigKind};

const fn mp(page: u16, reg: u16, mask: u16, val: u16) -> PhyConfigEntry {
    PhyConfigEntry {
        page,
        reg,
        mask,
        val,
        kind: PhyConfigKind::ModifyPaged,
    }
}

const fn wp(page: u16, reg: u16, val: u16) -> PhyConfigEntry {
    PhyConfigEntry {
        page,
        reg,
        mask: 0xFFFF,
        val,
        kind: PhyConfigKind::WritePaged,
    }
}

const fn gp(parm: u16, mask: u16, val: u16) -> PhyConfigEntry {
    PhyConfigEntry {
        page: parm,
        reg: 0x14,
        mask,
        val,
        kind: PhyConfigKind::R8168gParam,
    }
}

const fn rp(parm: u16, mask: u16, val: u16) -> PhyConfigEntry {
    PhyConfigEntry {
        page: parm,
        reg: 0xb87e,
        mask,
        val,
        kind: PhyConfigKind::Rtl8125Param,
    }
}

/// `rtl8168g_enable_gphy_10m`: `phy_modify_paged(0x0a44, 0x11,
/// 0, BIT(11))`.
const fn enable_gphy_10m() -> PhyConfigEntry {
    mp(0x0a44, 0x11, 0x0000, 0x0800)
}

/// `rtl8125_legacy_force_mode`: `phy_modify_paged(0xa5b, 0x12,
/// BIT(15), 0)`.
const fn legacy_force_mode() -> PhyConfigEntry {
    mp(0xa5b, 0x12, 0x8000, 0x0000)
}

/// `rtl8168g_disable_aldps`: `phy_modify_paged(0x0a43, 0x10,
/// BIT(2), 0)`.
const fn disable_aldps() -> PhyConfigEntry {
    mp(0x0a43, 0x10, 0x0004, 0x0000)
}

/// RTL8125A (VER_61) table, part 1: everything Linux's
/// `rtl8125a_2_hw_phy_config` writes BEFORE `r8169_apply_firmware`
/// — including the 0x0a43 burst (selector 0x81B3, then 15 values,
/// then 25 zeroes) and the page-0 restore. The burst's trailing
/// `phy_write(0x1f, 0x0000)` is encoded as `wp(0, 0x1f, 0)`:
/// selecting page 0 and then writing the page-select register
/// itself to 0 leaves page 0 selected, which is the same state.
const PHY_TABLE_A_PRE: &[PhyConfigEntry] = &[
    mp(0xad4, 0x17, 0x0000, 0x0010),
    mp(0xad1, 0x13, 0x03ff, 0x03ff),
    mp(0xad3, 0x11, 0x003f, 0x0006),
    mp(0xac0, 0x14, 0x1100, 0x0000),
    mp(0xacc, 0x10, 0x0003, 0x0002),
    mp(0xad4, 0x10, 0x00e7, 0x0044),
    mp(0xac1, 0x12, 0x0080, 0x0000),
    mp(0xac8, 0x10, 0x0300, 0x0000),
    mp(0xac5, 0x17, 0x0007, 0x0002),
    wp(0xad4, 0x16, 0x00a8),
    wp(0xac5, 0x16, 0x01ff),
    mp(0xac8, 0x15, 0x00f0, 0x0030),
    rp(0x80a2, 0xffff, 0x0153),
    rp(0x809c, 0xffff, 0x0153),
    wp(0x0a43, 0x13, 0x81b3),
    wp(0x0a43, 0x14, 0x0043),
    wp(0x0a43, 0x14, 0x00a7),
    wp(0x0a43, 0x14, 0x00d6),
    wp(0x0a43, 0x14, 0x00ec),
    wp(0x0a43, 0x14, 0x00f6),
    wp(0x0a43, 0x14, 0x00fb),
    wp(0x0a43, 0x14, 0x00fd),
    wp(0x0a43, 0x14, 0x00ff),
    wp(0x0a43, 0x14, 0x00bb),
    wp(0x0a43, 0x14, 0x0058),
    wp(0x0a43, 0x14, 0x0029),
    wp(0x0a43, 0x14, 0x0013),
    wp(0x0a43, 0x14, 0x0009),
    wp(0x0a43, 0x14, 0x0004),
    wp(0x0a43, 0x14, 0x0002),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0x0a43, 0x14, 0x0000),
    wp(0, 0x1f, 0x0000),
    gp(0x8257, 0xffff, 0x020f),
    gp(0x80ea, 0xffff, 0x7843),
];

/// RTL8125A (VER_61) table, part 2: everything Linux writes AFTER
/// `r8169_apply_firmware`, in order, ending with the helper calls.
const PHY_TABLE_A_POST: &[PhyConfigEntry] = &[
    mp(0xd06, 0x14, 0x0000, 0x2000),
    gp(0x81a2, 0x0000, 0x0100),
    mp(0xb54, 0x16, 0xff00, 0xdb00),
    mp(0xa45, 0x12, 0x0001, 0x0000),
    mp(0xa5d, 0x12, 0x0000, 0x0020),
    mp(0xad4, 0x17, 0x0010, 0x0000),
    mp(0xa86, 0x15, 0x0001, 0x0000),
    enable_gphy_10m(),
    disable_aldps(),
    // `rtl8125_config_eee_phy` = g-config + common clears.
    mp(0x0a43, 0x11, 0x0000, 0x0010),
    mp(0xa6d, 0x14, 0x0010, 0x0000),
    mp(0xa42, 0x14, 0x0080, 0x0000),
    mp(0xa4a, 0x11, 0x0200, 0x0000),
];

/// RTL8125B (VER_63) table: firmware runs first in Linux, so the
/// whole table is the post-firmware part.
const PHY_TABLE_B: &[PhyConfigEntry] = &[
    enable_gphy_10m(),
    mp(0xac4, 0x13, 0x00f0, 0x0090),
    mp(0xad3, 0x10, 0x0003, 0x0001),
    rp(0x80f5, 0xffff, 0x760e),
    rp(0x8107, 0xffff, 0x360e),
    rp(0x8551, 0xff00, 0x0800),
    mp(0xbf0, 0x10, 0xe000, 0xa000),
    mp(0xbf4, 0x13, 0x0f00, 0x0300),
    gp(0x8044, 0xffff, 0x2417),
    gp(0x804a, 0xffff, 0x2417),
    gp(0x8050, 0xffff, 0x2417),
    gp(0x8056, 0xffff, 0x2417),
    gp(0x805c, 0xffff, 0x2417),
    gp(0x8062, 0xffff, 0x2417),
    gp(0x8068, 0xffff, 0x2417),
    gp(0x806e, 0xffff, 0x2417),
    gp(0x8074, 0xffff, 0x2417),
    gp(0x807a, 0xffff, 0x2417),
    mp(0xa4c, 0x15, 0x0000, 0x0040),
    mp(0xbf8, 0x12, 0xe000, 0xa000),
    legacy_force_mode(),
    disable_aldps(),
    mp(0x0a43, 0x11, 0x0000, 0x0010),
    mp(0xa6d, 0x14, 0x0010, 0x0000),
    mp(0xa42, 0x14, 0x0080, 0x0000),
    mp(0xa4a, 0x11, 0x0200, 0x0000),
];

/// RTL8125D / RTL8125K / RTL9151A (VER_64) table: firmware first,
/// then four helper calls only — Linux's `rtl8125d_hw_phy_config`
/// has no other register writes.
const PHY_TABLE_D: &[PhyConfigEntry] = &[
    enable_gphy_10m(),
    legacy_force_mode(),
    disable_aldps(),
    mp(0x0a43, 0x11, 0x0000, 0x0010),
    mp(0xa6d, 0x14, 0x0010, 0x0000),
    mp(0xa42, 0x14, 0x0080, 0x0000),
    mp(0xa4a, 0x11, 0x0200, 0x0000),
];

/// RTL8125CP (VER_65) table: firmware first. `LINK_SPEED_10M_PLL_OFF
/// | ALDPS_PLL_OFF` = BIT(0) | BIT(1) = 0x0003 (Linux
/// `r8169_phy_config.c` lines 17–18).
const PHY_TABLE_CP: &[PhyConfigEntry] = &[
    enable_gphy_10m(),
    mp(0xad0, 0x17, 0x007f, 0x000b),
    mp(0xad7, 0x14, 0x0000, 0x0010),
    rp(0x807f, 0xff00, 0x5300),
    gp(0x81b8, 0xffff, 0x00b4),
    gp(0x81ba, 0xffff, 0x00e4),
    gp(0x81c5, 0xffff, 0x0104),
    gp(0x81d0, 0xffff, 0x054d),
    mp(0x0a43, 0x10, 0x0000, 0x0003),
    mp(0x0a44, 0x11, 0x0000, 0x0080),
    legacy_force_mode(),
    disable_aldps(),
    mp(0x0a43, 0x11, 0x0000, 0x0010),
    mp(0xa6d, 0x14, 0x0010, 0x0000),
    mp(0xa42, 0x14, 0x0080, 0x0000),
    mp(0xa4a, 0x11, 0x0200, 0x0000),
];

/// RTL8125BP (VER_66) table: firmware first.
const PHY_TABLE_BP: &[PhyConfigEntry] = &[
    enable_gphy_10m(),
    gp(0x8010, 0x0800, 0x0000),
    rp(0x8088, 0xff00, 0x9000),
    rp(0x808f, 0xff00, 0x9000),
    gp(0x8174, 0x2000, 0x1800),
    legacy_force_mode(),
    disable_aldps(),
    mp(0x0a43, 0x11, 0x0000, 0x0010),
    mp(0xa6d, 0x14, 0x0010, 0x0000),
    mp(0xa42, 0x14, 0x0080, 0x0000),
    mp(0xa4a, 0x11, 0x0200, 0x0000),
];

/// Firmware blob name for a chip XID, from Linux's
/// `rtl_firmware` table (`rtl8125a-3.fw`, `rtl8125b-2.fw`,
/// `rtl8125d-1.fw` / `rtl8125d-2.fw`, `rtl8125k-1.fw`,
/// `rtl9151a-1.fw`, `rtl8125cp-1.fw`, `rtl8125bp-2.fw`).
/// `None` for an XID with no known blob.
pub fn firmware_name_for(xid: u32) -> Option<&'static str> {
    Some(match xid & 0x7cf {
        0x609 => "rtl_nic/rtl8125a-3.fw",
        0x641 => "rtl_nic/rtl8125b-2.fw",
        0x688 => "rtl_nic/rtl8125d-1.fw",
        0x689 => "rtl_nic/rtl8125d-2.fw",
        0x68a => "rtl_nic/rtl8125k-1.fw",
        0x68b | 0x7c8 => "rtl_nic/rtl9151a-1.fw",
        0x708 => "rtl_nic/rtl8125cp-1.fw",
        0x681 => "rtl_nic/rtl8125bp-2.fw",
        0x6c9 => crate::rtl8127_phy::FIRMWARE_8127A_1,
        _ => return None,
    })
}

/// PHY-config tables for a chip kind, as `(pre_firmware,
/// post_firmware)` slices. Only 8125A splits: Linux runs its
/// firmware mid-table, so the pre part must land first. Every
/// other variant runs firmware first, so its pre part is empty.
/// Unknown kinds get no tables at all.
pub fn phy_table_for(kind: ChipKind) -> (&'static [PhyConfigEntry], &'static [PhyConfigEntry]) {
    match kind {
        ChipKind::Rtl8125A => (PHY_TABLE_A_PRE, PHY_TABLE_A_POST),
        ChipKind::Rtl8125B => (&[], PHY_TABLE_B),
        ChipKind::Rtl8125D | ChipKind::Rtl8125K | ChipKind::Rtl9151A | ChipKind::Rtl9151As => {
            (&[], PHY_TABLE_D)
        }
        ChipKind::Rtl8125Cp => (&[], PHY_TABLE_CP),
        ChipKind::Rtl8125Bp => (&[], PHY_TABLE_BP),
        ChipKind::Rtl8127A => (&[], crate::rtl8127_phy::PHY_CONFIG_TABLE),
        ChipKind::Unknown(_) => (&[], &[]),
    }
}

/// Run the PHY bring-up sequence once the firmware registry exists.
/// Mirrors the 8127 late hook: take an `Arc` clone and drop the
/// registry lock before touching the PHY (a firmware delay opcode
/// can spin for up to `MAX_FIRMWARE_DELAY_MS`). Missing or failed firmware leaves networking down; the post-firmware
/// table is applied only after the patch completes successfully.
#[cfg(feature = "builtin")]
pub fn configure_phy_late() {
    // Every probed controller gets its PHY sequence, not just the
    // first: the hook runs once from a `Stage::Late` initcall and
    // each instance owns its own PHY. Take the `Arc`s and drop the
    // registry lock before touching any PHY (a firmware delay
    // opcode can spin for up to `MAX_FIRMWARE_DELAY_MS`).
    let controllers = CONTROLLERS.lock().clone();
    for controller in controllers {
        let Some(control) = controller.try_control() else {
            continue;
        };
        use core::fmt::Write as _;
        match load_phy_firmware(controller.xid) {
            Some(code) => match controller
                .initialize_management()
                .and_then(|()| {
                    configure_phy(&controller.mmio, controller.chip_kind, &code)
                        .map_err(NicError::Phy)
                })
                .and_then(|()| controller.finish_phy_setup())
            {
                Ok(()) => {
                    *controller.firmware.lock() = Some(Arc::from(code));
                    controller.phy_ready.store(true, Ordering::Release);
                    drop(control);
                    let _ = controller.poll_link(true);
                    crate::publish::publish_link(
                        controller.ifname(),
                        rtl8125_link_sample_with_phy(&controller, controller.phy_status()),
                    );
                }
                Err(e) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "rtl8125: PHY initialization failed: {:?}",
                        e
                    );
                }
            },
            None => {
                let _ = writeln!(
                    narf_console::Writer,
                    "rtl8125: firmware unavailable for XID {:#x}; networking remains down",
                    controller.xid
                );
            }
        }
    }
}

fn configure_phy(
    mmio: &MmioRegion,
    kind: ChipKind,
    code: &[u32],
) -> Result<(), crate::phy_access::PhyError> {
    use core::fmt::Write as _;
    let (pre, post) = phy_table_for(kind);
    let mut access = crate::phy_access::PhyAccess::new(mmio);
    // Power up and enable autonegotiation before applying the PHY patch.
    access.mdio_write(0x1f, 0)?;
    let bmcr = access.mdio_read(0)?;
    access.mdio_write(0, (bmcr & !0x0800) | 0x1000)?;
    // rtlgen_resume: the internal PHY needs 20 ms after power up.
    let deadline = narf_time::Deadline::after_ms(20);
    narf_scheduler::responsive_spin_until(|| deadline.expired(), narf_time::Deadline::after_ms(21));
    access.apply_config_table(pre)?;
    access.run_firmware(code)?;
    wait_phy_reset(&access)?;
    access.apply_config_table(post)?;
    // Advertise the copper modes supported by this PHY.
    access.mdio_write(4, (access.mdio_read(4)? & !0x0de0) | 0x0de1)?;
    access.mdio_write(9, (access.mdio_read(9)? & !0x0300) | 0x0200)?;
    access.phy_ocp_modify(0xa5d4, 0, control::multigig_advertisement(kind, u32::MAX))?;
    access.advertise_eee(crate::features::eee_lpi_caps(RtlNic::mac_version_for_kind(
        kind,
    )))?;
    access.mdio_write(0, 0x1200)?;
    let _ = writeln!(
        narf_console::Writer,
        "rtl8125: applied PHY firmware ({} opcodes); autonegotiating",
        code.len()
    );
    Ok(())
}

// Linux r8169_apply_firmware waits for a PHY soft reset left by the blob.
// Do not apply the PHY table or restart autonegotiation while it is pending.
fn wait_phy_reset(
    access: &crate::phy_access::PhyAccess<'_>,
) -> Result<(), crate::phy_access::PhyError> {
    let deadline = narf_time::Deadline::after_ms(600);
    let mut error = None;
    let ready = narf_scheduler::responsive_spin_until(
        || {
            // Linux phy_read_poll_timeout: 50 ms between reads, including
            // before the first one. Use the shared wait so pumps keep moving.
            let _ = narf_scheduler::responsive_spin_until(
                || false,
                narf_time::Deadline::after_ms(50).min(deadline),
            );
            match access.mdio_read(0) {
                Ok(bmcr) => bmcr & 0x8000 == 0,
                Err(e) => {
                    error = Some(e);
                    true
                }
            }
        },
        deadline,
    );
    if let Some(error) = error {
        Err(error)
    } else if ready {
        Ok(())
    } else {
        Err(crate::phy_access::PhyError::ResetTimeout)
    }
}

// MAC start sequence based on Linux v7.4-rc6, drivers/net/ethernet/realtek/
// r8169_main.c, rtl_hw_start_8125_common and rtl_hw_start_8127a.
// NARF adds the VER_80 single-queue path on 2026-12-13.
// Disable chip ASPM before EPHY; the caller reapplies admitted policy afterwards.
fn start_mac(mmio: &MmioRegion, kind: ChipKind) -> Result<(), crate::phy_access::PhyError> {
    use crate::phy_access::{PhyAccess, PhyError};
    let access = PhyAccess::new(mmio);
    let modify = |addr: u32, clear: u16, set: u16| -> Result<(), PhyError> {
        access.mac_ocp_write(addr, (access.mac_ocp_read(addr)? & !clear) | set)
    };
    let ver80 = kind == ChipKind::Rtl8127A;
    // SAFETY: probe owns the BAR; widths and offsets follow r8169_main.c.
    unsafe {
        mmio.write8(REG_INT_CFG0_8125, 0);
        if kind == ChipKind::Rtl8125B || ver80 {
            mmio.write16(REG_INT_CFG1_8125, 0);
        }
        mmio.write32(REG_IMR_8125, 0);
        let end = if kind == ChipKind::Rtl8125B {
            0xa80
        } else {
            0xb00
        };
        for offset in (0xa00..end).step_by(4) {
            mmio.write32(offset, 0);
        }
        if !ver80 {
            mmio.write8(0x53, mmio.read8(0x53) & !0x80); // Config2.ClkReqEn
        }
        mmio.write8(0x56, mmio.read8(0x56) & !1); // Config5.ASPM_en
    }
    modify(0xe092, 0x00ff, 0)?;
    modify(0xea84, 0, 3)?;
    let ephy: &[(u32, u16, u16)] = match kind {
        ChipKind::Rtl8125A => &[
            (0x04, 0xffff, 0xd000),
            (0x0a, 0xffff, 0x8653),
            (0x23, 0xffff, 0xab66),
            (0x20, 0xffff, 0x9455),
            (0x21, 0xffff, 0x99ff),
            (0x29, 0xffff, 0xfe04),
            (0x44, 0xffff, 0xd000),
            (0x4a, 0xffff, 0x8653),
            (0x63, 0xffff, 0xab66),
            (0x60, 0xffff, 0x9455),
            (0x61, 0xffff, 0x99ff),
            (0x69, 0xffff, 0xfe04),
        ],
        ChipKind::Rtl8125B => &[
            (0x0b, 0xffff, 0xa908),
            (0x1e, 0xffff, 0x20eb),
            (0x4b, 0xffff, 0xa908),
            (0x5e, 0xffff, 0x20eb),
            (0x22, 0x0030, 0x0020),
            (0x62, 0x0030, 0x0020),
        ],
        _ => &[], // Linux rtl_hw_start_8125d, including CP and BP.
    };
    for &(reg, mask, bits) in ephy {
        let address = (reg & 0x1f) << 16;
        // SAFETY: exclusive probe owns this mapped RTL8125 register window; offset and width follow Linux MAC_VER_63.
        unsafe {
            mmio.write32(0x80, address);
        }
        if !narf_scheduler::responsive_spin_until(
            // SAFETY: exclusive probe owns this mapped RTL8125 register window; offset and width follow Linux MAC_VER_63.
            || unsafe { mmio.read32(0x80) } & 0x80000000 != 0,
            narf_time::Deadline::after_ms(1),
        ) {
            return Err(PhyError::OcpTimeout);
        }
        // SAFETY: exclusive probe owns this mapped RTL8125 register window; offset and width follow Linux MAC_VER_63.
        let value = (unsafe { mmio.read32(0x80) } as u16 & !mask) | bits;
        // SAFETY: exclusive probe owns this mapped RTL8125 register window; offset and width follow Linux MAC_VER_63.
        unsafe {
            mmio.write32(0x80, 0x80000000 | address | u32::from(value));
        }
        if !narf_scheduler::responsive_spin_until(
            // SAFETY: exclusive probe owns this mapped RTL8125 register window; offset and width follow Linux MAC_VER_63.
            || unsafe { mmio.read32(0x80) } & 0x80000000 == 0,
            narf_time::Deadline::after_ms(1),
        ) {
            return Err(PhyError::OcpTimeout);
        }
        let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_us(10));
    }
    // Linux common MAC programming follows the revision's EPHY table.
    // SAFETY: controller owns the configuration write window.
    unsafe {
        mmio.write8(0x54, mmio.read8(0x54) & !2); // Config3.Rdy_to_L23
        mmio.write8(0x52, mmio.read8(0x52) & !0x10);
        mmio.write16(0x382, 0x221b);
        mmio.write32(REG_RSS_CTRL_8125, 0);
        mmio.write16(REG_Q_NUM_CTRL_8125, 0);
        if ver80 {
            // RTL_DESC_TYPE_CTRL: select legacy RX descriptors on queue zero.
            mmio.write8(0xd8, mmio.read8(0xd8) & !2);
        }
    }
    access.mac_ocp_write(0xc140, 0xffff)?;
    access.mac_ocp_write(0xc142, 0xffff)?;
    for (addr, clear, set) in [
        (0xd40a, 0x0010, 0),
        (0xd3e2, 0x0fff, 0x03a9),
        (0xd3e4, 0x00ff, 0),
        (0xe860, 0, 0x0080),
        (0xeb58, 1, 0),
        (
            0xe614,
            if ver80 { 0x0f00 } else { 0x0700 },
            if ver80 {
                0x0f00
            } else if kind == ChipKind::Rtl8125B {
                0x0200
            } else {
                0x0300
            },
        ),
        (
            0xe63e,
            0x0c30,
            if kind == ChipKind::Rtl8125B {
                0
            } else {
                0x0020
            },
        ),
        (0xc0b4, 0, 0x000c),
        (0xeb6a, 0x00ff, 0x0033),
        (0xeb50, 0x03e0, 0x0040),
        (0xe056, 0x00f0, 0),
        (0xe040, 0x1000, 0),
        (0xea1c, 3, 1),
        (0xea1c, if ver80 { 0x0300 } else { 4 }, 0),
        (0xe0c0, 0x4f0f, 0x4403),
        (0xe052, 0x0080, 0x0068),
        (0xd430, 0x0fff, 0x047f),
        (0xea1c, 4, 0),
        (0xeb54, 0, 1),
    ] {
        modify(addr, clear, set)?;
    }
    let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_us(1));
    modify(0xeb54, 1, 0)?;
    // SAFETY: exclusive probe owns this mapped RTL8125 register window; offset and width follow Linux MAC_VER_63.
    unsafe {
        mmio.write16(0x1880, mmio.read16(0x1880) & !0x0030);
    }
    access.mac_ocp_write(0xe098, 0xc302)?;
    if !narf_scheduler::responsive_spin_until(
        || {
            access
                .mac_ocp_read(0xe00e)
                .is_ok_and(|v| v & (1 << 13) == 0)
        },
        narf_time::Deadline::after_ms(10),
    ) {
        return Err(PhyError::OcpTimeout);
    }
    // SAFETY: exclusive probe owns this mapped RTL8125 register window; offset and width follow Linux MAC_VER_63.
    unsafe {
        mmio.write32(0xf0, mmio.read32(0xf0) & !(1 << 19));
    }
    // rtl_enable_exit_l1 runs even when OS-managed ASPM stays disabled.
    modify(0xc0ac, 0, 0x1f80)?;
    Ok(())
}

/// Fetch and parse this chip's firmware blob, if the firmware
/// registry has it.
#[cfg(feature = "builtin")]
fn load_phy_firmware(xid: u32) -> Option<alloc::vec::Vec<u32>> {
    use core::fmt::Write as _;

    let name = firmware_name_for(xid)?;
    let auth = narf_firmware::trusted_loader_authority()?.derive().ok()?;
    let cap = narf_firmware::open(name, &auth).ok()?;
    let view = narf_firmware::view_of(&cap).ok()?;

    let code = match crate::phy_access::parse_firmware(view.bytes) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  rtl8125: {} failed its format check: {:?}",
                name,
                e,
            );
            return None;
        }
    };
    if let Err(e) = crate::phy_access::validate_firmware(&code) {
        let _ = writeln!(
            narf_console::Writer,
            "  rtl8125: {} rejected: {:?}",
            name,
            e,
        );
        return None;
    }
    Some(code)
}

impl RtlNic {
    /// This instance's published interface name (`eth%d`), or `""`
    /// before probe publishes it. Per-instance state (i40e/igc
    /// pattern); the pumps and the registry adapter read the name
    /// off the device they serve, never a module-level static.
    #[cfg(feature = "builtin")]
    pub fn ifname(&self) -> &'static str {
        self.ifname.get()
    }
}

// ── Driver-match registration ────────────────────────────────────────

/// Every probed controller, by probe order. The index is the cookie
/// the kernel-side stack's send path resolves through
/// [`rtl8125_send_frame`] — the i40e `CONTROLLERS` pattern, so a
/// second RTL8125 on the same machine probes, binds, and carries
/// traffic instead of being dropped by a singleton slot (issue
/// #1631). The vec never shrinks, so a live controller's cookie
/// stays valid for the kernel lifetime.
#[cfg(feature = "builtin")]
static CONTROLLERS: IrqSafeSpinLock<alloc::vec::Vec<TcbArc<RtlNic>>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// `SendCtxFn` registered with `narf_net::iface` at probe time. Routes
/// the kernel-side TCP stack's outbound frames through
/// `RtlNic::transmit`; the cookie is the controller's index in
/// `CONTROLLERS`. The `Arc` is cloned out rather than holding the
/// IRQ-masking `CONTROLLERS` lock across `transmit` (same reasoning
/// as e1000's send path).
#[cfg(feature = "builtin")]
fn rtl8125_send_frame(cookie: u64, frame: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let ctrl = controller(cookie as usize).ok_or(())?;
    ctrl.transmit(frame, &meta).map_err(|_| ())
}

/// Decode a PHYStatus byte into a publication sample via the family's
/// existing `PhyStatus::parse`. The 1000M bit is in-band state: a
/// 2.5 GbE link also raises it, so 1000 is published as the in-band
/// lower bound; exact negotiated-rate decode is
/// [`rtl8125_link_sample_with_phy`] (PHY work, #790).
#[cfg(feature = "builtin")]
fn rtl8125_link_sample(status: u8) -> crate::publish::LinkSample {
    let s = PhyStatus::parse(status);
    if !s.link_up {
        return crate::publish::LinkSample::DOWN;
    }
    let speed_mbps = if s.speed_1000m {
        Some(1000)
    } else if s.speed_100m {
        Some(100)
    } else if s.speed_10m {
        Some(10)
    } else {
        None
    };
    crate::publish::LinkSample {
        carrier: true,
        speed_mbps,
        duplex: Some(if s.full_duplex {
            narf_net::iface::LinkDuplex::Full
        } else {
            narf_net::iface::LinkDuplex::Half
        }),
        // PHYStatus reports no media state (link/speed/duplex/
        // flow-control only); no PHY-type code is read here
        // (issue #791).
        media_available: None,
        phy_type: None,
        phy_type_name: None,
    }
}

/// Publish the serialized PHY observer's negotiated result; packet paths
/// never issue OCP commands or fall back to stale administrative settings.
#[cfg(feature = "builtin")]
fn rtl8125_link_sample_with_phy(device: &RtlNic, _status: u8) -> crate::publish::LinkSample {
    let info = device.link_info();
    if !device.datapath_ready() || !info.carrier() {
        return crate::publish::LinkSample::DOWN;
    }
    crate::publish::LinkSample {
        carrier: true,
        speed_mbps: Some(info.speed_mbps),
        duplex: Some(if info.full_duplex {
            narf_net::iface::LinkDuplex::Full
        } else {
            narf_net::iface::LinkDuplex::Half
        }),
        ..crate::publish::LinkSample::DOWN
    }
}

/// Probe entry — installed via `bus::register_pci_driver`. A second
/// probe of the SAME function is a no-op success (the old idempotent
/// behaviour): the bus re-walks devices, and rebuilding a second
/// `RtlNic` for the same silicon would let two instances drive one
/// chip's rings. A second FUNCTION binds as a new instance instead
/// of being dropped (issue #1631).
#[cfg(feature = "builtin")]
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLERS.lock().iter().any(|c| c.addr == device.addr) {
        return Ok(());
    }
    // MEM_SPACE + BUS_MASTER are both required: the chip DMAs the
    // descriptor rings + frame buffers, and we map BAR2 as MMIO.
    // INTX_DISABLE silences the legacy line so MSI-X can take over
    // cleanly later.
    // Attach the requester before permitting PCI DMA; constructors
    // retain this same domain for initial rings and later refills.
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::dma::configure_masked(&device, u64::MAX)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;

    // SAFETY: probe holds exclusive authority over `device` and its cfg `cap`
    // for the duration of `bring_up`, satisfying its `# Safety` contract.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let dev = match unsafe { RtlNic::bring_up(&device) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };

    *dev.pci_power.lock() = Some(Arc::new(narf_bus::pci::device_power::DevicePower::new(
        cap, device,
    )));

    // Retain before any ring DMA address reaches the device; the
    // index is this instance's send-path cookie (see `CONTROLLERS`).
    let index = {
        let mut g = CONTROLLERS.lock();
        g.push(dev.clone());
        g.len() - 1
    };

    // SAFETY: CONTROLLERS permanently retains this allocation and probe owns
    // the PCI grant. Failure keeps the existing polling fallback operational.
    let irq = unsafe { dev.enable_msix(&cap, &device) };
    {
        use core::fmt::Write as _;
        let _ = writeln!(narf_console::Writer, "rtl8125: IRQ setup {irq:?}");
    }
    narf_net::iface::install_rx_drain(rtl8125_rx_drain);

    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("rtl8125"),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    // name + carrier metadata via the shared helper, keyed by the
    // `CONTROLLERS` index so each port's send path resolves to its
    // own NIC (i40e pattern). The frame-ring registration below stays.
    // The link sample is the PHY-exact decode (issue #790): the
    // in-band PHYStatus byte only proves "≥1G".
    let mac = dev.mac;
    let status = dev.phy_status();
    let name = crate::publish::publish_netdev_with_context(
        mac,
        index as u64,
        rtl8125_send_frame,
        rtl8125_link_sample_with_phy(&dev, status),
    );
    dev.ifname.set(name);
    narf_net::iface::set_tx_backpressure(dev.ifname(), dev.clone());

    // Runtime/system coordination owns PCI ordering and a stable controller
    // reference. The built-in binding lives for the lifetime of the device.
    narf_power::driver_pm::register(dev.ifname(), cap, device, dev.clone());

    // Stage-4 registry (cap-gated)
    let auth = match narf_net::trusted_net_authority() {
        Some(a) => a.derive().ok(),
        None => None,
    };
    if let Some(auth) = auth {
        let _ = narf_net::registry().register(
            &auth,
            Rtl8125Nic {
                nic: dev.clone(),
                name: "rtl8125",
            },
        );
    }

    // Runtime MTU switch (#1276): install the DeviceControl hook
    // so `try_set_mtu` validates + programs the switch instead
    // of only changing registry metadata, and publish the
    // initial (MTU 1500) offload advertisement. The stack reads
    // entry.offloads, and this driver never published one
    // before, so the stack ran software offload even at MTU
    // 1500 despite the driver's claimed Interface::offloads —
    // bind now publishes what the driver already claimed.
    if let Some(ctrl) = controller(index) {
        let name = ctrl.ifname();
        let _ = narf_net::iface::set_device_control(
            name,
            TcbArc::new(narf_net::nic_wire::Control(control::Native(ctrl.clone()))),
        );
        let initial = crate::features::mtu_transition(ctrl.mac_version_opt(), 1500)
            .map(offloads_for_program)
            .unwrap_or(narf_net::OffloadCapabilities {
                tx_checksum: true,
                rx_checksum: true,
                max_tso_bytes: TX_BUF_LEN as u32,
                vlan_insert: true,
                ..narf_net::OffloadCapabilities::NONE
            });
        narf_net::iface::set_offloads(name, initial);
    }

    // The device's single RX/TX pump pair, fed by the channel pair of
    // `bring_up`, whose other halves occupy the `rx_ipc_ring`/`tx_ipc_ring`
    // slots (igc's discipline).
    let tx_cons = dev.tx_consumer.lock().take();
    if let Some(tx_cons) = tx_cons {
        spawn_pumps(dev, tx_cons);
    }

    Ok(())
}

#[cfg(feature = "builtin")]
fn spawn_pumps(device: TcbArc<RtlNic>, tx_cons: Consumer<Frame, TX_RING_N>) {
    let watched: TcbArc<dyn narf_net::watchdog::NetdevWatchdog> = device.clone();
    narf_net::watchdog::DevWatchdog::start_for_device(
        TcbArc::downgrade(&watched),
        TX_TIMEOUT_MS * 1_000_000,
    );
    // NAPI polls on the CPU that takes the interrupt.
    let pump = rtl8125_rx_pump(device.clone());
    match device.irq_vector() {
        Some(vector) => {
            narf_interrupts::irq_thread::spawn_irq_thread(vector, pump);
        }
        None => {
            narf_scheduler::spawn_with_spec(pump, narf_net::napi::polled_pump_spec());
        }
    }

    let d2 = device;
    narf_scheduler::spawn(async move {
        rtl8125_tx_pump(d2, tx_cons).await;
    });
}

#[cfg(feature = "builtin")]
async fn rtl8125_rx_pump(device: TcbArc<RtlNic>) {
    let mut last_sample = crate::publish::LinkSample::DOWN;
    loop {
        let irq = device.irq_vector();
        let observed = irq.map(narf_interrupts::fire_count);
        // Fire count precedes the hard handler. Don't rearm until an IRQ
        // already observed here has finished masking the NIC on its CPU.
        if irq.is_some_and(|v| narf_interrupts::dispatch::in_flight(v) != 0) {
            narf_scheduler::yield_now().await;
            continue;
        }
        device.mask_interrupts();
        device.reclaim_tx();
        device.tx_queue.run_wakeups();
        let isr = device.ack_isr();
        let _ = device.poll_link(isr & INT32_LINKCHG != 0);
        let sample = rtl8125_link_sample_with_phy(&device, device.phy_status());
        if sample != last_sample {
            last_sample = sample;
            crate::publish::publish_link(device.ifname(), sample);
        }
        let mut more = true;
        for _ in 0..64 {
            if !rtl8125_receive_one(&device) {
                more = false;
                break;
            }
        }
        if more || device.rearm_interrupts() {
            narf_scheduler::yield_now().await;
        } else if let Some(vector) = irq {
            let wait =
                narf_interrupts::wait_for_irq_until(vector, narf_time::Deadline::after_ms(100));
            if observed == Some(narf_interrupts::fire_count(vector)) {
                let _ = wait.await;
            }
        } else {
            narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await;
        }
    }
}

#[cfg(feature = "builtin")]
fn rtl8125_irq(cookie: u64) -> narf_interrupts::IrqStatus {
    // SAFETY: enable_msix requires a permanently retained controller; probe
    // inserts it in CONTROLLERS before installing this handler.
    let device = unsafe { &*(cookie as *const RtlNic) };
    device.mask_interrupts();
    narf_interrupts::IrqStatus::Handled
}

#[cfg(feature = "builtin")]
fn rtl8125_receive_one(device: &RtlNic) -> bool {
    let Some((pkt, csum)) = device.receive_with_meta() else {
        return false;
    };
    if pkt.is_empty() {
        return true;
    }
    let Ok(dma_buf) = narf_io::alloc_staging(pkt.len(), DomainId::DRIVER_0) else {
        return true;
    };
    let mut frame = Frame::new(dma_buf, pkt.len() as u32);
    frame.payload_mut().copy_from_slice(&pkt);
    let mut meta = narf_net::RxMeta::default();
    if csum == RxCsumResult::Ok {
        meta.csum_l3 = true;
        meta.csum_l4 = true;
    }
    frame.set_rx_meta(meta);
    let name = device.ifname();
    crate::publish::dispatch_rx(
        name,
        &mut frame,
        crate::publish::rx_mirror_attached(name),
        |mirror| {
            if let Some(producer) = device.rx_producer.lock().as_mut() {
                let _ = producer.try_send(mirror);
            }
        },
    );
    true
}

#[cfg(feature = "builtin")]
fn rtl8125_rx_drain() -> bool {
    let controllers = CONTROLLERS.lock().clone();
    let mut progress = false;
    for device in controllers {
        if device
            .draining
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            continue;
        }
        let _guard = ControlGuard(&device.draining);
        let completion = device.reclaim_tx();
        device.tx_queue.run_wakeups();
        progress |= completion.packets != 0;
        progress |= rtl8125_receive_one(&device);
    }
    progress
}

#[cfg(feature = "builtin")]
async fn rtl8125_tx_pump(device: TcbArc<RtlNic>, mut tx_cons: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = tx_cons.recv().await {
        while let Err(NicError::TxRingFull) = device.transmit(frame.payload(), &TxMeta::plain()) {
            narf_scheduler::yield_now().await;
        }
    }
}

/// Register RTL8125 and OEM PCI aliases. Probe validates the silicon XID
/// independently; a PCI alias never selects a PHY/firmware revision.
#[cfg(feature = "builtin")]
pub fn register_pci_driver() {
    for &did in ALL_DEV_IDS {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(did),
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: RTL_VENDOR,
                device: did,
            },
            probe,
        });
    }
}

/// One probed port, as the net stack sees it.
///
/// This owns its `TcbArc<RtlNic>` rather than looking the controller up
/// in a module-level static. That is what makes multiple ports work:
/// `Interface::rx_ring` / `tx_ring` return references borrowed from
/// `&self`, so an interface with no storage of its own has to hand
/// back a `static` — and every instance would then share one pair of
/// rings, with the second port's frames landing in the first port's
/// queue (i40e's `I40eNicIface` pattern).
#[derive(Debug)]
#[cfg(feature = "builtin")]
pub struct Rtl8125Nic {
    /// This port's controller; the rings are borrowed out of it.
    nic: TcbArc<RtlNic>,
    /// Pre-publish fallback name, used by [`narf_net::Interface::name`]
    /// before probe publishes the dynamic `eth%d` name.
    name: &'static str,
}

/// `OffloadCapabilities` matching a validated MTU program: TX
/// checksum + TSO follow the program; RX checksum and VLAN
/// insertion are never touched by Linux's `fix_features` rules
/// and stay advertised.
#[cfg(feature = "builtin")]
fn offloads_for_program(program: crate::features::MtuProgram) -> narf_net::OffloadCapabilities {
    narf_net::OffloadCapabilities {
        tx_checksum: program.tx_checksum,
        rx_checksum: true,
        max_tso_bytes: if program.tso { TX_BUF_LEN as u32 } else { 0 },
        vlan_insert: true,
        ..narf_net::OffloadCapabilities::NONE
    }
}

/// Current (TX checksum, TSO) advertisement for `nic`, derived from
/// its programmed MTU (Linux `rtl8169_fix_features` rules, via
/// `features::mtu_transition`). A stored MTU that somehow fails
/// validation withdraws TX offload (fail-closed — unreachable, since
/// the hook only stores validated values).
fn current_tx_offloads(nic: &RtlNic) -> (bool, bool) {
    let mtu = *nic.mtu.lock();
    crate::features::mtu_transition(nic.mac_version_opt(), mtu)
        .map(|p| (p.tx_checksum, p.tso))
        .unwrap_or((false, false))
}

/// Shared native/module control adapter (including MTU and ethtool).
#[cfg(feature = "builtin")]
pub type Rtl8125MtuControl = narf_net::nic_wire::Control<control::Native>;

#[cfg(feature = "builtin")]
impl narf_net::Interface for Rtl8125Nic {
    fn name(&self) -> &str {
        // The dynamic `eth%d` name once published (issue #784); the
        // family name before probe gets that far.
        let n = self.nic.ifname();
        if n.is_empty() {
            self.name
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.policy.lock().mac
    }
    fn mtu(&self) -> u32 {
        *self.nic.mtu.lock()
    }
    fn link_up(&self) -> bool {
        self.nic.link_info().carrier() && self.nic.phy_status() & PHYSTAT_LINKSTS != 0
    }
    fn offloads(&self) -> narf_net::OffloadCapabilities {
        // The TSO byte cap is the TX slot buffer: a TSO packet is
        // one frame copied into one slot. TX offload follows the
        // programmed MTU (#1276); RX checksum + VLAN insertion
        // are never withdrawn by the fix_features rules.
        let mtu = *self.nic.mtu.lock();
        crate::features::mtu_transition(self.nic.mac_version_opt(), mtu)
            .map(offloads_for_program)
            .unwrap_or(narf_net::OffloadCapabilities {
                tx_checksum: false,
                rx_checksum: true,
                max_tso_bytes: 0,
                vlan_insert: true,
                ..narf_net::OffloadCapabilities::NONE
            })
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        // Ring consumer attached: enable the RX mirror (e1000's
        // `rx_mirror_enabled` moment), keyed by this port's own
        // published name.
        crate::publish::note_rx_mirror_attached(self.nic.ifname());
        &self.nic.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.nic.tx_ipc_ring
    }
}

#[cfg(feature = "builtin")]
impl crate::HwNic for Rtl8125Nic {
    fn name(&self) -> &'static str {
        let n = self.nic.ifname();
        if n.is_empty() {
            self.name
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.policy.lock().mac
    }
    fn mtu(&self) -> u32 {
        *self.nic.mtu.lock()
    }
    fn link_up(&self) -> bool {
        self.nic.link_info().carrier() && self.nic.phy_status() & PHYSTAT_LINKSTS != 0
    }
    fn model(&self) -> crate::NicModel {
        crate::NicModel::RealtekRtl8125
    }
    fn caps(&self) -> crate::NicCaps {
        let (tx_checksum, tso) = current_tx_offloads(&self.nic);
        let mut caps = crate::NicCaps::RX_CSUM | crate::NicCaps::VLAN_TAGGING;
        if tx_checksum {
            caps = caps | crate::NicCaps::TX_CSUM;
        }
        if tso {
            caps = caps | crate::NicCaps::TSO;
        }
        caps
    }
    fn ring_capacity(&self) -> usize {
        RING_LEN
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        <Self as narf_net::Interface>::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        <Self as narf_net::Interface>::tx_ring(self)
    }
}

/// Number of probed controllers (issue #1631).
#[cfg(feature = "builtin")]
pub fn instance_count() -> usize {
    CONTROLLERS.lock().len()
}

/// `true` once at least one controller has been probed.
#[cfg(feature = "builtin")]
pub fn is_probed() -> bool {
    !CONTROLLERS.lock().is_empty()
}

/// The probed controller at `index`, if it exists. The index is the
/// cookie probe assigned (see `CONTROLLERS`); it is stable for the
/// kernel lifetime because the vec never shrinks.
#[cfg(feature = "builtin")]
pub fn controller(index: usize) -> Option<TcbArc<RtlNic>> {
    CONTROLLERS.lock().get(index).cloned()
}

/// Test-side accessor: run `f` against the probed controller at
/// `index` (i40e shape).
#[cfg(feature = "builtin")]
pub fn with_controller<R>(index: usize, f: impl FnOnce(&RtlNic) -> R) -> Option<R> {
    CONTROLLERS.lock().get(index).map(|a| f(a))
}

/// Mutable accessor — used by tests that want to switch on MSI-X
/// after probe.
#[cfg(feature = "builtin")]
pub fn with_controller_mut<R>(index: usize, f: impl FnOnce(&mut RtlNic) -> R) -> Option<R> {
    CONTROLLERS
        .lock()
        .get_mut(index)
        .map(|a| f(TcbArc::get_mut(a).expect("RtlNic static has multiple owners")))
}

#[cfg(feature = "module")]
impl RtlNic {
    pub(crate) fn configure_module_phy(&self) -> Result<(), i32> {
        let _control = self.try_control().ok_or(-11)?;
        let name = firmware_name_for(self.xid).ok_or(-19)?;
        let bytes = crate::platform::firmware(name)?;
        let code = crate::phy_access::parse_firmware(&bytes).map_err(|_| -22)?;
        narf_module_rt::printkln!(
            "rtl8125: applying {name} ({} bytes), PHY setup starting",
            bytes.len()
        );
        self.initialize_management().map_err(|_| -5)?;
        configure_phy(&self.mmio, self.chip_kind, &code).map_err(|error| {
            narf_module_rt::printkln!("rtl8125: PHY initialization failed: {error:?}");
            -5
        })?;
        self.finish_phy_setup().map_err(|error| {
            narf_module_rt::printkln!("rtl8125: post-PHY MAC startup failed: {error:?}");
            -5
        })?;
        *self.firmware.lock() = Some(Arc::from(code));
        self.phy_ready.store(true, Ordering::Release);
        narf_module_rt::printkln!("rtl8125: firmware/PHY setup complete");
        Ok(())
    }
    pub(crate) fn module_running(&self) -> bool {
        self.datapath_ready()
    }
    pub(crate) fn module_access_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire) || self.mmio.failed()
    }

    pub(crate) fn stop_module(&self) -> Result<(), i32> {
        let _control = self.try_control().ok_or(-16)?;
        let failed = self.failed.swap(true, Ordering::AcqRel);
        let suspended = {
            let _io = self.io_gate.lock();
            self.suspended.swap(true, Ordering::AcqRel)
        };
        drop(self.tx.lock());
        drop(self.rx_head.lock());
        if suspended {
            if failed {
                return Err(-5);
            }
        } else {
            self.stop_hardware().map_err(|_| -5)?;
        }
        if self.mmio.failed() {
            return Err(-5);
        }
        // SAFETY: a confirmed reset or completed suspend stopped host DMA.
        crate::platform::result(unsafe {
            crate::platform::ffi::narf_dma_retain_on_teardown(self.device_token, 0)
        })
    }
}
