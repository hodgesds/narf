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

//! Realtek RTL8126 / RTL8126A 5 Gigabit Ethernet driver — Stage-1
//! cut, extended with the Linux compared feature set: probe +
//! reset + TX/RX rings + one MSI-X vector, plus TX checksum
//! (TCP/UDP, v4/v6) and TSO
//! (v2 layout — VER_70 is csum-v2), VLAN tag insertion on TX, RX
//! checksum decode, jumbo-sized rings / RMS / MTPS, WoL register
//! programming (including the 8125-family MAC-OCP steps), the EEE
//! TX LPI idle timer, and the existing 6-entry PHY-config table
//! applied from a `Stage::Late` hook (firmware first, matching
//! Linux's `rtl8126a_hw_phy_config`). Deliberate asymmetries,
//! shared with the 8125 driver: RX VLAN stripping stays OFF,
//! and RSS stays off (Linux enables RSS only on VER_80); the
//! runtime MTU switch (#1276, via [`Rtl8126MtuControl`])
//! reprograms the EEE timer per MTU and follows Linux's
//! `fix_features` offload rules. Still
//! missing: EEE PHY advertisement and GMII auto-negotiation
//! tuning.
//!
//! ## Reference
//!
//! - Linux **`drivers/net/ethernet/realtek/r8169_main.c`** (GPL-2.0-only), including `rtl_chip_infos[]` lines 109–110 (XID 0x649/0x64a →
//!   `RTL_GIGA_MAC_VER_70`), `rtl_hw_start_8126a` at line 3970,
//!   `rtl_init_rxcfg` at line 2608 (`RX_FETCH_DFLT_8125 | RX_DMA_BURST
//!   | RX_PAUSE_SLOT_ON`).
//! - Linux **`drivers/net/ethernet/realtek/r8169_phy_config.c`**:
//!   `rtl8126a_hw_phy_config` at line 1123 (deferred — PHY-config
//!   follow-up matching the rtl8125 stage).
//!
//! ## Relationship to RTL8125
//!
//! The RTL8126 is the 5 Gbps successor to the RTL8125 (2.5 Gbps).
//! The two chips share the same register floor (same MMIO map, same
//! TX/RX descriptor format, same interrupt register layout) — Linux's
//! r8169 driver dispatches both through `rtl_hw_start_8125_common`.
//! The NARF RTL8126 driver reuses every abstraction from
//! [`crate::rtl8125`]:
//!
//! - `TxDesc` / `build_tx_desc` / `build_rx_desc` — identical 16-byte
//!   descriptor format (new-descriptor-format is disabled in
//!   `rtl_hw_start_8125_common`, same as for 8125).
//! - `REG_IMR_8125` / `REG_ISR_8125` / `REG_TPPOLL_8125` — same
//!   offsets (0x38 / 0x3C / 0x90).
//! - `RING_LEN` / `RX_BUF_LEN` — same ring geometry.
//!
//! Key RTL8126-specific differences:
//!
//! 1. **PCI device IDs** — 0x8126 (RTL8126) and 0x5000 (variant).
//! 2. **MAC version XIDs** — 0x649 and 0x64a both decode to
//!    `MacVer70` (RTL_GIGA_MAC_VER_70 in Linux). There is no VER_71
//!    in current Linux upstream.
//! 3. **RxConfig** uses `RX_PAUSE_SLOT_ON` (bit 11) in addition to
//!    `RX_FETCH_DFLT_8125` — per `rtl_init_rxcfg` VER_63..LAST path.
//! 4. **5 Gbps link** — PHYStatus byte carries no dedicated 5G speed
//!    bit. Linux delegates 5G link-rate to the PHY subsystem. This
//!    driver reads the standard PHYStatus byte (same as rtl8125):
//!    `_1000bpsF | LinkStatus` indicates a ≥1G link; the real 5G
//!    speed requires a PHYAR register read (follow-up commit).

#![allow(dead_code)]

/// Shared PHY-config entry types (see `crate::phy_access`).
pub use crate::phy_access::{PhyConfigEntry, PhyConfigKind};

mod tests;

// ── PCI ids ─────────────────────────────────────────────────────────

/// Vendor: Realtek Semiconductor Corp.
pub const RTL_VENDOR: u16 = 0x10EC;
/// RTL8126 / RTL8126A — primary 5 GbE device id.
/// Linux r8169_main.c line 242: `{ PCI_VDEVICE(REALTEK, 0x8126) }`.
pub const RTL_DEV_8126: u16 = 0x8126;
/// RTL8126 variant device id (subsystem / OEM SKU).
/// Linux r8169_main.c line 245: `{ PCI_VDEVICE(REALTEK, 0x5000) }`.
pub const RTL_DEV_8126_VAR: u16 = 0x5000;

const ALL_DEV_IDS: &[u16] = &[RTL_DEV_8126, RTL_DEV_8126_VAR];

/// Human-readable name for a known device id.
pub const fn name_for(did: u16) -> &'static str {
    match did {
        RTL_DEV_8126 => "rtl8126",
        RTL_DEV_8126_VAR => "rtl8126-var",
        _ => "rtl8126",
    }
}

// ── Register offsets (BAR2, MMIO) ───────────────────────────────────
// RTL8126 inherits the full RTL8125 register floor unchanged.
// Re-declared here so the module is self-contained; values are
// identical to those in `crate::rtl8125`.

pub(crate) const REG_IDR0: u64 = 0x00;
pub(crate) const REG_MAR0: u64 = 0x08;
/// `RTL_GIGA_MAC_VER_70`, for the parts of r8169_main.c that ask for it.
pub(crate) const VER: u32 = 70;
pub(crate) const REG_TNPDS: u64 = 0x20;
pub(crate) const REG_CR: u64 = 0x37;
pub(crate) const REG_INT_CFG0_8125: u64 = 0x34;
pub(crate) const REG_IMR_8125: u64 = 0x38;
pub(crate) const REG_ISR_8125: u64 = 0x3C;
pub(crate) const REG_TCR: u64 = 0x40;
pub(crate) const REG_RCR: u64 = 0x44;
pub(crate) const REG_9346CR: u64 = 0x50;
pub(crate) const REG_PHYSTAT: u64 = 0x6C;
pub(crate) const REG_INT_CFG1_8125: u64 = 0x7A;
pub(crate) const REG_TPPOLL_8125: u64 = 0x90;
pub(crate) const REG_RMS: u64 = 0xDA;
pub(crate) const REG_CPLUSCR: u64 = 0xE0;
pub(crate) const REG_RDSAR: u64 = 0xE4;
pub(crate) const REG_MTPS: u64 = 0xEC;

// CR bits.
pub(crate) const CR_TE: u8 = 1 << 2;
pub(crate) const CR_RE: u8 = 1 << 3;
pub(crate) const CR_RST: u8 = 1 << 4;

// 9346CR lock.
pub(crate) const EEM_NORMAL: u8 = 0x00;
pub(crate) const EEM_CONFIG_WRITE: u8 = 0xC0;

// TPPoll doorbell.
/// TxPoll_8125 normal-priority doorbell: the 8125 family is kicked
/// with a 16-bit write of BIT(0) at 0x90, not the legacy NPQ (bit 6)
/// byte at TxPoll 0x38 (Linux `rtl8169_doorbell`).
pub(crate) const TPPOLL_8125_NPQ: u16 = 1;

// TCR bits.
pub(crate) const TCR_MXDMA_UNLIMITED: u32 = 0b111 << 8;
pub(crate) const TCR_IFG_STD: u32 = 0b11 << 24;

// RCR bits (shared with rtl8125).
pub(crate) const RCR_APM: u32 = 1 << 1;
pub(crate) const RCR_AM: u32 = 1 << 2;
pub(crate) const RCR_AB: u32 = 1 << 3;
pub(crate) const RCR_MXDMA_UNLIMITED: u32 = 0b111 << 8;

/// `RX_FETCH_DFLT_8125 = 8 << 27` — shared DMA-prefetch threshold.
pub(crate) const RX_FETCH_DFLT_8125: u32 = 8 << 27;

/// `RX_PAUSE_SLOT_ON` (bit 11) — enabled on RTL8125B and later
/// (VER_63..LAST). RTL8126 (VER_70) falls in this range.
/// Linux `r8169_main.c` line 282: `#define RX_PAUSE_SLOT_ON (1 << 11)`.
pub(crate) const RX_PAUSE_SLOT_ON: u32 = 1 << 11;

// INT_CFG0 bits.
pub(crate) const INT_CFG0_ENABLE_8125: u8 = 1 << 0;
pub(crate) const INT_CFG0_CLKREQEN: u8 = 1 << 3;

// 32-bit IMR/ISR bits (same layout as rtl8125).
pub(crate) const INT32_ROK: u32 = 1 << 0;
pub(crate) const INT32_RXERR: u32 = 1 << 1;
pub(crate) const INT32_TOK: u32 = 1 << 2;
pub(crate) const INT32_TXERR: u32 = 1 << 3;
pub(crate) const INT32_RDU: u32 = 1 << 4;
pub(crate) const INT32_LINKCHG: u32 = 1 << 5;
pub(crate) const INT32_RX_FIFO_OVER: u32 = 1 << 6;
pub(crate) const INT32_TDU: u32 = 1 << 7;
pub(crate) const INT32_SYS_ERR: u32 = 1 << 15;

// PHYStatus bits (shared with rtl8125; no dedicated 5G bit in this
// byte — 5G speed requires PHYAR access, deferred to PHY-config stage).
pub const PHYSTAT_LINKSTS: u8 = 1 << 1;
pub const PHYSTAT_FULLDUP: u8 = 1 << 0;
pub(crate) const PHYSTAT_10BPS: u8 = 1 << 2;
pub const PHYSTAT_100BPS: u8 = 1 << 3;
pub const PHYSTAT_1000BPSF: u8 = 1 << 4;
pub(crate) const PHYSTAT_RXFLOWCTRL: u8 = 1 << 5;
pub(crate) const PHYSTAT_TXFLOWCTRL: u8 = 1 << 6;
/// `TBI_Enable` bit in PHYStatus (bit 7). On legacy chips this signals
/// TBI mode; on the RTL8126 it is set when the link is negotiated at
/// 5 Gbps. Linux defers 5G speed decoding entirely to the PHY
/// subsystem via `phy_print_status`; the NARF PHY-config stage will do
/// likewise via PHYAR access.
pub const PHYSTAT_TBI_OR_5G: u8 = 1 << 7;

/// Decoded PHYStatus register for the RTL8126. Adds `speed_5g` which
/// is set when `TBI_Enable` (bit 7) reads 1 — the only in-band
/// indicator of a 5 Gbps link that is visible without PHYAR access.
/// The definitive 5G confirmation requires reading the PHY speed
/// negotiation register (deferred; same pattern as 2.5G on rtl8125).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PhyStatus {
    pub link_up: bool,
    pub full_duplex: bool,
    /// True when PHYStatus reports a ≥1 Gbps (or 5 Gbps) link.
    pub speed_1000m_or_above: bool,
    pub speed_100m: bool,
    pub speed_10m: bool,
    /// True when `TBI_Enable` (bit 7) is set. On RTL8126 this
    /// indicates 5 Gbps negotiation; exact confirmation requires
    /// a PHY register read.
    pub speed_5g: bool,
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
            speed_1000m_or_above: byte & PHYSTAT_1000BPSF != 0,
            speed_5g: byte & PHYSTAT_TBI_OR_5G != 0,
            rx_flow_control: byte & PHYSTAT_RXFLOWCTRL != 0,
            tx_flow_control: byte & PHYSTAT_TXFLOWCTRL != 0,
        }
    }

    /// Best-guess link speed string. "5G" is indicated by the
    /// `TBI_Enable` / 5G flag (bit 7); a definitive reading requires
    /// a follow-up PHYAR register access (PHY-config stage).
    pub const fn speed_label(&self) -> &'static str {
        if self.speed_5g {
            "5G"
        } else if self.speed_1000m_or_above {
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

// ── MAC version (XID) decode ────────────────────────────────────────
// Linux's r8169_main.c lines 109–110:
//   { 0x7cf, 0x64a, RTL_GIGA_MAC_VER_70, "RTL8126A", FIRMWARE_8126A_3 },
//   { 0x7cf, 0x649, RTL_GIGA_MAC_VER_70, "RTL8126A", FIRMWARE_8126A_2 },
// Both XIDs map to the same MAC version. There is no VER_71 in
// current Linux upstream (VER_LAST = VER_80 for the RTL8127A family).

/// MAC-version classification for the RTL8126 family.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MacVersion {
    /// XIDs 0x649 / 0x64a — RTL8126A (RTL_GIGA_MAC_VER_70).
    Ver70,
    /// XID not in the RTL8126 match table; bring-up is still
    /// attempted on the common 8125-compatible path.
    Unknown(u32),
}

/// Extract the 12-bit chip XID from TxConfig (0x40).
/// Same formula as rtl8125: `(txconfig >> 20) & 0xfcf`.
pub const fn decode_xid(txconfig: u32) -> u32 {
    (txconfig >> 20) & 0xfcf
}

/// Classify an XID into `MacVersion`. Only the two RTL8126A XIDs
/// are named; everything else is `Unknown`.
pub const fn mac_version_from_xid(xid: u32) -> MacVersion {
    match xid {
        0x649 | 0x64a => MacVersion::Ver70,
        other => MacVersion::Unknown(other),
    }
}

impl MacVersion {
    /// Linux `RTL_GIGA_MAC_VER_*` number for MTU validation
    /// (`None` for an unknown XID — fail-closed: unknown
    /// versions are treated as modern by `mtu_transition`).
    pub const fn version_number(&self) -> Option<u32> {
        match self {
            MacVersion::Ver70 => Some(70),
            MacVersion::Unknown(_) => None,
        }
    }
}

// ── Descriptor ring geometry ─────────────────────────────────────────
// Reused from rtl8125: 256-slot 16-byte-descriptor rings (same
// `rtl_hw_start_8125_common` disables the new-descriptor-format).

/// Descriptor count per ring.
pub const RING_LEN: usize = 256;
/// Total bytes for one descriptor ring.
pub const RING_BYTES: usize = RING_LEN * 16;

/// TX watchdog timeout (Linux `dev->watchdog_timeo` is 5 s by
/// default — see the `transmit_irq_async` note in r8169; igc's
/// supervisor uses the same 5 s): a TX descriptor posted longer
/// ago than this with OWN still set is a wedged ring, not
/// congestion.
const TX_TIMEOUT_NS: u64 = 5_000_000_000;

/// True when any posted TX descriptor has waited longer than
/// `timeout` cycles with OWN still set — the ring is wedged (igc
/// `Queue::stalled` shape, per-slot so a later post cannot mask
/// an older stuck one). Factored pure so the fixture pins the
/// decision the watchdog uses.
fn tx_stalled(posted_at: &[u64; RING_LEN], now: u64, timeout: u64) -> bool {
    posted_at
        .iter()
        .any(|&posted| posted != 0 && now.saturating_sub(posted) > timeout)
}

/// Clear a slot's post time only if it still holds the stamp this
/// post recorded: a later post to the same slot (after wraparound)
/// must not have its stamp wiped by the earlier post's completion.
fn tx_note_completed(posted_at: &mut [u64; RING_LEN], slot: usize, stamped: u64) {
    if posted_at[slot] == stamped {
        posted_at[slot] = 0;
    }
}

// TX descriptor word0 flags.
pub(crate) const TXD_OWN: u32 = 1 << 31;
pub(crate) const TXD_EOR: u32 = 1 << 30;
pub(crate) const TXD_FS: u32 = 1 << 29;
pub(crate) const TXD_LS: u32 = 1 << 28;
pub(crate) const TXD_LEN_MASK: u32 = 0xFFFF;

// RX descriptor word0 flags.
pub(crate) const RXD_OWN: u32 = 1 << 31;
pub(crate) const RXD_EOR: u32 = 1 << 30;
pub(crate) const RXD_FS: u32 = 1 << 29;
pub(crate) const RXD_LS: u32 = 1 << 28;
/// `RxRES`: receive error summary (Linux `RxRES`, default descriptor
/// format).
pub(crate) const RXD_RES: u32 = 1 << 21;
pub(crate) const RXD_LEN_MASK: u32 = 0x3FFF;

/// Bytes of a completed RX descriptor to hand up, or 0 to drop it
/// (Linux `rtl_rx`): RxRES set, a fragmented frame (FirstFrag and
/// LastFrag not both set), or a length outside
/// `ETH_HLEN + ETH_FCS_LEN ..= RX_BUF_LEN` drops; otherwise the
/// length minus the 4-byte FCS that bits[13:0] include.
pub(crate) fn rx_copy_len(flags_len: u32) -> usize {
    let len = (flags_len & RXD_LEN_MASK) as usize;
    if flags_len & (RXD_FS | RXD_LS) == (RXD_FS | RXD_LS)
        && flags_len & RXD_RES == 0
        && (18..=RX_BUF_LEN).contains(&len)
    {
        len - 4
    } else {
        0
    }
}

/// RX buffer size. Linux sizes every RX buffer on this family to
/// `R8169_RX_BUF_SIZE` (16 KiB − 1) and programs RMS to the
/// buffer bound, independent of MTU.
pub const RX_BUF_LEN: usize = 16383;

/// TX slot buffer size: one slot must hold the largest frame this
/// driver will transmit — the family jumbo tagged frame
/// (16384 bytes).
pub const TX_BUF_LEN: usize = 16384;

/// In-memory TX (and RX) descriptor — 16-byte `repr(C)` layout shared
/// with rtl8125. The RTL8126 hardware DMAs the same on-wire format.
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

/// Build a single-buffer TX descriptor. Identical logic to rtl8125.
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

/// Build an RX descriptor for slot `slot`. OWN=1 (NIC-owned); EOR on
/// the wrap slot. Identical layout to rtl8125.
pub const fn build_rx_desc(slot: usize, phys: u64, buf_size: u32) -> TxDesc {
    let mut flags = RXD_OWN | (buf_size & RXD_LEN_MASK);
    if slot == RING_LEN - 1 {
        flags |= RXD_EOR;
    }
    TxDesc {
        flags_len: flags,
        vlan: 0,
        addr_lo: phys as u32,
        addr_hi: (phys >> 32) as u32,
    }
}

/// Hand a filled RX descriptor to the chip at `desc_addr` in the
/// order Linux `rtl8169_mark_to_asic` uses: the buffer address and
/// opts2 words first, a barrier (`dma_wmb`), and only then opts1 with
/// OWN. A single 16-byte volatile store of the whole descriptor has
/// no defined store order between its halves, so the chip could
/// fetch OWN before the buffer address it guards.
///
/// # Safety
/// `desc_addr` is the CPU pointer to a 16-byte descriptor slot in a
/// live, host-owned (OWN clear or not yet enabled) RX ring.
unsafe fn mark_rx_desc_to_asic(desc_addr: *mut u8, d: TxDesc) {
    // SAFETY: forwarded contract; each word lies inside the slot.
    unsafe {
        core::ptr::write_volatile(desc_addr.add(4).cast::<u32>(), d.vlan);
        core::ptr::write_volatile(desc_addr.add(8).cast::<u32>(), d.addr_lo);
        core::ptr::write_volatile(desc_addr.add(12).cast::<u32>(), d.addr_hi);
    }
    dma_wmb();
    // SAFETY: same.
    unsafe {
        core::ptr::write_volatile(desc_addr.add(0).cast::<u32>(), d.flags_len);
    }
}

// ── TX offload descriptor helpers ───────────────────────────────────
// Canonical definitions live in `crate::features` (corrected
// placement: v2 GTSENV/GTTCPHO in word0, MSS/csum bits/TCPHO in
// word1). The previous in-tree comments placed the v2 bits in
// word1, which was wrong and would have corrupted the MSS field.
// RTL8126 uses the v2 offload path identically to RTL8125.
/// Historic spelling of [`TD1_IPV4_CS`].
pub use crate::features::TD1_IPV4_CS as TD1_IPv4_CS;
pub use crate::features::{
    TD1_GTSENV4, TD1_GTSENV6, TD1_IPV4_CS, TD1_IPV6_CS, TD1_MSS_SHIFT, TD1_TCP_CS, TD1_UDP_CS,
};

// RX descriptor csum status bits — see
// `crate::features::rx_csum_decode`. The previous in-tree "OK"
// bits (RX_IPOK / RX_TCPOK / RX_UDPOK, bits 5/6/7) were
// frame-length bits, not protocol bits, and are deleted.
pub use crate::features::{
    RX_FAIL_IP as RX_IPFAIL, RX_FAIL_TCP as RX_TCPFAIL, RX_FAIL_UDP as RX_UDPFAIL,
};
pub use crate::features::{RX_PID_TCP, RX_PID_UDP};

/// Result of hardware checksum verification on a received frame.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RxCsumResult {
    /// Hardware did not perform checksum verification (e.g. non-IP).
    None,
    /// Hardware verified the checksum and it passed.
    Ok,
    /// Hardware verified the checksum and it failed.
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

    /// Decode the RX checksum result from a chip-writeback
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

// ── Firmware names ───────────────────────────────────────────────────
// Linux r8169_main.c lines 64–65 / 109–110.

/// Firmware for XID 0x64a (RTL8126A, the more-common rev).
/// Linux `FIRMWARE_8126A_3` = `"rtl_nic/rtl8126a-3.fw"`.
pub const FIRMWARE_8126A_3: &str = "rtl_nic/rtl8126a-3.fw";

/// Firmware for XID 0x649.
/// Linux `FIRMWARE_8126A_2` = `"rtl_nic/rtl8126a-2.fw"`.
pub const FIRMWARE_8126A_2: &str = "rtl_nic/rtl8126a-2.fw";

/// Return the firmware name for a given XID.
/// Linux r8169_main.c lines 109–110.
pub const fn firmware_name_for_xid(xid: u32) -> &'static str {
    match xid {
        0x64a => FIRMWARE_8126A_3,
        0x649 => FIRMWARE_8126A_2,
        _ => FIRMWARE_8126A_3,
    }
}

// ── Full rtl8126a_hw_phy_config table ───────────────────────────────
//
// Rust translation of `rtl8126a_hw_phy_config` in Linux
// `drivers/net/ethernet/realtek/r8169_phy_config.c` lines 1123–1131.
//
// After firmware load the function applies:
//
//   rtl8168g_enable_gphy_10m  (line 1127):
//     phy_modify_paged(0x0a44, 0x11, 0, BIT(11))
//
//   rtl8125_legacy_force_mode (line 1128):
//     phy_modify_paged(0xa5b, 0x12, BIT(15), 0)
//
//   rtl8168g_disable_aldps    (line 1129):
//     phy_modify_paged(0x0a43, 0x10, BIT(2), 0)
//
//   rtl8125_common_config_eee_phy (line 1130, 3 entries):
//     phy_modify_paged(0xa6d, 0x14, 0x0010, 0x0000)
//     phy_modify_paged(0xa42, 0x14, 0x0080, 0x0000)
//     phy_modify_paged(0xa4a, 0x11, 0x0200, 0x0000)
//
// Total: 6 ModifyPaged entries. Firmware load is handled separately
// by the NARF firmware subsystem before this table is applied.

/// Static PHY configuration table for RTL8126A (VER_70).
///
/// Linux ref: `r8169_phy_config.c` `rtl8126a_hw_phy_config` lines
/// 1123–1131 plus helper expansions at lines 720–728, 993–996,
/// 101–106.
pub const PHY_CONFIG_TABLE: &[PhyConfigEntry] = &[
    // rtl8168g_enable_gphy_10m: phy_modify_paged(0x0a44, 0x11, 0, BIT(11))
    PhyConfigEntry {
        page: 0x0a44,
        reg: 0x11,
        mask: 0x0000,
        val: 1 << 11,
        kind: PhyConfigKind::ModifyPaged,
    },
    // rtl8125_legacy_force_mode: phy_modify_paged(0xa5b, 0x12, BIT(15), 0)
    PhyConfigEntry {
        page: 0x0a5b,
        reg: 0x12,
        mask: 1 << 15,
        val: 0x0000,
        kind: PhyConfigKind::ModifyPaged,
    },
    // rtl8168g_disable_aldps: phy_modify_paged(0x0a43, 0x10, BIT(2), 0)
    PhyConfigEntry {
        page: 0x0a43,
        reg: 0x10,
        mask: 1 << 2,
        val: 0x0000,
        kind: PhyConfigKind::ModifyPaged,
    },
    // rtl8125_common_config_eee_phy entry 1: phy_modify_paged(0xa6d, 0x14, 0x0010, 0x0000)
    PhyConfigEntry {
        page: 0x0a6d,
        reg: 0x14,
        mask: 0x0010,
        val: 0x0000,
        kind: PhyConfigKind::ModifyPaged,
    },
    // rtl8125_common_config_eee_phy entry 2: phy_modify_paged(0xa42, 0x14, 0x0080, 0x0000)
    PhyConfigEntry {
        page: 0x0a42,
        reg: 0x14,
        mask: 0x0080,
        val: 0x0000,
        kind: PhyConfigKind::ModifyPaged,
    },
    // rtl8125_common_config_eee_phy entry 3: phy_modify_paged(0xa4a, 0x11, 0x0200, 0x0000)
    PhyConfigEntry {
        page: 0x0a4a,
        reg: 0x11,
        mask: 0x0200,
        val: 0x0000,
        kind: PhyConfigKind::ModifyPaged,
    },
];

/// Number of entries in `PHY_CONFIG_TABLE`.
pub const PHY_CONFIG_TABLE_LEN: usize = PHY_CONFIG_TABLE.len();

/// Distinct PHY pages touched by `PHY_CONFIG_TABLE` (for smoke tests).
pub const PHY_CONFIG_PAGES: &[u16] = &[0x0a44, 0x0a5b, 0x0a43, 0x0a6d, 0x0a42, 0x0a4a];

// ── Link partner capability negotiation ─────────────────────────────

/// Link speeds, descending preference order.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LinkSpeed {
    Down = 0,
    Speed10M = 1,
    Speed100M = 2,
    Speed1G = 3,
    Speed2_5G = 4,
    Speed5G = 5,
}

impl LinkSpeed {
    /// Highest speed mutually supported by `local` and `partner`.
    /// Implements the 5G → 2.5G → 1G → 100M → 10M fallback ladder.
    ///
    /// When local is 5G-capable but partner only advertises ≥1G
    /// (no TBI_Enable in partner), we conservatively report `Speed2_5G`
    /// because the partner could be a 2.5G-only device — the definitive
    /// speed requires a PHYAR read.
    pub const fn negotiate(local: &PhyStatus, partner: &PhyStatus) -> Self {
        if local.speed_5g && partner.speed_5g {
            Self::Speed5G
        } else if local.speed_1000m_or_above && partner.speed_1000m_or_above {
            if local.speed_5g {
                Self::Speed2_5G // partner ≥1G but not 5G; upper bound
            } else {
                Self::Speed1G
            }
        } else if local.speed_100m && partner.speed_100m {
            Self::Speed100M
        } else if local.speed_10m && partner.speed_10m {
            Self::Speed10M
        } else {
            Self::Down
        }
    }
}

// ── MAC helpers ──────────────────────────────────────────────────────

/// Maximum polling iterations for CR.RST self-clear.
pub const RESET_POLL_LIMIT: u32 = 1_000_000;

/// Decode 6-byte MAC from IDR0..5 bytes (identical to rtl8125).
pub fn decode_mac(bytes: &[u8]) -> Option<[u8; 6]> {
    if bytes.len() < 6 {
        return None;
    }
    Some([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]])
}

/// `true` iff MAC is all-zero or all-FF (invalid sentinels).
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

/// Value to write to CR for a software reset.
pub const fn cr_reset_value() -> u8 {
    CR_RST
}

// ── Live driver state ────────────────────────────────────────────────

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_driver_macros::barrier::dma_wmb;
#[cfg(target_arch = "x86_64")]
use narf_driver_runtime::alloc_coherent;
use narf_driver_runtime::{
    map_bar, BusDevice, BusDeviceCap, Cap, DmaBuffer, DomainId, Lock as IrqSafeSpinLock,
    MmioRegion, Write,
};
use narf_ipc::{channel, Consumer, Producer};
use narf_net::{Frame, TxMeta, RX_RING_N, TX_RING_N};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NicError {
    BarMapFailed,
    NoMemory,
    FrameTooLong,
    TxRingFull,
    TxTimeout,
    /// `recover` polled too long for CR.RST to self-clear.
    ResetTimeout,
    MsixSetup,
    /// The device is suspended for system suspend (issue #793):
    /// the datapath gates refuse TX and RX while suspended.
    Suspended,
    /// The requested TX offload cannot be programmed for this
    /// frame (unparseable transport header, SCTP, MSS/offset
    /// overflow).
    UnsupportedOffload,
    Other(&'static str),
}

/// A live RTL8126 / RTL8126A 5 GbE controller.
pub struct Rtl8126Nic {
    mmio: MmioRegion,
    tx_ring: DmaBuffer,
    tx_pool: alloc::vec::Vec<DmaBuffer>,
    tx_head: IrqSafeSpinLock<u32>,
    /// `narf_time::now_cycles()` of each slot's last post, or 0
    /// when the slot is free — the `tx_stalled` decision input.
    /// Stamped when `transmit` posts a descriptor and cleared
    /// when the post's completion is observed.
    tx_posted_at: IrqSafeSpinLock<[u64; RING_LEN]>,
    /// Watchdog timeouts observed — reported to the netdev layer
    /// via the `tx_timeout` counter path.
    tx_timeouts: AtomicU64,
    /// Controller resets `recover` ran for a TX stall.
    tx_resets: AtomicU64,
    /// True while `recover` holds the datapath stopped. `transmit`
    /// fails fast with `TxRingFull` while set — queueing more
    /// frames into a ring about to be zeroed would corrupt it.
    recovering: AtomicBool,
    /// Bumped by `recover` before the ring is zeroed: `transmit`
    /// captures it before posting and, on completion, reports
    /// `TxTimeout` if it changed — the OWN clear it observed
    /// belonged to the post-reset ring, not to its frame.
    tx_epoch: AtomicU64,
    rx_ring: DmaBuffer,
    rx_pool: alloc::vec::Vec<DmaBuffer>,
    rx_head: IrqSafeSpinLock<u32>,
    /// MAC address read from IDR0..5 at bring-up.
    pub mac: [u8; 6],
    /// Raw chip XID from TxConfig at bring-up (drives the
    /// firmware-blob pick).
    pub xid: u32,
    /// MAC version detected from TxConfig.XID at bring-up.
    pub mac_version: MacVersion,
    /// Programmed interface MTU, the source of truth for
    /// `Interface::mtu` / `HwNic::mtu` and the offload
    /// advertisement. The [`Rtl8126MtuControl`] hook is the only
    /// writer after bring-up.
    mtu: IrqSafeSpinLock<u32>,
    /// What the device receives: the accept bits of RxConfig and the
    /// multicast hash, also after a reset.
    rx_mode: IrqSafeSpinLock<crate::rtl8168::mac::RxMode>,
    /// Last WoL option set programmed via [`Rtl8126Nic::set_wol_opts`].
    wol_opts: IrqSafeSpinLock<crate::features::WolOpts>,
    /// The modes that a sleep with Wake-on-LAN took back from the PHY;
    /// `resume` advertises them again.
    slowed_from: IrqSafeSpinLock<Option<crate::rtl8168::gphy::FullSpeed>>,
    /// True when PHYStatus.LinkSts read 1 at bring-up.
    pub link_up: bool,
    /// Set by `suspend`, cleared by `resume`: the datapath gates
    /// refuse TX and RX while this is set (issue #793).
    suspended: AtomicBool,
    /// Keeps the receive pump off the device while `suspend`, `resume` and
    /// the like reprogram it, on whatever CPUs the two run.
    poll_gate: narf_net::napi::PollGate,
    /// IDT vector wired to MSI-X entry 0, when MSI-X is enabled.
    pub irq_vector: Option<u8>,
    msix: Option<narf_bus::MsixTable>,
    /// PCI address of the function this instance drives. Probe
    /// refuses a second bind of the same address (issue #1631): two
    /// `Rtl8126Nic`s for one chip would drive one set of rings.
    pub addr: narf_bus::BusAddr,
    /// Interface name `publish_netdev_with_context` assigned this
    /// instance (`eth%d`). Per-instance (i40e/igc pattern): the old
    /// module-level `RTL8126_IFNAME` static could only name one NIC.
    ifname: crate::publish::IfName,

    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}

// SAFETY: all interior-mutable state (`tx_head`, `rx_head`, the IPC
// rings) is guarded by `IrqSafeSpinLock`, and the remaining fields are
// either plain data or DMA/MMIO handles that describe identity-mapped
// physical regions owned exclusively by this NIC instance. There are no
// non-Send raw thread-local handles, so the device can be moved to and
// shared across CPUs.
unsafe impl Send for Rtl8126Nic {}
// SAFETY: every path that mutates shared state goes through the
// `IrqSafeSpinLock` fields above, so concurrent `&Rtl8126Nic` access
// from multiple CPUs is serialized; the bare data fields are read-only
// after bring-up.
unsafe impl Sync for Rtl8126Nic {}

impl core::fmt::Debug for Rtl8126Nic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rtl8126Nic")
            .field("mac", &self.mac)
            .field("mac_version", &self.mac_version)
            .field("link_up", &self.link_up)
            .field("irq_vector", &self.irq_vector)
            .finish_non_exhaustive()
    }
}

impl Rtl8126Nic {
    /// Bring up the controller: reset, read MAC, detect XID, install
    /// TX + RX rings, enable receive + transmit, observe link state.
    ///
    /// The bring-up sequence mirrors `rtl8125::RtlNic::bring_up` —
    /// both chips use `rtl_hw_start_8125_common` in Linux. The key
    /// RTL8126-specific difference is `RX_PAUSE_SLOT_ON` (bit 11) in
    /// the RxConfig write (per `rtl_init_rxcfg` VER_63..LAST path).
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg windows exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        _cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<TcbArc<Self>, NicError> {
        let dma_device =
            narf_bus::dma::configure_masked(device, u64::MAX).map_err(|_| NicError::NoMemory)?;

        // RTL8126 uses the same BAR layout as RTL8125: MMIO in BAR2.
        // SAFETY: caller-asserted exclusive ownership.
        let mmio = unsafe { map_bar(device, 2) }.map_err(|_| NicError::BarMapFailed)?;

        // 1. Software reset.
        // SAFETY: identity-mapped MMIO.
        unsafe { mmio.write8(REG_CR, CR_RST) };
        narf_scheduler::responsive_spin_until(
            // SAFETY: identity-mapped MMIO.
            || unsafe { mmio.read8(REG_CR) } & CR_RST == 0,
            narf_time::Deadline::after_ms(100),
        );

        // 2. Read MAC from IDR0..5.
        // SAFETY: identity-mapped MMIO.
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

        // 3. Detect MAC version from TxConfig XID. Read BEFORE the
        //    TCR overwrite below: the reset-default TCR carries
        //    the chip's XID.
        // SAFETY: identity-mapped MMIO.
        let txcfg = unsafe { mmio.read32(REG_TCR) };
        let xid = decode_xid(txcfg);
        let mac_version = mac_version_from_xid(xid);

        // 4. Allocate descriptor rings + per-slot buffers.
        let tx_ring = dma_device
            .alloc_coherent(RING_BYTES, DomainId::DRIVER_0)
            .map_err(|_| NicError::NoMemory)?;
        let rx_ring = dma_device
            .alloc_coherent(RING_BYTES, DomainId::DRIVER_0)
            .map_err(|_| NicError::NoMemory)?;
        let mut rx_pool: alloc::vec::Vec<DmaBuffer> = alloc::vec::Vec::with_capacity(RING_LEN);
        for _ in 0..RING_LEN {
            rx_pool.push(
                dma_device
                    .alloc_coherent(RX_BUF_LEN, DomainId::DRIVER_0)
                    .map_err(|_| NicError::NoMemory)?,
            );
        }
        let mut tx_pool: alloc::vec::Vec<DmaBuffer> = alloc::vec::Vec::with_capacity(RING_LEN);
        for _ in 0..RING_LEN {
            tx_pool.push(
                dma_device
                    .alloc_coherent(TX_BUF_LEN, DomainId::DRIVER_0)
                    .map_err(|_| NicError::NoMemory)?,
            );
        }

        // 5. C+CR: enable RX checksum offload (the RX pump decodes
        //    it into `Frame::rx_meta`) and keep RX VLAN stripping
        //    OFF (no VLAN-tag field in `Frame::rx_meta`). Then
        //    program the EEE TX LPI idle timer (Linux's
        //    `rtl_set_eee_txidle_timer` VER_61..LAST arm covers
        //    VER_70).
        // SAFETY: bring_up owns the BAR exclusively.
        unsafe {
            let mut regs = crate::features::MmioRegs(&mmio);
            crate::features::apply_cplus(&mut regs, false, true);
            crate::features::apply_eee_txidle(&mut regs, 1500);
        }

        // 6. Enable TX + RX.
        // SAFETY: same.
        unsafe { mmio.write8(REG_CR, CR_TE | CR_RE) };

        // 6a. TX descriptor ring base + TCR.
        let tx_phys = tx_ring.dma_addr().raw();
        // MTPS from the family jumbo tagged frame (16384 bytes →
        // 128 units). VER_70 needs no jumbo Config writes (Linux's
        // `rtl_jumbo_config` default arm).
        // SAFETY: identity-mapped MMIO.
        unsafe {
            mmio.write32(REG_TNPDS, tx_phys as u32);
            mmio.write32(REG_TNPDS + 4, (tx_phys >> 32) as u32);
            mmio.write32(REG_TCR, TCR_MXDMA_UNLIMITED | TCR_IFG_STD);
            mmio.write8(REG_MTPS, crate::features::mtps_for_frame(TX_BUF_LEN as u32));
        }

        // 6b. Pre-fill RX descriptors.
        Self::prime_rx_ring(&rx_ring, &rx_pool);
        let rx_ring_phys = rx_ring.dma_addr().raw();
        // RMS is the buffer bound (16383), not the MTU bound —
        // Linux's `rtl_set_rx_max_size` shape.
        // SAFETY: identity-mapped MMIO.
        unsafe {
            mmio.write32(REG_RDSAR, rx_ring_phys as u32);
            mmio.write32(REG_RDSAR + 4, (rx_ring_phys >> 32) as u32);
            mmio.write16(REG_RMS, RX_BUF_LEN as u16);
        }

        // 6c. RxConfig — RTL8126 (VER_70) uses the VER_63..LAST path:
        //     `RX_FETCH_DFLT_8125 | RX_DMA_BURST | RX_PAUSE_SLOT_ON`.
        //     `RX_DMA_BURST` = `RCR_MXDMA_UNLIMITED` (7 << 8) in this
        //     driver's notation; `RX_PAUSE_SLOT_ON` = bit 11 (extra
        //     vs RTL8125A's VER_61 path).
        // SAFETY: identity-mapped MMIO.
        unsafe {
            mmio.write32(
                REG_RCR,
                RX_FETCH_DFLT_8125
                    | RCR_APM
                    | RCR_AM
                    | RCR_AB
                    | RCR_MXDMA_UNLIMITED
                    | RX_PAUSE_SLOT_ON,
            );
        }
        let rx_mode = crate::r8169::default_rx_mode(VER);
        // SAFETY: the caller owns BAR2.
        unsafe {
            let mut regs = crate::features::MmioRegs(&mmio);
            crate::rtl8168::mac::set_rx_mode(&mut regs, VER, &rx_mode);
        }

        // 7. Disable interrupt aggregation (same as rtl8125 Stage 1).
        // SAFETY: identity-mapped MMIO.
        unsafe { mmio.write8(REG_INT_CFG0_8125, 0) };

        // 8. Mask all interrupts; clear any latched status.
        // SAFETY: same.
        unsafe {
            mmio.write32(REG_IMR_8125, 0);
            mmio.write32(REG_ISR_8125, 0xFFFF_FFFF);
        }

        // 9. PHYStatus snapshot. RTL8126 PHYStatus byte: bits 0..6
        //    same as rtl8125; bit 7 (`TBI_Enable`) set at 5 Gbps.
        // SAFETY: same.
        let phystat = unsafe { mmio.read8(REG_PHYSTAT) };
        let link_up = phystat & PHYSTAT_LINKSTS != 0;

        // 10. Re-lock config registers.
        // SAFETY: same.
        unsafe { mmio.write8(REG_9346CR, EEM_NORMAL) };

        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();

        let nic = TcbArc::new(Self {
            mmio,
            tx_ring,
            tx_pool,
            tx_head: IrqSafeSpinLock::new(0),
            tx_posted_at: IrqSafeSpinLock::new([0; RING_LEN]),
            tx_timeouts: AtomicU64::new(0),
            tx_resets: AtomicU64::new(0),
            recovering: AtomicBool::new(false),
            tx_epoch: AtomicU64::new(0),
            rx_ring,
            rx_pool,
            rx_head: IrqSafeSpinLock::new(0),
            mac,
            xid,
            mac_version,
            mtu: IrqSafeSpinLock::new(1500),
            rx_mode: IrqSafeSpinLock::new(rx_mode),
            wol_opts: IrqSafeSpinLock::new(crate::features::WolOpts::NONE),
            slowed_from: IrqSafeSpinLock::new(None),
            link_up,
            suspended: AtomicBool::new(false),
            poll_gate: narf_net::napi::PollGate::new(),
            irq_vector: None,
            msix: None,
            addr: device.addr,
            ifname: crate::publish::IfName::new(),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
        });

        // Spawn the device's only pump pair — probe spawns none, so the
        // pair fed here is the pair whose halves occupy the ring slots.
        spawn_pumps(nic.clone(), rx_prod, tx_cons);

        // Return the `Arc` directly: unwrapping it back to `Self`
        // (the old `Arc::try_unwrap` tail) always failed — the pump
        // tasks above hold clones, so the refcount is above 1 and
        // probe could never bind even the first NIC. e1000's
        // bring_up documents the same trap (e1000.rs, bring_up
        // step 9 comment).
        Ok(nic)
    }

    /// Bring up MSI-X with a single vector wired to entry 0.
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg windows exclusively.
    pub unsafe fn enable_msix(
        &mut self,
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<u8, NicError> {
        let mut table = narf_bus::enable_msix(cap, device).map_err(|_| NicError::MsixSetup)?;
        let v = narf_interrupts::vector::alloc().map_err(|_| NicError::MsixSetup)?;
        let _ = table.alloc_vector().ok_or(NicError::MsixSetup)?;
        // `rtl_alloc_irq` (r8169_main.c): `pci_alloc_irq_vectors` with no
        // affinity; the interrupt core places the vector.
        // SAFETY: caller-authority.
        unsafe { table.activate_vector(0, v, None) }.map_err(|_| NicError::MsixSetup)?;
        // SAFETY: same.
        unsafe { table.enable() }.map_err(|_| NicError::MsixSetup)?;

        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write32(
                REG_IMR_8125,
                INT32_ROK | INT32_TOK | INT32_LINKCHG | INT32_RDU | INT32_TDU,
            );
        }

        self.irq_vector = Some(v);
        self.msix = Some(table);
        Ok(v)
    }

    /// Transmit a single Ethernet frame (polled completion).
    /// Frames up to the family jumbo tagged frame (16384 bytes)
    /// are accepted.
    pub fn transmit(&self, frame: &[u8], meta: &TxMeta) -> Result<(), NicError> {
        if self.suspended.load(Ordering::Acquire) {
            return Err(NicError::Suspended);
        }
        // While `recover` holds the datapath stopped, fail fast
        // with `TxRingFull` (the r8169 shape): queueing more
        // frames into a ring about to be zeroed would corrupt it.
        if self.recovering.load(Ordering::Acquire) {
            return Err(NicError::TxRingFull);
        }
        if frame.is_empty() || frame.len() > TX_BUF_LEN {
            return Err(NicError::FrameTooLong);
        }
        // Captured before posting: if `recover` runs while this
        // post's OWN poll is in flight, the completion below
        // belongs to the post-reset ring, not to this frame.
        let epoch = self.tx_epoch.load(Ordering::Acquire);
        let mut head_g = self.tx_head.lock();
        let slot = (*head_g) as usize % RING_LEN;
        let phys = self.tx_pool[slot].dma_addr().raw();
        let ring_phys = self.tx_ring.dma_addr().raw();
        let desc_addr = ring_phys + (slot * 16) as u64;

        // SAFETY: identity-mapped DMA ring.
        let cur_flags = unsafe {
            core::ptr::read_volatile(
                (self.tx_ring).cpu_ptr_at::<u32>((desc_addr) - (self.tx_ring).dma_addr().raw()),
            )
        };
        if cur_flags & TXD_OWN != 0 {
            return Err(NicError::TxRingFull);
        }

        // Copy only once the slot is CPU-owned: with OWN still set
        // the device may be reading this buffer (e.g. a timed-out
        // post the head has wrapped back onto). rtl8125 `transmit`
        // checks OWN first too; Linux `rtl8169_start_xmit` never
        // fills a slot its cur_tx/dirty_tx accounting shows in use.
        // SAFETY: identity-mapped DMA buffer of TX_BUF_LEN bytes;
        // `frame.len() <= TX_BUF_LEN` was checked above.
        unsafe {
            for (i, b) in frame.iter().enumerate() {
                core::ptr::write_volatile(self.tx_pool[slot].cpu_mut_ptr_at::<u8>(i as u64), *b);
            }
        }

        // Descriptor format from the offload request. VER_70 is
        // csum-v2, so only the v2 builders are used. Offload words
        // are computed driver-locally; no shared TX-path code is
        // touched. An offload the chip cannot take for this frame
        // is `UnsupportedOffload`, never a descriptor with a
        // guessed offset. Plain frames still get VLAN insertion.
        let mut d = if let Some(mss) = meta.tso_mss {
            if mss == 0 || mss > crate::features::MSS_MAX {
                return Err(NicError::UnsupportedOffload);
            }
            let info =
                crate::features::parse_transport(frame).ok_or(NicError::UnsupportedOffload)?;
            let words = crate::features::v2_tso_words(info.ip, mss, info.offset, meta.vlan_tag)
                .ok_or(NicError::UnsupportedOffload)?;
            if info.ip == crate::features::IpVersion::V6 {
                // Linux `rtl8169_tso_csum_v2` -> `tcp_v6_gso_csum_prep`:
                // GTSENV6 wants payload_len 0 and the TCP checksum
                // seeded with the zero-length pseudo-header, not the
                // stack's full-length seed. Patch the slot copy only;
                // the caller's frame stays untouched.
                let patch = crate::features::ipv6_tso_csum_prep(frame, &info)
                    .ok_or(NicError::UnsupportedOffload)?;
                // SAFETY: `ipv6_tso_csum_prep` bounds every offset
                // inside `frame`, which this slot's buffer now holds.
                unsafe {
                    for (off, value) in patch {
                        self.tx_pool[slot]
                            .cpu_mut_ptr_at::<u8>(off as u64)
                            .write_volatile(value);
                    }
                }
            }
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
        // SAFETY: identity-mapped DMA ring.
        unsafe {
            core::ptr::write_volatile(
                (self.tx_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 4) - (self.tx_ring).dma_addr().raw()),
                d.vlan,
            );
            core::ptr::write_volatile(
                (self.tx_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 8) - (self.tx_ring).dma_addr().raw()),
                phys as u32,
            );
            core::ptr::write_volatile(
                (self.tx_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 12) - (self.tx_ring).dma_addr().raw()),
                (phys >> 32) as u32,
            );
        }
        dma_wmb();
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (self.tx_ring).cpu_mut_ptr_at::<u32>((desc_addr) - (self.tx_ring).dma_addr().raw()),
                d.flags_len,
            )
        };
        dma_wmb();

        // Ring the TX doorbell at TxPoll_8125 (0x90).
        // SAFETY: identity-mapped MMIO.
        unsafe { self.mmio.write16(REG_TPPOLL_8125, TPPOLL_8125_NPQ) };

        *head_g = (*head_g + 1) % (RING_LEN as u32);
        drop(head_g);

        // Stamp the post before polling: the watchdog's decision
        // input. Left in place on `TxTimeout` so the watchdog
        // fires on it; cleared by `tx_note_completed` below.
        let stamped = narf_time::now_cycles();
        self.tx_posted_at.lock()[slot] = stamped;

        let owned = narf_scheduler::responsive_spin_until(
            // SAFETY: identity-mapped DMA ring.
            || unsafe { core::ptr::read_volatile((self.tx_ring).cpu_ptr_at::<u32>((desc_addr) - (self.tx_ring).dma_addr().raw())) } & TXD_OWN == 0,
            narf_time::Deadline::after_ms(250),
        );
        if !owned {
            return Err(NicError::TxTimeout);
        }
        tx_note_completed(&mut self.tx_posted_at.lock(), slot, stamped);
        if self.tx_epoch.load(Ordering::Acquire) != epoch {
            // The ring was reset under this poll: the OWN clear
            // belonged to the post-reset ring, not this frame.
            return Err(NicError::TxTimeout);
        }
        Ok(())
    }

    /// Pop one received frame off the RX ring.
    pub fn receive(&self) -> Option<alloc::vec::Vec<u8>> {
        self.receive_with_meta().map(|(buf, _)| buf)
    }

    /// Like [`Rtl8126Nic::receive`], plus the chip's RX checksum
    /// verification result decoded from the returned descriptor.
    /// Valid frames exclude the four-byte FCS. An invalid consumed
    /// descriptor (error, fragment, runt) returns an empty buffer so
    /// bounded callers can keep draining; it must not be sent to the
    /// network stack. `None` means the next descriptor is still owned
    /// by the device (or the datapath is suspended).
    pub fn receive_with_meta(&self) -> Option<(alloc::vec::Vec<u8>, RxCsumResult)> {
        if self.suspended.load(Ordering::Acquire) {
            return None;
        }
        let mut head_g = self.rx_head.lock();
        let slot = (*head_g) as usize % RING_LEN;
        let ring_phys = self.rx_ring.dma_addr().raw();
        let desc_addr = ring_phys + (slot * 16) as u64;

        // SAFETY: identity-mapped DMA ring.
        let flags_len = unsafe {
            core::ptr::read_volatile(
                (self.rx_ring).cpu_ptr_at::<u32>((desc_addr) - (self.rx_ring).dma_addr().raw()),
            )
        };
        if flags_len & RXD_OWN != 0 {
            return None;
        }
        // Linux `rtl_rx` dma_rmb(): read nothing else from the
        // descriptor or its buffer until OWN reads clear.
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

        // Linux `rtl_rx` validation (see `rx_copy_len`): an invalid
        // descriptor is consumed and rearmed, returning an empty
        // buffer that callers must not deliver.
        let copy_len = rx_copy_len(flags_len);
        let buf_phys = self.rx_pool[slot].dma_addr().raw();

        let mut out = alloc::vec::Vec::with_capacity(copy_len);
        for i in 0..copy_len {
            // SAFETY: this slot's RX DMA buffer is RX_BUF_LEN bytes and
            // `i < copy_len < RX_BUF_LEN`, so the byte read is in bounds.
            out.push(unsafe {
                core::ptr::read_volatile(self.rx_pool[slot].cpu_ptr_at::<u8>(i as u64))
            });
        }

        // Rearm the descriptor.
        let mut new_flags = RXD_OWN | (RX_BUF_LEN as u32 & RXD_LEN_MASK);
        if slot == RING_LEN - 1 {
            new_flags |= RXD_EOR;
        }
        let d = TxDesc {
            flags_len: new_flags,
            vlan: 0,
            addr_lo: buf_phys as u32,
            addr_hi: (buf_phys >> 32) as u32,
        };
        // SAFETY: same; the slot was just handed back (OWN clear).
        unsafe { mark_rx_desc_to_asic(self.rx_ring.cpu_mut_ptr_at::<u8>((slot * 16) as u64), d) };
        dma_wmb();

        *head_g = (*head_g + 1) % (RING_LEN as u32);
        Some((out, csum))
    }

    /// Largest frame this driver will transmit: the family jumbo
    /// tagged frame, which is also the TX slot buffer size.
    pub fn max_frame(&self) -> u32 {
        TX_BUF_LEN as u32
    }

    /// EEE LPI capabilities for VER_70 (Linux's
    /// `rtl8169_get_lpi_caps` shape: 100/1000/2500/5000FD).
    pub fn eee_caps(&self) -> crate::features::EeeCaps {
        crate::features::eee_lpi_caps(70)
    }

    /// MAC version for MTU validation, via
    /// [`MacVersion::version_number`].
    fn mac_version_opt(&self) -> Option<u32> {
        self.mac_version.version_number()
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
    /// family). RMS is NOT touched: it stays at the 16383
    /// buffer bound, which covers every MTU up to the version
    /// max, and Linux's change_mtu does not touch it either
    /// (`rtl_set_rx_max_size` runs at hw-start only). MTPS is
    /// NOT touched: the bring-up jumbo-max value already covers
    /// any MTU up to the version max, and Linux's change_mtu
    /// writes it only for VER_31..33. Rings are NOT resized:
    /// RX buffers (16383) and TX slots (16384) already cover
    /// the version max. Pause capabilities need phylink, which
    /// NARF does not have; PCIe read-request size is never
    /// programmed in-tree.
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

    /// Program Wake-on-LAN options (Linux's `__rtl8169_set_wol`
    /// 8125-family shape, as in the 8125 driver: Config registers
    /// via `apply_wol` with the MAC-OCP magic, then the 0xe0c6
    /// LinkUp step and the 0xc0b6 magic step through the shared
    /// OCP accessor). Nothing is left pending.
    pub fn set_wol_opts(&self, opts: crate::features::WolOpts) -> Result<(), NicError> {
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
            self.mmio.write8(REG_9346CR, EEM_NORMAL);
            *self.wol_opts.lock() = opts;
            // The D3 PLL may power down only when no wake source needs it.
            crate::rtl8168::mac::set_d3_pll_down(&mut regs, VER, opts.0 == 0);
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

    /// Last WoL option set programmed via [`Rtl8126Nic::set_wol_opts`].
    pub fn wol_opts(&self) -> crate::features::WolOpts {
        *self.wol_opts.lock()
    }

    /// Read the PHY-status register.
    pub fn phy_status(&self) -> u8 {
        // SAFETY: identity-mapped MMIO.
        unsafe { self.mmio.read8(REG_PHYSTAT) }
    }

    /// Read + write-1-clear the 32-bit ISR.
    pub fn ack_isr(&self) -> u32 {
        // SAFETY: identity-mapped MMIO.
        let s = unsafe { self.mmio.read32(REG_ISR_8125) };
        // SAFETY: same.
        unsafe { self.mmio.write32(REG_ISR_8125, s) };
        s
    }

    /// Re-evaluate link state from PHYStatus.
    pub fn refresh_link_state(&mut self) -> bool {
        // SAFETY: identity-mapped MMIO.
        let phystat = unsafe { self.mmio.read8(REG_PHYSTAT) };
        let up = phystat & PHYSTAT_LINKSTS != 0;
        self.link_up = up;
        up
    }

    /// Suspend the device for system suspend (issue #793): mask
    /// interrupts, acknowledge pending causes, stop the TX/RX DMA
    /// engines via the shared `pm` plan, and publish link down. With
    /// Wake-on-LAN armed the link stays, at the slowest speed, and the
    /// receiver stays open. A second suspend is a no-op success. After
    /// it the PCI layer may put the chip into D3.
    pub fn suspend(&self) -> Result<(), NicError> {
        if self.suspended.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let _stopped = self.poll_gate.stop();
        crate::pm::suspend_plan(&crate::pm::MmioBank::new(&self.mmio), crate::pm::IMR_WIDE);
        if self.wol_opts().0 != 0 {
            // `rtl_prepare_power_down`.
            let mut regs = crate::features::MmioRegs(&self.mmio);
            // SAFETY: this controller owns BAR2; the datapath is stopped.
            unsafe {
                if let Ok(full) = crate::rtl8168::gphy::speed_down(&mut regs, true) {
                    *self.slowed_from.lock() = full;
                }
                crate::rtl8168::mac::wol_enable_rx(&mut regs, VER);
            }
        }
        crate::publish::publish_link(self.ifname(), crate::publish::LinkSample::DOWN);
        Ok(())
    }

    /// Resume a suspended device (issue #793), as Linux
    /// `rtl8169_resume`: the chip was in D3 and may be at its reset
    /// defaults, so the MAC address, the PHY, the rings and the wake
    /// options are all programmed again. Then re-kick the PHY so the
    /// link re-negotiates, restore the DMA engines + interrupt mask
    /// via the shared `pm` plan, and republish link from live
    /// PHYStatus. Resuming a running device is a no-op success. The
    /// PHY re-kick is best-effort: a failed MDIO read leaves the
    /// advertisement as it was, and the link still comes back on its
    /// own. A chip that does not reset stays suspended.
    pub fn resume(&self) -> Result<(), NicError> {
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        let _stopped = self.poll_gate.stop();
        // SAFETY: this controller owns BAR2; `suspended` gates the datapath.
        unsafe {
            let mut regs = crate::features::MmioRegs(&self.mmio);
            crate::rtl8168::mac::rar_set(&mut regs, VER, self.mac);
        }
        if self.mac_version == MacVersion::Ver70 {
            configure_phy(&self.mmio, self.xid);
        }
        self.reset_work()?;
        let _ = self.set_wol_opts(self.wol_opts());
        let slowed_from = self.slowed_from.lock().take();
        if let Some(full) = slowed_from {
            let mut regs = crate::features::MmioRegs(&self.mmio);
            // SAFETY: as above.
            let _ = unsafe { crate::rtl8168::gphy::speed_up(&mut regs, full) };
        }
        let phy = crate::phy_access::PhyAccess::new(&self.mmio);
        if let Ok(bmcr) = phy.phyar_read(crate::phy_access::MII_BMCR_REG) {
            if let Some(word) = crate::phy_access::bmcr_restart_value(bmcr) {
                let _ = phy.phyar_write(crate::phy_access::MII_BMCR_REG, word);
            }
        }
        crate::pm::resume_plan(
            &crate::pm::MmioBank::new(&self.mmio),
            crate::pm::IMR_WIDE,
            INT32_ROK | INT32_TOK | INT32_LINKCHG | INT32_RDU | INT32_TDU,
            self.irq_vector.is_some(),
        );
        self.suspended.store(false, Ordering::Release);
        crate::publish::publish_link(self.ifname(), rtl8126_link_sample(self.phy_status()));
        Ok(())
    }
}

/// TX watchdog recovery (issue #796): the r8169 #1627 shape,
/// adapted for this driver's synchronous transmit. A stuck TX
/// descriptor is detected by `tx_stalled`; the watchdog fires
/// `recover`, which resets the controller and replays bring_up
/// steps 5–8 so the ring comes back without a reboot.
///
/// NOT re-run: the late PHY config (`configure_phy_late`, which
/// runs from Stage::Late, not from bring_up) — silicon
/// validation must confirm the PHY survives the reset without
/// it, or the reset must grow that step.
impl Rtl8126Nic {
    /// Fill every RX descriptor from the RX pool: each points at
    /// its pooled buffer with BufferSize=RX_BUF_LEN + OWN=1 so
    /// the NIC can DMA into it; slot RING_LEN-1 carries EOR.
    /// Shared by bring_up step 6b and `reset_work`.
    fn prime_rx_ring(rx_ring: &DmaBuffer, rx_pool: &[DmaBuffer]) {
        for (i, buf) in rx_pool.iter().enumerate().take(RING_LEN) {
            let buf_phys = buf.dma_addr().raw();
            let d = build_rx_desc(i, buf_phys, RX_BUF_LEN as u32);
            // SAFETY: identity-mapped DMA ring page; i < RING_LEN.
            unsafe { mark_rx_desc_to_asic(rx_ring.cpu_mut_ptr_at::<u8>((i * 16) as u64), d) };
        }
    }

    /// Watchdog counters, for the netdev layer's `tx_timeout`
    /// reporting path.
    pub fn tx_timeouts(&self) -> u64 {
        self.tx_timeouts.load(Ordering::Relaxed)
    }

    /// Controller resets `recover` ran for a TX stall.
    pub fn tx_resets(&self) -> u64 {
        self.tx_resets.load(Ordering::Relaxed)
    }

    /// Evaluate the watchdog at `now` (cycle counter): true
    /// when a posted TX descriptor has waited past the 5 s
    /// timeout — the ring is wedged and `recover` must run.
    /// Testable without the timer: the fixture drives it
    /// directly. Fires the recovery (counts the timeout, runs
    /// `recover`) exactly like the timer path's `tx_timeout`.
    pub fn check_tx_watchdog_at(&self, now: u64) -> bool {
        use narf_net::watchdog::NetdevWatchdog;
        if !self.tx_timed_out(now) {
            return false;
        }
        self.tx_timeouts.fetch_add(1, Ordering::Relaxed);
        self.recover().is_ok()
    }

    /// Quiesce DMA (Linux `rtl8169_cleanup`: IRQs off, RX closed,
    /// RXDV gated, FIFOs drained), reset the controller and replay
    /// bring_up steps 5–8. Synchronous (runs on the timer callback's task): the
    /// datapath is stopped for the duration, `transmit` fails
    /// fast with `TxRingFull` while `recovering` is set, and
    /// the `tx_epoch` bump makes in-flight OWN polls report
    /// `TxTimeout` instead of mistaking the zeroed ring for a
    /// completion. A concurrent recovery reports `TxRingFull`
    /// without touching the device.
    pub fn recover(&self) -> Result<(), NicError> {
        if self.recovering.swap(true, Ordering::AcqRel) {
            // Already recovering (concurrent watchdog tick):
            // the in-flight reset covers this one.
            return Err(NicError::TxRingFull);
        }
        // Advance the TX epoch before the reset: any `transmit`
        // whose OWN poll straddles the reset sees OWN clear because
        // the reset zeroed the ring, not because its frame went out
        // — the epoch lets it report `TxTimeout` instead of a
        // success it did not earn.
        self.tx_epoch.fetch_add(1, Ordering::Release);
        // `rtl8169_cleanup` runs with NAPI disabled.
        let _stopped = self.poll_gate.stop();
        let result = self.reset_work();
        self.recovering.store(false, Ordering::Release);
        if result.is_ok() {
            self.tx_resets.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    /// Linux `rtl_set_rx_mode`: receive what the stack asks for from now
    /// on, also after a reset ([`Rtl8126Nic::recover`]).
    pub fn set_rx_filter(&self, promisc: bool, allmulti: bool, multicast: &[[u8; 6]]) {
        *self.rx_mode.lock() = crate::r8169::rx_mode_for(VER, promisc, allmulti, multicast);
        // The resume programs what is asked for in the sleep.
        if !self.suspended.load(Ordering::Acquire) {
            self.program_rx_mode();
        }
    }

    fn program_rx_mode(&self) {
        let mode = self.rx_mode.lock();
        let mut regs = crate::features::MmioRegs(&self.mmio);
        // SAFETY: this controller owns BAR2.
        unsafe { crate::rtl8168::mac::set_rx_mode(&mut regs, VER, &mode) };
    }

    fn reset_work(&self) -> Result<(), NicError> {
        // Linux `rtl_reset_work` -> `rtl8169_cleanup`: stop interrupts,
        // close RX, gate RXDV and drain the TX/RX FIFOs before the chip
        // reset, so the reset never lands on DMA still in flight.
        // SAFETY: this controller owns BAR2; `recovering` gates the
        // datapath while the reset runs.
        unsafe {
            let mut regs = crate::features::MmioRegs(&self.mmio);
            crate::features::quiesce_dma_8125b(&mut regs);
        }
        // `rtl_hw_reset`.
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write8(REG_CR, CR_RST);
        }
        if !narf_scheduler::responsive_spin_until(
            // SAFETY: identity-mapped MMIO.
            || unsafe { self.mmio.read8(REG_CR) } & CR_RST == 0,
            narf_time::Deadline::after_ms(100),
        ) {
            return Err(NicError::ResetTimeout);
        }
        // SAFETY: coherent DMA ring via the kernel direct map.
        unsafe {
            for i in 0..RING_BYTES {
                core::ptr::write_volatile(self.tx_ring.cpu_mut_ptr_at::<u8>(i as u64), 0);
            }
        }
        *self.tx_head.lock() = 0;
        *self.rx_head.lock() = 0;
        self.tx_posted_at.lock().fill(0);
        // Bring-up steps 5–8, in bring_up's own order (CR enable
        // before the ring program, unlike rtl8125).
        // SAFETY: this controller owns BAR2; `recovering` gates the
        // datapath while the reset runs.
        unsafe {
            let mut regs = crate::features::MmioRegs(&self.mmio);
            crate::features::apply_cplus(&mut regs, false, true);
            crate::features::apply_eee_txidle(&mut regs, *self.mtu.lock());
            // Reopen what the quiesce gated (Linux
            // `rtl_hw_start_8125_common` -> `rtl_disable_rxdvgate`).
            crate::features::open_rxdv_gate(&mut regs);
            self.mmio.write8(REG_CR, CR_TE | CR_RE);
        }
        let tx_phys = self.tx_ring.dma_addr().raw();
        let rx_ring_phys = self.rx_ring.dma_addr().raw();
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write32(REG_TNPDS, tx_phys as u32);
            self.mmio.write32(REG_TNPDS + 4, (tx_phys >> 32) as u32);
            self.mmio
                .write32(REG_TCR, TCR_MXDMA_UNLIMITED | TCR_IFG_STD);
            self.mmio
                .write8(REG_MTPS, crate::features::mtps_for_frame(TX_BUF_LEN as u32));
        }
        Self::prime_rx_ring(&self.rx_ring, &self.rx_pool);
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write32(REG_RDSAR, rx_ring_phys as u32);
            self.mmio
                .write32(REG_RDSAR + 4, (rx_ring_phys >> 32) as u32);
            self.mmio.write16(REG_RMS, RX_BUF_LEN as u16);
            self.mmio.write32(
                REG_RCR,
                RX_FETCH_DFLT_8125
                    | RCR_APM
                    | RCR_AM
                    | RCR_AB
                    | RCR_MXDMA_UNLIMITED
                    | RX_PAUSE_SLOT_ON,
            );
            self.mmio.write8(REG_INT_CFG0_8125, 0);
            self.mmio.write32(REG_IMR_8125, 0);
            self.mmio.write32(REG_ISR_8125, 0xFFFF_FFFF);
            self.mmio.write8(REG_9346CR, EEM_NORMAL);
        }
        self.program_rx_mode();
        Ok(())
    }
}

impl narf_net::watchdog::NetdevWatchdog for Rtl8126Nic {
    fn tx_timed_out(&self, now: u64) -> bool {
        if self.recovering.load(Ordering::Acquire) || self.suspended.load(Ordering::Acquire) {
            return false;
        }
        // Pure PHYStatus decode — no PHY read, so this is safe
        // from the timer callback.
        if !rtl8126_link_sample(self.phy_status()).carrier {
            return false;
        }
        tx_stalled(
            &self.tx_posted_at.lock(),
            now,
            narf_time::ns_to_cycles(TX_TIMEOUT_NS),
        )
    }

    fn tx_timeout(&self) {
        self.tx_timeouts.fetch_add(1, Ordering::Relaxed);
        // Synchronous, like r8169's `tx_timeout`: the reset runs
        // on the timer callback's task, so the ring comes back
        // before the next watchdog tick.
        let _ = self.recover();
    }
}

impl Rtl8126Nic {
    /// This instance's published interface name (`eth%d`), or `""`
    /// before probe publishes it. Per-instance state (i40e/igc
    /// pattern); the pumps and the registry adapter read the name
    /// off the device they serve, never a module-level static.
    pub fn ifname(&self) -> &'static str {
        self.ifname.get()
    }
}

// ── Driver-match registration ────────────────────────────────────────

/// Every probed controller, by probe order. The index is the cookie
/// the kernel-side stack's send path resolves through
/// [`rtl8126_send_frame`] — the i40e `CONTROLLERS` pattern, so a
/// second RTL8126 on the same machine probes, binds, and carries
/// traffic instead of being dropped by a singleton slot (issue
/// #1631). The vec never shrinks, so a live controller's cookie
/// stays valid for the kernel lifetime.
static CONTROLLERS: IrqSafeSpinLock<alloc::vec::Vec<TcbArc<Rtl8126Nic>>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// `SendCtxFn` registered with `narf_net::iface` at probe time. Routes
/// the kernel-side TCP stack's outbound frames through
/// `Rtl8126Nic::transmit`; the cookie is the controller's index in
/// `CONTROLLERS`. The `Arc` is cloned out rather than holding the
/// IRQ-masking `CONTROLLERS` lock across `transmit` (same reasoning
/// as e1000's send path).
fn rtl8126_send_frame(cookie: u64, frame: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let ctrl = controller(cookie as usize).ok_or(())?;
    ctrl.transmit(frame, &meta).map_err(|_| ())
}

/// Decode a PHYStatus byte into a publication sample via the family's
/// existing `PhyStatus::parse`. The ≥1G bit is in-band state (2.5G
/// raises it too), so 1000 is the in-band lower bound unless the 5G
/// bit is set; exact negotiated-rate decode is
/// [`rtl8126_link_sample_with_phy`] (PHY work, #790).
fn rtl8126_link_sample(status: u8) -> crate::publish::LinkSample {
    let s = PhyStatus::parse(status);
    if !s.link_up {
        return crate::publish::LinkSample::DOWN;
    }
    let speed_mbps = if s.speed_5g {
        Some(5000)
    } else if s.speed_1000m_or_above {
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

/// Resolve the exact negotiated rate via the shared PHY trait
/// (issue #790) when the in-band PHYStatus byte only proves
/// "≥1G". 10/100 come straight from the byte — they are exact
/// there — and a down link never touches the PHY. The PHY read
/// is the `rtlgen` algorithm (`crate::phy::Phy` implemented by
/// `PhyAccess`): Clause-22 resolution plus the page 0xa43
/// register 0x12 speed word, merged over the in-band lower
/// bound so any PHY error (or an undecodable speed word) keeps
/// the byte's rate instead of inventing or dropping one. The
/// 5G bit is an in-band indicator only — the PHY word is what
/// confirms 5000 (or corrects it to 2500/1000).
///
/// A fresh `PhyAccess` per call is stateless (the trait impl
/// never touches the latched `ocp_base`), so this cannot divert
/// the config-table or firmware paths. Callers gate on the
/// PHYStatus byte changing (see the RX pump): the PHY read runs
/// on link transitions only, never on the per-pass hot path.
fn rtl8126_link_sample_with_phy(device: &Rtl8126Nic, status: u8) -> crate::publish::LinkSample {
    use crate::phy::Phy;
    let base = rtl8126_link_sample(status);
    let s = PhyStatus::parse(status);
    if !base.carrier || (!s.speed_1000m_or_above && !s.speed_5g) {
        return base;
    }
    let access = crate::phy_access::PhyAccess::new(&device.mmio);
    match access.read_status() {
        Ok(link) => crate::phy::merge_phy_sample(base, link),
        Err(_) => base,
    }
}

/// Arena-backed `DevicePmOps` handle; the NIC stays driver-private.
struct Rtl8126Pm(TcbArc<Rtl8126Nic>);

impl narf_power::device_pm::DevicePmOps for Rtl8126Pm {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::suspend(self.0.as_ref())
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::resume(self.0.as_ref())
    }
}

impl narf_power::device_pm::DevicePmOps for Rtl8126Nic {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.suspend()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.resume()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
}

/// Probe entry — installed via `bus::register_pci_driver`. A second
/// probe of the SAME function is a no-op success (the old idempotent
/// behaviour): the bus re-walks devices, and rebuilding a second
/// `Rtl8126Nic` for the same silicon would let two instances drive
/// one chip's rings. A second FUNCTION binds as a new instance
/// instead of being dropped (issue #1631).
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLERS.lock().iter().any(|c| c.addr == device.addr) {
        return Ok(());
    }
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

    // SAFETY: caller-authority over the device.
    let dev = match unsafe { Rtl8126Nic::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };

    // Retain before any ring DMA address reaches the device; the
    // index is this instance's send-path cookie (see `CONTROLLERS`).
    let index = {
        let mut g = CONTROLLERS.lock();
        g.push(dev.clone());
        g.len() - 1
    };

    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("rtl8126"),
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
        rtl8126_send_frame,
        rtl8126_link_sample_with_phy(&dev, status),
    );
    dev.ifname.set(name);

    // Device-PM registration (#793): system suspend fans out
    // through `suspend` / `resume` via the `DevicePmOps` impl
    // above. The registry is idempotent on the interface name.
    // There is no detach path to withdraw the entry from yet —
    // the CONTROLLER slot is never drained either, so the entry
    // lives as long as the device does.
    narf_power::device_pm::register_device_pm_ops(
        dev.ifname(),
        TcbArc::new(Rtl8126Pm(dev.clone())),
    );

    let auth = match narf_net::trusted_net_authority() {
        Some(a) => a.derive().ok(),
        None => None,
    };
    if let Some(auth) = auth {
        let _ = narf_net::registry().register(
            &auth,
            Rtl8126NicIface {
                nic: dev.clone(),
                name: "rtl8126",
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
            TcbArc::new(Rtl8126MtuControl {
                controller: ctrl.clone(),
                name,
                wake: Some(crate::wake::WakeFunction::new(cap, device)),
            }),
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

    // No pump spawn here: `bring_up` spawned the device's single RX/TX
    // pump pair, fed by the channel pair whose halves occupy the
    // `rx_ipc_ring`/`tx_ipc_ring` slots (igc's discipline). A second
    // pair spawned from probe would drain the same descriptor ring
    // while its mirror sink's consumer is overwritten away — silently
    // losing frames an attached ring consumer must see.

    Ok(())
}

fn spawn_pumps(
    device: TcbArc<Rtl8126Nic>,
    rx_prod: Producer<Frame, RX_RING_N>,
    tx_cons: Consumer<Frame, TX_RING_N>,
) {
    let d1 = device.clone();
    // The chip is polled, without an interrupt that would name a CPU.
    narf_scheduler::spawn_with_spec(
        async move {
            rtl8126_rx_pump(d1, rx_prod).await;
        },
        narf_net::napi::polled_pump_spec(),
    );
    // `dev_watchdog`: a timer every `watchdog_timeo` (5 s) that
    // queues the reset when a transmit is stuck; it stops with
    // the device.
    let weak: narf_lib::tcb_arena::TcbWeak<dyn narf_net::watchdog::NetdevWatchdog> =
        TcbArc::downgrade(&device) as _;
    narf_net::watchdog::DevWatchdog::start_for_device(weak, TX_TIMEOUT_NS);
    let d2 = device;
    narf_scheduler::spawn(async move {
        rtl8126_tx_pump(d2, tx_cons).await;
    });
}

async fn rtl8126_rx_pump(device: TcbArc<Rtl8126Nic>, mut rx_prod: Producer<Frame, RX_RING_N>) {
    // Carrier refresh (issue #791): the production datapath is polled
    // (probe never enables MSI-X, so the LinkChg bit in the ISR has no
    // consumer), which makes this pump the family's link observer.
    // `phy_status()` is an `&self` MMIO read — unlike
    // `refresh_link_state(&mut self)`, it is safe to call while pumps
    // hold Arc clones. A transition republishes the iface metadata;
    // the cached `Interface::link_up` snapshot is left as-is.
    // The PHYStatus byte gates the PHY read (see
    // `rtl8126_link_sample_with_phy`): the exact-rate decode
    // runs only when the byte changes, so the per-pass hot path
    // stays one MMIO byte read, as before.
    // Probe published the first sample; the PHY is asked again at the first
    // change, inside the gate.
    let mut last_status = device.phy_status();
    let mut last_sample = None;
    loop {
        // Out while a reset or the PHY program runs, which use the same ring
        // and the same OCP window (`napi_disable`).
        let Some(pass) = device.poll_gate.enter() else {
            narf_scheduler::yield_now().await;
            continue;
        };
        if device.suspended.load(Ordering::Acquire) {
            // The registers do not answer in D3.
            drop(pass);
            narf_time::sleep_ms(1).await;
            continue;
        }
        let status = device.phy_status();
        if status != last_status {
            last_status = status;
            let sample = rtl8126_link_sample_with_phy(&device, status);
            if last_sample != Some(sample) {
                last_sample = Some(sample);
                crate::publish::publish_link(device.ifname(), sample);
            }
        }
        // An empty buffer is a consumed invalid descriptor (Linux
        // `release_descriptor`): nothing to deliver.
        let received = device
            .receive_with_meta()
            .filter(|(pkt, _)| !pkt.is_empty());
        drop(pass);
        if let Some((pkt, csum)) = received {
            // Allocation failure drops the frame (Linux `rtl_rx`
            // counts `rx_dropped`); it must not panic the pump.
            let Ok(dma_buf) = narf_io::alloc_staging(pkt.len(), DomainId::DRIVER_0) else {
                narf_scheduler::yield_now().await;
                continue;
            };
            let mut frame = Frame::new(dma_buf, pkt.len() as u32);
            frame.payload_mut().copy_from_slice(&pkt);
            // RX checksum verification from the descriptor: only
            // `Ok` marks the checksums verified; `Fail` and `None`
            // both leave the flags clear so the stack re-checks.
            let mut rx_meta = narf_net::RxMeta::default();
            if csum == RxCsumResult::Ok {
                rx_meta.csum_l3 = true;
                rx_meta.csum_l4 = true;
            }
            frame.set_rx_meta(rx_meta);
            // RX fan-out (issue #784), e1000's `dispatch_rx_frame`
            // shape via the shared helper: an attached ring consumer
            // gets a pristine pre-dispatch copy; the original goes to
            // the kernel stack in place. The mirror is non-blocking —
            // a full/closed ring drops its copy, never the stack's
            // packet.
            let name = device.ifname();
            crate::publish::dispatch_rx(
                name,
                &mut frame,
                crate::publish::rx_mirror_attached(name),
                |mirror| {
                    let _ = rx_prod.try_send(mirror);
                },
            );
        }
        narf_scheduler::yield_now().await;
    }
}

async fn rtl8126_tx_pump(device: TcbArc<Rtl8126Nic>, mut tx_cons: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = tx_cons.recv().await {
        let _ = device.transmit(frame.payload(), &TxMeta::plain());
    }
}

/// Run the PHY bring-up sequence once the firmware registry exists.
/// Mirrors the 8125 late hook. Only VER_70 controllers run it: an
/// unknown XID has no known blob, and guessing the common blob
/// would program the wrong PHY patch. A missing blob is a log
/// line, not an error — the table still programs the registers
/// it names.
pub fn configure_phy_late() {
    // Every probed controller gets its PHY sequence, not just the
    // first: the hook runs once from a `Stage::Late` initcall and
    // each instance owns its own PHY. Take the `Arc`s and drop the
    // registry lock before touching any PHY (a firmware delay
    // opcode can spin for up to `MAX_FIRMWARE_DELAY_MS`).
    let controllers = CONTROLLERS.lock().clone();
    for controller in controllers {
        if controller.mac_version != MacVersion::Ver70 {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  rtl8126: unknown XID {:#x}; skipping PHY config",
                controller.xid,
            );
            continue;
        }
        // The pump reads the PHY through the same OCP window.
        let _stopped = controller.poll_gate.stop();
        configure_phy(&controller.mmio, controller.xid);
    }
}

fn configure_phy(mmio: &MmioRegion, xid: u32) {
    use core::fmt::Write as _;

    let mut access = crate::phy_access::PhyAccess::new(mmio);
    match load_phy_firmware(xid) {
        Some(code) => match access.run_firmware(&code) {
            Ok(()) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  rtl8126: applied firmware ({} opcodes)",
                    code.len(),
                );
            }
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  rtl8126: firmware aborted at an opcode: {:?}; PHY may be partly patched",
                    e,
                );
            }
        },
        None => {
            let _ = writeln!(
                narf_console::Writer,
                "  rtl8126: firmware blob not present; applying PHY config without it",
            );
        }
    }
    if let Err(e) = access.apply_config_table(PHY_CONFIG_TABLE) {
        let _ = writeln!(
            narf_console::Writer,
            "  rtl8126: PHY config table aborted: {:?}",
            e
        );
    }

    // EEE PHY advertisement (#794; same shape as rtl8125): program
    // the emulated AN MMD advertisement registers for this chip's
    // LPI caps (MAC version 70 — the same value `eee_caps`
    // reports), then restart auto-negotiation iff the
    // advertisement changed so the link partner negotiates EEE
    // on the next exchange. This runs last so the advertisement
    // is the final PHY-page programming before the link is used.
    // A failure here is logged, not fatal: the interface still
    // works, just without EEE advertisement.
    let caps = crate::features::eee_lpi_caps(70);
    match access.advertise_eee(caps) {
        Ok(true) => match access.restart_aneg() {
            Ok(true) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  rtl8126: EEE advertisement programmed; autonegotiation restarted",
                );
            }
            Ok(false) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  rtl8126: EEE advertisement programmed; autonegotiation disabled, \
                     takes effect at the next autonegotiation",
                );
            }
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  rtl8126: EEE advertisement programmed but autonegotiation restart \
                     failed: {:?}",
                    e
                );
            }
        },
        Ok(false) => {}
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  rtl8126: EEE advertisement failed: {:?}; link partner will not negotiate EEE",
                e
            );
        }
    }
}

/// Fetch and parse this chip's firmware blob, if the firmware
/// registry has it.
fn load_phy_firmware(xid: u32) -> Option<alloc::vec::Vec<u32>> {
    use core::fmt::Write as _;

    let name = firmware_name_for_xid(xid);
    let auth = narf_firmware::trusted_loader_authority()?.derive().ok()?;
    let cap = narf_firmware::open(name, &auth).ok()?;
    let view = narf_firmware::view_of(&cap).ok()?;

    let code = match crate::phy_access::parse_firmware(view.bytes) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  rtl8126: {} failed its format check: {:?}",
                name,
                e,
            );
            return None;
        }
    };
    if let Err(e) = crate::phy_access::validate_firmware(&code) {
        let _ = writeln!(
            narf_console::Writer,
            "  rtl8126: {} rejected: {:?}",
            name,
            e,
        );
        return None;
    }
    Some(code)
}

/// Register a PCI match-table entry per supported device id.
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

/// Number of probed controllers (issue #1631).
pub fn instance_count() -> usize {
    CONTROLLERS.lock().len()
}

/// `true` once at least one controller has been probed.
pub fn is_probed() -> bool {
    !CONTROLLERS.lock().is_empty()
}

/// The probed controller at `index`, if it exists. The index is the
/// cookie probe assigned (see `CONTROLLERS`); it is stable for the
/// kernel lifetime because the vec never shrinks.
pub fn controller(index: usize) -> Option<TcbArc<Rtl8126Nic>> {
    CONTROLLERS.lock().get(index).cloned()
}

/// Test-side accessor: run `f` against the probed controller at
/// `index` (i40e shape).
pub fn with_controller<R>(index: usize, f: impl FnOnce(&Rtl8126Nic) -> R) -> Option<R> {
    CONTROLLERS.lock().get(index).map(|a| f(a))
}

/// Mutable accessor for tests.
pub fn with_controller_mut<R>(index: usize, f: impl FnOnce(&mut Rtl8126Nic) -> R) -> Option<R> {
    CONTROLLERS
        .lock()
        .get_mut(index)
        .map(|a| f(TcbArc::get_mut(a).expect("Rtl8126Nic static has multiple owners")))
}

/// One probed port, as the net stack sees it.
///
/// This owns its `TcbArc<Rtl8126Nic>` rather than looking the controller
/// up in a module-level static. That is what makes multiple ports
/// work: `Interface::rx_ring` / `tx_ring` return references borrowed
/// from `&self`, so an interface with no storage of its own has to
/// hand back a `static` — and every instance would then share one
/// pair of rings, with the second port's frames landing in the first
/// port's queue (i40e's `I40eNicIface` pattern).
#[derive(Debug)]
pub struct Rtl8126NicIface {
    /// This port's controller; the rings are borrowed out of it.
    nic: TcbArc<Rtl8126Nic>,
    /// Pre-publish fallback name, used by [`narf_net::Interface::name`]
    /// before probe publishes the dynamic `eth%d` name.
    name: &'static str,
}

/// `OffloadCapabilities` matching a validated MTU program: TX
/// checksum + TSO follow the program; RX checksum and VLAN
/// insertion are never touched by Linux's `fix_features` rules
/// and stay advertised.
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
fn current_tx_offloads(nic: &Rtl8126Nic) -> (bool, bool) {
    let mtu = *nic.mtu.lock();
    crate::features::mtu_transition(nic.mac_version_opt(), mtu)
        .map(|p| (p.tx_checksum, p.tso))
        .unwrap_or((false, false))
}

/// Linux `EINVAL` for a rejected MTU (see `netlink_route.rs`).
const EINVAL: i32 = 22;

/// `iface::DeviceControl` for the RTL8126 family: a proposed MTU
/// change validates against the version range, programs the
/// hardware switch, and republishes the offload advertisement
/// so it always matches the programmed hardware. The receive
/// mode is programmed with `rtl_set_rx_mode`. LINUX-GAP: a new
/// MAC address passes through untouched (`rtl_set_mac_address`).
/// A rejected MTU leaves registry metadata
/// unchanged (the `configure_device` contract: the hook runs
/// before commit). The hook compares against the controller's
/// programmed MTU, not the registry's, so a commit that lost a
/// race to a rebind self-heals on the next `try_set_mtu` to
/// the same value.
#[derive(Debug)]
pub struct Rtl8126MtuControl {
    controller: TcbArc<Rtl8126Nic>,
    name: &'static str,
    wake: Option<crate::wake::WakeFunction>,
}

impl narf_net::iface::DeviceControl for Rtl8126MtuControl {
    fn nic(&self) -> Option<&dyn narf_net::nic::NicControl> {
        Some(self)
    }
    fn configure(&self, config: &narf_net::iface::DeviceConfig) -> Result<(), i32> {
        // MTU first: a rejected MTU (`-EINVAL`) changes nothing.
        if config.mtu != *self.controller.mtu.lock() {
            let program =
                crate::features::mtu_transition(self.controller.mac_version_opt(), config.mtu)
                    .map_err(|_| EINVAL)?;
            self.controller.program_mtu(program);
            *self.controller.mtu.lock() = program.mtu;
            narf_net::iface::set_offloads(self.name, offloads_for_program(program));
        }
        // ndo_set_rx_mode (`rtl_set_rx_mode`).
        let multicast: alloc::vec::Vec<[u8; 6]> = config
            .addresses
            .iter()
            .filter(|a| !a.unicast)
            .map(|a| a.addr)
            .collect();
        self.controller
            .set_rx_filter(config.promiscuous, config.all_multicast, &multicast);
        Ok(())
    }
}

/// The ethtool operations: Wake-on-LAN. The others stay -EOPNOTSUPP.
impl narf_net::nic::NicControl for Rtl8126MtuControl {
    fn channels_supported(&self) -> bool {
        false
    }
    fn rss_supported(&self) -> bool {
        false
    }
    /// Linux `rtl8169_get_wol`.
    fn wol(&self) -> Result<narf_net::nic::WolInfo, i32> {
        Ok(narf_net::nic::WolInfo {
            supported: u32::from(crate::features::WolOpts::ANY.0),
            wolopts: u32::from(self.controller.wol_opts().0),
            sopass: [0; 6],
        })
    }
    /// Linux `rtl8169_set_wol`.
    fn set_wol(&self, wol: narf_net::nic::WolInfo) -> Result<(), i32> {
        let opts = crate::r8169::wol_opts_from_ethtool(wol.wolopts).ok_or(EINVAL)?;
        self.controller.set_wol_opts(opts).map_err(|_| 5)?;
        if let Some(function) = &self.wake {
            function.set(opts.0 != 0);
        }
        Ok(())
    }
}

impl narf_net::Interface for Rtl8126NicIface {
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
        self.nic.mac
    }
    fn mtu(&self) -> u32 {
        *self.nic.mtu.lock()
    }
    fn link_up(&self) -> bool {
        self.nic.link_up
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

impl crate::HwNic for Rtl8126NicIface {
    fn name(&self) -> &'static str {
        let n = self.nic.ifname();
        if n.is_empty() {
            self.name
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.mac
    }
    fn mtu(&self) -> u32 {
        *self.nic.mtu.lock()
    }
    fn link_up(&self) -> bool {
        self.nic.link_up
    }
    fn model(&self) -> crate::NicModel {
        crate::NicModel::RealtekRtl8126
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
