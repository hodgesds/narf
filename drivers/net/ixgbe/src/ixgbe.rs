// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/ixgbe/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Intel ixgbe — 82599 / X540 / X550 10 GbE controller driver.
//!
//! Spec: `drivers/net/specification/ixgbe.md`. Register layout in
//! this file is sourced from the public Intel 82599 / X540 / X550
//! datasheets. The 82599/X540 link support is ported from Linux's
//! ixgbe and lives in the GPL-2.0-only `link`, `sfp`, `phy` and `fc`
//! modules (credited in their headers); this file only drives them
//! from the link task and the link interrupt.

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};

use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_bus::{enable_msix, map_bar, BusDevice, BusDeviceCap, MmioRegion, MsixTable};
use narf_capabilities::{Cap, Write};
use narf_driver_macros::barrier::dma_wmb;
use narf_io::DmaBuffer;
use narf_ipc::{channel, Consumer, Producer};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::{Frame, L4CsumKind, TxMeta, RX_RING_N, TX_RING_N};

use crate::ixgbe::queues::RegBank;
use crate::ixgbe::rxdesc::{rx_accept, AdvRxDescRead, AdvRxDescWb, ADV_RXD_STAT_DD};

pub mod aci;
pub mod dcb;
mod e610;
pub mod eee;
pub mod ethtool;
pub mod fc;
pub mod fcoe;
pub mod fdir;
pub mod hic;
pub mod ipsec;
pub mod link;
mod link_tests;
pub mod mtu;
pub mod phy;
pub mod pm;
pub mod queues;
mod reground_tests;
pub mod regs;
pub mod rss;
pub mod rxdesc;
pub mod sfp;
mod tests;
pub mod vlan;
pub mod vmdq;
pub mod wol;

// ── PCI device IDs ─────────────────────────────────────────────────

/// Intel.
pub const IXGBE_VENDOR: u16 = 0x8086;

/// 82599EB (SFI/SFP+), the X520-DA1/DA2 (Linux `IXGBE_DEV_ID_82599_SFP`).
pub const IXGBE_DEV_82599EB: u16 = 0x10FB;
/// X540-AT2 / X540-T2 (Linux `IXGBE_DEV_ID_X540T`).
pub const IXGBE_DEV_X540: u16 = 0x1528;
/// X540-T1, single port (Linux `IXGBE_DEV_ID_X540T1`).
pub const IXGBE_DEV_X540_T1: u16 = 0x1560;

// The rest of Linux's `board_82599` match table (ixgbe_main.c
// `ixgbe_pci_tbl`, IDs from ixgbe_type.h).
/// 82599 KX4 backplane.
pub const IXGBE_DEV_82599_KX4: u16 = 0x10F7;
/// 82599 KX4/KR combo backplane.
pub const IXGBE_DEV_82599_COMBO_BACKPLANE: u16 = 0x10F8;
/// 82599 CX4.
pub const IXGBE_DEV_82599_CX4: u16 = 0x10F9;
/// 82599 XAUI LOM.
pub const IXGBE_DEV_82599_XAUI_LOM: u16 = 0x10FC;
/// 82599 SFP+ embedded (X520 for OEM boards).
pub const IXGBE_DEV_82599_SFP_EM: u16 = 0x1507;
/// 82599 KX4 mezzanine.
pub const IXGBE_DEV_82599_KX4_MEZZ: u16 = 0x1514;
/// 82599 KR backplane.
pub const IXGBE_DEV_82599_KR: u16 = 0x1517;
/// 82599 T3 LOM (TN1010 10GBASE-T PHY).
pub const IXGBE_DEV_82599_T3_LOM: u16 = 0x151C;
/// 82599 SFP+ with FCoE.
pub const IXGBE_DEV_82599_SFP_FCOE: u16 = 0x1529;
/// 82599 backplane with FCoE.
pub const IXGBE_DEV_82599_BACKPLANE_FCOE: u16 = 0x152A;
/// 82599 SFP+ quad-port (X520-QDA1 class).
pub const IXGBE_DEV_82599_SFP_SF_QP: u16 = 0x154A;
/// 82599 SFP+ (X520-DA2 second SKU).
pub const IXGBE_DEV_82599_SFP_SF2: u16 = 0x154D;
/// 82599 LS (fixed optics).
pub const IXGBE_DEV_82599_LS: u16 = 0x154F;
/// 82599EN SFP+ (X520-DA1 OCP).
pub const IXGBE_DEV_82599EN_SFP: u16 = 0x1557;
/// 82599 QSFP+ (the module's I2C bus is shared, arbitrated on SDP0/SDP1).
pub const IXGBE_DEV_82599_QSFP_SF_QP: u16 = 0x1558;
/// X550 (10G base-T copper).
pub const IXGBE_DEV_X550: u16 = 0x1563;
/// X550EM_x (10G SFP+).
pub const IXGBE_DEV_X550EM_X: u16 = 0x15AB;

/// X550EM_A 1G_T — EEE-capable via the FW-PHY transport
/// (Linux `ixgbe_set_eee_capable`; DID from Linux
/// `ixgbe_type.h`). A different part from X550EM_X
/// (0x15AB): same vendor, different device id. Note
/// 0x15E4 under vendor 0x1022 is AMD's MP2 — the PCI
/// match is vendor+device, so there is no conflict.
pub const IXGBE_DEV_X550EM_A_1G_T: u16 = 0x15E4;
/// X550EM_A 1G_T_L — EEE-capable via FW-PHY (Linux).
pub const IXGBE_DEV_X550EM_A_1G_T_L: u16 = 0x15E5;
/// E610 backplane — EEE-capable via ACI (Linux).
pub const IXGBE_DEV_E610_BACKPLANE: u16 = 0x57AE;
/// E610 SFP — EEE-capable via ACI (Linux).
pub const IXGBE_DEV_E610_SFP: u16 = 0x57AF;
/// E610 10G_T — EEE-capable via ACI (Linux).
pub const IXGBE_DEV_E610_10G_T: u16 = 0x57B0;
/// E610 2.5G_T — EEE-capable via ACI (Linux).
pub const IXGBE_DEV_E610_2_5G_T: u16 = 0x57B1;

const ALL_DEV_IDS: &[u16] = &[
    IXGBE_DEV_82599EB,
    IXGBE_DEV_X540,
    IXGBE_DEV_X540_T1,
    IXGBE_DEV_82599_KX4,
    IXGBE_DEV_82599_COMBO_BACKPLANE,
    IXGBE_DEV_82599_CX4,
    IXGBE_DEV_82599_XAUI_LOM,
    IXGBE_DEV_82599_SFP_EM,
    IXGBE_DEV_82599_KX4_MEZZ,
    IXGBE_DEV_82599_KR,
    IXGBE_DEV_82599_T3_LOM,
    IXGBE_DEV_82599_SFP_FCOE,
    IXGBE_DEV_82599_BACKPLANE_FCOE,
    IXGBE_DEV_82599_SFP_SF_QP,
    IXGBE_DEV_82599_SFP_SF2,
    IXGBE_DEV_82599_LS,
    IXGBE_DEV_82599EN_SFP,
    IXGBE_DEV_82599_QSFP_SF_QP,
    IXGBE_DEV_X550,
    IXGBE_DEV_X550EM_X,
    IXGBE_DEV_X550EM_A_1G_T,
    IXGBE_DEV_X550EM_A_1G_T_L,
    IXGBE_DEV_E610_BACKPLANE,
    IXGBE_DEV_E610_SFP,
    IXGBE_DEV_E610_10G_T,
    IXGBE_DEV_E610_2_5G_T,
];

/// The X550, X550EM and E610 functions. `ixgbe.ko` does not bind these
/// (`module_hw::MODULE_DEV_IDS` is the 82599/X540 set), so the built-in
/// driver keeps them under `module-only`.
const BUILTIN_ONLY_DEV_IDS: &[u16] = &[
    IXGBE_DEV_X550,
    IXGBE_DEV_X550EM_X,
    IXGBE_DEV_X550EM_A_1G_T,
    IXGBE_DEV_X550EM_A_1G_T_L,
    IXGBE_DEV_E610_BACKPLANE,
    IXGBE_DEV_E610_SFP,
    IXGBE_DEV_E610_10G_T,
    IXGBE_DEV_E610_2_5G_T,
];

/// Whether the built-in driver claims `did`. With `module-only` an
/// early-loaded `ixgbe.ko` owns the 82599/X540 ids and the built-in driver
/// claims only [`BUILTIN_ONLY_DEV_IDS`].
fn claimed_by_builtin(did: u16) -> bool {
    !cfg!(feature = "module-only") || BUILTIN_ONLY_DEV_IDS.contains(&did)
}

// ── Register offsets (BAR0) ────────────────────────────────────────
// 82599 §8.2.

pub(crate) const REG_CTRL: u64 = 0x00000;
pub(crate) const REG_STATUS: u64 = 0x00008;
pub(crate) const REG_CTRL_EXT: u64 = 0x00018;
pub(crate) const REG_EERD: u64 = 0x10010;

pub(crate) const REG_EICR: u64 = 0x00800;
pub(crate) const REG_EIMS: u64 = 0x00880;
pub(crate) const REG_EIMC: u64 = 0x00888;
pub(crate) const REG_GPIE: u64 = 0x00898;
pub(crate) const REG_EIAM: u64 = 0x00890;

// Extended interrupt-mask/auto-mask registers for vectors 32..63
// (datasheet §8.2; cross-checked against Linux ixgbe_type.h @
// cbbddb6: IXGBE_EIMS_EX / IXGBE_EIAM_EX).
pub(crate) const REG_EIMS_EX0: u64 = 0x00AA0;
pub(crate) const REG_EIMS_EX1: u64 = 0x00AA4;
pub(crate) const REG_EIAM_EX0: u64 = 0x00AD0;

// EIMS OTHER-cause bit (Linux IXGBE_EIMS_OTHER = IXGBE_EICR_OTHER).
pub(crate) const EIMS_OTHER_CAUSE: u32 = 1 << 31;

pub(crate) const REG_FCTRL: u64 = 0x05080;
pub(crate) const REG_RAL0: u64 = 0x0A200; // 82599 receive-address regs §8.2.3.7.9
pub(crate) const REG_RAH0: u64 = 0x0A204;
pub(crate) const REG_RXCTRL: u64 = 0x03000;
/// LINKS (82599 datasheet §8.2.3.22.20; the same offset Linux's
/// `IXGBE_LINKS` uses for 82599/X540/X550). Was 0x04200 — that is
/// PCS1GCFIG (§8.2.3.22.1), whose bit 30 is PCS_isolate, not
/// link-up, so every LINKS consumer (probe seed, resume refresh,
/// queue-0 pump observer) read a config bit that never moves with
/// the cable and carrier could never come up on silicon
/// (issue #791).
pub(crate) const REG_LINKS: u64 = 0x042A4;

// All queue registers come from queues::rx_queue_regs/tx_queue_regs
// (datasheet §8.2, stride 0x40 per queue); the tx/rx paths index
// them per queue, so no queue-0 tail-pointer constants remain.

// CTRL bits (§8.2.3.1.1): the reset bits live in `link.rs`.

// CTRL_EXT bits.
pub(crate) const CTRL_EXT_DRV_LOAD: u32 = 1 << 28;
/// The PF's reset is done, for its VFs (`IXGBE_CTRL_EXT_PFRSTD`).
const CTRL_EXT_PFRSTD: u32 = 0x0000_4000;
pub(crate) const CTRL_EXT_NS_DIS: u32 = 1 << 16;

// FCTRL bits.
pub(crate) const FCTRL_BAM: u32 = 1 << 10;
pub(crate) const FCTRL_UPE: u32 = 1 << 9;
pub(crate) const FCTRL_MPE: u32 = 1 << 8;

// RXCTRL bits.
pub(crate) const RXCTRL_RXEN: u32 = 1 << 0;

// LINKS bits (82599 datasheet §8.2.3.22.20).
pub(crate) const LINKS_UP: u32 = 1 << 30;
/// LINK_SPEED field (bits 29:28): 00b Reserved, 01b 100 Mb/s,
/// 10b 1 GbE, 11b 10 GbE. The field is MAC link speed, not a PHY
/// rate — no PHY work (#790) is needed to report it.
pub(crate) const LINKS_SPEED_MASK: u32 = 0b11 << 28;
pub(crate) const LINKS_SPEED_100: u32 = 0b01 << 28;
pub(crate) const LINKS_SPEED_1000: u32 = 0b10 << 28;
pub(crate) const LINKS_SPEED_10000: u32 = 0b11 << 28;

// RAH bits — Address-Valid; programmed when we plumb the MAC into RAH/RAL.
#[allow(dead_code)]
pub(crate) const RAH_AV: u32 = 1 << 31;

// EERD bits (§10.2.4.2).
pub(crate) const EERD_START: u32 = 1 << 0;
pub(crate) const EERD_DONE: u32 = 1 << 1;
pub(crate) const EERD_ADDR_SHIFT: u32 = 2;

// RXDCTL / TXDCTL.
pub(crate) const RXDCTL_ENABLE: u32 = 1 << 25;
pub(crate) const TXDCTL_ENABLE: u32 = 1 << 25;

// SRRCTL — bsize selector (1 KiB units), advanced descriptor type.
// DESCTYPE 001 (ADV_ONEBUF, Linux ixgbe_type.h:2462) selects advanced
// one-buffer descriptors; 000 (legacy) cannot report stripped VLAN
// tags (datasheet §7.1.6 requires DESCTYPE != 000 for advanced).
// `SRRCTL_BSIZE_2K` is used only by the x86_64-only test module
// (`ixgbe/tests.rs`, `#![cfg(target_arch = "x86_64")]`); production
// code programs SRRCTL via `mtu::srrctl_bsize(frame)` instead. Without
// this, aarch64 clippy reports the const as dead code (`-D warnings`).
#[allow(dead_code)]
pub(crate) const SRRCTL_BSIZE_2K: u32 = 2; // bits[4:0]
pub(crate) const SRRCTL_DESCTYPE_ADV_ONEBUF: u32 = 1 << 25;

// Advanced TX descriptor cmd_type_len bits (§7.2.3.2.4).
pub(crate) const ADVTXD_DTYP_DATA: u32 = 0x3 << 20;
pub(crate) const ADVTXD_DCMD_DEXT: u32 = 1 << 29;
pub(crate) const ADVTXD_DCMD_RS: u32 = 1 << 27;
pub(crate) const ADVTXD_DCMD_IFCS: u32 = 1 << 25;
pub(crate) const ADVTXD_DCMD_EOP: u32 = 1 << 24;
pub(crate) const ADVTXD_STAT_DD: u32 = 1 << 0;

// TX context / TSO descriptor bits.
// Source: Linux ixgbe_type.h §7.2.3.2.2 / ixgbe_main.c.
pub const ADVTXD_DTYP_CTXT: u32 = 0x2 << 20;
pub const ADVTXD_DCMD_TSE: u32 = 1 << 31;
/// VLAN Packet Enable: when set on a data descriptor, hardware
/// inserts the 802.1Q tag from the preceding context descriptor's
/// VLAN field (datasheet §7.2.3.2.4: VLE is DCMD bit 6, i.e. word
/// bit 30; Linux ixgbe_type.h: IXGBE_ADVTXD_DCMD_VLE 0x40000000).
pub const ADVTXD_DCMD_VLE: u32 = 1 << 30;
/// VLAN tag shift in the context descriptor's vlan_macip_lens word
/// (Linux ixgbe_type.h: IXGBE_ADVTXD_VLAN_SHIFT 16).
pub const ADVTXD_VLAN_SHIFT: u32 = 16;

/// TX watchdog timeout (Linux `dev->watchdog_timeo` is 5 s by
/// default, and igc's supervisor uses the same 5 s): a TX
/// descriptor posted longer ago than this with DD still clear is
/// a wedged ring, not congestion.
const TX_TIMEOUT_NS: u64 = 5_000_000_000;
/// VF mailbox poll cadence (10 ms).
const MAILBOX_POLL_NS: u64 = 10_000_000;
/// TSO frame cap for `tx()`: the advertised bound (see probe's
/// `max_tso_bytes`). The per-slot copy buffer is 10240 bytes (see
/// bring_up), so the 4096 cap is conservative, not slot-bound;
/// raising it is a separate change from the MTU lane (issue #802).
pub const TX_TSO_MAX_TX: usize = 4096;
/// TSO frame cap for `tx_frame()`: zero-copy, so the bound is the
/// per-descriptor data length (Linux ixgbe.h:
/// IXGBE_MAX_DATA_PER_TXD = 1 << 14). Larger TSO needs
/// multi-descriptor scatter, which this driver does not do yet.
pub const TX_TSO_MAX_TX_FRAME: usize = 16384;
pub const ADVTXD_POPTS_IXSM: u32 = 0x0100;
pub const ADVTXD_POPTS_TXSM: u32 = 0x0200;
pub(crate) const ADVTXD_PAYLEN_SHIFT: u32 = 14;
pub const ADVTXD_TUCMD_IPV4: u32 = 0x400;
pub const ADVTXD_TUCMD_L4T_TCP: u32 = 0x800;
pub(crate) const ADVTXD_TUCMD_L4T_UDP: u32 = 0x000;
pub(crate) const ADVTXD_L4LEN_SHIFT: u32 = 8;
pub const ADVTXD_MSS_SHIFT: u32 = 16;
pub(crate) const ADVTXD_MACLEN_SHIFT: u32 = 9;

/// Advanced TX context descriptor — precedes the data descriptor for
/// TSO and carries MSS / L4-len / TUCMD fields. Per ixgbe §7.2.3.2.2.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct AdvTxCtxtDesc {
    pub vlan_macip_lens: u32,
    pub seqnum_seed: u32,
    pub type_tucmd_mlhl: u32,
    pub mss_l4len_idx: u32,
}

// Ring lengths come from `QueueConfig::ring_len` (32 for the
// single-queue config, matching the old Stage-3/4 constants).
// RX_BUF_LEN is a buffer size, not a ring length: fixed at the
// family's max-frame size (issue #802), 10240 covers the 9732-byte
// max RX frame, so an MTU change never reallocates.
pub(crate) const RX_BUF_LEN: usize = mtu::RX_BUF_BYTES;

// ── Descriptor types ───────────────────────────────────────────────

#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct AdvTxDesc {
    pub addr: u64,
    pub cmd_type_len: u32,
    pub olinfo: u32,
}
const _: () = assert!(core::mem::size_of::<AdvTxDesc>() == 16);

impl AdvTxDesc {
    /// Pack the cmd_type_len field for a single-buffer EOP send with
    /// RS reporting and FCS insertion. `len` must fit in 16 bits
    /// (datasheet §7.2.3.2.4: DTALEN is 16 bits).
    pub fn ctrl_word(len: u16) -> u32 {
        (len as u32)
            | ADVTXD_DTYP_DATA
            | ADVTXD_DCMD_DEXT
            | ADVTXD_DCMD_RS
            | ADVTXD_DCMD_IFCS
            | ADVTXD_DCMD_EOP
    }
}

// ── Descriptor offload helpers ───────────────────────────────────────

impl AdvTxDesc {
    /// Build a TX data descriptor with TCP/UDP checksum offload.
    /// Only POPTS.TXSM is set (Linux `ixgbe_tx_olinfo_status`: TXSM
    /// for checksum offload, IXSM only for IPv4 TSO — the stack
    /// fills the IPv4 header checksum itself); PAYLEN is the full
    /// frame size. The hardware takes the checksum start/kind from
    /// the context descriptor (`AdvTxCtxtDesc::new_csum`) that must
    /// precede this descriptor.
    pub fn with_csum(addr: u64, len: u16) -> Self {
        AdvTxDesc {
            addr,
            cmd_type_len: Self::ctrl_word(len),
            olinfo: ((len as u32) << ADVTXD_PAYLEN_SHIFT) | ADVTXD_POPTS_TXSM,
        }
    }

    /// Build a TX data descriptor for TSO. The DCMD_TSE bit is added to
    /// `cmd_type_len`; the context descriptor carries the MSS and L4len.
    /// `len` is the full superframe length (DTALEN); `paylen` is the
    /// TCP payload length (datasheet §7.2.3.2.4: in TSO, PAYLEN is
    /// the payload size, not the frame size — the headers are
    /// accounted by MACLEN/IPLEN/L4LEN in the context descriptor).
    pub fn with_tso(addr: u64, len: u16, paylen: u32) -> Self {
        AdvTxDesc {
            addr,
            cmd_type_len: Self::ctrl_word(len) | ADVTXD_DCMD_TSE,
            olinfo: (paylen << ADVTXD_PAYLEN_SHIFT) | ADVTXD_POPTS_IXSM | ADVTXD_POPTS_TXSM,
        }
    }
}

impl AdvTxCtxtDesc {
    /// Build a TSO context descriptor for an IPv4/TCP frame.
    /// `mac_len` = Ethernet header length (usually 14).
    /// `ip_len`  = IP header length in bytes (usually 20).
    /// `l4_len`  = TCP header length in bytes (usually 20).
    /// `mss`     = maximum segment size in bytes.
    /// `vlan_tag` = 802.1Q tag to insert when the data descriptor
    /// carries VLE, else `None` (tag rides in vlan_macip_lens bits
    /// 31:16 per Linux ixgbe's ctxtdesc construction).
    pub fn new_tso_v4(
        mac_len: u8,
        ip_len: u8,
        l4_len: u8,
        mss: u16,
        vlan_tag: Option<u16>,
    ) -> Self {
        let mut vlan_macip_lens = (ip_len as u32) | ((mac_len as u32) << ADVTXD_MACLEN_SHIFT);
        if let Some(tag) = vlan_tag {
            vlan_macip_lens |= (tag as u32) << ADVTXD_VLAN_SHIFT;
        }
        let type_tucmd_mlhl =
            ADVTXD_DCMD_DEXT | ADVTXD_DTYP_CTXT | ADVTXD_TUCMD_IPV4 | ADVTXD_TUCMD_L4T_TCP;
        let mss_l4len_idx =
            ((l4_len as u32) << ADVTXD_L4LEN_SHIFT) | ((mss as u32) << ADVTXD_MSS_SHIFT);
        AdvTxCtxtDesc {
            vlan_macip_lens,
            seqnum_seed: 0,
            type_tucmd_mlhl,
            mss_l4len_idx,
        }
    }

    /// Build a checksum-offload context descriptor (Linux
    /// `ixgbe_tx_csum`): MACLEN is the bytes before the IP header
    /// (in-band tags included, a hardware-inserted tag excluded),
    /// IPLEN the IP header length, TUCMD.L4T the transport
    /// (`ADVTXD_TUCMD_L4T_TCP` / `ADVTXD_TUCMD_L4T_UDP`). Like Linux,
    /// TUCMD.IPV4 is not set: it only matters for IXSM and TSO.
    /// `vlan_tag` is the 802.1Q tag to insert when the data
    /// descriptor carries VLE.
    pub fn new_csum(mac_len: u8, ip_len: u8, l4t: u32, vlan_tag: Option<u16>) -> Self {
        let mut vlan_macip_lens = (ip_len as u32) | ((mac_len as u32) << ADVTXD_MACLEN_SHIFT);
        if let Some(tag) = vlan_tag {
            vlan_macip_lens |= (tag as u32) << ADVTXD_VLAN_SHIFT;
        }
        AdvTxCtxtDesc {
            vlan_macip_lens,
            seqnum_seed: 0,
            type_tucmd_mlhl: ADVTXD_DCMD_DEXT | ADVTXD_DTYP_CTXT | l4t,
            mss_l4len_idx: 0,
        }
    }

    /// Build a VLAN-insertion-only context descriptor (no
    /// segmentation, no checksum context): the tag rides in
    /// vlan_macip_lens bits 31:16, MACLEN is the driver-supplied
    /// Ethernet header (14 — the inserted tag is hardware-added,
    /// so it is NOT counted in MACLEN per datasheet §7.2.3.2.2's
    /// table: no SNAP + hardware VLAN gives MACLEN 14), and IPLEN
    /// is 0 (nothing in this context consumes header positions).
    /// The data descriptor must carry VLE for the tag to be used.
    pub fn new_vlan(vlan_tag: u16) -> Self {
        AdvTxCtxtDesc {
            vlan_macip_lens: ((vlan_tag as u32) << ADVTXD_VLAN_SHIFT)
                | ((14u32) << ADVTXD_MACLEN_SHIFT),
            seqnum_seed: 0,
            type_tucmd_mlhl: ADVTXD_DCMD_DEXT | ADVTXD_DTYP_CTXT,
            mss_l4len_idx: 0,
        }
    }
}

/// Parsed header lengths for a TSO frame (IPv4/TCP only).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct TsoHeaders {
    pub mac_len: u8,
    pub ip_len: u8,
    pub l4_len: u8,
}

/// Parse the Ethernet/IPv4/TCP header lengths of a TSO frame.
/// Returns the lengths the context descriptor needs
/// (MACLEN/IPLEN/L4LEN). Rejects anything that is not an
/// IPv4/TCP frame with sane header lengths — TSO for other
/// protocols, and TSO on an already-tagged frame, are follow-ups,
/// and sending a mis-parsed frame would segment garbage on
/// silicon. The caller supplies an untagged frame: with VLE
/// insertion the tag is hardware-added, so MACLEN stays 14.
/// `head` is the frame's leading bytes (at least the headers;
/// headers span at most 14 + 60 + 60 = 134 bytes) and `total_len`
/// is the full frame length, used for the truncation checks.
pub(crate) fn parse_tso_headers(head: &[u8], total_len: usize) -> Result<TsoHeaders, IxgbeError> {
    // Ethernet header (14) + min IPv4 (20) + min TCP (20).
    if total_len < 54 {
        return Err(IxgbeError::Other("tso frame too short"));
    }
    if head[12] == 0x81 && head[13] == 0x00 {
        return Err(IxgbeError::Other(
            "tso on VLAN-tagged frame: strip the tag or request vlan_tag insertion",
        ));
    }
    if head[12] != 0x08 || head[13] != 0x00 {
        return Err(IxgbeError::Other("tso requires IPv4"));
    }
    let ip = &head[14..];
    let ihl = (ip[0] & 0x0F) as usize;
    if ihl < 5 {
        return Err(IxgbeError::Other("tso bad IPv4 IHL"));
    }
    let ip_len = ihl * 4;
    if ip[9] != 6 {
        return Err(IxgbeError::Other("tso requires TCP"));
    }
    if total_len < 14 + ip_len + 20 {
        return Err(IxgbeError::Other("tso frame truncated"));
    }
    let tcp = &head[14 + ip_len..];
    let doff = (tcp[12] >> 4) as usize;
    if doff < 5 {
        return Err(IxgbeError::Other("tso bad TCP data offset"));
    }
    let l4_len = doff * 4;
    if total_len < 14 + ip_len + l4_len {
        return Err(IxgbeError::Other("tso frame truncated"));
    }
    Ok(TsoHeaders {
        mac_len: 14,
        ip_len: ip_len as u8,
        l4_len: l4_len as u8,
    })
}

/// Parsed header layout for a checksum-offload frame.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct CsumHeaders {
    /// Bytes before the IP header (Ethernet + in-band VLAN tags).
    pub mac_len: u8,
    /// IP header length in bytes.
    pub ip_len: u8,
    /// TUCMD.L4T for the transport.
    pub l4t: u32,
}

/// Parse the header layout the checksum context needs (Linux
/// `ixgbe_tx_csum` takes it from `skb_network_offset` /
/// `skb_checksum_start_offset`). Accepts Ethernet with up to two
/// in-band 802.1Q/802.1ad tags, then IPv4 (unfragmented) or IPv6
/// with TCP or UDP directly after the fixed header, matching
/// `kind`. IPv6 extension headers, IPv4 fragments, other
/// protocols and SCTP (no CRC32c offload here) are rejected
/// rather than sent with the checksum at a guessed offset. `head`
/// is the frame's leading bytes; `total_len` the full length.
pub(crate) fn parse_csum_headers(
    head: &[u8],
    total_len: usize,
    kind: L4CsumKind,
) -> Result<CsumHeaders, IxgbeError> {
    let bad = IxgbeError::Other("csum offload: unsupported or malformed headers");
    let byte = |i: usize| head.get(i).copied().ok_or(bad);
    let mut ip = 14;
    let mut ether = u16::from_be_bytes([byte(12)?, byte(13)?]);
    for _ in 0..2 {
        if ether != 0x8100 && ether != 0x88A8 {
            break;
        }
        ether = u16::from_be_bytes([byte(ip + 2)?, byte(ip + 3)?]);
        ip += 4;
    }
    let (ip_len, proto) = match ether {
        0x0800 => {
            let v = byte(ip)?;
            let ihl = (v & 0x0F) as usize * 4;
            // MF or a non-zero fragment offset: the L4 checksum
            // covers the whole datagram, not this fragment.
            let frag = u16::from_be_bytes([byte(ip + 6)?, byte(ip + 7)?]) & 0x3FFF;
            if v >> 4 != 4 || ihl < 20 || frag != 0 {
                return Err(bad);
            }
            (ihl, byte(ip + 9)?)
        }
        0x86DD => {
            if byte(ip)? >> 4 != 6 {
                return Err(bad);
            }
            (40, byte(ip + 6)?)
        }
        _ => return Err(bad),
    };
    let (l4t, csum_end) = match (kind, proto) {
        // TCP checksum field at offset 16.
        (L4CsumKind::Tcp, 6) => (ADVTXD_TUCMD_L4T_TCP, 18),
        // UDP checksum field at offset 6.
        (L4CsumKind::Udp, 17) => (ADVTXD_TUCMD_L4T_UDP, 8),
        _ => return Err(bad),
    };
    if total_len < ip + ip_len + csum_end {
        return Err(bad);
    }
    Ok(CsumHeaders {
        mac_len: ip as u8,
        ip_len: ip_len as u8,
        l4t,
    })
}

/// Write an MTU program to live queues: MAXFRS (the device-wide RX
/// length limit) and per-queue SRRCTL (same full-word write
/// bring-up/resume use). The pools are fixed at the max-frame size,
/// so no queue disable is needed, but the order matters: while
/// MAXFRS admits frames longer than BSIZEPKT, such a frame spills
/// over several descriptors (dropped as a non-EOP chain by the RX
/// paths). So when `raising`, SRRCTL grows first and MAXFRS
/// follows; when lowering, MAXFRS shrinks first and SRRCTL follows.
pub(crate) fn program_mtu_regs<B: RegBank>(
    bank: &mut B,
    num_rx: usize,
    program: mtu::MtuProgram,
    raising: bool,
) {
    if !raising {
        bank.write32(vmdq::REG_MAXFRS, program.maxfrs);
    }
    for q in 0..num_rx {
        let rxq = queues::rx_queue_regs(q).expect("validated queue count is in range");
        bank.write32(
            rxq.srrctl,
            program.srrctl_bsize | SRRCTL_DESCTYPE_ADV_ONEBUF,
        );
    }
    if raising {
        bank.write32(vmdq::REG_MAXFRS, program.maxfrs);
    }
}

/// Plan the descriptor pair for one transmit: optional context
/// descriptor (TSO, checksum offload and/or VLAN insertion) +
/// data descriptor.
/// Callers enforce their own length bound first (`tx`: copy-buffer
/// bound, `tx_frame`: per-descriptor bound); `frame_len` fits u16
/// by construction of those bounds. `head` is the frame's leading
/// bytes (see `parse_tso_headers`); `tx()` passes the whole frame,
/// `tx_frame()` a stack copy of the header region.
///
/// Checksum offload always gets its own context descriptor (Linux
/// `ixgbe_tx_csum` emits one per frame): TXSM consumes the
/// MACLEN/IPLEN/L4T of whatever context the queue holds
/// (datasheet Table 7.35), so relying on the loaded one would
/// checksum at the offsets of the last TSO/VLAN frame, or at the
/// reset values.
///
/// `itd` is the frame's IPsec context ([`ipsec::TxData`]): its fields
/// join the context descriptor, which `CC` makes mandatory, and the data
/// descriptor asks for the security block (`ipsec::TX_OLINFO`). The
/// stack segments no ESP, so TSO with IPsec is refused.
fn tx_plan(
    phys: u64,
    frame_len: usize,
    head: &[u8],
    meta: &TxMeta,
    itd: Option<ipsec::TxData>,
) -> Result<(Option<AdvTxCtxtDesc>, AdvTxDesc), IxgbeError> {
    if itd.is_some() && meta.tso_mss.is_some() {
        return Err(IxgbeError::Other("ixgbe: TSO of an ESP frame"));
    }
    let tso = match meta.tso_mss {
        Some(0) => return Err(IxgbeError::Other("tso mss is zero")),
        Some(mss) => Some((mss, parse_tso_headers(head, frame_len)?)),
        None => None,
    };
    let csum = match (tso, meta.csum_l4) {
        (None, Some(kind)) => Some(parse_csum_headers(head, frame_len, kind)?),
        _ => None,
    };
    let mut ctxt = match (tso, csum, meta.vlan_tag) {
        (Some((mss, h)), _, tag) => Some(AdvTxCtxtDesc::new_tso_v4(
            h.mac_len, h.ip_len, h.l4_len, mss, tag,
        )),
        (None, Some(c), tag) => Some(AdvTxCtxtDesc::new_csum(c.mac_len, c.ip_len, c.l4t, tag)),
        (None, None, Some(tag)) => Some(AdvTxCtxtDesc::new_vlan(tag)),
        (None, None, None) => None,
    };
    if let Some(d) = itd {
        match ctxt.as_mut() {
            Some(c) => d.apply(c),
            None => {
                let mac_len = narf_net::xfrm::device::l2_len(head);
                ctxt = Some(d.bare_ctxt(mac_len as u8));
            }
        }
    }
    let len = frame_len as u16;
    let mut desc = if let Some((_, h)) = tso {
        // PAYLEN is the TCP payload, not the frame (datasheet
        // §7.2.3.2.4: in TSO, PAYLEN defines the payload size).
        let hdr = h.mac_len as usize + h.ip_len as usize + h.l4_len as usize;
        AdvTxDesc::with_tso(phys, len, (frame_len - hdr) as u32)
    } else if csum.is_some() {
        AdvTxDesc::with_csum(phys, len)
    } else {
        AdvTxDesc {
            addr: phys,
            cmd_type_len: AdvTxDesc::ctrl_word(len),
            // PAYLEN field at bits [31:14] of olinfo (§7.2.3.2.4);
            // single-send PAYLEN is the full frame size.
            olinfo: (frame_len as u32) << 14,
        }
    };
    if meta.vlan_tag.is_some() {
        desc.cmd_type_len |= ADVTXD_DCMD_VLE;
    }
    if itd.is_some() {
        desc.olinfo |= ipsec::TX_OLINFO;
    }
    Ok((ctxt, desc))
}

// ── EEPROM decode helper (Stage 2) ─────────────────────────────────

/// Decode the EEPROM "data" word out of an EERD register value.
/// The 82599 datasheet (§10.2.4.2.1) places the read-result in
/// bits [31:16].
pub fn eeprom_decode(eerd: u32) -> u16 {
    (eerd >> 16) as u16
}

/// Pack a 16-bit EEPROM address into a START-bit-set EERD write.
pub fn eerd_start(addr: u16) -> u32 {
    ((addr as u32) << EERD_ADDR_SHIFT) | EERD_START
}

// ── Errors ─────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IxgbeError {
    BarMapFailed,
    NoMemory,
    UnsupportedDevice,
    /// CTRL.RST never cleared.
    ResetTimeout,
    /// EERD.DONE never set.
    EepromTimeout,
    /// Caller passed a frame larger than 1518 bytes.
    FrameTooLong,
    /// TX descriptor never completed.
    TxTimeout,
    /// MSI-X capability not present / could not be enabled.
    MsixUnavailable,
    /// SR-IOV bus-half failure (`narf_bus::sriov::enable_sriov` /
    /// `disable_sriov`).
    SriovBus(narf_bus::sriov::SriovError),
    /// `sriov_enable` with no probe-retained bus authority
    /// (fixture-built instance).
    SriovNoAuthority,
    /// Catch-all.
    Other(&'static str),
}

impl From<eee::EeeLiveError> for IxgbeError {
    fn from(e: eee::EeeLiveError) -> Self {
        match e {
            eee::EeeLiveError::NotCapable => IxgbeError::UnsupportedDevice,
            other => IxgbeError::Other(other.as_str()),
        }
    }
}

// ── Driver state ───────────────────────────────────────────────────

/// One TX queue's DMA ring state. Index = queue number.
pub(crate) struct TxQueueState {
    pub(crate) tx_ring: DmaBuffer,
    /// Persistent per-slot TX frame buffers (audit #4 — pre-fix
    /// `tx()` did `alloc_coherent(4096)` per frame and dropped it
    /// on return). Indexed by descriptor slot.
    pub(crate) tx_pool: Vec<DmaBuffer>,
    pub(crate) tx_tail: IrqSafeSpinLock<u32>,
    /// Cycle counter at which each TX slot was posted (`0` = no
    /// descriptor outstanding), indexed by descriptor slot. The
    /// watchdog treats an aged entry as a wedged ring. Stamped by
    /// `tx_on_queue` / `tx_frame_on_queue` under the tail lock once
    /// the TDT doorbell has rung, cleared when the slot's DD bit
    /// sets (by the poster, or by the next post's reclaim when the
    /// poster had already given up), and by recovery.
    pub(crate) tx_posted_at: IrqSafeSpinLock<Vec<u64>>,
    /// What each outstanding post holds until hardware is done with
    /// it, indexed like `tx_posted_at` by its data-descriptor slot
    /// (Linux `struct ixgbe_tx_buffer`). Lock order: `tx_tail`, then
    /// `tx_posted_at`, then this.
    pub(crate) tx_holds: IrqSafeSpinLock<Vec<TxSlotHold>>,
    /// ATR sample counter (Linux `ring->atr_count`): incremented on
    /// every TX frame while ATR sampling is enabled, reset when a
    /// sample is taken. Per queue — the sample decision and the
    /// filter's queue binding both belong to the transmitting queue.
    pub(crate) atr_count: AtomicU32,
}

/// One outstanding TX post's hold on the ring (Linux
/// `ixgbe_tx_buffer`: `next_to_watch` + `skb`). Meaningful while the
/// slot's `tx_posted_at` stamp is set.
#[derive(Default)]
pub(crate) struct TxSlotHold {
    /// Descriptors the post occupies, ending at this slot: 1, or 2
    /// with a context descriptor in front.
    pub(crate) descs: u8,
    /// A zero-copy frame whose DD poll gave up: the descriptor still
    /// points at its buffer, so the buffer stays alive until hardware
    /// completes the descriptor or a reset stops the queue (Linux
    /// keeps the skb until `ixgbe_clean_tx_irq` / `ixgbe_clean_tx_ring`).
    pub(crate) frame: Option<Frame>,
}

impl TxSlotHold {
    /// An empty hold table for a ring of `ring_len` descriptors.
    pub(crate) fn table(ring_len: usize) -> Vec<Self> {
        (0..ring_len).map(|_| Self::default()).collect()
    }
}

impl TxQueueState {
    /// True once hardware wrote back DD on data descriptor `slot`
    /// (advanced write-back: status in olinfo, byte 12).
    fn desc_done(&self, slot: usize) -> bool {
        // SAFETY: coherent TX ring mapped for the queue's lifetime;
        // `slot < ring_len` at every caller, so the aligned dword lies
        // inside descriptor `slot`.
        let status = u32::from_le(unsafe {
            core::ptr::read_volatile(self.tx_ring.cpu_ptr_at::<u32>((slot * 16 + 12) as u64))
        });
        status & ADVTXD_STAT_DD != 0
    }

    /// Linux `ixgbe_clean_tx_irq` + `ixgbe_maybe_stop_tx` for the
    /// synchronous ring, run under `tx_tail` before a post writes a
    /// descriptor or a buffer. Clears the post time of every post
    /// hardware completed after its sender stopped waiting, moves
    /// into `released` each held frame hardware is done with (the
    /// caller drops them once its locks are gone), and reports
    /// whether `needed` more descriptors fit. Hardware completes a
    /// queue's descriptors in order, so the posts still outstanding
    /// are the newest, ending just before the tail; the new post fits
    /// when it and they leave one descriptor free
    /// (`IXGBE_DESC_UNUSED`: the tail must never lap the head, or it
    /// would overwrite descriptors and buffers hardware still owns).
    fn reclaim_for_post(&self, needed: usize, released: &mut Vec<Frame>) -> bool {
        let mut posted = self.tx_posted_at.lock();
        let mut holds = self.tx_holds.lock();
        let mut in_flight = 0usize;
        for (slot, (stamp, hold)) in posted.iter_mut().zip(holds.iter_mut()).enumerate() {
            if *stamp != 0 && !self.desc_done(slot) {
                in_flight += usize::from(hold.descs);
                continue;
            }
            *stamp = 0;
            if let Some(frame) = hold.frame.take() {
                released.push(frame);
            }
        }
        in_flight + needed < posted.len()
    }

    /// True while a post is outstanding: stamped and DD still clear.
    fn tx_pending(&self) -> bool {
        self.tx_posted_at
            .lock()
            .iter()
            .enumerate()
            .any(|(slot, &stamp)| stamp != 0 && !self.desc_done(slot))
    }
}

impl core::fmt::Debug for TxQueueState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TxQueueState")
            .field("tx_pool_len", &self.tx_pool.len())
            .finish_non_exhaustive()
    }
}

/// One RX queue's DMA ring state. Index = queue number.
pub(crate) struct RxQueueState {
    pub(crate) rx_ring: DmaBuffer,
    /// The DMA buffer currently armed in each RX descriptor slot. Zero-copy RX
    /// (`rx_recv_frame`) hands a filled buffer to the stack as a `Frame` and
    /// swaps a fresh buffer into its slot, so the set rotates rather than
    /// staying fixed — hence the lock (the RX pump mutates it).
    pub(crate) rx_slots: IrqSafeSpinLock<Vec<DmaBuffer>>,
    pub(crate) rx_head: IrqSafeSpinLock<u32>,
    /// Dropping a non-EOP descriptor chain through its EOP
    /// descriptor (see `rxdesc::rx_accept`). Read and written only
    /// under `rx_head`; reset with it when the ring is rebuilt.
    pub(crate) rx_discard: AtomicBool,
}

impl RxQueueState {
    /// Whether the completed descriptor `desc` holds a frame to
    /// deliver (`rxdesc::rx_accept`). Call with `rx_head` held.
    fn accept_desc(&self, desc: &AdvRxDescWb) -> bool {
        let mut discarding = self.rx_discard.load(Ordering::Relaxed);
        let ok = rx_accept(&mut discarding, desc.status_error);
        self.rx_discard.store(discarding, Ordering::Relaxed);
        ok
    }

    /// The completed write-back of RX slot `slot`, or `None` while
    /// hardware still owns it. DD-first, see [`AdvRxDescWb::sample`].
    fn completed_desc(&self, slot: usize) -> Option<AdvRxDescWb> {
        AdvRxDescWb::sample(|word| {
            // SAFETY: coherent RX ring mapped for the queue's lifetime;
            // `slot < ring_len` at every caller and `word` is 0 or 1, so
            // the aligned qword lies inside descriptor `slot`.
            u64::from_le(unsafe {
                core::ptr::read_volatile(
                    self.rx_ring
                        .cpu_ptr_at::<u64>((slot * 16 + word * 8) as u64),
                )
            })
        })
    }
}

impl core::fmt::Debug for RxQueueState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RxQueueState")
            .field("rx_slots_len", &self.rx_slots.lock().len())
            .finish_non_exhaustive()
    }
}

/// True when any posted TX descriptor has waited longer than
/// `timeout` cycles with DD still clear — the ring is wedged (igc
/// `Queue::stalled` shape, per-slot so a later post cannot mask
/// an older stuck one). Factored pure so the fixture pins the
/// decision the watchdog uses.
fn tx_stalled(posted_at: &[u64], now: u64, timeout: u64) -> bool {
    posted_at
        .iter()
        .any(|&posted| posted != 0 && now.saturating_sub(posted) > timeout)
}

/// Clear a slot's post time only if it still holds the stamp this
/// post recorded: a later post to the same slot (after wraparound)
/// must not have its stamp wiped by the earlier post's completion.
fn tx_note_completed(posted_at: &mut [u64], slot: usize, stamped: u64) {
    if posted_at[slot] == stamped {
        posted_at[slot] = 0;
    }
}

pub struct Ixgbe {
    dma_device: narf_io::DmaDevice,
    pub(crate) mmio: MmioRegion,
    /// Per-queue TX ring state, indexed by queue number; length
    /// `queue_config.num_tx`. `tx_queues[0]` is the queue-0 state
    /// the pre-multi-queue driver held as flat fields.
    pub(crate) tx_queues: Vec<TxQueueState>,
    /// Per-queue RX ring state, indexed by queue number; length
    /// `queue_config.num_rx`.
    pub(crate) rx_queues: Vec<RxQueueState>,
    /// Stack-facing RX mirror producer, shared by all RX pumps.
    /// `Producer` is single-owner + `!Sync`, so multi-queue fan-in
    /// goes through this lock; `try_send` is non-blocking, so a
    /// full/closed ring drops the mirror copy, never the stack's
    /// packet — the same semantics as the single-pump path.
    pub(crate) rx_mirror: IrqSafeSpinLock<Producer<Frame, RX_RING_N>>,
    /// MAC read from the EEPROM at bring-up.
    pub mac: [u8; 6],
    /// True after the MAC was successfully programmed into RAH/RAL
    /// and LINKS reports up. Locked: resume() refreshes it via &self.
    pub link_up: IrqSafeSpinLock<bool>,
    /// Recorded device id (drives `name()`).
    pub did: u16,
    /// PCI subsystem device id (Linux `pdev->subsystem_device`): the
    /// 82599 WoL rule is per board.
    pub subsystem_id: u16,
    /// Programmed MTU (payload bytes), issue #802. Probe default
    /// 1500; changed only by [`Ixgbe::set_mtu`], which reprograms
    /// MAXFRS + per-queue SRRCTL before storing it.
    pub mtu: IrqSafeSpinLock<u32>,
    /// LAN id: the PCI function number (Linux
    /// `ixgbe_set_lan_id_multi_port_pcie` sets
    /// `bus->lan_id = bus->func` for these parts). The
    /// FW-PHY host-interface commands and the ACI
    /// commands carry it as the port number. Non-PCIe
    /// (MMIO) devices report 0.
    pub lan_id: u8,
    /// Live queue configuration: the counts `tx_queues` /
    /// `rx_queues` were built for, and the ring length their rings
    /// use. `bring_up` builds 1/1; `bring_up_with_config` builds
    /// any validated config (up to 64/64).
    pub queue_config: queues::QueueConfig,
    /// Programmed RSS state, if `configure_rss` ran.
    pub rss_cfg: IrqSafeSpinLock<Option<rss::IxgbeRss>>,
    /// Programmed DCB state, if `configure_dcb` ran.
    pub dcb_cfg: IrqSafeSpinLock<Option<dcb::DcbConfig>>,
    /// Programmed VLAN filter, if `configure_vlan` ran.
    pub vlan_filter: IrqSafeSpinLock<Option<vlan::VlanFilter>>,
    /// RX queues with VLAN stripping (RXDCTL.VME) on, bit `q` per
    /// queue, as `set_vlan_strip` left them. A reset clears every
    /// RXDCTL, so `recover` and `resume` replay it (Linux reapplies
    /// `ixgbe_vlan_strip_enable` from `ixgbe_set_rx_mode` on every
    /// `ixgbe_up`).
    vlan_strip: IrqSafeSpinLock<u128>,
    /// Programmed VMDq config, if `configure_vmdq` ran.
    pub vmdq_cfg: IrqSafeSpinLock<Option<vmdq::VmdqConfig>>,
    /// IPsec SA tables (Linux `adapter->ipsec`): `Some` once
    /// [`Ixgbe::init_ipsec_offload`] found the security block. Taken
    /// after `vf_table` and never held across another device lock.
    pub(crate) ipsec: IrqSafeSpinLock<Option<ipsec::IpsecTables>>,
    /// Per-VF PF-side mailbox state, owned by the mailbox pump
    /// ([`Ixgbe::vt_mailbox_pump_step`]). Fresh at bring-up; reset
    /// by `configure_vmdq` so a VT re-enable starts from a clean
    /// VF epoch instead of inheriting stale MACs / API versions.
    pub vf_table: IrqSafeSpinLock<vmdq::VfTable>,
    /// Wired SR-IOV geometry from the bus half
    /// (`narf_bus::sriov::SriovEnabled`), `None` while SR-IOV is
    /// off. Set only by [`Ixgbe::sriov_enable_with`] after both
    /// halves succeed, cleared only by [`Ixgbe::sriov_disable_with`];
    /// the VF enumeration lane reads the VF offset/stride/BAR
    /// geometry from here. Never held across the `vmdq_cfg` lock.
    sriov: IrqSafeSpinLock<Option<narf_bus::sriov::SriovEnabled>>,
    /// Probe-retained bus authority for the SR-IOV config-space
    /// half: the PF's `BusDevice` plus a copy of probe's
    /// `Cap<BusDeviceCap, Write>` (the cap `enable_sriov` requires;
    /// its doc says the caller must have claimed the capability).
    /// Per-instance, not a module static, so a second PF keeps its
    /// own authority (issue #795 shape). `None` in fixtures, which
    /// drive the admin path through `sriov_enable_with` with a fake
    /// bus half instead.
    sriov_auth: IrqSafeSpinLock<Option<(BusDevice, Cap<BusDeviceCap, Write>)>>,
    /// FCoE RX queues programmed by `configure_fcoe`, if it ran
    /// (empty = not configured). The queue list is the FCRETA
    /// round-robin set; DDP contexts themselves are consumer
    /// state (no FCoE consumer in-tree) and live in `fcoe`.
    pub fcoe_queues: IrqSafeSpinLock<Vec<u32>>,
    /// Persistent Flow Director state (init config, input masks,
    /// IP6AT address, recorded filters) for restore after reinit /
    /// reset / resume. Recorded by the `configure_fdir*` / add
    /// methods; replayed by `fdir_restore` and `fdir_reinit`.
    pub fdir_state: IrqSafeSpinLock<fdir::FdirState>,
    /// ATR sample rate (Linux `adapter->atr_sample_rate`, default 20):
    /// sample a SYN, or every Nth TX frame. Copied per ring at
    /// configure time in Linux; here the adapter value is read
    /// directly. Zero disables sampling. No ethtool tunable — as in
    /// Linux.
    pub(crate) atr_sample_rate: AtomicU32,
    /// Armed WoL config, if `configure_wol` ran and was not disarmed.
    pub wol_armed: IrqSafeSpinLock<Option<wol::WolConfig>>,
    /// The filters that a system sleep arms (`adapter->wol`): what ethtool
    /// asked for last, the magic packet before that.
    pub wol: IrqSafeSpinLock<wol::WolConfig>,
    /// Programmed EEE state, if `configure_eee` ran. Always `None`
    /// on the non-capable in-tree device ids (82599EB, X540,
    /// X550, X550EM_X): Linux marks none of them
    /// EEE-capable, so `configure_eee` returns
    /// `UnsupportedDevice` before storing anything (see
    /// `eee.rs`).
    pub eee_state: IrqSafeSpinLock<Option<eee::EeeState>>,
    /// Board WoL capability record for X540-and-newer parts
    /// (Linux EEPROM-cap rule, see wol.rs `WolBoardCap`).
    /// Probe populates it from EEPROM word 0x2c (issue #1266);
    /// default opts nothing in; the board/platform layer may
    /// override it via `set_wol_board_cap`.
    pub wol_board_cap: IrqSafeSpinLock<wol::WolBoardCap>,
    /// True while the datapath is quiesced (suspend/detach): tx/rx
    /// paths refuse work instead of feeding a stopped device.
    pub quiesced: IrqSafeSpinLock<bool>,
    /// 82599/X540 port facts fixed at probe, plus the AUTOC values
    /// the first reset saved and later resets restore.
    pub(crate) mac_info: IrqSafeSpinLock<link::MacInfo>,
    /// Link-service state (SFP+ module, PHY, link). The link task
    /// copies it out, runs a step without the lock, and stores it
    /// back.
    pub(crate) link_state: IrqSafeSpinLock<link::LinkState>,
    /// Set by a reset (`recover`, `resume`): the link task redoes the
    /// SFP+ and link setup the reset wiped on its next tick.
    pub(crate) relink: AtomicBool,
    /// True while the link task is inside a step. `recover` refuses
    /// to reset under it, and the task skips a tick while
    /// `recovering`, so the two never drive the MAC at once.
    link_busy: AtomicBool,
    /// Accept SFP+ optics that are neither Intel's nor allowed by the
    /// NVM (Linux's `allow_unsupported_sfp` module parameter). Off by
    /// default.
    allow_unsupported_sfp: AtomicBool,
    /// MSI-X entry 0, carrying the "other" causes (LSC, SDP, thermal,
    /// ECC) to the link task. `None` when MSI-X could not be enabled,
    /// in fixtures, and on non-82599/X540 MACs: the task then polls.
    link_irq: IrqSafeSpinLock<Option<LinkIrq>>,
    /// The link IRQ's CPU vector, 0 for none (polled). Read by the
    /// link task without the `link_irq` lock.
    link_vector: AtomicU8,
    /// A pause change (`set_pause_params`) for the link task to
    /// apply: (requested mode, negotiation disabled).
    pause_request: IrqSafeSpinLock<Option<(fc::FcMode, bool)>>,
    /// The flow-control thresholds depend on state that changed (MTU,
    /// DCB): the link task reprograms them on its next pass.
    fc_dirty: AtomicBool,
    tx_timeouts: AtomicU64,
    /// Controller resets performed by [`Ixgbe::recover`].
    tx_resets: AtomicU64,
    /// Set while [`Ixgbe::recover`] owns the reset sequence: TX
    /// posts fail fast and RX receives return nothing instead of
    /// racing the ring reprogram (a post landing mid-reset could be
    /// zeroed with the stale ring or never rung). Both re-check it
    /// under their ring lock, which `recover` takes once after
    /// raising it.
    recovering: AtomicBool,
    /// TX ring epoch, advanced by [`Ixgbe::recover`] on every
    /// recovery. A `tx_on_queue` / `tx_frame_on_queue` whose DD
    /// poll straddles a reset sees DD set because the reset zeroed
    /// the ring and a later frame completed on the reused slot —
    /// not because its frame went out. The epoch distinguishes a
    /// real completion from a reset, so that caller reports
    /// `TxTimeout` instead of a success it did not earn.
    tx_epoch: AtomicU64,
    /// PCI address of the function this instance drives. Probe
    /// refuses a second bind of the same live address (issue #795):
    /// two `Ixgbe`s for one chip would drive one set of rings.
    pub addr: narf_bus::BusAddr,
    /// Interface name `publish_netdev_with_context` assigned this
    /// instance (`eth%d`). Per-instance (i40e/igc pattern): the old
    /// module-level `IXGBE_IFNAME` static could only name one NIC.
    ifname: crate::publish::IfName,
    /// MSI-X table enabled by the queue-vector paths
    /// (`enable_msix_vector`, `enable_msix_queue_vectors`). The link
    /// interrupt is `link_irq`.
    pub(crate) msix: Option<MsixTable>,
    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    /// PTP clock state (#4076): hwtstamp config + dialed frequency.
    ptp: IrqSafeSpinLock<PtpState>,
    /// Registered PHC index (`/dev/ptpN`), -1 before probe registers
    /// it / after detach unregisters it.
    phc_index: AtomicI32,
}

/// ixgbe PTP clock state (Linux `ixgbe_ptp.c`): the SYSTIM block
/// at `0xb600` driven through [`ptp`], registered as a PHC at
/// probe so `/dev/ptpN` and ethtool `ts_info` report a real clock
/// index. TX/RX packet-timestamp capture delivers through the
/// TSYNC register pair (`ptp_reserve_tx`/`ptp_take_timestamp`/
/// `ptp_rx_timestamp_ns`, #4076).
#[derive(Debug)]
struct PtpState {
    config: narf_net::nic::TimestampConfig,
    ppb: i32,
    /// Outstanding TX timestamp request (cookie, monotonic start):
    /// the TSYNC block has one TXSTMP register pair, so one request
    /// at a time (Linux `ptp_tx_skb`).
    pending_tx: Option<(u64, u64)>,
    /// Completed/cancelled TX timestamp events awaiting
    /// `take_timestamp` (Linux `skb_complete_tx_timestamp` queue).
    events: alloc::collections::VecDeque<narf_net::nic::Timestamp>,
    /// Requests dropped because the register was busy
    /// (Linux `tx_hwtstamp_skipped`).
    skipped: u64,
    /// Requests that timed out waiting for TXSTMP valid
    /// (Linux `tx_hwtstamp_timeouts`).
    timeouts: u64,
}
impl PtpState {
    const fn new() -> Self {
        Self {
            config: narf_net::nic::TimestampConfig {
                tx: false,
                rx: false,
            },
            ppb: 0,
            pending_tx: None,
            events: alloc::collections::VecDeque::new(),
            skipped: 0,
            timeouts: 0,
        }
    }
    fn cancel_pending(&mut self, error: i32) {
        if let Some((cookie, _)) = self.pending_tx.take() {
            self.events.push_back(narf_net::nic::Timestamp {
                cookie,
                nanoseconds: 0,
                transmit: true,
                error: Some(error),
            });
        }
    }
}

/// The link task's MSI-X vector (Linux's `ixgbe_msix_other` vector).
struct LinkIrq {
    table: MsixTable,
    vector: u8,
    /// Table state saved across suspend.
    saved: Option<narf_bus::msix::MsixSavedState>,
}

/// Enable MSI-X with entry 0 as the "other" cause vector (Linux
/// gives it the last vector after the queue vectors; the queues here
/// are polled, so it is the only one). `ixgbe_request_msix_irqs`
/// requests it with no affinity hint: the interrupt core places it.
fn enable_link_irq(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Option<LinkIrq> {
    let mut table = enable_msix(cap, device).ok()?;
    let entry = table.alloc_vector()?;
    let vector = narf_interrupts::vector::alloc().ok()?;
    // SAFETY: probe owns the function's MSI-X table and config space;
    // `entry` came from `alloc_vector` on this table.
    let armed = unsafe { table.activate_vector(entry.vector, vector, None) }.is_ok()
        && unsafe { table.enable() }.is_ok();
    if !armed {
        let _ = narf_interrupts::vector::free(vector);
        return None;
    }
    Some(LinkIrq {
        table,
        vector,
        saved: None,
    })
}

/// Config-space reads for the reset's PCIe pending-transaction poll.
struct BusPciCfg<'a> {
    cap: &'a Cap<BusDeviceCap, Write>,
    device: &'a BusDevice,
}

impl link::PciCfg for BusPciCfg<'_> {
    fn read16(&mut self, offset: u16) -> Option<u16> {
        let dword = narf_bus::pci::read_config32(self.cap, self.device, offset & !3).ok()?;
        if dword == u32::MAX {
            // Surprise removal: nothing left to wait for.
            return None;
        }
        Some((dword >> (u32::from(offset & 2) * 8)) as u16)
    }
}

/// The config space of the function, if the driver keeps the right to it.
fn bus_pci_cfg(auth: &Option<(BusDevice, Cap<BusDeviceCap, Write>)>) -> Option<BusPciCfg<'_>> {
    let (device, cap) = auth.as_ref()?;
    Some(BusPciCfg { cap, device })
}

impl core::fmt::Debug for Ixgbe {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ixgbe")
            .field("mac", &self.mac)
            .field("link_up", &*self.link_up.lock())
            .field("did", &format_args!("0x{:04X}", self.did))
            .field("lan_id", &self.lan_id)
            .field("num_tx_queues", &self.queue_config.num_tx)
            .field("num_rx_queues", &self.queue_config.num_rx)
            .finish_non_exhaustive()
    }
}

/// Program one TX queue's descriptor ring (base, length, head/tail,
/// queue-enable) on any [`RegBank`]. Shared by bring-up (via
/// [`queues::MmioBank`]) and the fake-bank fixtures, so the
/// register conversation the fixtures pin is the one the hardware
/// sees. Panics for an out-of-range queue; callers pass validated
/// queue counts, so this is unreachable in bring-up.
fn program_tx_queue(bank: &mut impl RegBank, q: usize, phys: u64, ring_len: usize) {
    let txq = queues::tx_queue_regs(q).expect("validated queue count is in range");
    bank.write32(txq.tdbal, phys as u32);
    bank.write32(txq.tdbah, (phys >> 32) as u32);
    bank.write32(txq.tdlen, (ring_len * 16) as u32);
    bank.write32(txq.tdh, 0);
    bank.write32(txq.tdt, 0);
    bank.set_bits(txq.txdctl, TXDCTL_ENABLE);
}

/// Program one RX queue's descriptor ring (base, length, head/tail,
/// SRRCTL advanced one-buffer descriptors, queue-enable) on any [`RegBank`].
/// Same sharing note as [`program_tx_queue`].
/// Program one RX queue's ring registers + SRRCTL. `srrctl_bsize`
/// is the SRRCTL.BSIZEPKT value (1 KiB units) for the programmed
/// MTU — 2 at the 1500 default, 10 at 9710 (issue #802). The value
/// goes in unshifted (bits[6:0]); the full-word write matches the
/// pre-existing shape (bring-up and resume both write SRRCTL whole).
fn program_rx_queue(
    bank: &mut impl RegBank,
    q: usize,
    phys: u64,
    ring_len: usize,
    srrctl_bsize: u32,
) {
    let rxq = queues::rx_queue_regs(q).expect("validated queue count is in range");
    bank.write32(rxq.rdbal, phys as u32);
    bank.write32(rxq.rdbah, (phys >> 32) as u32);
    bank.write32(rxq.rdlen, (ring_len * 16) as u32);
    bank.write32(rxq.rdh, 0);
    bank.write32(rxq.rdt, 0);
    bank.write32(rxq.srrctl, srrctl_bsize | SRRCTL_DESCTYPE_ADV_ONEBUF);
    // The tail goes in once the enable latched (82599/X540 order).
    let _ = link::enable_rx_queue(bank, &rxq, ring_len.saturating_sub(1) as u32);
}

/// Route every configured queue to its own MSI-X vector (vector =
/// queue index; RX and TX of one queue share it) plus the OTHER
/// cause to vector 0. Shared by `enable_msix_queue_vectors` (via
/// [`queues::MmioBank`]) and the fake-bank routing-table fixtures.
/// Callers pass a validated `QueueConfig` (see
/// `QueueConfig::validate`); counts above 64 would truncate the
/// vector cast. Asymmetric configs route only the directions that
/// exist: a queue with no TX ring leaves its TX IVAR field
/// unprogrammed, and vice versa.
fn route_all_queue_vectors(bank: &mut impl RegBank, config: &queues::QueueConfig) {
    let n = config.num_tx.max(config.num_rx);
    for q in 0..n {
        if q < config.num_tx && q < config.num_rx {
            queues::route_queue_vector(bank, q, q as u8);
        } else if q < config.num_tx {
            queues::route_queue_vector_dir(bank, q, q as u8, true);
        } else {
            queues::route_queue_vector_dir(bank, q, q as u8, false);
        }
    }
    queues::route_misc_vector(bank, 0);
}

/// MSI-X vector for queue `q` under `config` (vector = queue
/// index), or `None` when neither direction of `q` is configured.
/// Counts are validated to 1..=64, so a `Some` vector is always
/// 0..=63. The single source for `queue_affinity`'s `irq` field.
pub(crate) fn queue_vector_for(config: &queues::QueueConfig, q: usize) -> Option<u8> {
    if q < config.num_tx.max(config.num_rx) {
        Some(q as u8)
    } else {
        None
    }
}

impl Ixgbe {
    /// Bring the controller up with the single-queue config: PCI
    /// MMIO map, master reset, MAC read, queue-0 TX/RX rings
    /// programmed, link enabled. MSI-X gets wired up by
    /// `enable_msix_vector()` once the bus side has been validated.
    /// See [`Self::bring_up_with_config`] for multi-queue bring-up.
    ///
    /// # Safety
    /// Caller owns the device's BAR0 exclusively for the duration of
    /// init.
    pub unsafe fn bring_up(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<TcbArc<Self>, IxgbeError> {
        // SAFETY: same caller-authority as `bring_up_with_config`.
        unsafe { Self::bring_up_with_config(device, cap, queues::QueueConfig::single()) }
    }

    /// Bring the controller up with `queue_config`: same steps as
    /// [`Self::bring_up`], but TX/RX DMA rings are allocated and
    /// programmed for every configured queue (not just queue 0)
    /// and a per-queue pump set is spawned. An invalid config
    /// (zero queues, >64 queues, bad ring length) is rejected
    /// before any register is touched. MSI-X routing for the
    /// queues is still a separate step
    /// (`enable_msix_queue_vectors`), mirroring the single-vector
    /// path's split between bring-up and `enable_msix_vector`.
    ///
    /// # Safety
    /// Caller owns the device's BAR0 exclusively for the duration of
    /// init.
    pub unsafe fn bring_up_with_config(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
        queue_config: queues::QueueConfig,
    ) -> Result<TcbArc<Self>, IxgbeError> {
        let dma_device =
            narf_bus::dma::configure_masked(device, u64::MAX).map_err(|_| IxgbeError::NoMemory)?;

        // SAFETY: caller-authority over the device.
        let mmio = unsafe { map_bar(device, 0) }.map_err(|_| IxgbeError::BarMapFailed)?;
        queue_config
            .validate()
            .map_err(|_| IxgbeError::Other("invalid queue config"))?;

        // 1. Mask all extended interrupts (§4.6.3.2 — driver should
        //    own EIMC before firmware moves on).
        // SAFETY: identity-mapped MMIO.
        unsafe {
            mmio.write32(REG_EIMC, 0xFFFF_FFFF);
            // Read EICR to clear any latched causes.
            let _ = mmio.read32(REG_EICR);
        }

        // PCI function number (== lan_id for these parts, see the
        // `lan_id` field docs) — needed for the PHY semaphore the
        // X540 reset takes and for the DEVICE_CAPS record below,
        // where the PORT0-only cap permits function 0 only.
        let lan_id = match device.addr {
            narf_bus::BusAddr::Pcie(pci) => pci.function,
            narf_bus::BusAddr::Mmio(_) => 0,
        };

        // 2. Reset. 82599/X540 take Linux's sequence
        // (`ixgbe_reset_hw_82599` / `ixgbe_reset_hw_X540`): stop the
        // adapter, drain PCIe primary requests, CTRL.LNK_RST or
        // CTRL.RST, and save the NVM's AUTOC values. Other MACs keep
        // CTRL.LRST | CTRL.RST + 10 ms. Delays tick sleep_pumps.
        // The 82599 also resets the T3 LOM's PHY here (even an
        // overtemp one, this once), and refuses a function whose
        // PCIe transactions never drain.
        let mut mac_info = link::MacInfo::new(device.id.device, lan_id);
        {
            let mut bank = queues::MmioBank::new(&mmio);
            let args = link::ResetArgs {
                reset_if_overtemp: true,
                ..link::ResetArgs::default()
            };
            link::run_sync(link::reset_mac_with(
                &mut bank,
                &mut link::BusyDelay,
                &mut BusPciCfg { cap, device },
                &mut mac_info,
                args,
            ))
            .map_err(link_reset_error)?;
        }

        // 3. Re-mask after reset.
        // SAFETY: same.
        unsafe {
            mmio.write32(REG_EIMC, 0xFFFF_FFFF);
            let _ = mmio.read32(REG_EICR);
        }

        // 4. Read MAC. Try EEPROM words 0..2 first (§10.2.4.2);
        //    fall back to RAL/RAH if firmware already loaded the
        //    Receive Address.
        let mac = read_mac(&mmio).unwrap_or_else(|_| read_mac_from_rar(&mmio));

        // 4b. EEPROM DEVICE_CAPS word (0x2c) — the X540+ WoL opt-in
        // (issue #1266; Linux ixgbe_main.c reads this offset at
        // probe). Same raw-EERD probe pattern as the MAC read above:
        // START → poll DONE with timeout → decode. No SWFW EEPROM
        // semaphore is taken — Linux's generic EERD-buffer path
        // takes one, but NARF's probe EERD path does not (the MAC
        // read already runs unprotected), so a semaphore retrofit
        // is a separate, pre-existing gap that would have to cover
        // the MAC read too. A failed read leaves the default record,
        // which permits nothing; populating the record arms nothing
        // by itself — `configure_wol` / `suspend` still gate on it.
        let device_caps = eeprom_read_word(&mmio, wol::EEPROM_DEVICE_CAPS_WORD).ok();
        let wol_board_cap = match device_caps {
            Some(word) => wol::WolBoardCap::from_device_caps(word, lan_id),
            None => wol::WolBoardCap::default(),
        };
        // The same word carries the SFP+ policy and crosstalk bits;
        // LESM and manageability are read here too.
        {
            let mut bank = queues::MmioBank::new(&mmio);
            link::probe_info(&mut bank, &mut link::BusyDelay, &mut mac_info, device_caps);
        }
        // A port that wakes on LAN keeps its link mode across resets
        // (`hw->wol_enabled`, set after the probe reset as in Linux).
        mac_info.wol_enabled = wol::wol_allowed(
            device.id.device,
            device.id.subsystem_id,
            lan_id,
            wol_board_cap,
        );

        // 5. Tell firmware the OS driver has loaded, then the
        // MAC-wide datapath bits the queue enables depend on
        // (DMATXCTL.TE before any TX queue, RDRXCTL, HLREG0.JUMBOEN).
        // SAFETY: same.
        unsafe {
            let cur = mmio.read32(REG_CTRL_EXT);
            mmio.write32(REG_CTRL_EXT, cur | CTRL_EXT_DRV_LOAD | CTRL_EXT_NS_DIS);
        }
        link::init_datapath(&mut queues::MmioBank::new(&mmio));

        // 6. TX rings + persistent per-slot frame buffers (audit
        //    #4), one per TX queue. Queue 0's sequence is the
        //    pre-multi-queue one verbatim (same registers, same
        //    values, via `tx_queue_regs(0)`); queues 1.. repeat it
        //    at their own 0x40-strided blocks.
        let ring_len = queue_config.ring_len;
        let ring_bytes = ring_len * 16;
        let ring_alloc = ring_bytes.div_ceil(4096) * 4096;
        let mut tx_queues: Vec<TxQueueState> = Vec::with_capacity(queue_config.num_tx);
        for q in 0..queue_config.num_tx {
            let tx_ring = dma_device
                .alloc_coherent(ring_alloc, DomainId::DRIVER_0)
                .map_err(|_| IxgbeError::NoMemory)?;
            let tx_phys = tx_ring.dma_addr().raw();
            let mut tx_pool: Vec<DmaBuffer> = Vec::with_capacity(ring_len);
            for _ in 0..ring_len {
                tx_pool.push(
                    dma_device
                        .alloc_coherent(mtu::TX_BUF_BYTES, DomainId::DRIVER_0)
                        .map_err(|_| IxgbeError::NoMemory)?,
                );
            }
            // SAFETY: identity-mapped DMA.
            unsafe {
                for i in 0..ring_bytes {
                    core::ptr::write_volatile(tx_ring.cpu_mut_ptr_at::<u8>(i as u64), 0);
                }
            }
            let txq = queues::tx_queue_regs(q).expect("validated queue count is in range");
            {
                let mut bank = queues::MmioBank::new(&mmio);
                program_tx_queue(&mut bank, q, tx_phys, ring_len);
            }
            // Poll for queue-enable to take effect (§7.2.3.4.1).
            // responsive_spin_until ticks sleep_pumps; failure is
            // non-fatal here (queue may come up later), matching prior
            // behaviour. 100 ms wall-clock budget.
            let _ = narf_scheduler::responsive_spin_until(
                // SAFETY: identity-mapped MMIO.
                || unsafe { mmio.read32(txq.txdctl) } & TXDCTL_ENABLE != 0,
                narf_time::Deadline::after_ms(100),
            );
            tx_queues.push(TxQueueState {
                tx_ring,
                tx_pool,
                tx_tail: IrqSafeSpinLock::new(0),
                tx_posted_at: IrqSafeSpinLock::new(alloc::vec![0u64; ring_len]),
                tx_holds: IrqSafeSpinLock::new(TxSlotHold::table(ring_len)),
                atr_count: AtomicU32::new(0),
            });
        }

        // 7. RX rings + pools, one per RX queue (queue 0's sequence
        //    verbatim, as for TX). The MTU program for the 1500
        //    default: SRRCTL 2 KiB per queue, MAXFRS 1518 (written
        //    after the FCTRL/RXCTRL enable below).
        let mtu_program = mtu::mtu_transition(mtu::STD_MTU).expect("1500 is in range");
        let mut rx_queues: Vec<RxQueueState> = Vec::with_capacity(queue_config.num_rx);
        for q in 0..queue_config.num_rx {
            let rx_ring = dma_device
                .alloc_coherent(ring_alloc, DomainId::DRIVER_0)
                .map_err(|_| IxgbeError::NoMemory)?;
            let rx_ring_phys = rx_ring.dma_addr().raw();
            let mut rx_pool = Vec::with_capacity(ring_len);
            for i in 0..ring_len {
                let buf = dma_device
                    .alloc_coherent(mtu::RX_BUF_BYTES, DomainId::DRIVER_0)
                    .map_err(|_| IxgbeError::NoMemory)?;
                let bp = buf.dma_addr().raw();
                let desc = AdvRxDescRead::new(bp);
                // SAFETY: identity-mapped DMA ring page.
                unsafe {
                    core::ptr::write_volatile(
                        (rx_ring).cpu_mut_ptr_at::<AdvRxDescRead>(
                            (rx_ring_phys + (i * 16) as u64) - (rx_ring).dma_addr().raw(),
                        ),
                        desc,
                    );
                }
                rx_pool.push(buf);
            }
            {
                let mut bank = queues::MmioBank::new(&mmio);
                program_rx_queue(
                    &mut bank,
                    q,
                    rx_ring_phys,
                    ring_len,
                    mtu_program.srrctl_bsize,
                );
            }
            rx_queues.push(RxQueueState {
                rx_ring,
                rx_slots: IrqSafeSpinLock::new(rx_pool),
                rx_head: IrqSafeSpinLock::new(0),
                rx_discard: AtomicBool::new(false),
            });
        }
        // Promiscuous + broadcast accept; master RX enable (global,
        // once — not per queue; on 82599 bracketed by the security
        // block drain, `ixgbe_enable_rx_dma_82599`).
        // SAFETY: identity-mapped MMIO.
        unsafe {
            mmio.write32(REG_FCTRL, FCTRL_BAM | FCTRL_UPE | FCTRL_MPE);
        }
        link::enable_rx_dma(
            &mut queues::MmioBank::new(&mmio),
            &mut link::BusyDelay,
            mac_info.kind,
        );
        // SAFETY: identity-mapped MMIO.
        unsafe {
            // MAXFRS — the device's RX length limit (issue #802):
            // 1518 at the 1500 default, 9728 at 9710. The PF never
            // programmed it before (the reset default accepted
            // standard frames); programming it explicitly makes the
            // acceptance limit follow the MTU.
            mmio.write32(vmdq::REG_MAXFRS, mtu_program.maxfrs);
        }

        // 8. Read LINKS to seed link_up. On 82599/X540 the link task
        // owns it from here: it first runs the SFP+ / PHY / AUTOC
        // setup, then reports link through the crosstalk filter.
        // SAFETY: same.
        let links = unsafe { mmio.read32(REG_LINKS) };
        let link_up = links & LINKS_UP != 0;
        let mut link_state = link::LinkState::new(&mac_info);
        // The link task's comparison base is what probe publishes.
        link_state.link_up = link_up;
        link_state.link_speed = link::links_speed(links);
        // 8b. The link interrupt: MSI-X entry 0 for the "other"
        // causes, armed before the link task starts. Without a vector
        // the causes still latch in EICR and the task polls them.
        let link_irq = if mac_info.kind != link::MacKind::Other {
            enable_link_irq(cap, device)
        } else {
            None
        };
        link::arm_other_causes(
            &mut queues::MmioBank::new(&mmio),
            &mac_info,
            &link_state,
            link_irq.is_some(),
        );
        let link_vector = link_irq.as_ref().map_or(0, |i| i.vector);

        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
        // Per-queue TX channels, only for multi-TX-queue configs:
        // the dispatcher hands each stack frame to its flow's queue and
        // each queue's TX pump drains its own. Single-TX-queue
        // setups keep the direct pump (see `spawn_pumps`), so no
        // per-queue channel exists there at all.
        let mut tx_prods: Vec<Producer<Frame, TX_RING_N>> = Vec::new();
        let mut tx_cons_q: Vec<Consumer<Frame, TX_RING_N>> = Vec::new();
        if queue_config.num_tx > 1 {
            for _ in 0..queue_config.num_tx {
                let (p, c) = channel::<Frame, TX_RING_N>();
                tx_prods.push(p);
                tx_cons_q.push(c);
            }
        }

        let ixgbe = TcbArc::new(Self {
            dma_device,
            mmio,
            tx_queues,
            rx_queues,
            rx_mirror: IrqSafeSpinLock::new(rx_prod),
            mac,
            link_up: IrqSafeSpinLock::new(link_up),
            did: device.id.device,
            subsystem_id: device.id.subsystem_id,
            mtu: IrqSafeSpinLock::new(mtu::STD_MTU),
            lan_id,
            queue_config,
            rss_cfg: IrqSafeSpinLock::new(None),
            dcb_cfg: IrqSafeSpinLock::new(None),
            vlan_filter: IrqSafeSpinLock::new(None),
            vlan_strip: IrqSafeSpinLock::new(0),
            vmdq_cfg: IrqSafeSpinLock::new(None),
            ipsec: IrqSafeSpinLock::new(None),
            vf_table: IrqSafeSpinLock::new(vmdq::VfTable::new()),
            sriov: IrqSafeSpinLock::new(None),
            sriov_auth: IrqSafeSpinLock::new(Some((*device, *cap))),
            fcoe_queues: IrqSafeSpinLock::new(Vec::new()),
            fdir_state: IrqSafeSpinLock::new(fdir::FdirState::default()),
            atr_sample_rate: AtomicU32::new(fdir::ATR_SAMPLE_RATE),
            wol_armed: IrqSafeSpinLock::new(None),
            wol: IrqSafeSpinLock::new(wol::WolConfig::default()),
            eee_state: IrqSafeSpinLock::new(None),
            wol_board_cap: IrqSafeSpinLock::new(wol_board_cap),
            quiesced: IrqSafeSpinLock::new(false),
            mac_info: IrqSafeSpinLock::new(mac_info),
            link_state: IrqSafeSpinLock::new(link_state),
            relink: AtomicBool::new(false),
            link_busy: AtomicBool::new(false),
            allow_unsupported_sfp: AtomicBool::new(false),
            link_irq: IrqSafeSpinLock::new(link_irq),
            link_vector: AtomicU8::new(link_vector),
            pause_request: IrqSafeSpinLock::new(None),
            fc_dirty: AtomicBool::new(false),
            tx_timeouts: AtomicU64::new(0),
            tx_resets: AtomicU64::new(0),
            recovering: AtomicBool::new(false),
            tx_epoch: AtomicU64::new(0),
            addr: device.addr,
            ifname: crate::publish::IfName::new(),
            msix: None,
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
            ptp: IrqSafeSpinLock::new(PtpState::new()),
            phc_index: AtomicI32::new(-1),
        });

        // Spawn the device's per-queue pump set — probe spawns none,
        // so the set fed here is the set whose halves occupy the
        // ring slots.
        spawn_pumps(ixgbe.clone(), tx_cons, tx_prods, tx_cons_q);

        Ok(ixgbe)
    }

    /// Read the PTP clock (SYSTIML latch + SYSTIMH, #4076).
    /// `Err(ENODEV)` while quiesced or when the nanoseconds field
    /// reads out of range (clock unavailable / floating bus).
    pub fn clock_read_ns(&self) -> Result<u64, i32> {
        if *self.quiesced.lock() {
            return Err(19);
        }
        let _ptp = self.ptp.lock();
        // SAFETY: mapped BAR0, owned by this controller.
        let ns = unsafe { self.mmio.read32(ptp::REG_SYSTIML) };
        // SAFETY: same mapping; low read latches high.
        let sec = unsafe { self.mmio.read32(ptp::REG_SYSTIMH) };
        ptp::systim_join(ns, sec).ok_or(19)
    }

    /// Set the PTP clock. `Err(EINVAL)` past the 32-bit seconds
    /// field, `Err(ENODEV)` while quiesced.
    pub fn clock_set_ns(&self, ns: u64) -> Result<(), i32> {
        if *self.quiesced.lock() {
            return Err(19);
        }
        let (ns_field, sec_field) = ptp::systim_split(ns).ok_or(22)?;
        let _ptp = self.ptp.lock();
        // SAFETY: mapped BAR0, owned by this controller.
        unsafe {
            self.mmio.write32(ptp::REG_SYSTIML, ns_field);
            self.mmio.write32(ptp::REG_SYSTIMH, sec_field);
        }
        Ok(())
    }

    /// Adjust the PTP clock: `delta_ns` steps SYSTIM, `ppb`
    /// programs TIMINCA (Linux `ixgbe_ptp_adjfine`/`adjtime`).
    /// `Err(ERANGE)` past the TIMINCA ppb bound, with nothing
    /// programmed.
    pub fn clock_adjust(&self, delta_ns: i64, ppb: i32) -> Result<(), i32> {
        if *self.quiesced.lock() {
            return Err(19);
        }
        let word = ptp::timinca_word(i64::from(ppb)).ok_or(34)?;
        if delta_ns != 0 {
            let now = self.clock_read_ns()?;
            let next = u64::try_from(i128::from(now) + i128::from(delta_ns)).map_err(|_| 22)?;
            self.clock_set_ns(next)?;
        }
        let mut ptp = self.ptp.lock();
        // SAFETY: mapped BAR0, owned by this controller.
        unsafe { self.mmio.write32(ptp::REG_TIMINCA, word) };
        ptp.ppb = ppb;
        Ok(())
    }

    /// Current hwtstamp config.
    pub fn ptp_config(&self) -> narf_net::nic::TimestampConfig {
        self.ptp.lock().config
    }

    /// Apply an hwtstamp config (Linux
    /// `ixgbe_ptp_set_timestamp_mode`): TX enables TSYNCTXCTL, RX
    /// enables TSYNCRXCTL with TYPE_ALL. Disabling TX cancels an
    /// outstanding request with ECANCELED.
    pub fn set_ptp_config(&self, config: narf_net::nic::TimestampConfig) -> Result<(), i32> {
        if *self.quiesced.lock() {
            return Err(19);
        }
        let mut ptp = self.ptp.lock();
        if !config.tx && ptp.config.tx {
            ptp.cancel_pending(125);
        }
        // SAFETY: mapped BAR0, owned by this controller.
        unsafe {
            self.mmio.write32(
                ptp::REG_TSYNCTXCTL,
                if config.tx { ptp::TSYNC_ENABLED } else { 0 },
            );
            self.mmio.write32(
                ptp::REG_TSYNCRXCTL,
                if config.rx {
                    ptp::TSYNC_ENABLED | ptp::TSYNCRXCTL_TYPE_ALL
                } else {
                    0
                },
            );
        }
        ptp.config = config;
        Ok(())
    }
    /// Claim the single TXSTMP register for `cookie` (Linux
    /// `igb_ptp_tx_hwtstamp` request side). False when TX
    /// timestamping is off or a request is already outstanding;
    /// the frame still leaves, unstamped.
    pub fn ptp_reserve_tx(&self, cookie: u64) -> bool {
        let mut ptp = self.ptp.lock();
        if !ptp.config.tx {
            return false;
        }
        if ptp.pending_tx.is_some() || ptp.events.len() >= 252 {
            ptp.skipped += 1;
            return false;
        }
        ptp.pending_tx = Some((cookie, narf_time::monotonic_ns()));
        true
    }

    /// Drop a reservation whose frame never reached the wire.
    pub fn ptp_unreserve_tx(&self, cookie: u64) {
        let mut ptp = self.ptp.lock();
        if ptp.pending_tx.is_some_and(|(c, _)| c == cookie) {
            ptp.pending_tx = None;
        }
    }

    /// Collect a completed TX timestamp into the event queue and
    /// pop the oldest event (`take_timestamp`). A request older
    /// than a second with no TXSTMP valid bit completes with
    /// ETIMEDOUT and the register lock is cleared by reading
    /// TXSTMPH (Linux `igb_ptp_tx_work` timeout path).
    pub fn ptp_take_timestamp(&self) -> Option<narf_net::nic::Timestamp> {
        let mut ptp = self.ptp.lock();
        if let Some((cookie, start)) = ptp.pending_tx {
            // SAFETY: mapped BAR0, owned by this controller.
            let ctl = unsafe { self.mmio.read32(ptp::REG_TSYNCTXCTL) };
            if ctl & ptp::TSYNC_VALID != 0 {
                // SAFETY: same mapping; TXSTMPH read clears valid.
                let (lo, hi) = unsafe {
                    (
                        self.mmio.read32(ptp::REG_TXSTMPL),
                        self.mmio.read32(ptp::REG_TXSTMPH),
                    )
                };
                ptp.pending_tx = None;
                let ns = ptp::systim_join(lo, hi);
                ptp.events.push_back(narf_net::nic::Timestamp {
                    cookie,
                    nanoseconds: ns.unwrap_or(0),
                    transmit: true,
                    error: ns.is_none().then_some(5),
                });
            } else if narf_time::monotonic_ns().saturating_sub(start) > 1_000_000_000 {
                // SAFETY: same mapping; clears a late lock.
                let _ = unsafe { self.mmio.read32(ptp::REG_TXSTMPH) };
                ptp.timeouts += 1;
                ptp.cancel_pending(110);
            }
        }
        ptp.events.pop_front()
    }

    /// The captured RX timestamp for the frame just drained, when
    /// RX timestamping is on and RXSTMP holds a valid stamp
    /// (reading RXSTMPH clears the lock). One register pair, so
    /// at most one frame per drain batch carries it — the same
    /// limit Linux's 82576 register path has.
    pub fn ptp_rx_timestamp_ns(&self) -> Option<u64> {
        let ptp = self.ptp.lock();
        if !ptp.config.rx {
            return None;
        }
        // SAFETY: mapped BAR0, owned by this controller.
        let ctl = unsafe { self.mmio.read32(ptp::REG_TSYNCRXCTL) };
        if ctl & ptp::TSYNC_VALID == 0 {
            return None;
        }
        // SAFETY: same mapping; RXSTMPH read clears valid.
        let (lo, hi) = unsafe {
            (
                self.mmio.read32(ptp::REG_RXSTMPL),
                self.mmio.read32(ptp::REG_RXSTMPH),
            )
        };
        ptp::systim_join(lo, hi)
    }

    /// Read the EERD-decoded MAC bytes (Stage 2 surface).
    pub fn read_mac_eeprom(&self) -> Result<[u8; 6], IxgbeError> {
        read_mac(&self.mmio)
    }

    /// Transmit a single frame on queue 0, polling the descriptor's
    /// DD bit. Honors `TxMeta`: TSO (IPv4/TCP, up to `TX_TSO_MAX_TX` bytes
    /// — the advertised bound) and VLAN insertion (tag
    /// from the context descriptor + VLE on the data descriptor).
    /// Non-TSO frames keep the programmed MTU's wire-size cap
    /// (issue #802). See [`Self::tx_on_queue`].
    pub fn tx(&self, frame: &[u8], meta: &TxMeta) -> Result<(), IxgbeError> {
        self.tx_on_queue(0, frame, meta)
    }

    /// Refuse a post while LINKS reports the link down. With the link
    /// lost the controller stops TX DMA, so a post would only age on
    /// the ring; Linux stops transmitting at `netif_carrier_off` and
    /// resets once to flush what was already queued
    /// (`ixgbe_watchdog_flush_tx`, see the `tx_timed_out` watchdog). The
    /// gate keeps that flush to one reset per link loss instead of
    /// one per watchdog period while the stack keeps sending.
    fn tx_link_gate(&self) -> Result<(), IxgbeError> {
        if self.read_links() & LINKS_UP == 0 {
            return Err(IxgbeError::Other("ixgbe link down"));
        }
        Ok(())
    }

    /// Transmit a single frame on TX queue `q`, polling the
    /// descriptor's DD bit. `q` must be a configured TX queue.
    pub fn tx_on_queue(&self, q: usize, frame: &[u8], meta: &TxMeta) -> Result<(), IxgbeError> {
        if *self.quiesced.lock() {
            return Err(IxgbeError::Other("device quiesced"));
        }
        // Fail fast while recovery owns the reset sequence: a post
        // landing mid-reset could be zeroed with the stale ring.
        if self.recovering.load(Ordering::Acquire) {
            return Err(IxgbeError::Other("ixgbe TX recovery in progress"));
        }
        self.tx_link_gate()?;
        let queue = self
            .tx_queues
            .get(q)
            .ok_or(IxgbeError::Other("bad TX queue"))?;
        if frame.is_empty() {
            return Err(IxgbeError::FrameTooLong);
        }
        // Bounds: non-TSO keeps the programmed MTU's wire-size cap
        // (issue #802); TSO runs to the advertised bound. Larger
        // TSO needs scatter.
        let limit = if meta.tso_mss.is_some() {
            TX_TSO_MAX_TX
        } else {
            mtu::frame_size(*self.mtu.lock()) as usize
        };
        if frame.len() > limit {
            return Err(IxgbeError::FrameTooLong);
        }
        let ring_len = self.queue_config.ring_len;
        let itd = self.ipsec_tx_data(
            meta,
            frame,
            frame
                .len()
                .checked_sub(18)
                .and_then(|i| frame.get(i))
                .copied(),
        )?;
        // Frames reclaimed from completed posts; declared before the
        // tail lock so they drop after every lock is released.
        let mut released = Vec::new();
        // Persistent per-slot buffer (audit #4).
        let mut tail_g = queue.tx_tail.lock();
        // Re-checked under the tail lock: `recover` takes this lock
        // after raising the flag, so a post either finishes before
        // the reset or never starts.
        if self.recovering.load(Ordering::Acquire) {
            return Err(IxgbeError::Other("ixgbe TX recovery in progress"));
        }
        let slot = (*tail_g) as usize % ring_len;
        let phys = queue.tx_pool[slot].dma_addr().raw();
        // Pure descriptor planning (no I/O); safe under the tail lock.
        // It reads the caller's bytes, not the slot buffer, so it runs
        // before the ring-space check that guards the buffer copy.
        let (ctxt, desc) = tx_plan(phys, frame.len(), frame, meta, itd)?;
        let ring_phys = queue.tx_ring.dma_addr().raw();
        // Context first (if any), then the data descriptor; the tail
        // advances past both. DD is polled on the data descriptor
        // only (context descriptors carry no DD write-back).
        let has_ctxt = ctxt.is_some();
        let used = 1 + has_ctxt as u32;
        // A post whose DD poll gave up still owns its descriptors and
        // its slot buffer: never lap it (`ixgbe_maybe_stop_tx`).
        if !queue.reclaim_for_post(used as usize, &mut released) {
            return Err(IxgbeError::Other("ixgbe TX ring full"));
        }
        // SAFETY: identity-mapped DMA buffer; bounds-checked above
        // (len <= 4096 = advertised TSO bound for TSO, <= MTU frame
        // otherwise); no outstanding descriptor points at it (the
        // ring-space check above).
        unsafe {
            for (i, b) in frame.iter().enumerate() {
                core::ptr::write_volatile(queue.tx_pool[slot].cpu_mut_ptr_at::<u8>(i as u64), *b);
            }
        }
        let data_slot = if has_ctxt {
            (slot + 1) % ring_len
        } else {
            slot
        };
        let data_addr = ring_phys + (data_slot * 16) as u64;
        // SAFETY: identity-mapped DMA ring.
        unsafe {
            if let Some(ctxt) = ctxt {
                core::ptr::write_volatile(
                    (queue.tx_ring).cpu_mut_ptr_at::<AdvTxCtxtDesc>(
                        (ring_phys + (slot * 16) as u64) - (queue.tx_ring).dma_addr().raw(),
                    ),
                    ctxt,
                );
            }
            core::ptr::write_volatile(
                (queue.tx_ring)
                    .cpu_mut_ptr_at::<AdvTxDesc>((data_addr) - (queue.tx_ring).dma_addr().raw()),
                desc,
            );
        }
        let next_tail = (*tail_g + used) % (ring_len as u32);
        dma_wmb();
        let txq = queues::tx_queue_regs(q).expect("validated queue count is in range");
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write32(txq.tdt, next_tail);
        }
        // Post time for the watchdog (see `tx_stalled`): stamped
        // once the TDT doorbell has rung, on the data descriptor's
        // slot (a context descriptor, when present, occupies the
        // tail slot and carries no DD write-back). Stamped, with the
        // post's descriptor count, under the tail lock so the next
        // post's ring-space check counts it.
        let stamped = narf_time::now_cycles();
        queue.tx_posted_at.lock()[data_slot] = stamped;
        queue.tx_holds.lock()[data_slot].descs = used as u8;
        *tail_g = next_tail;
        drop(tail_g);

        // TX epoch at post time: if a watchdog recovery resets the
        // ring while this poll runs, a later frame's DD on the
        // reused slot can read set — the epoch check below keeps
        // that from reporting as a completion.
        let epoch = self.tx_epoch.load(Ordering::Acquire);

        // Poll DD: olinfo's low 4 bits of [3:0] (status) carry DD.
        // Advanced write-back lays status at olinfo[3:0]
        // (§7.2.3.2.4 write-back layout). 250 ms wall-clock budget
        // covers a worst-case Tx-side congestion stall.
        let done = narf_scheduler::responsive_spin_until(
            // SAFETY: identity-mapped DMA.
            || unsafe { core::ptr::read_volatile((queue.tx_ring).cpu_ptr_at::<u32>((data_addr + 12) - (queue.tx_ring).dma_addr().raw())) } & ADVTXD_STAT_DD != 0,
            narf_time::Deadline::after_ms(250),
        );
        if !done {
            return Err(IxgbeError::TxTimeout);
        }
        // A reset during the poll zeroes the ring, so a later
        // frame's DD on the reused slot can read set even though
        // this frame never went out: the epoch distinguishes a real
        // completion from a reset.
        if epoch != self.tx_epoch.load(Ordering::Acquire) {
            return Err(IxgbeError::TxTimeout);
        }
        // DD set: the descriptor completed, so its post time is
        // void (conditional clear — a later post to this slot must
        // keep its own stamp).
        {
            let mut posted = queue.tx_posted_at.lock();
            tx_note_completed(&mut posted, data_slot, stamped);
        }
        // (no scratch drop — buffer is persistent in tx_pool)
        self.atr_sample(q, frame, meta.vlan_tag);
        Ok(())
    }

    /// Zero-copy transmit (P-F) on queue 0: post the TX descriptor
    /// pointing straight at the `Frame`'s own DMA buffer — no copy
    /// into a per-slot buffer, unlike [`Self::tx`]. The stack built
    /// the frame into that buffer, so DMA it in place. Honors the
    /// frame's `TxMeta` (TSO / checksum offload / VLAN
    /// insertion). TSO frames run to `TX_TSO_MAX_TX_FRAME` (the
    /// per-descriptor data length); non-TSO frames keep the 1518 cap.
    /// ixgbe TX is synchronous (polls DD), so the frame is consumed:
    /// dropped once the device completed it, or, when the DD poll
    /// gives up, held on the ring until the descriptor completes or a
    /// reset stops the queue, since the device may still read its
    /// buffer. See [`Self::tx_frame_on_queue`].
    pub fn tx_frame(&self, frame: Frame) -> Result<(), IxgbeError> {
        self.tx_frame_on_queue(0, frame)
    }

    /// Zero-copy transmit (P-F) on TX queue `q`. `q` must be a
    /// configured TX queue.
    pub fn tx_frame_on_queue(&self, q: usize, mut frame: Frame) -> Result<(), IxgbeError> {
        if *self.quiesced.lock() {
            return Err(IxgbeError::Other("device quiesced"));
        }
        // Fail fast while recovery owns the reset sequence (see
        // `tx_on_queue`).
        if self.recovering.load(Ordering::Acquire) {
            return Err(IxgbeError::Other("ixgbe TX recovery in progress"));
        }
        self.tx_link_gate()?;
        let queue = self
            .tx_queues
            .get(q)
            .ok_or(IxgbeError::Other("bad TX queue"))?;
        let len = frame.len() as usize;
        if len == 0 {
            return Err(IxgbeError::FrameTooLong);
        }
        let meta = frame.tx_meta();
        let limit = if meta.tso_mss.is_some() {
            TX_TSO_MAX_TX_FRAME
        } else {
            mtu::frame_size(*self.mtu.lock()) as usize
        };
        if len > limit {
            return Err(IxgbeError::FrameTooLong);
        }
        frame
            .prepare_dma(&self.dma_device)
            .map_err(|_| IxgbeError::NoMemory)?;
        let ring_len = self.queue_config.ring_len;
        let phys = frame.buf().dma_addr_at(frame.offset() as u64).raw();
        // Stack copy of the header region for TSO parsing: headers
        // span at most 14 + 60 + 60 = 134 bytes. The frame owns its
        // DMA buffer for this synchronous call, so volatile header
        // reads are safe.
        let mut head = [0u8; 134];
        let head_len = len.min(134);
        // SAFETY: identity-mapped DMA buffer owned by `frame`; reads
        // stay within [offset, offset + head_len).
        unsafe {
            let base = frame.buf().cpu_ptr_at::<u8>(frame.offset() as u64);
            for (i, slot) in head.iter_mut().enumerate().take(head_len) {
                *slot = core::ptr::read_volatile(base.add(i));
            }
        }
        let padlen = len
            .checked_sub(18)
            .and_then(|i| frame.payload().get(i))
            .copied();
        let itd = self.ipsec_tx_data(&meta, &head[..head_len], padlen)?;
        // Frames reclaimed from completed posts; declared before the
        // tail lock so they drop after every lock is released.
        let mut released = Vec::new();
        let mut tail_g = queue.tx_tail.lock();
        // Re-checked under the tail lock (see `tx_on_queue`).
        if self.recovering.load(Ordering::Acquire) {
            return Err(IxgbeError::Other("ixgbe TX recovery in progress"));
        }
        let slot = (*tail_g) as usize % ring_len;
        let ring_phys = queue.tx_ring.dma_addr().raw();
        // Pure descriptor planning (no I/O); safe under the tail lock.
        let (ctxt, desc) = tx_plan(phys, len, &head[..head_len], &meta, itd)?;
        // Context first (if any), then the data descriptor; the tail
        // advances past both. DD is polled on the data descriptor
        // only (context descriptors carry no DD write-back).
        let has_ctxt = ctxt.is_some();
        let used = 1 + has_ctxt as u32;
        // Never lap a post hardware still owns (see `tx_on_queue`).
        if !queue.reclaim_for_post(used as usize, &mut released) {
            return Err(IxgbeError::Other("ixgbe TX ring full"));
        }
        let data_slot = if has_ctxt {
            (slot + 1) % ring_len
        } else {
            slot
        };
        let data_addr = ring_phys + (data_slot * 16) as u64;
        // SAFETY: identity-mapped DMA ring.
        unsafe {
            if let Some(ctxt) = ctxt {
                core::ptr::write_volatile(
                    (queue.tx_ring).cpu_mut_ptr_at::<AdvTxCtxtDesc>(
                        (ring_phys + (slot * 16) as u64) - (queue.tx_ring).dma_addr().raw(),
                    ),
                    ctxt,
                );
            }
            core::ptr::write_volatile(
                (queue.tx_ring)
                    .cpu_mut_ptr_at::<AdvTxDesc>((data_addr) - (queue.tx_ring).dma_addr().raw()),
                desc,
            );
        }
        let next_tail = (*tail_g + used) % (ring_len as u32);
        dma_wmb();
        let txq = queues::tx_queue_regs(q).expect("validated queue count is in range");
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write32(txq.tdt, next_tail);
        }
        // Post time for the watchdog (see `tx_on_queue`): stamped
        // under the tail lock once the TDT doorbell has rung, on the
        // data descriptor's slot.
        let stamped = narf_time::now_cycles();
        queue.tx_posted_at.lock()[data_slot] = stamped;
        queue.tx_holds.lock()[data_slot].descs = used as u8;
        *tail_g = next_tail;
        drop(tail_g);

        // TX epoch at post time (see `tx_on_queue`): a reset during
        // the DD poll must not report as a completion.
        let epoch = self.tx_epoch.load(Ordering::Acquire);

        // Poll DD; the device reads the frame's buffer directly in this window.
        let done = narf_scheduler::responsive_spin_until(
            // SAFETY: identity-mapped DMA.
            || unsafe { core::ptr::read_volatile((queue.tx_ring).cpu_ptr_at::<u32>((data_addr + 12) - (queue.tx_ring).dma_addr().raw())) } & ADVTXD_STAT_DD != 0,
            narf_time::Deadline::after_ms(250),
        );
        if !done {
            // The descriptor still points at the frame's buffer and
            // hardware may read it at any time: hold the frame on the
            // ring until the descriptor completes or a reset stops
            // the queue (Linux leaves the skb on its `tx_buffer` for
            // `ixgbe_clean_tx_irq` / `ixgbe_clean_tx_ring`). A stamp
            // that moved on was reclaimed after DD or cleared by a
            // reset, so the buffer is free to go.
            let posted = queue.tx_posted_at.lock();
            if posted[data_slot] == stamped {
                queue.tx_holds.lock()[data_slot].frame = Some(frame);
            }
            return Err(IxgbeError::TxTimeout);
        }
        // A reset during the poll zeroes the ring, so a later
        // frame's DD on the reused slot can read set even though
        // this frame never went out: the epoch distinguishes a real
        // completion from a reset.
        if epoch != self.tx_epoch.load(Ordering::Acquire) {
            return Err(IxgbeError::TxTimeout);
        }
        // DD set: the descriptor completed, so its post time is
        // void (conditional clear — a later post to this slot must
        // keep its own stamp).
        {
            let mut posted = queue.tx_posted_at.lock();
            tx_note_completed(&mut posted, data_slot, stamped);
        }
        // ATR sampling sees the copied header region (at most 134
        // bytes: Ethernet + IPv6 + TCP); frames whose extension
        // headers run past it simply do not sample.
        self.atr_sample(q, &head[..head_len], meta.vlan_tag);
        Ok(())
    }

    /// Drain one RX frame from queue 0 into `out`. Returns 0 if
    /// nothing pending. Copy path: returns bytes only, so it cannot
    /// carry completion metadata — the pump's `rx_recv_frame` is
    /// the path that attaches `RxMeta`. Advanced write-back
    /// overwrites the buffer address, so the buffer comes from the
    /// driver's own slot pool (same lock order as `rx_recv_frame`:
    /// head, then slots). See [`Self::rx_recv_on_queue`].
    pub fn rx_recv(&self, out: &mut [u8]) -> usize {
        self.rx_recv_on_queue(0, out)
    }

    /// Drain one RX frame from RX queue `q` into `out`. Returns 0
    /// if nothing pending, or if `q` is not a configured RX queue.
    pub fn rx_recv_on_queue(&self, q: usize, out: &mut [u8]) -> usize {
        if *self.quiesced.lock() {
            return 0;
        }
        let queue = match self.rx_queues.get(q) {
            Some(queue) => queue,
            None => return 0,
        };
        let ring_len = self.queue_config.ring_len;
        let mut head_g = queue.rx_head.lock();
        // `recover` rebuilds the ring and resets the head under this
        // lock: receive nothing while it owns the queue.
        if self.recovering.load(Ordering::Acquire) {
            return 0;
        }
        let Some((head, desc)) = self.rx_next_accepted(q, queue, &mut head_g) else {
            return 0;
        };
        let len = (desc.length as usize).min(out.len()).min(RX_BUF_LEN);
        // The slot keeps its buffer while `head_g` is held.
        let buf = queue.rx_slots.lock()[head].cpu_ptr_at::<u8>(0);
        for (i, b) in out[..len].iter_mut().enumerate() {
            // SAFETY: `buf` is the CPU's mapping of the slot's buffer of
            // `RX_BUF_LEN` bytes, and `i < len <= RX_BUF_LEN`.
            *b = unsafe { core::ptr::read_volatile(buf.add(i)) };
        }
        self.rx_rearm(q, queue, head);
        *head_g = ((head + 1) % ring_len) as u32;
        len
    }

    /// Re-arm RX slot `head` of queue `q` with the buffer it already
    /// owns and give it back to the device (RDT). The caller holds
    /// `rx_head` and advances it.
    fn rx_rearm(&self, q: usize, queue: &RxQueueState, head: usize) {
        let buf_phys = queue.rx_slots.lock()[head].dma_addr().raw();
        let desc_addr = queue.rx_ring.dma_addr().raw() + (head * 16) as u64;
        // SAFETY: identity-mapped DMA ring; `head < ring_len`.
        unsafe {
            core::ptr::write_volatile(
                (queue.rx_ring).cpu_mut_ptr_at::<AdvRxDescRead>(
                    (desc_addr) - (queue.rx_ring).dma_addr().raw(),
                ),
                AdvRxDescRead::new(buf_phys),
            );
        }
        dma_wmb();
        let rxq = queues::rx_queue_regs(q).expect("validated queue count is in range");
        // SAFETY: MMIO.
        unsafe {
            self.mmio.write32(rxq.rdt, head as u32);
        }
    }

    /// The next completed descriptor at `*head` that holds a frame
    /// to deliver, or `None` when none is completed yet. Dropped
    /// descriptors — a non-EOP chain through its EOP descriptor
    /// (Linux `ixgbe_is_non_eop`) and EOP frames with a frame error
    /// (`ixgbe_cleanup_headers`) — are consumed on the way: re-armed
    /// with their own buffer and `*head` advanced past them. At most
    /// one ring's worth is dropped per call, so a flood of bad
    /// frames cannot pin the caller. The returned descriptor is not
    /// consumed; `*head` still points at it.
    fn rx_next_accepted(
        &self,
        q: usize,
        queue: &RxQueueState,
        head: &mut u32,
    ) -> Option<(usize, AdvRxDescWb)> {
        let ring_len = self.queue_config.ring_len;
        for _ in 0..ring_len {
            let slot = *head as usize;
            let desc = queue.completed_desc(slot)?;
            if queue.accept_desc(&desc) {
                return Some((slot, desc));
            }
            self.rx_rearm(q, queue, slot);
            *head = ((slot + 1) % ring_len) as u32;
        }
        None
    }

    /// Zero-copy receive (P-F) from queue 0: hand the descriptor's
    /// own DMA buffer to the stack as a `Frame` and swap a fresh
    /// buffer into its slot — no copy into a scratch buffer and then
    /// into a freshly-allocated frame, unlike the pump's old
    /// `rx_recv` + `Frame::new` + `copy_from_slice`. Returns `None`
    /// when no frame is pending, or when the refill allocation fails
    /// — in which case the received frame is left in its descriptor
    /// (head not advanced) to be retried, rather than dropped with
    /// no buffer to replace it. Completion metadata (checksum
    /// verdicts + stripped VLAN tag) is decoded from the advanced
    /// write-back descriptor and attached via `set_rx_meta` (§13k).
    /// See [`Self::rx_recv_frame_on_queue`].
    pub fn rx_recv_frame(&self) -> Option<Frame> {
        self.rx_recv_frame_on_queue(0)
    }

    /// Zero-copy receive (P-F) from RX queue `q`. Returns `None`
    /// when no frame is pending, when the refill allocation fails,
    /// or when `q` is not a configured RX queue.
    pub fn rx_recv_frame_on_queue(&self, q: usize) -> Option<Frame> {
        self.rx_recv_frame_xfrm_on_queue(q).map(|(f, _)| f)
    }

    /// [`Self::rx_recv_frame_on_queue`], with the IPsec mark of a frame
    /// the security block decrypted (descriptor `SECP`, Linux
    /// `ixgbe_ipsec_rx`): deliver it inside
    /// `narf_net::xfrm::device::netif_receive_xfrm`.
    pub fn rx_recv_frame_xfrm_on_queue(
        &self,
        q: usize,
    ) -> Option<(Frame, Option<narf_net::xfrm::device::XfrmRxOffload>)> {
        if *self.quiesced.lock() {
            return None;
        }
        let queue = self.rx_queues.get(q)?;
        let ring_len = self.queue_config.ring_len;
        let mut head_g = queue.rx_head.lock();
        // Receive nothing while `recover` owns the queue (see
        // `rx_recv_on_queue`).
        if self.recovering.load(Ordering::Acquire) {
            return None;
        }
        let (head, desc) = self.rx_next_accepted(q, queue, &mut head_g)?;
        let ring_phys = queue.rx_ring.dma_addr().raw();
        let desc_addr = ring_phys + (head * 16) as u64;
        let len = (desc.length as usize).min(RX_BUF_LEN);
        let meta = desc.rx_meta();
        // Refill before handing the filled buffer up, so the device never sees
        // an empty slot. On allocation failure, bail without advancing — the
        // frame stays in the ring for the next poll.
        let replacement = self
            .dma_device
            .alloc_coherent(RX_BUF_LEN, DomainId::DRIVER_0)
            .ok()?;
        let repl_phys = replacement.dma_addr().raw();
        let filled = {
            let mut slots = queue.rx_slots.lock();
            core::mem::replace(&mut slots[head], replacement)
        };
        let new_desc = AdvRxDescRead::new(repl_phys);
        // SAFETY: identity-mapped DMA ring.
        unsafe {
            core::ptr::write_volatile(
                (queue.rx_ring).cpu_mut_ptr_at::<AdvRxDescRead>(
                    (desc_addr) - (queue.rx_ring).dma_addr().raw(),
                ),
                new_desc,
            );
        }
        dma_wmb();
        let rxq = queues::rx_queue_regs(q).expect("validated queue count is in range");
        // SAFETY: MMIO.
        unsafe {
            self.mmio.write32(rxq.rdt, head as u32);
        }
        *head_g = ((head + 1) % ring_len) as u32;
        drop(head_g);
        let mut frame = Frame::new(filled, len as u32);
        frame.set_rx_meta(meta);
        let mark = if desc.status_error & ipsec::RXDADV_STAT_SECP != 0 {
            self.ipsec
                .lock()
                .as_mut()
                .and_then(|t| t.rx_mark(desc.lo & 0xffff, frame.payload()))
        } else {
            None
        };
        Some((frame, mark))
    }

    /// Whether queue 0 has a completed RX descriptor. See
    /// [`Self::rx_has_pending_on_queue`].
    pub fn rx_has_pending(&self) -> bool {
        self.rx_has_pending_on_queue(0)
    }

    /// Whether RX queue `q` has a completed RX descriptor;
    /// `false` when `q` is not a configured RX queue.
    pub fn rx_has_pending_on_queue(&self, q: usize) -> bool {
        if *self.quiesced.lock() {
            return false;
        }
        let queue = match self.rx_queues.get(q) {
            Some(queue) => queue,
            None => return false,
        };
        let head = (*queue.rx_head.lock()) as usize;
        let ring_phys = queue.rx_ring.dma_addr().raw();
        let desc_addr = ring_phys + (head * 16) as u64;
        // SAFETY: identity-mapped DMA ring.
        // Advanced write-back: status_error u32 at descriptor offset 8
        // (the legacy layout had a status byte at offset 12).
        let status_error = unsafe {
            core::ptr::read_volatile(
                (queue.rx_ring)
                    .cpu_ptr_at::<u32>((desc_addr + 8) - (queue.rx_ring).dma_addr().raw()),
            )
        };
        status_error & ADV_RXD_STAT_DD != 0
    }

    /// Stage 5: enable MSI-X on this device. Allocates a single
    /// shared "misc" vector and routes RX queue 0 + TX queue 0 + the
    /// OTHER cause onto it via the IVAR registers. Corrected
    /// 2026-10-31 against datasheet §8.2.3.5.16/.17: IVAR[0] is at
    /// 0x00900 (not 0x01000, which is RDBAL[0]) and packs RX0/TX0 as
    /// `0x8080` (vector 0 + both valid bits); IVAR_MISC is at
    /// 0x00A00 with the OTHER cause at bits 14:8 + valid bit 15
    /// (`0x8000` for vector 0), not `0x80`.
    pub fn enable_msix_vector(
        &mut self,
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<(), IxgbeError> {
        let table = enable_msix(cap, device).map_err(|_| IxgbeError::MsixUnavailable)?;
        // Take vector 0 for "misc" (link / RX0 / TX0 collapsed).
        let _ = table.size(); // probed for completeness
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            queues::route_queue_vector(&mut bank, 0, 0);
            queues::route_misc_vector(&mut bank, 0);
        }
        // SAFETY: identity-mapped MMIO.
        unsafe {
            // GPIE: enable multiple-MSIX, auto-mask, no EIAME yet.
            // Offset corrected to 0x00898 (datasheet §8.2.3.5.18).
            self.mmio.write32(REG_GPIE, (1 << 4) | (1 << 5) | (1 << 6));
            // EIAM: auto-clear vector 0 on read of EICR.
            // Offset corrected to 0x00890 (datasheet §8.2).
            self.mmio.write32(REG_EIAM, 1);
            // Unmask vector 0.
            self.mmio.write32(REG_EIMS, 1);
        }
        self.msix = Some(table);
        Ok(())
    }

    /// Program DCB (MTQC mode + packet buffers + arbiters + PFC +
    /// TC statistics) from `cfg`. Call before bringing up traffic:
    /// the MTQC write reinterprets the queue layout (see
    /// `dcb::DcbConfig::apply`). Composition with RSS is
    /// unvalidated (see the `dcb` module header); callers must
    /// pick one mode. No DCB disable path exists — re-probe
    /// restores non-DCB mode.
    pub fn configure_dcb(&self, cfg: dcb::DcbConfig) -> Result<(), IxgbeError> {
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            cfg.apply(&mut bank, self.did).map_err(|e| match e {
                dcb::DcbError::Device => IxgbeError::UnsupportedDevice,
                _ => IxgbeError::Other("bad DCB config"),
            })?;
        }
        *self.dcb_cfg.lock() = Some(cfg);
        // PFC takes over pause, or the TC count moved the thresholds.
        self.fc_dirty.store(true, Ordering::Release);
        Ok(())
    }

    /// Enable MSI-X with one vector per queue: RX queue `q` and TX
    /// queue `q` share vector `q` (the Linux q_vector shape), and
    /// the OTHER cause shares vector 0 with queue 0. Queue causes
    /// are unmasked via EIMS_EX (Linux `ixgbe_irq_enable_queues`
    /// for 82599/X540/X550: low qmask word to EIMS_EX(0), high
    /// word to EIMS_EX(1)); the OTHER cause is unmasked via EIMS
    /// bit 31 (EIMS_OTHER). EIAM/EIAM_EX0 auto-mask the same
    /// vector sets. The datapath stays polled — no production path
    /// consumes these interrupts yet — so this is routing +
    /// unmasking, not ISR wire-up. Alternative to
    /// [`Self::enable_msix_vector`] (single shared misc vector);
    /// do not call both (each owns the full mask state).
    pub fn enable_msix_queue_vectors(
        &mut self,
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<(), IxgbeError> {
        let table = enable_msix(cap, device).map_err(|_| IxgbeError::MsixUnavailable)?;
        let cfg = self.queue_config;
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            route_all_queue_vectors(&mut bank, &cfg);
        }
        let n = cfg.num_tx.max(cfg.num_rx);
        // Vector masks: low word covers vectors 0..31, high word
        // 32..63. `n` is 1..=64 (validated), so no shift below
        // reaches the word width.
        let low: u32 = if n >= 32 {
            0xFFFF_FFFF
        } else {
            (1u32 << n) - 1
        };
        let high: u32 = if n >= 64 {
            0xFFFF_FFFF
        } else if n > 32 {
            (1u32 << (n - 32)) - 1
        } else {
            0
        };
        // SAFETY: identity-mapped MMIO.
        unsafe {
            // GPIE: enable multiple-MSIX, auto-mask, no EIAME yet
            // (same bits as the single-vector path).
            self.mmio.write32(REG_GPIE, (1 << 4) | (1 << 5) | (1 << 6));
            // EIAM: auto-mask for the routed vectors.
            self.mmio.write32(REG_EIAM, low);
            if high != 0 {
                self.mmio.write32(REG_EIAM_EX0, high);
            }
            // Unmask the OTHER cause + the routed queue vectors.
            self.mmio.write32(REG_EIMS, EIMS_OTHER_CAUSE);
            if low != 0 {
                self.mmio.write32(REG_EIMS_EX0, low);
            }
            if high != 0 {
                self.mmio.write32(REG_EIMS_EX1, high);
            }
        }
        self.msix = Some(table);
        Ok(())
    }

    /// Program RSS for `queues` RX queues (1..=16, MRQE = 0001
    /// mode). Callers must have RX disabled while reprogramming
    /// filters; bring-up leaves RSS off until this runs. Refuses
    /// under VT mode: RSS-only mode would rewrite the `MRQC`
    /// the VMDq composition owns — use `configure_vmdq_rss`
    /// once `configure_vmdq` has run.
    pub fn configure_rss(&self, queues: usize) -> Result<(), IxgbeError> {
        if self.vmdq_cfg.lock().is_some() {
            return Err(IxgbeError::Other(
                "RSS-only mode conflicts with VT mode; use configure_vmdq_rss",
            ));
        }
        let cfg = rss::IxgbeRss::standard(queues)
            .map_err(|_| IxgbeError::Other("bad RSS queue count"))?;
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            cfg.apply(&mut bank);
        }
        *self.rss_cfg.lock() = Some(cfg);
        Ok(())
    }

    /// Program VLAN filtering (VFTA + VLNCTRL). Callers must have
    /// RX disabled while reprogramming filters.
    pub fn configure_vlan(&self, filter: vlan::VlanFilter) -> Result<(), IxgbeError> {
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            filter.apply(&mut bank);
        }
        *self.vlan_filter.lock() = Some(filter);
        Ok(())
    }

    /// Initialize Flow Director (signature or perfect mode).
    /// Opt-in like `configure_rss`: probe still brings up 1/1 and
    /// the datapath is untouched until filters are added. A missed
    /// INIT_DONE poll is not an error (Linux debugs only); the
    /// config is recorded regardless.
    pub fn configure_fdir(&self, cfg: fdir::FdirConfig) -> Result<(), IxgbeError> {
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            match cfg.mode {
                fdir::FdirMode::Signature => {
                    fdir::init_signature(&mut bank, cfg.pballoc);
                }
                fdir::FdirMode::Perfect => {
                    fdir::init_perfect(&mut bank, cfg.pballoc);
                }
            }
        }
        self.fdir_state.lock().config = Some(cfg);
        Ok(())
    }

    /// Program a perfect-filter input mask. The SCTP mask register
    /// is written only for X550-family parts (Linux gates it by MAC
    /// type); other parts program TCP/UDP only.
    pub fn configure_fdir_mask(&self, mask: &fdir::FdirMask) -> Result<(), IxgbeError> {
        let sctp = self.did == IXGBE_DEV_X550 || self.did == IXGBE_DEV_X550EM_X;
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            fdir::set_input_mask(&mut bank, mask, sctp)
                .map_err(|e| IxgbeError::Other(e.as_str()))?;
        }
        self.fdir_state.lock().mask = Some(*mask);
        Ok(())
    }

    /// Program the IPv6 mask register (FDIRIP6M). `sipm` masks the
    /// source IPv6 address per byte, `dipm` the destination per byte
    /// (hash/signature only — never the perfect-match destination
    /// compare; see fdir.rs). The pair is recorded for restore.
    pub fn configure_fdir_ip6_mask(&self, sipm: u16, dipm: u16) -> Result<(), IxgbeError> {
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            fdir::set_ip6_mask(&mut bank, sipm, dipm);
        }
        self.fdir_state.lock().ip6_mask = Some((sipm, dipm));
        Ok(())
    }

    /// Program the destination-IPv6 match address (IP6AT) used by
    /// perfect-match IPv6 filters, and record it for restore.
    /// IP6AT is the WoL table (datasheet §8.2.3.24.6), shared with
    /// directed-IPv6 wake-up: programming it here also changes the
    /// WoL address — use one writer (`wol::program_ipv6`) for that
    /// reason. The address is meaningful only when FDIRM.DIPv6 is
    /// clear (`FdirMask::dst_ipv6_match`).
    pub fn configure_fdir_ipv6_dst(&self, addr: [u8; 16]) -> Result<(), IxgbeError> {
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            wol::program_ipv6(&mut bank, addr);
        }
        self.fdir_state.lock().ip6at = Some(addr);
        Ok(())
    }

    /// Add a perfect-match filter (IPv4 only; see fdir.rs docs).
    /// Recorded on success for restore after reinit / reset / resume.
    pub fn fdir_add_perfect(
        &self,
        input: &fdir::FdirPerfectInput,
        soft_id: u16,
        queue: u8,
    ) -> Result<(), IxgbeError> {
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            fdir::add_perfect(&mut bank, input, soft_id, queue)
                .map_err(|e| IxgbeError::Other(e.as_str()))?;
        }
        self.fdir_state
            .lock()
            .record_perfect(*input, soft_id, queue);
        Ok(())
    }

    /// Add an IPv6 perfect-match filter (see fdir.rs docs: source
    /// IPv6 gets a full per-filter match; the destination compares
    /// against the global IP6AT entry, gated by FDIRM.DIPv6 and
    /// FDIRCMD.IPv6DMatch). Recorded on success for restore.
    pub fn fdir_add_perfect_ipv6(
        &self,
        input: &fdir::FdirPerfectInput6,
        soft_id: u16,
        queue: u8,
    ) -> Result<(), IxgbeError> {
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            fdir::add_perfect_ipv6(&mut bank, input, soft_id, queue)
                .map_err(|e| IxgbeError::Other(e.as_str()))?;
        }
        self.fdir_state
            .lock()
            .record_perfect6(*input, soft_id, queue);
        Ok(())
    }

    /// Erase a perfect-match filter (query first, remove if present).
    /// Forgotten from the recorded state on success, so a later
    /// restore does not resurrect it.
    pub fn fdir_erase_perfect(&self, bkt_hash: u16, soft_id: u16) -> Result<(), IxgbeError> {
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            fdir::erase_perfect(&mut bank, bkt_hash, soft_id)
                .map_err(|e| IxgbeError::Other(e.as_str()))?;
        }
        self.fdir_state.lock().forget_perfect(bkt_hash, soft_id);
        Ok(())
    }

    /// Add a signature filter — the ATR primitive (see fdir.rs docs).
    /// `input` is the flow/vm/VLAN word, `common` the compressed
    /// dword, `flow_type` carries the tunnel bit (0x10).
    /// Recorded on success for restore after reinit / reset / resume.
    pub fn fdir_add_signature(
        &self,
        input: u32,
        common: u32,
        flow_type: u8,
        queue: u8,
    ) -> Result<(), IxgbeError> {
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            fdir::add_signature(&mut bank, input, common, flow_type, queue)
                .map_err(|e| IxgbeError::Other(e.as_str()))?;
        }
        self.fdir_state
            .lock()
            .record_signature(input, common, flow_type, queue);
        Ok(())
    }

    /// ATR TX sampling hook (Linux `ixgbe_atr`, called from xmit after
    /// TSO/checksum setup). Best-effort and void, like Linux: a filter
    /// that fails to program is dropped, never fails the transmit.
    /// The queue binding is the TX queue the packet went out on (Linux:
    /// "This assumes the Rx queue and Tx queue are bound to the same
    /// CPU"). The count increments for every TX frame while sampling
    /// is enabled — before parsing, as in Linux — so non-TCP frames
    /// still consume a sample slot.
    ///
    /// Gates mirror Linux's enablement (`ixgbe_main.c`): no SR-IOV,
    /// FDIR initialized in Signature mode, a nonzero sample rate, and
    /// more than one RX queue (ATR steering is pointless with a single
    /// RSS queue). DCB traffic classes are not modeled: NARF never
    /// steers ATR flows across classes.
    fn atr_sample(&self, q: usize, frame: &[u8], vlan_tag: Option<u16>) {
        let rate = self.atr_sample_rate.load(Ordering::Relaxed);
        if rate == 0 || self.queue_config.num_rx <= 1 || self.sriov.lock().is_some() {
            return;
        }
        let signature = matches!(
            self.fdir_state.lock().config,
            Some(cfg) if cfg.mode == fdir::FdirMode::Signature
        );
        if !signature {
            return;
        }
        let Some(queue) = self.tx_queues.get(q) else {
            return;
        };
        let count = queue.atr_count.fetch_add(1, Ordering::Relaxed) + 1;
        let Some(sample) = fdir::atr_parse(frame, vlan_tag) else {
            return;
        };
        if sample.syn || count >= rate {
            queue.atr_count.store(0, Ordering::Relaxed);
            let _ = self.fdir_add_signature(sample.input, sample.common, sample.flow_type, q as u8);
        }
    }

    /// Reinitialize the Flow Director tables and re-program the
    /// recorded filters (masks, IP6AT, filters — see fdir.rs
    /// `replay`). FDIRCTRL mode is preserved by the reinit itself,
    /// so no full init is needed.
    pub fn fdir_reinit(&self) -> Result<(), IxgbeError> {
        let sctp = self.did == IXGBE_DEV_X550 || self.did == IXGBE_DEV_X550EM_X;
        // Snapshot the state first: the replay polls MMIO and must
        // not run under the IrqSafeSpinLock.
        let state = self.fdir_state.lock().clone();
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            fdir::reinit_tables(&mut bank).map_err(|e| IxgbeError::Other(e.as_str()))?;
            fdir::replay(&mut bank, &state, sctp).map_err(|e| IxgbeError::Other(e.as_str()))?;
        }
        Ok(())
    }

    /// Rebuild the Flow Director tables from the recorded state
    /// (full init + masks + IP6AT + filters) — used after reset /
    /// resume, which clear the tables. No-op when nothing was ever
    /// configured. A restore failure returns `Err` (fail-closed:
    /// the device must not resume with a silently missing filter
    /// set).
    pub fn fdir_restore(&self) -> Result<(), IxgbeError> {
        let sctp = self.did == IXGBE_DEV_X550 || self.did == IXGBE_DEV_X550EM_X;
        // Snapshot the state first: the restore polls MMIO and must
        // not run under the IrqSafeSpinLock.
        let state = self.fdir_state.lock().clone();
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            fdir::restore(&mut bank, &state, sctp).map_err(|e| IxgbeError::Other(e.as_str()))?;
        }
        Ok(())
    }

    /// Read Flow Director statistics (registers read to clear).
    pub fn fdir_stats(&self) -> fdir::FdirStats {
        let mut bank = queues::MmioBank::new(&self.mmio);
        fdir::stats(&mut bank)
    }

    /// Record the board's WoL capability for X540-and-newer parts
    /// (see wol.rs `WolBoardCap`). Explicit opt-in only: the
    /// default record permits nothing, and setting a record arms
    /// nothing by itself — `configure_wol` / `suspend` still gate
    /// on it. Probe populates the record from EEPROM word 0x2c
    /// (issue #1266); this setter is the board-layer override for
    /// a platform that knows better than the EEPROM image.
    pub fn set_wol_board_cap(&self, cap: wol::WolBoardCap) {
        *self.wol_board_cap.lock() = cap;
        let allowed = wol::wol_allowed(self.did, self.subsystem_id, self.lan_id, cap);
        self.mac_info.lock().wol_enabled = allowed;
    }

    /// Enable SR-IOV / VMDq (VT mode, 64 pools x 2 queues). Opt-in
    /// and orthogonal to bring-up: the PF keeps pool 0 (queues 0/1)
    /// and VF `i` maps to pool `i+1`; the VF mailbox pump
    /// ([`Ixgbe::vt_mailbox_pump_step`]) starts serving VF messages
    /// from the 10 ms watchdog tick once this runs, and PCI SR-IOV
    /// config-space enablement is [`Ixgbe::sriov_enable`], which
    /// runs this as its device half (or reuses a config already
    /// applied here). Callers must have RX/TX quiesced while
    /// reprogramming the queue layout.
    pub fn configure_vmdq(&self, cfg: vmdq::VmdqConfig) -> Result<(), IxgbeError> {
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            vmdq::enable_virtualization(&mut bank, &cfg)
                .map_err(|_| IxgbeError::Other("bad VMDq config"))?;
        }
        *self.vmdq_cfg.lock() = Some(cfg);
        // Fresh VT epoch: drop any VF state from a previous
        // enablement (stale MACs / API versions must not leak
        // into the new one).
        self.vf_table.lock().reset();
        // VT mode rewrote `MRQC` to VMDQEN: a previously recorded
        // RSS-only config no longer matches the hardware, so drop
        // the record (callers re-apply RSS via `configure_vmdq_rss`).
        *self.rss_cfg.lock() = None;
        Ok(())
    }

    /// Program RSS inside VT mode (MRQE 0xB + per-pool RETA).
    /// Call after `configure_vmdq`; `rss` must be a 2-queue
    /// config (`rss::IxgbeRss::standard(2)` — one RETA entry per
    /// queue inside each pool). Callers must have RX disabled
    /// while reprogramming filters. The composed config is
    /// recorded like RSS-only mode, so `caps()` gains `RSS` and
    /// `rss()` exposes the within-pool table.
    pub fn configure_vmdq_rss(&self, rss: rss::IxgbeRss) -> Result<(), IxgbeError> {
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            vmdq::enable_vmdq_rss(&mut bank, &rss)
                .map_err(|_| IxgbeError::Other("bad VMDq RSS config"))?;
        }
        *self.rss_cfg.lock() = Some(rss);
        Ok(())
    }

    /// VFs currently enabled through the admin path (0 = SR-IOV off).
    pub fn sriov_num_vfs(&self) -> u16 {
        self.sriov.lock().map(|s| s.num_vfs).unwrap_or(0)
    }

    /// Wired VF geometry from the bus half, if SR-IOV is enabled:
    /// VF offset / stride / device id plus the programmed VF BAR
    /// windows. Read by the VF enumeration lane. `recover()`
    /// replays the recorded VMDq config after a controller reset
    /// and never touches config space, so the stored geometry
    /// stands across a reset.
    pub fn sriov_geometry(&self) -> Option<narf_bus::sriov::SriovEnabled> {
        *self.sriov.lock()
    }

    /// Enable SR-IOV over an injected bus half: the fixture seam
    /// for the admin path (the real bus half needs live ECAM, so
    /// fixtures pass a recording closure instead). Order is Linux
    /// `ixgbe_pci_sriov_enable` — device half first
    /// (`__ixgbe_enable_sriov`), then `pci_enable_sriov` — so a
    /// bus-half failure leaves VT configured with zero VFs on the
    /// bus, a clean retryable state that needs no rollback, and a
    /// device-half failure means the bus half never runs. This is
    /// the deliberate ixgbe divergence from igb's bus-first order
    /// (`Igb::sriov_enable_with` owns rollback): igb's device
    /// half is internal, while ixgbe's is the public
    /// [`Ixgbe::configure_vmdq`], and Linux ixgbe itself enables
    /// the device half before `pci_enable_sriov`. Counts are
    /// 1..=63 (Linux caps the 82599's 64 VFs at 63 so the PF keeps
    /// resources; in-tree `vmdq::MAX_VFS`), refused before either
    /// half runs. A repeat enable with the same count is an
    /// idempotent no-op returning the stored geometry; a different
    /// count while enabled is refused — disable first, then enable.
    /// `cfg` applies only when VT is not yet configured; a prior
    /// `configure_vmdq` stands (the issue's "once configure_vmdq
    /// has run" flow). The `sriov` lock is never held across the
    /// `vmdq_cfg` lock.
    fn sriov_enable_with(
        &self,
        num_vfs: u16,
        cfg: vmdq::VmdqConfig,
        bus_enable: impl FnOnce() -> Result<narf_bus::sriov::SriovEnabled, narf_bus::sriov::SriovError>,
    ) -> Result<narf_bus::sriov::SriovEnabled, IxgbeError> {
        if num_vfs == 0 || num_vfs as usize > vmdq::MAX_VFS {
            return Err(IxgbeError::Other("ixgbe SR-IOV VF count outside 1..=63"));
        }
        if let Some(enabled) = *self.sriov.lock() {
            if enabled.num_vfs == num_vfs {
                return Ok(enabled);
            }
            return Err(IxgbeError::Other(
                "ixgbe SR-IOV already enabled with a different VF count (disable first)",
            ));
        }
        // Device half first (Linux `__ixgbe_enable_sriov`): skip
        // when VT is already configured — the earlier
        // `configure_vmdq` stands, with its own pool/replication
        // choice.
        if self.vmdq_cfg.lock().is_none() {
            self.configure_vmdq(cfg)?;
        }
        let enabled = bus_enable().map_err(IxgbeError::SriovBus)?;
        *self.sriov.lock() = Some(enabled);
        Ok(enabled)
    }

    /// Enable SR-IOV with `num_vfs` VFs through the production bus
    /// half (Linux `ixgbe_pci_sriov_configure` / `sriov_numvfs`
    /// write): device half first — [`Ixgbe::configure_vmdq`] with
    /// the standard VT config (64 pools x 2 queues, default pool 0,
    /// replication on) unless VT is already configured — then the
    /// bus half over the probe-retained authority
    /// (`narf_bus::sriov::enable_sriov` — programs the SR-IOV cap,
    /// sizes + programs the VF BARs, writes NumVFs and sets VF
    /// Enable). Requires a retained bus authority (fixtures have
    /// none; they use `sriov_enable_with`). The resulting VF
    /// geometry is stored for the enumeration lane; see
    /// [`Ixgbe::sriov_geometry`].
    ///
    /// No MSI-X gate, unlike igb: the ixgbe mailbox pump is polled
    /// (no ISR exists in this driver yet), and no MSI-X
    /// prerequisite appears in Linux ixgbe's SR-IOV enable path
    /// (`ixgbe_pci_sriov_enable` caps the count at 63 and calls
    /// `pci_enable_sriov` with no MSI-X check). If silicon shows
    /// VFs need PF MSI-X vectors, add the gate then.
    pub fn sriov_enable(&self, num_vfs: u16) -> Result<narf_bus::sriov::SriovEnabled, IxgbeError> {
        let Some((device, cap)) = *self.sriov_auth.lock() else {
            return Err(IxgbeError::SriovNoAuthority);
        };
        self.sriov_enable_with(num_vfs, vmdq::VmdqConfig::standard(), || {
            narf_bus::sriov::enable_sriov(&cap, &device, num_vfs)
        })
    }

    /// Disable SR-IOV over an injected bus half (fixture seam,
    /// mirror of [`Ixgbe::sriov_enable_with`]): the bus half only
    /// (`disable_sriov` — VF Enable + Memory Space Enable cleared,
    /// NumVFs zeroed), mirroring Linux `ixgbe_pci_sriov_disable`
    /// minus the device reset. VT mode stays programmed:
    /// `configure_vmdq` has no inverse (no pre-images are
    /// recorded), so a device-half teardown is a follow-up — the
    /// mailbox pump has no VFs left to serve, and `recover()`
    /// replays the recorded VMDq config on the next reset either
    /// way. Idempotent: disabling with nothing enabled succeeds
    /// without calling the bus half. A bus-half failure is
    /// reported, but the stored geometry is cleared — the driver no
    /// longer tracks VFs it cannot address, and the caller must
    /// treat config space as possibly still enabled.
    fn sriov_disable_with(
        &self,
        bus_disable: impl FnOnce() -> Result<(), narf_bus::sriov::SriovError>,
    ) -> Result<(), IxgbeError> {
        if self.sriov.lock().is_none() {
            return Ok(());
        }
        let result = bus_disable().map_err(IxgbeError::SriovBus);
        *self.sriov.lock() = None;
        result?;
        Ok(())
    }

    /// Disable SR-IOV through the production bus half (Linux
    /// `sriov_numvfs` write of 0 / `ixgbe_pci_sriov_configure(0)`):
    /// bus half only; see [`Ixgbe::sriov_disable_with`]. Idempotent
    /// when already off.
    pub fn sriov_disable(&self) -> Result<(), IxgbeError> {
        let auth = *self.sriov_auth.lock();
        self.sriov_disable_with(|| match auth {
            Some((device, cap)) => narf_bus::sriov::disable_sriov(&cap, &device),
            // No bus half was ever enabled (fixture shape) — the
            // seam returns early without calling this when there is
            // no geometry, so this only fires with geometry stored
            // but no authority, which probe never produces.
            None => Err(narf_bus::sriov::SriovError::AuthorityRevoked),
        })
    }

    /// Run one PF↔VF mailbox-pump pass (Linux `ixgbe_msg_task` via
    /// [`vmdq::mailbox_pump_step`]): consume MBVFICR / VFLRE,
    /// dispatch each pending VF message through the `vmdq`
    /// dispatcher, and write the reply back. Polled, not
    /// interrupt-driven: this driver has no ISR yet (the datapath
    /// is polled — see `ixgbe_rx_pump`), so the 10 ms watchdog
    /// tick calls this; the `EICR_MAILBOX` misc-vector routing is
    /// a follow-up (see `vmdq`). No-op when VT is not configured
    /// (`configure_vmdq` never ran) or the device is quiesced.
    pub fn vt_mailbox_pump_step(&self) -> vmdq::MailboxPumpOutcome {
        if *self.quiesced.lock() {
            return vmdq::MailboxPumpOutcome::default();
        }
        if self.vmdq_cfg.lock().is_none() {
            return vmdq::MailboxPumpOutcome::default();
        }
        let env = self.ipsec_env();
        let mut bank = queues::MmioBank::new(&self.mmio);
        let mut table = self.vf_table.lock();
        table.pf_link_up = *self.link_up.lock();
        let mut ipsec = self.ipsec.lock();
        let mut vf_ipsec = ipsec.as_mut().map(|tables| ipsec::VfIpsec { tables, env });
        vmdq::mailbox_pump_step_ipsec(&mut bank, &mut table, vmdq::MAX_VFS, vf_ipsec.as_mut())
    }

    /// Program FCoE (Ethertype filters for FCoE/FIP, FCRETA
    /// redirection over `queues`, FCRXCTRL CRC offload). Callers
    /// must have RX disabled while reprogramming filters.
    /// `sriov_pool` adds the ETQF pool bits when SR-IOV is in
    /// use (None = no pool bits). DDP contexts are a separate
    /// `fcoe` API for the future consumer; this only programs
    /// the enable sequence. Datasheet grounding for the FCoE
    /// block is an open follow-up (see `fcoe` header).
    pub fn configure_fcoe(&self, queues: &[u32], sriov_pool: Option<u8>) -> Result<(), IxgbeError> {
        let cfg = fcoe::FcoeConfig { queues, sriov_pool };
        cfg.validate()
            .map_err(|_| IxgbeError::Other("bad FCoE config"))?;
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            cfg.apply(&mut bank, fcoe::family_for(self.did));
        }
        *self.fcoe_queues.lock() = queues.to_vec();
        Ok(())
    }

    /// Arm Wake-on-LAN. 82599EB by its datasheet rule; X540 and
    /// newer only when the board record permits (`wol_allowed`).
    /// Other parts, or X540+ without a permitting record, return
    /// `UnsupportedDevice` — X540+ is never armed blindly.
    pub fn configure_wol(&self, cfg: wol::WolConfig) -> Result<(), IxgbeError> {
        if !wol::wol_allowed(
            self.did,
            self.subsystem_id,
            self.lan_id,
            *self.wol_board_cap.lock(),
        ) {
            return Err(IxgbeError::UnsupportedDevice);
        }
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            cfg.arm(&mut bank);
        }
        *self.wol_armed.lock() = Some(cfg);
        Ok(())
    }

    /// `ixgbe_wol_supported` for this port.
    pub fn wol_supported(&self) -> bool {
        let board = *self.wol_board_cap.lock();
        wol::wol_allowed(self.did, self.subsystem_id, self.lan_id, board)
    }

    /// Linux `ixgbe_set_wol` and, for the E610, `ixgbe_set_wol_e610`: keep the
    /// filters for the next system sleep. Returns whether the port may wake
    /// the system with them.
    pub fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        const EOPNOTSUPP: i32 = 95;
        let mut cfg = wol::WolConfig::from_wolopts(wolopts).ok_or(EOPNOTSUPP)?;
        if !self.wol_supported() {
            return if wolopts == 0 {
                Ok(false)
            } else {
                Err(EOPNOTSUPP)
            };
        }
        if wol::is_e610(self.did) && wolopts & !crate::wake::WAKE_MAGIC != 0 {
            // `ixgbe_set_wol_acpi`: these filters exclude the wake by APM and
            // the magic packet with it.
            cfg.magic = false;
            let mut bank = queues::MmioBank::new(&self.mmio);
            bank.clear_bits(wol::REG_GRC_X550EM_A, wol::GRC_APME);
            bank.write32(wol::REG_WUFC, 0);
            bank.write32(wol::REG_WUC, wol::WUC_PME_EN);
            bank.write32(wol::REG_WUFC, cfg.wufc_word());
        }
        *self.wol.lock() = cfg;
        let wake = cfg.wufc_word() != 0;
        self.mac_info.lock().wol_enabled = wake;
        Ok(wake)
    }

    /// Whether this device is EEE-capable, exactly Linux's
    /// `ixgbe_set_eee_capable` switch (see `eee.rs`). False for
    /// every in-tree device id.
    pub fn eee_capable(&self) -> bool {
        eee::eee_capable(self.did)
    }

    /// Set EEE enabled/disabled, mirroring Linux `ixgbe_set_eee`:
    /// enabled stores advertised = supported, disabled stores
    /// advertised = empty. Returns `UnsupportedDevice` on every
    /// non-capable device id (82599EB, X540, X550, X550EM_X).
    /// On the capable parts the set goes live through the
    /// firmware: the FW-PHY setup-link activity (X550EM_A
    /// 1G_T/L) or set_phy_cfg + restart-AN (E610). The
    /// setup-link / restart-AN step IS the link
    /// re-application; Linux additionally resets the link,
    /// which this driver does not do. Transport failures
    /// surface as `Other` with the transport's message.
    pub fn configure_eee(&self, enable: bool) -> Result<(), IxgbeError> {
        if !eee::eee_capable(self.did) {
            return Err(IxgbeError::UnsupportedDevice);
        }
        let mut bank = queues::MmioBank::new(&self.mmio);
        let state = if eee::is_e610(self.did) {
            let mut caps = alloc::vec![0u8; aci::ACI_MAX_BUFFER_SIZE];
            eee::configure_e610(&mut bank, self.lan_id, self.did, enable, &mut caps)?
        } else {
            eee::configure_fw_phy(&mut bank, self.lan_id, enable)?
        };
        *self.eee_state.lock() = Some(state);
        Ok(())
    }

    /// The ethtool set-EEE entry point (Linux `ixgbe_set_eee` +
    /// `ixgbe_validate_keee`, issue #794): validate the request
    /// against the stored state — or the identification defaults
    /// ([`eee::default_state`]) when nothing was ever configured
    /// — then apply it live through [`Ixgbe::configure_eee`].
    /// Only the enabled flag may move: a request whose TX-LPI
    /// enable/timer or advertised set differs from stored fails
    /// with `Other` (Linux `-EINVAL`); a request that changes
    /// nothing succeeds without touching the firmware (Linux
    /// converts `-EALREADY` to success). Returns
    /// `UnsupportedDevice` on non-capable device ids.
    pub fn set_eee(&self, req: eee::EeeRequest) -> Result<(), IxgbeError> {
        if !eee::eee_capable(self.did) {
            return Err(IxgbeError::UnsupportedDevice);
        }
        let eee_state = *self.eee_state.lock();
        let stored = match eee_state {
            Some(state) => state,
            None => match eee::default_state(self.did) {
                Some(state) => state,
                None => return Err(IxgbeError::UnsupportedDevice),
            },
        };
        match eee::validate_request(true, &stored, &req) {
            Ok(()) => {}
            Err(eee::EeeError::AlreadyEnabled) => return Ok(()),
            Err(e) => return Err(IxgbeError::Other(e.as_str())),
        }
        self.configure_eee(req.enabled)
    }

    /// The ethtool-visible EEE snapshot, if `configure_eee` ran.
    /// `None` on non-capable device ids and before any
    /// configuration.
    pub fn eee_status(&self) -> Option<eee::EeeStatus> {
        self.eee_state.lock().map(eee::EeeStatus::from)
    }

    /// Query the live EEE status from the firmware and
    /// refresh the stored state (Linux `ixgbe_get_eee`):
    /// UD_2 link-partner modes on the FW-PHY path,
    /// get_link_info enabled/active bits + the entry
    /// delay on the ACI path. Works without a prior
    /// `configure_eee` (the state starts at the
    /// identification defaults). Returns
    /// `UnsupportedDevice` on non-capable device ids.
    pub fn eee_status_live(&self) -> Result<eee::EeeStatus, IxgbeError> {
        if !eee::eee_capable(self.did) {
            return Err(IxgbeError::UnsupportedDevice);
        }
        let mut bank = queues::MmioBank::new(&self.mmio);
        let stored = *self.eee_state.lock();
        let state = if eee::is_e610(self.did) {
            eee::status_e610(&mut bank, self.lan_id, self.did, stored)?
        } else {
            eee::status_fw_phy(&mut bank, self.lan_id, stored)?
        };
        *self.eee_state.lock() = Some(state);
        Ok(eee::EeeStatus::from(state))
    }

    /// Read the X550 MAC LPI status registers (EEE_STAT +
    /// TLPIC/RLPIC). Gated to the X550 DID: the block is
    /// defined for the X550 by its datasheet (rev. 2.7
    /// §5.3.6, Table 8-26) and the spec-update errata
    /// disables the feature, so the bits read 0 on X550
    /// silicon — this is the observation surface, not a
    /// control path. NOTE: reading TLPIC/RLPIC clears both
    /// counters. Returns `UnsupportedDevice` on every
    /// other device id.
    pub fn eee_lpi_status(&self) -> Result<eee::LpiStatus, IxgbeError> {
        if self.did != IXGBE_DEV_X550 {
            return Err(IxgbeError::UnsupportedDevice);
        }
        let bank = queues::MmioBank::new(&self.mmio);
        Ok(eee::lpi_status_read(&bank))
    }

    /// Suspend (`__ixgbe_shutdown`): stop the queues and reset the MAC, so
    /// that no ring address stays in it (`ixgbe_down`), then arm WoL if
    /// given. The platform PM layer owns the PCI D-state step.
    pub fn suspend(&self, wol_cfg: Option<wol::WolConfig>) -> Result<(), IxgbeError> {
        if wol_cfg.is_some()
            && !wol::wol_allowed(
                self.did,
                self.subsystem_id,
                self.lan_id,
                *self.wol_board_cap.lock(),
            )
        {
            return Err(IxgbeError::UnsupportedDevice);
        }
        *self.quiesced.lock() = true;
        // The link task may still be in a step; the registers do not
        // answer in D3.
        let _ = narf_scheduler::responsive_spin_until(
            || !self.link_busy.load(Ordering::SeqCst),
            narf_time::Deadline::after_ms(500),
        );
        self.vfs_down();
        let auth = *self.sriov_auth.lock();
        let mut bank = queues::MmioBank::new(&self.mmio);
        link::run_sync(link::stop_queues(
            &mut bank,
            &mut link::BusyDelay,
            &mut bus_pci_cfg(&auth),
            &self.queue_config,
        ));
        // As in Linux, a reset that fails stops no sleep: the resume resets
        // again.
        if let Err(e) = self.reset_mac() {
            narf_console::klog!("ixgbe {}: no reset for the sleep: {:?}", self.ifname(), e);
        }
        bank.write32(REG_EIMC, 0xFFFF_FFFF);
        self.set_station_address();
        pm::set_wake(&mut bank, wol_cfg);
        if wol_cfg.is_some() {
            *self.wol_armed.lock() = wol_cfg;
        }
        self.suspend_phy(wol_cfg.is_some());
        // The interrupt sources are masked: snapshot and mask the
        // link vector's MSI-X entry for the D-state change.
        let irq = self.link_irq.lock().take();
        if let Some(mut irq) = irq {
            // SAFETY: every cause is masked (EIMC); the
            // table belongs to this function.
            irq.saved = unsafe { irq.table.save_power_state() }.ok();
            *self.link_irq.lock() = Some(irq);
        }
        Ok(())
    }

    /// Resume (Linux `ixgbe_resume`): the function comes out of D3 and
    /// may have lost every register, so clear the wake status, then do
    /// what a TX recovery does: reset the MAC and program the rings,
    /// the station address and the recorded filters again. The link
    /// task redoes the SFP+ / AUTOC / PHY setup.
    ///
    /// Fail-closed: on `Err` the device stays quiesced (pumps keep
    /// refusing work); a half-rebuilt datapath is never re-enabled.
    pub fn resume(&self) -> Result<(), IxgbeError> {
        wol::WolConfig::disarm(&mut queues::MmioBank::new(&self.mmio));
        // Restore the link vector's MSI-X entry before its causes.
        let irq = self.link_irq.lock().take();
        if let Some(mut irq) = irq {
            if let Some(saved) = irq.saved.take() {
                // SAFETY: the function is back in D0 with every cause
                // still masked; the table belongs to this function.
                if unsafe { irq.table.restore_power_state(&saved) }.is_err() {
                    narf_console::klog!(
                        "ixgbe {}: MSI-X restore failed; link polled",
                        self.ifname()
                    );
                    self.link_vector.store(0, Ordering::Release);
                }
            }
            *self.link_irq.lock() = Some(irq);
        }
        self.recover_inner()?;
        self.resume_phy();
        *self.quiesced.lock() = false;
        Ok(())
    }

    /// The link's part of `__ixgbe_shutdown`. As in Linux, a PHY that does not
    /// answer stops no sleep.
    fn suspend_phy(&self, wake: bool) {
        let info = *self.mac_info.lock();
        let mut state = *self.link_state.lock();
        let mut bank = queues::MmioBank::new(&self.mmio);
        link::run_sync(pm::suspend_link(
            &mut bank,
            &mut link::BusyDelay,
            &info,
            &mut state,
            wake,
        ));
        *self.link_state.lock() = state;
        if wol::is_e610(self.did) {
            if let Err(e) = e610::suspend_phy(&mut bank, self.lan_id, wake) {
                narf_console::klog!(
                    "ixgbe {}: PHY not ready for the sleep: {}",
                    self.ifname(),
                    e.as_str()
                );
            }
        }
    }

    /// `set_phy_power(hw, true)` of `ixgbe_reset` on the parts without a link
    /// service; the service does it for the X540.
    fn resume_phy(&self) {
        let info = *self.mac_info.lock();
        let mut phy = self.link_state.lock().phy;
        let mut bank = queues::MmioBank::new(&self.mmio);
        let restarted = phy::restart_x550(&mut bank, &mut link::BusyDelay, &info, &mut phy);
        self.link_state.lock().phy = phy;
        let failed = if wol::is_e610(self.did) {
            let powered = e610::set_phy_power(&mut bank, self.lan_id, true);
            powered.err().map(aci::AciError::as_str)
        } else {
            restarted.err().map(link::LinkError::as_str)
        };
        if let Some(why) = failed {
            narf_console::klog!("ixgbe {}: PHY not powered up: {}", self.ifname(), why);
        }
    }

    /// TX stall recoveries (Linux `tx_timeout_count`).
    pub fn tx_timeouts(&self) -> u64 {
        self.tx_timeouts.load(Ordering::Relaxed)
    }

    /// Controller resets performed by [`Ixgbe::recover`].
    pub fn tx_resets(&self) -> u64 {
        self.tx_resets.load(Ordering::Relaxed)
    }

    /// One watchdog pass, synchronously (the fixture): the core
    /// watchdog's check, then `ndo_tx_timeout` if it fired. Returns
    /// true when recovery fired and succeeded.
    #[cfg(target_arch = "x86_64")]
    fn check_tx_watchdog_at(&self, now: u64) -> bool {
        use narf_net::watchdog::NetdevWatchdog;
        if !self.tx_timed_out(now) {
            return false;
        }
        self.note_tx_timeout();
        self.recover().is_ok()
    }

    /// Count a watchdog recovery as a TX timeout unless it is the
    /// link-down flush: Linux's `ixgbe_watchdog_flush_tx` requests
    /// its reset without touching `tx_timeout_count`.
    fn note_tx_timeout(&self) {
        if self.read_links() & LINKS_UP != 0 {
            self.tx_timeouts.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// TX-timeout recovery (Linux `ixgbe_tx_timeout` +
    /// `ixgbe_reset` shape): master-reset the MAC, reprogram the
    /// rings and filters from the bring-up values and the recorded
    /// feature state, and restart. The TX cursors are reset —
    /// descriptors posted before the reset will never complete —
    /// and the RX descriptors are re-primed from the pool. A reset
    /// that never self-clears reports `ResetTimeout` and leaves
    /// the device stopped; a concurrent recovery reports `Other`
    /// without touching the device; a quiesced device refuses
    /// outright. FCoE state is NOT replayed: `configure_fcoe`
    /// records only the queue list, not `sriov_pool`, so a
    /// faithful replay is impossible from recorded state
    /// (follow-up: record the full `FcoeConfig`). WoL is not
    /// re-armed either: it only matters across suspend, and
    /// `resume` does not re-arm it either.
    pub fn recover(&self) -> Result<(), IxgbeError> {
        if *self.quiesced.lock() {
            return Err(IxgbeError::Other("device quiesced"));
        }
        if self.recovering.swap(true, Ordering::SeqCst) {
            return Err(IxgbeError::Other("ixgbe TX recovery already in progress"));
        }
        // The link task may be mid-way through an SFP+ / AUTOC / PHY
        // sequence; resetting under it would leave both half done.
        // It skips its step while `recovering` is set, and the two
        // SeqCst flags guarantee at least one side sees the other.
        // The watchdog retries on its next pass.
        if self.link_busy.load(Ordering::SeqCst) {
            self.recovering.store(false, Ordering::Release);
            return Err(IxgbeError::Other("ixgbe link reconfiguration in progress"));
        }
        // Quiesce the datapath before touching the device (Linux
        // `ixgbe_down`: `netif_tx_disable` takes every TX queue's
        // lock and `napi_disable` waits out the RX poll before the
        // rings are torn down). The TX posts and RX receives check
        // `recovering` under their ring lock, so taking each lock
        // once here waits out the one already inside — its
        // descriptor and doorbell land before the reset — and every
        // later one backs off until recovery ends. Without this a
        // post that passed the early check could ring TDT against the
        // rebuilt ring with a stale tail, and the RX pump could
        // re-arm a slot or rewind RDT while the ring is rebuilt.
        for q in self.tx_queues.iter() {
            drop(q.tx_tail.lock());
        }
        for q in self.rx_queues.iter() {
            drop(q.rx_head.lock());
        }
        // Advance the TX epoch before the reset: any `tx_on_queue`
        // / `tx_frame_on_queue` whose DD poll straddles the reset
        // sees DD set because the reset zeroed the ring and a later
        // frame completed on the reused slot — the epoch lets it
        // report `TxTimeout` instead of a success it did not earn.
        self.tx_epoch.fetch_add(1, Ordering::Release);
        let result = self.recover_inner();
        self.recovering.store(false, Ordering::Release);
        if result.is_ok() {
            self.tx_resets.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    /// Reset the MAC of a running port with what is known of its link. The
    /// link task sets the link up again.
    fn reset_mac(&self) -> Result<(), IxgbeError> {
        let mut info = *self.mac_info.lock();
        let args = {
            let st = self.link_state.lock();
            link::ResetArgs {
                multispeed: st.sfp.is_some_and(|m| m.multispeed),
                phy: st.phy,
                reset_if_overtemp: false,
            }
        };
        let auth = *self.sriov_auth.lock();
        let result = link::run_sync(link::reset_mac_with(
            &mut queues::MmioBank::new(&self.mmio),
            &mut link::BusyDelay,
            &mut bus_pci_cfg(&auth),
            &mut info,
            args,
        ));
        *self.mac_info.lock() = info;
        self.relink.store(true, Ordering::Release);
        result.map_err(link_reset_error)
    }

    /// Program the recorded MAC address (`ixgbe_mac_set_default_filter`).
    fn set_station_address(&self) {
        let mac = &self.mac;
        let ral = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        let rah = u32::from(u16::from_le_bytes([mac[4], mac[5]])) | RAH_AV;
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write32(REG_RAL0, ral);
            self.mmio.write32(REG_RAH0, rah);
        }
    }

    fn recover_inner(&self) -> Result<(), IxgbeError> {
        // Fail-closed preamble (same as `resume`): every
        // validation runs before any register or ring memory is
        // touched.
        let cfg = &self.queue_config;
        cfg.validate()
            .map_err(|_| IxgbeError::Other("invalid queue config"))?;
        if self.tx_queues.len() != cfg.num_tx || self.rx_queues.len() != cfg.num_rx {
            return Err(IxgbeError::Other("queue count != configured queue count"));
        }
        for q in self.tx_queues.iter() {
            if q.tx_pool.len() != cfg.ring_len {
                return Err(IxgbeError::Other("tx pool size != ring length"));
            }
        }
        for q in self.rx_queues.iter() {
            if q.rx_slots.lock().len() != cfg.ring_len {
                return Err(IxgbeError::Other("rx slot count != ring length"));
            }
        }
        // Snapshot the recorded feature state before touching the
        // device: the replays below reprogram it after the reset.
        let vmdq = *self.vmdq_cfg.lock();
        let rss = self.rss_cfg.lock().clone();
        let vlan = self.vlan_filter.lock().clone();
        let dcb = self.dcb_cfg.lock().clone();
        let eee_enabled = self.eee_state.lock().as_ref().map(|s| s.enabled());
        self.vfs_down();
        // 1. Mask interrupts, stop the receiver at the master
        // enable, and disable every TX/RX queue.
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            bank.write32(REG_EIMC, 0xFFFF_FFFF);
            let _ = bank.read32(REG_EICR);
            bank.clear_bits(REG_RXCTRL, RXCTRL_RXEN);
            for q in 0..cfg.num_tx {
                if let Some(tx) = queues::tx_queue_regs(q) {
                    bank.clear_bits(tx.txdctl, pm::XDCTL_ENABLE_PM);
                }
            }
            for q in 0..cfg.num_rx {
                if let Some(rx) = queues::rx_queue_regs(q) {
                    bank.clear_bits(rx.rxdctl, pm::XDCTL_ENABLE_PM);
                }
            }
        }
        // 2. Reset, as at bring-up (step 2): the 82599/X540 sequence
        // with the saved-AUTOC restore, or LRST|RST for other MACs.
        // The SFP+ init sequence, laser, and PHY setup are gone after
        // it; `relink` has the link task redo them.
        self.reset_mac()?;
        // 3. Re-mask after reset, tell firmware the OS driver is
        // still loaded, and restore the datapath bits (bring-up steps
        // 3 + 5).
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio.write32(REG_EIMC, 0xFFFF_FFFF);
            let _ = self.mmio.read32(REG_EICR);
            let cur = self.mmio.read32(REG_CTRL_EXT);
            self.mmio
                .write32(REG_CTRL_EXT, cur | CTRL_EXT_DRV_LOAD | CTRL_EXT_NS_DIS);
        }
        link::init_datapath(&mut queues::MmioBank::new(&self.mmio));
        // 4. Zero each TX ring: stale descriptors must not reach
        // the device after re-enable (resume step 1).
        // SAFETY: identity-mapped DMA ring page.
        unsafe {
            for q in self.tx_queues.iter() {
                for i in 0..(cfg.ring_len * 16) {
                    core::ptr::write_volatile(q.tx_ring.cpu_mut_ptr_at::<u8>(i as u64), 0);
                }
            }
        }
        // 5. Re-arm every RX descriptor from the buffer its slot
        // currently owns (resume step 2).
        for q in self.rx_queues.iter() {
            let rx_phys = q.rx_ring.dma_addr().raw();
            {
                let slots = q.rx_slots.lock();
                for (i, buf) in slots.iter().enumerate() {
                    let desc = AdvRxDescRead::new(buf.dma_addr().raw());
                    // SAFETY: identity-mapped DMA ring page.
                    unsafe {
                        core::ptr::write_volatile(
                            (q.rx_ring).cpu_mut_ptr_at::<AdvRxDescRead>(
                                (rx_phys + (i * 16) as u64) - (q.rx_ring).dma_addr().raw(),
                            ),
                            desc,
                        );
                    }
                }
            }
        }
        // Descriptor writes must be visible before the device
        // reads the rebuilt rings (same fence discipline as the
        // RX pump's re-arm path).
        dma_wmb();
        // 6. Reprogram the station address from the recorded MAC.
        // The reset may have cleared RAR0; the write is idempotent
        // either way (same encoding as `read_mac_from_rar` decodes,
        // plus the address-valid bit).
        self.set_station_address();
        // 7. Reprogram rings + enables, one entry per queue, and
        // restore the bring-up receive filter + master enable
        // (resume step 3).
        {
            let tx_bases: Vec<u64> = self
                .tx_queues
                .iter()
                .map(|q| q.tx_ring.dma_addr().raw())
                .collect();
            let rx_bases: Vec<u64> = self
                .rx_queues
                .iter()
                .map(|q| q.rx_ring.dma_addr().raw())
                .collect();
            let mut bank = queues::MmioBank::new(&self.mmio);
            // Rebuild SRRCTL from the stored MTU (issue #802), then
            // restore MAXFRS as `resume` does: CTRL.RST returned it
            // to its 1518-byte default, which would drop every
            // jumbo frame on a jumbo-MTU interface (Linux
            // `ixgbe_reinit_locked` → `ixgbe_up` → `ixgbe_configure_rx`
            // → `ixgbe_set_rx_buffer_len` rewrites MHADD.MFS).
            let program =
                mtu::mtu_transition(*self.mtu.lock()).expect("stored MTU is always in range");
            self.rebuild_rings(&mut bank, &tx_bases, &rx_bases, program.srrctl_bsize)?;
            bank.write32(vmdq::REG_MAXFRS, program.maxfrs);
        }
        // 8. Replay the recorded filter/feature state the reset
        // wiped. Order mirrors the runtime composition: VMDq first
        // (it owns MTQC/MRQC — `enable_vmdq_rss` requires VT mode
        // already on), then RSS (VMDq-RSS when VT mode is on,
        // RSS-only otherwise), VLAN, DCB, FDIR, EEE. DCB/RSS
        // composition is unvalidated at runtime and stays so here.
        if let Some(cfg) = vmdq {
            let mut bank = queues::MmioBank::new(&self.mmio);
            vmdq::enable_virtualization(&mut bank, &cfg)
                .map_err(|_| IxgbeError::Other("bad VMDq config"))?;
        }
        if let Some(rss) = &rss {
            let mut bank = queues::MmioBank::new(&self.mmio);
            if vmdq.is_some() {
                vmdq::enable_vmdq_rss(&mut bank, rss)
                    .map_err(|_| IxgbeError::Other("bad VMDq RSS config"))?;
            } else {
                rss.apply(&mut bank);
            }
        }
        if let Some(filter) = &vlan {
            let mut bank = queues::MmioBank::new(&self.mmio);
            filter.apply(&mut bank);
        }
        // The reset cleared RXDCTL.VME on every queue.
        self.restore_vlan_strip(&mut queues::MmioBank::new(&self.mmio));
        if let Some(cfg) = &dcb {
            let mut bank = queues::MmioBank::new(&self.mmio);
            cfg.apply(&mut bank, self.did).map_err(|e| match e {
                dcb::DcbError::Device => IxgbeError::UnsupportedDevice,
                _ => IxgbeError::Other("bad DCB config"),
            })?;
        }
        self.fdir_restore()?;
        // The reset cleared the IPsec engine (`ixgbe_ipsec_restore`).
        self.ipsec_restore();
        if let Some(enabled) = eee_enabled {
            self.configure_eee(enabled)?;
        }
        // 9. Re-arm the MSI-X routing + unmasking when a table is
        // enabled (`enable_msix_queue_vectors` shape). The
        // single-vector path armed only vector 0 via EIMS bit 0,
        // while this replays the per-queue arm (OTHER via EIMS bit
        // 31, queue vectors via EIMS_EX); the IVAR routing is
        // identical for a 1/1 config and the datapath stays polled
        // with no consumer, so the union unmasking is the safe
        // post-reset state — Linux likewise re-enables every queue
        // interrupt after a reset.
        if self.msix.is_some() {
            let cfg = self.queue_config;
            {
                let mut bank = queues::MmioBank::new(&self.mmio);
                route_all_queue_vectors(&mut bank, &cfg);
            }
            let n = cfg.num_tx.max(cfg.num_rx);
            let low: u32 = if n >= 32 {
                0xFFFF_FFFF
            } else {
                (1u32 << n) - 1
            };
            let high: u32 = if n >= 64 {
                0xFFFF_FFFF
            } else if n > 32 {
                (1u32 << (n - 32)) - 1
            } else {
                0
            };
            // SAFETY: identity-mapped MMIO.
            unsafe {
                self.mmio.write32(REG_GPIE, (1 << 4) | (1 << 5) | (1 << 6));
                self.mmio.write32(REG_EIAM, low);
                if high != 0 {
                    self.mmio.write32(REG_EIAM_EX0, high);
                }
                self.mmio.write32(REG_EIMS, EIMS_OTHER_CAUSE);
                if low != 0 {
                    self.mmio.write32(REG_EIMS_EX0, low);
                }
                if high != 0 {
                    self.mmio.write32(REG_EIMS_EX1, high);
                }
            }
        }
        // 9b. The link interrupt causes (GPIE, IVAR_MISC, EIMS) the
        // reset wiped.
        self.arm_link_irq();
        // 10. Reset the pump cursors to the rebuilt state, clear
        // every post time, and refresh + republish link from live
        // LINKS (resume step 4, plus the publish).
        self.clear_tx_rings();
        for q in self.rx_queues.iter() {
            *q.rx_head.lock() = 0;
            q.rx_discard.store(false, Ordering::Relaxed);
        }
        // SAFETY: identity-mapped MMIO.
        let links = unsafe { self.mmio.read32(REG_LINKS) };
        self.note_links(links);
        // 11. The VFs, whose drivers reset themselves now.
        self.vfs_up();
        crate::publish::publish_link(self.ifname(), ixgbe_link_sample(links));
        Ok(())
    }

    /// Empty every TX queue's software state once its ring was
    /// stopped and rebuilt (`recover`, `resume`): tail at 0, no post
    /// outstanding, and every held zero-copy frame released, since
    /// hardware reads none of them any more (Linux
    /// `ixgbe_clean_tx_ring`). The frames drop after the locks.
    fn clear_tx_rings(&self) {
        let mut released = Vec::new();
        for q in self.tx_queues.iter() {
            let mut tail = q.tx_tail.lock();
            *tail = 0;
            q.tx_posted_at.lock().fill(0);
            for hold in q.tx_holds.lock().iter_mut() {
                if let Some(frame) = hold.frame.take() {
                    released.push(frame);
                }
            }
            drop(tail);
        }
        drop(released);
    }

    /// `pm::resume_rebuild_plan` with the MAC-wide datapath bits
    /// restored first, and, on 82599, the RX enable bracketed by the
    /// security-block drain (`ixgbe_enable_rx_dma_82599`).
    fn rebuild_rings(
        &self,
        bank: &mut queues::MmioBank<'_>,
        tx_bases: &[u64],
        rx_bases: &[u64],
        srrctl_bsize: u32,
    ) -> Result<(), IxgbeError> {
        let kind = self.mac_info.lock().kind;
        link::init_datapath(bank);
        if kind == link::MacKind::Mac82599 {
            link::disable_rx_buff(bank, &mut link::BusyDelay);
        }
        let r = pm::resume_rebuild_plan(bank, &self.queue_config, tx_bases, rx_bases, srrctl_bsize)
            .map_err(IxgbeError::Other);
        if kind == link::MacKind::Mac82599 {
            link::enable_rx_buff(bank);
        }
        r
    }

    /// Re-arm the "other" interrupt causes after a reset or resume
    /// (`ixgbe_configure_msix` + `ixgbe_irq_enable` for them). The
    /// link task's state after `relink` has no LSC wait pending.
    fn arm_link_irq(&self) {
        let info = *self.mac_info.lock();
        let mut state = *self.link_state.lock();
        state.need_link_update = false;
        let msix = self.link_vector.load(Ordering::Acquire) != 0;
        link::arm_other_causes(&mut queues::MmioBank::new(&self.mmio), &info, &state, msix);
    }

    /// The VFs stop before a reset or a sleep. Nothing without SR-IOV.
    fn vfs_down(&self) {
        let num_vfs = usize::from(self.sriov_num_vfs());
        if num_vfs != 0 {
            let mut bank = queues::MmioBank::new(&self.mmio);
            vmdq::vfs_down(&mut bank, &mut self.vf_table.lock(), num_vfs);
        }
    }

    /// The VFs come back after a reset (Linux `ixgbe_up_complete`). Nothing
    /// without SR-IOV.
    fn vfs_up(&self) {
        let num_vfs = usize::from(self.sriov_num_vfs());
        if num_vfs != 0 {
            let mut bank = queues::MmioBank::new(&self.mmio);
            bank.set_bits(REG_CTRL_EXT, CTRL_EXT_PFRSTD);
            vmdq::vfs_up(&mut bank, &self.vf_table.lock(), num_vfs);
        }
    }

    /// The VFs' drivers look at the link after it changed (Linux
    /// `ixgbe_watchdog_link_is_up` and `ixgbe_watchdog_link_is_down`).
    fn vfs_link_changed(&self) {
        let num_vfs = usize::from(self.sriov_num_vfs());
        if num_vfs != 0 {
            let mut bank = queues::MmioBank::new(&self.mmio);
            vmdq::ping_vfs(&mut bank, &self.vf_table.lock(), num_vfs);
        }
    }

    /// Record a reset path's LINKS read as the current link, for
    /// `link_up` and as the link task's comparison base, so the task
    /// publishes the next real change instead of a stale one.
    fn note_links(&self, links: u32) {
        let up = links & LINKS_UP != 0;
        *self.link_up.lock() = up;
        let mut st = self.link_state.lock();
        st.link_up = up;
        st.link_speed = link::links_speed(links);
    }

    /// Accept SFP+ optics that are neither Intel's nor allowed by the
    /// NVM (Linux's `allow_unsupported_sfp` module parameter). Intel
    /// does not test such modules; the link task logs a warning when
    /// it brings one up. Takes effect on the next SFP+ poll.
    pub fn set_allow_unsupported_sfp(&self, allow: bool) {
        self.allow_unsupported_sfp.store(allow, Ordering::Relaxed);
    }

    /// The SFP+ module the link task configured, if any.
    pub fn sfp_module(&self) -> Option<sfp::SfpModule> {
        self.link_state.lock().sfp
    }

    /// The flow-control state with any pause change the link task has
    /// not applied yet.
    fn fc_snapshot(&self) -> (fc::FcConfig, (bool, u32)) {
        let (mut fcc, link) = {
            let st = self.link_state.lock();
            (st.fc, (st.link_up, st.link_speed))
        };
        if let Some((mode, disabled)) = *self.pause_request.lock() {
            fcc.requested_mode = mode;
            fcc.disable_fc_autoneg = disabled;
        }
        (fcc, link)
    }

    /// Link flow control as ethtool reports it
    /// (`ixgbe_get_pauseparam`). 82599 / X540 only.
    pub fn pause_params(&self) -> Result<fc::PauseParams, IxgbeError> {
        let info = *self.mac_info.lock();
        if info.kind == link::MacKind::Other {
            return Err(IxgbeError::UnsupportedDevice);
        }
        let (fcc, link) = self.fc_snapshot();
        Ok(fc::get_pause(&info, &fcc, Some(link)))
    }

    /// Change link flow control (`ixgbe_set_pauseparam`). Pause
    /// negotiation is refused where the media cannot negotiate it.
    /// The link task re-advertises and restarts the link on its next
    /// pass, as Linux's reinit does. 82599 / X540 only.
    pub fn set_pause_params(&self, p: fc::PauseParams) -> Result<(), IxgbeError> {
        let info = *self.mac_info.lock();
        if info.kind == link::MacKind::Other {
            return Err(IxgbeError::UnsupportedDevice);
        }
        let (fcc, link) = self.fc_snapshot();
        let n = fc::set_pause(&info, &fcc, p, Some(link))
            .map_err(|_| IxgbeError::Other("pause autoneg not supported on this media"))?;
        if (n.requested_mode, n.disable_fc_autoneg) != (fcc.requested_mode, fcc.disable_fc_autoneg)
        {
            *self.pause_request.lock() = Some((n.requested_mode, n.disable_fc_autoneg));
        }
        Ok(())
    }

    /// Prepare detach: suspend with no WoL + clear DRV_LOAD, and
    /// mark quiesced. The framework half (CONTROLLER slot, mirror
    /// note, iface unregister) is `detach_controller`.
    /// The device facts an IPsec engine operation needs.
    fn ipsec_env(&self) -> ipsec::Env {
        ipsec::Env {
            link_up: *self.link_up.lock(),
            udelay: |us| link::Delay::udelay(&mut link::BusyDelay, us),
            vfs_veb: self.sriov_num_vfs() > 0,
        }
    }

    /// `ixgbe_init_ipsec_offload`: when the part has the security block,
    /// stop its engine, scrub its tables, install the `xfrmdev_ops` and
    /// advertise `esp-hw-offload` / `esp-tx-csum-hw-offload` on the
    /// published interface.
    pub fn init_ipsec_offload(self: &TcbArc<Self>) {
        let env = self.ipsec_env();
        {
            let mut bank = queues::MmioBank::new(&self.mmio);
            if !ipsec::supported(&bank) {
                return;
            }
            let mut tables = ipsec::IpsecTables::new();
            tables.init(&mut bank, env);
            *self.ipsec.lock() = Some(tables);
        }
        let name = self.ifname();
        let ops = Arc::new(ipsec::IxgbeXfrmOps::new(IxgbeIpsecPort {
            dev: TcbArc::downgrade(self),
        }));
        if narf_net::xfrm::device::set_xfrmdev_ops(name, ops) {
            let _ =
                narf_net::iface::set_hw_features(name, ipsec::ESP_FEATURES, ipsec::ESP_FEATURES);
        }
    }

    /// Reload the IPsec engine after a reset (`ixgbe_ipsec_restore`).
    fn ipsec_restore(&self) {
        let env = self.ipsec_env();
        if let Some(t) = self.ipsec.lock().as_mut() {
            t.restore(&mut queues::MmioBank::new(&self.mmio), env);
        }
    }

    /// Let trusted VFs add IPsec SAs through the mailbox (Linux private
    /// flag `vf-ipsec`, off by default). Returns `false` without an
    /// IPsec engine.
    pub fn set_vf_ipsec(&self, on: bool) -> bool {
        match self.ipsec.lock().as_mut() {
            Some(t) => {
                t.vf_ipsec = on;
                true
            }
            None => false,
        }
    }

    /// The IPsec context of a frame carrying `meta.xfrm`
    /// (`ixgbe_ipsec_tx`). `head` starts at the Ethernet header;
    /// `padlen` is the ESP pad-length byte, 18 bytes before the end. A
    /// handle that names no TX SA fails the post, as Linux drops it.
    fn ipsec_tx_data(
        &self,
        meta: &TxMeta,
        head: &[u8],
        padlen: Option<u8>,
    ) -> Result<Option<ipsec::TxData>, IxgbeError> {
        let Some(xo) = meta.xfrm else {
            return Ok(None);
        };
        let l2 = narf_net::xfrm::device::l2_len(head);
        let ipv4 = l2 >= 2 && head.get(l2 - 2..l2) == Some(&[0x08, 0x00][..]);
        self.ipsec
            .lock()
            .as_mut()
            .and_then(|t| t.tx_data(&xo, ipv4, padlen))
            .map(Some)
            .ok_or(IxgbeError::Other("ixgbe IPsec: no TX SA"))
    }

    pub fn prepare_detach(&self) {
        let mut bank = queues::MmioBank::new(&self.mmio);
        pm::detach_plan(&mut bank);
        *self.quiesced.lock() = true;
        // Release the link vector: the link task falls back to its
        // timed sleep before the vector can be handed out again.
        self.link_vector.store(0, Ordering::Release);
        let irq = self.link_irq.lock().take();
        if let Some(mut irq) = irq {
            bank.write32(REG_EIMC, 0xFFFF_FFFF);
            // SAFETY: every cause is masked and the device quiesced;
            // the table belongs to this function.
            unsafe { irq.table.disable() };
            let _ = narf_interrupts::vector::free(irq.vector);
        }
    }

    /// Build the ethtool-visible snapshot: identity, queues,
    /// caps word, filter state, and the interval counters
    /// (GPRC/GPTC and QPRC/QPTC are read-clear — see
    /// ethtool.rs header; one call consumes every interval).
    pub fn ethtool_info(&self) -> ethtool::EthtoolInfo {
        let bank = queues::MmioBank::new(&self.mmio);
        ethtool::EthtoolInfo {
            driver: ethtool::ETHTOOL_DRIVER,
            version: ethtool::ETHTOOL_VERSION,
            mac: self.mac,
            mtu: *self.mtu.lock(),
            link_up: *self.link_up.lock(),
            num_tx_queues: self.queue_config.num_tx as u16,
            num_rx_queues: self.queue_config.num_rx as u16,
            caps: <Self as crate::HwNic>::caps(self).0,
            rss_enabled: self.rss_cfg.lock().is_some(),
            vlan_filter_enabled: self.vlan_filter.lock().is_some(),
            wol_supported: wol::wol_allowed(
                self.did,
                self.subsystem_id,
                self.lan_id,
                *self.wol_board_cap.lock(),
            ),
            wol_armed: self.wol_armed.lock().is_some(),
            eee: self.eee_status(),
            stats: ethtool::read_stats(&bank),
            queue_stats: ethtool::read_queue_stats(
                &bank,
                self.queue_config.num_rx,
                self.queue_config.num_tx,
            ),
            tx_timeouts: self.tx_timeouts(),
            tx_resets: self.tx_resets(),
        }
    }

    /// Disarm Wake-on-LAN.
    pub fn disarm_wol(&self) {
        let mut bank = queues::MmioBank::new(&self.mmio);
        wol::WolConfig::disarm(&mut bank);
        *self.wol_armed.lock() = None;
    }

    /// Read the latched wake status (WUS, RW1C — the read itself
    /// does not clear; use `configure_wol`/`disarm_wol` to clear).
    pub fn wol_status(&self) -> wol::WakeStatus {
        // SAFETY: identity-mapped MMIO.
        let raw = unsafe { self.mmio.read32(wol::REG_WUS) };
        wol::WakeStatus { raw }
    }

    /// Clear VLAN filtering (empty table, VFE off).
    pub fn clear_vlan(&self) {
        let mut bank = queues::MmioBank::new(&self.mmio);
        vlan::VlanFilter::clear(&mut bank);
        *self.vlan_filter.lock() = None;
    }

    /// Enable/disable VLAN tag stripping (RXDCTL.VME) on RX queue `q`.
    /// The setting is recorded, so a reset or resume restores it.
    pub fn set_vlan_strip(&self, q: usize, enable: bool) -> Result<(), IxgbeError> {
        let regs = queues::rx_queue_regs(q).ok_or(IxgbeError::Other("bad RX queue"))?;
        let mut strip = self.vlan_strip.lock();
        let mut bank = queues::MmioBank::new(&self.mmio);
        if enable {
            bank.set_bits(regs.rxdctl, vlan::RXDCTL_VME);
            *strip |= 1u128 << q;
        } else {
            bank.clear_bits(regs.rxdctl, vlan::RXDCTL_VME);
            *strip &= !(1u128 << q);
        }
        Ok(())
    }

    /// Set RXDCTL.VME again on every queue `set_vlan_strip` turned it
    /// on for, after a reset (or a power transition) returned RXDCTL
    /// to its default with stripping off (Linux `ixgbe_set_rx_mode`
    /// → `ixgbe_vlan_strip_enable` on `ixgbe_up`). Queues recorded
    /// off are already off.
    fn restore_vlan_strip(&self, bank: &mut queues::MmioBank<'_>) {
        let strip = *self.vlan_strip.lock();
        for q in 0..queues::MAX_RX_QUEUES {
            if strip & (1u128 << q) == 0 {
                continue;
            }
            if let Some(regs) = queues::rx_queue_regs(q) {
                bank.set_bits(regs.rxdctl, vlan::RXDCTL_VME);
            }
        }
    }

    /// Program a validated MTU (issue #802) on the live queues; see
    /// [`program_mtu_regs`] for the write order.
    fn program_mtu(&self, program: mtu::MtuProgram) {
        let raising = program.mtu > *self.mtu.lock();
        program_mtu_regs(
            &mut queues::MmioBank::new(&self.mmio),
            self.queue_config.num_rx,
            program,
            raising,
        );
    }

    /// Change the MTU (issue #802). Validates via the pure policy
    /// module first (EINVAL 22 outside 68..=9710), no-ops when the
    /// MTU is unchanged, otherwise programs the hardware and then
    /// stores the new MTU. The RX/TX pools are fixed at the
    /// max-frame size, so no reallocation is needed.
    pub fn set_mtu(&self, mtu: u32) -> Result<(), i32> {
        let program = mtu::mtu_transition(mtu).map_err(|e| e.0)?;
        if program.mtu == *self.mtu.lock() {
            return Ok(());
        }
        self.program_mtu(program);
        *self.mtu.lock() = program.mtu;
        // The XOFF headroom is sized for the frame.
        self.fc_dirty.store(true, Ordering::Release);
        Ok(())
    }

    /// The stack-visible RSS config, if programmed.
    pub fn rss_config(&self) -> Option<narf_net::rss::RssConfig> {
        self.rss_cfg.lock().as_ref().map(|c| c.as_net_config())
    }

    pub fn read_status(&self) -> u32 {
        // SAFETY: identity-mapped MMIO.
        unsafe { self.mmio.read32(REG_STATUS) }
    }

    pub fn read_links(&self) -> u32 {
        // SAFETY: identity-mapped MMIO.
        unsafe { self.mmio.read32(REG_LINKS) }
    }
}

impl narf_power::device_pm::DevicePmOps for Ixgbe {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        // `__ixgbe_shutdown`: with no filter the plan disarms the wake-up.
        let cfg = *self.wol.lock();
        self.suspend((cfg.wufc_word() != 0).then_some(cfg))
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.resume()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
}

/// Arena-backed `DevicePmOps` handle; the device stays driver-private.
struct IxgbePm(TcbArc<Ixgbe>);

impl narf_power::device_pm::DevicePmOps for IxgbePm {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::suspend(self.0.as_ref())
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::resume(self.0.as_ref())
    }
}

// ── MTU control hook ────────────────────────────────────────────────

/// The live device behind its `xfrmdev_ops`. Weak: the ops stay in the
/// xfrm registry until the interface goes, and must not keep a detached
/// device alive.
struct IxgbeIpsecPort {
    dev: narf_lib::tcb_arena::TcbWeak<Ixgbe>,
}

impl ipsec::IpsecPort for IxgbeIpsecPort {
    fn with_engine<R>(
        &self,
        f: impl FnOnce(&mut dyn RegBank, &mut ipsec::IpsecTables, ipsec::Env) -> R,
    ) -> Option<R> {
        let dev = self.dev.upgrade()?;
        let env = dev.ipsec_env();
        let mut g = dev.ipsec.lock();
        let tables = g.as_mut()?;
        let mut bank = queues::MmioBank::new(&dev.mmio);
        Some(f(&mut bank, tables, env))
    }
}

/// `DeviceControl` adapter for the stack's MTU switch (issue #802):
/// the hook only acts on MTU — MAC, promiscuous and multicast pass
/// through untouched. Installed by `probe` after `iface::register`.
#[derive(Debug)]
pub struct IxgbeMtuControl {
    controller: TcbArc<Ixgbe>,
    wake: Option<crate::wake::WakeFunction>,
}

impl narf_net::iface::DeviceControl for IxgbeMtuControl {
    fn configure(&self, config: &narf_net::iface::DeviceConfig) -> Result<(), i32> {
        self.controller.set_mtu(config.mtu)
    }
    fn nic(&self) -> Option<&dyn narf_net::nic::NicControl> {
        Some(self)
    }
}

/// ethtool's pause controls (`-a` / `-A`). Everything else stays
/// EOPNOTSUPP, as it was with no `NicControl`: the trait's defaults,
/// and the two defaults that would otherwise succeed.
impl narf_net::nic::NicControl for IxgbeMtuControl {
    /// Linux `ixgbe_get_wol`.
    fn wol(&self) -> narf_net::nic::Result<narf_net::nic::WolInfo> {
        let supported = if self.controller.wol_supported() {
            wol::WAKE_MODES
        } else {
            0
        };
        let can_wake = self.wake.is_none_or(|function| function.can_wake());
        Ok(narf_net::nic::WolInfo {
            supported,
            wolopts: if can_wake {
                self.controller.wol.lock().wolopts() & supported
            } else {
                0
            },
            sopass: [0; 6],
        })
    }
    fn set_wol(&self, wol: narf_net::nic::WolInfo) -> narf_net::nic::Result<()> {
        let wake = self.controller.set_wol(wol.wolopts)?;
        if let Some(function) = &self.wake {
            function.set(wake);
        }
        Ok(())
    }

    /// Only the ESP offload bits toggle (`esp-hw-offload`,
    /// `esp-tx-csum-hw-offload`): the xfrm layer reads them per packet,
    /// so the device needs no reprogramming (Linux `ixgbe_set_features`
    /// does nothing for them either).
    fn set_features(&self, _features: u64, changed: u64) -> narf_net::nic::Result<()> {
        if changed & !ipsec::ESP_FEATURES != 0 {
            return Err(95);
        }
        Ok(())
    }

    fn kick_xsk(&self, _queue: u16) -> narf_net::nic::Result<()> {
        Err(95)
    }

    /// ethtool `ts_info` (#4076): software timestamping plus
    /// `SOF_TIMESTAMPING_RAW_HARDWARE` for the registered PHC;
    /// TX_ON + FILTER_ALL capture claimed (delivery below).
    fn timestamp_info(&self) -> (u32, u32, u32) {
        (0x47, 3, 3)
    }
    fn take_timestamp(&self) -> narf_net::nic::Result<Option<narf_net::nic::Timestamp>> {
        Ok(self.controller.ptp_take_timestamp())
    }
    fn clock_index(&self) -> i32 {
        self.controller.phc_index.load(Ordering::Acquire)
    }
    fn clock_get(&self) -> narf_net::nic::Result<u64> {
        self.controller.clock_read_ns()
    }
    fn clock_set(&self, ns: u64) -> narf_net::nic::Result<()> {
        self.controller.clock_set_ns(ns)
    }
    fn clock_adjust(&self, delta_ns: i64, ppb: i32) -> narf_net::nic::Result<()> {
        self.controller.clock_adjust(delta_ns, ppb)
    }
    fn timestamp_config(&self) -> narf_net::nic::Result<narf_net::nic::TimestampConfig> {
        Ok(self.controller.ptp_config())
    }
    fn timestamps(&self, config: narf_net::nic::TimestampConfig) -> narf_net::nic::Result<()> {
        self.controller.set_ptp_config(config)
    }

    /// Linux `ixgbe_get_pauseparam`: EOPNOTSUPP (95) off 82599/X540.
    fn pause_status(&self) -> narf_net::nic::Result<narf_net::nic::Pause> {
        let p = self.controller.pause_params().map_err(|_| 95)?;
        Ok(narf_net::nic::Pause {
            autoneg: p.autoneg,
            rx: p.rx_pause,
            tx: p.tx_pause,
        })
    }

    /// Linux `ixgbe_set_pauseparam`: EINVAL (22) for pause autoneg on
    /// media that cannot negotiate it, EOPNOTSUPP (95) off 82599/X540.
    fn set_pauseparam(&self, pause: narf_net::nic::Pause) -> narf_net::nic::Result<()> {
        let p = fc::PauseParams {
            autoneg: pause.autoneg,
            rx_pause: pause.rx,
            tx_pause: pause.tx,
        };
        self.controller.set_pause_params(p).map_err(|e| match e {
            IxgbeError::UnsupportedDevice => 95,
            _ => 22,
        })
    }
}

// ── HwNic impl (Stage 6) ───────────────────────────────────────────

impl narf_net::Interface for Ixgbe {
    fn name(&self) -> &str {
        // The dynamic `eth%d` name once published (issue #784); the
        // per-chip name before probe gets that far.
        let n = self.ifname();
        if n.is_empty() {
            name_for(self.did)
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn mtu(&self) -> u32 {
        *self.mtu.lock()
    }
    fn link_up(&self) -> bool {
        *self.link_up.lock()
    }
    fn num_rx_queues(&self) -> u16 {
        self.queue_config.num_rx as u16
    }
    fn num_tx_queues(&self) -> u16 {
        self.queue_config.num_tx as u16
    }
    fn queue_affinity(&self, q: u16) -> narf_net::rss::QueueAffinity {
        // Pumps are spawned unpinned, so every queue reports the
        // boot CPU; the `irq` field carries this lane's routing
        // (vector = queue index) for configured queues.
        narf_net::rss::QueueAffinity {
            core: 0,
            irq: queue_vector_for(&self.queue_config, q as usize),
        }
    }
    fn rss(&self) -> Option<narf_net::rss::RssConfig> {
        self.rss_config()
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx_ipc_ring
    }
}

impl crate::HwNic for Ixgbe {
    fn name(&self) -> &'static str {
        let n = self.ifname();
        if n.is_empty() {
            name_for(self.did)
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn mtu(&self) -> u32 {
        *self.mtu.lock()
    }
    fn link_up(&self) -> bool {
        *self.link_up.lock()
    }
    fn model(&self) -> crate::NicModel {
        crate::NicModel::IntelIxgbe
    }
    fn caps(&self) -> crate::NicCaps {
        // TSO is a static send-path capability now (see tx());
        // VLAN_TAGGING here still means RX filtering configured —
        // TX insertion is advertised via OffloadCapabilities.
        let mut caps =
            crate::NicCaps::PROMISC | crate::NicCaps::MULTICAST_HASH | crate::NicCaps::TSO;
        if self.rss_cfg.lock().is_some() {
            caps = caps | crate::NicCaps::RSS;
        }
        if self.vlan_filter.lock().is_some() {
            caps = caps | crate::NicCaps::VLAN_TAGGING;
        }
        caps
    }
    fn num_rx_queues(&self) -> u16 {
        self.queue_config.num_rx as u16
    }
    fn num_tx_queues(&self) -> u16 {
        self.queue_config.num_tx as u16
    }
    fn queue_affinity(&self, q: u16) -> narf_net::rss::QueueAffinity {
        narf_net::rss::QueueAffinity {
            core: 0,
            irq: queue_vector_for(&self.queue_config, q as usize),
        }
    }
    fn rss(&self) -> Option<narf_net::rss::RssConfig> {
        self.rss_config()
    }
    fn ring_capacity(&self) -> usize {
        self.queue_config.ring_len
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx_ipc_ring
    }
}

// ── IxgbeNic: one probed port for the narf-net registry ────────────
//
// The full `Ixgbe` struct owns MMIO + DMA rings and can't be cloned,
// so the registry holds this thin adapter instead. It owns its
// `TcbArc<Ixgbe>` and delegates every method to the struct's own
// per-device `Interface` / `HwNic` impls — the rings are borrowed
// out of the controller, so each port's frame rings are its own
// (i40e's `I40eNicIface` pattern). The old zero-sized sentinel
// delegated to the module-level `CONTROLLER` static instead, which
// could only ever serve the first port (issue #795).

#[derive(Debug)]
pub struct IxgbeNic {
    /// This port's controller; the rings are borrowed out of it.
    nic: TcbArc<Ixgbe>,
}

impl narf_net::Interface for IxgbeNic {
    fn name(&self) -> &str {
        <Ixgbe as narf_net::Interface>::name(&self.nic)
    }
    fn mac(&self) -> [u8; 6] {
        <Ixgbe as narf_net::Interface>::mac(&self.nic)
    }
    fn mtu(&self) -> u32 {
        // Delegates to `<Ixgbe as Interface>::mtu`, which the #802
        // change makes read the programmed `mtu` lock — the branch's
        // old singleton `with_controller` lookup is gone on main
        // (#1633, indexed now) and this Nic already holds its own
        // `TcbArc<Ixgbe>`, so per-port MTU comes from `self.nic`.
        <Ixgbe as narf_net::Interface>::mtu(&self.nic)
    }
    fn link_up(&self) -> bool {
        <Ixgbe as narf_net::Interface>::link_up(&self.nic)
    }
    fn num_rx_queues(&self) -> u16 {
        <Ixgbe as narf_net::Interface>::num_rx_queues(&self.nic)
    }
    fn num_tx_queues(&self) -> u16 {
        <Ixgbe as narf_net::Interface>::num_tx_queues(&self.nic)
    }
    fn queue_affinity(&self, q: u16) -> narf_net::rss::QueueAffinity {
        <Ixgbe as narf_net::Interface>::queue_affinity(&self.nic, q)
    }
    fn rss(&self) -> Option<narf_net::rss::RssConfig> {
        <Ixgbe as narf_net::Interface>::rss(&self.nic)
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        // Ring consumer attached: enable the RX mirror (e1000's
        // `rx_mirror_enabled` moment), keyed by this port's own
        // published name. The struct impl returns the controller's
        // own slot directly, so no take-into-static happens here.
        crate::publish::note_rx_mirror_attached(self.nic.ifname());
        <Ixgbe as narf_net::Interface>::rx_ring(&self.nic)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        <Ixgbe as narf_net::Interface>::tx_ring(&self.nic)
    }
}

impl crate::HwNic for IxgbeNic {
    fn name(&self) -> &'static str {
        <Ixgbe as crate::HwNic>::name(&self.nic)
    }
    fn mac(&self) -> [u8; 6] {
        <Ixgbe as crate::HwNic>::mac(&self.nic)
    }
    fn mtu(&self) -> u32 {
        <Ixgbe as crate::HwNic>::mtu(&self.nic)
    }
    fn link_up(&self) -> bool {
        <Ixgbe as crate::HwNic>::link_up(&self.nic)
    }
    fn model(&self) -> crate::NicModel {
        <Ixgbe as crate::HwNic>::model(&self.nic)
    }
    fn caps(&self) -> crate::NicCaps {
        <Ixgbe as crate::HwNic>::caps(&self.nic)
    }
    fn num_rx_queues(&self) -> u16 {
        <Ixgbe as crate::HwNic>::num_rx_queues(&self.nic)
    }
    fn num_tx_queues(&self) -> u16 {
        <Ixgbe as crate::HwNic>::num_tx_queues(&self.nic)
    }
    fn queue_affinity(&self, q: u16) -> narf_net::rss::QueueAffinity {
        <Ixgbe as crate::HwNic>::queue_affinity(&self.nic, q)
    }
    fn rss(&self) -> Option<narf_net::rss::RssConfig> {
        <Ixgbe as crate::HwNic>::rss(&self.nic)
    }
    fn ring_capacity(&self) -> usize {
        <Ixgbe as crate::HwNic>::ring_capacity(&self.nic)
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        <Self as narf_net::Interface>::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        <Self as narf_net::Interface>::tx_ring(self)
    }
}

// ── EEPROM helpers ─────────────────────────────────────────────────

fn eeprom_read_word(mmio: &MmioRegion, addr: u16) -> Result<u16, IxgbeError> {
    // SAFETY: identity-mapped MMIO.
    unsafe {
        mmio.write32(REG_EERD, eerd_start(addr));
    }
    // EEPROM read is short (microseconds typically) but the
    // helper still ticks sleep_pumps in case of a wedged chip
    // or hot-plug-during-init pathology. 50 ms wall-clock wedge
    // threshold.
    let mut last = 0u32;
    let done = narf_scheduler::responsive_spin_until(
        || {
            // SAFETY: identity-mapped MMIO.
            last = unsafe { mmio.read32(REG_EERD) };
            last & EERD_DONE != 0
        },
        narf_time::Deadline::after_ms(50),
    );
    if done {
        Ok(eeprom_decode(last))
    } else {
        Err(IxgbeError::EepromTimeout)
    }
}

fn read_mac(mmio: &MmioRegion) -> Result<[u8; 6], IxgbeError> {
    let w0 = eeprom_read_word(mmio, 0)?;
    let w1 = eeprom_read_word(mmio, 1)?;
    let w2 = eeprom_read_word(mmio, 2)?;
    Ok([
        (w0 & 0xFF) as u8,
        (w0 >> 8) as u8,
        (w1 & 0xFF) as u8,
        (w1 >> 8) as u8,
        (w2 & 0xFF) as u8,
        (w2 >> 8) as u8,
    ])
}

fn read_mac_from_rar(mmio: &MmioRegion) -> [u8; 6] {
    // SAFETY: identity-mapped MMIO.
    let ral = unsafe { mmio.read32(REG_RAL0) };
    // SAFETY: same.
    let rah = unsafe { mmio.read32(REG_RAH0) };
    [
        (ral & 0xFF) as u8,
        ((ral >> 8) & 0xFF) as u8,
        ((ral >> 16) & 0xFF) as u8,
        ((ral >> 24) & 0xFF) as u8,
        (rah & 0xFF) as u8,
        ((rah >> 8) & 0xFF) as u8,
    ]
}

impl Ixgbe {
    /// This instance's published interface name (`eth%d`), or `""`
    /// before probe publishes it. Per-instance state (i40e/igc
    /// pattern); the pumps and the registry adapter read the name
    /// off the device they serve, never a module-level static.
    pub fn ifname(&self) -> &'static str {
        self.ifname.get()
    }
}

// ── PCI registration ───────────────────────────────────────────────

/// Every probed controller, by probe order. The index is the cookie
/// the kernel-side stack's send path resolves through
/// [`ixgbe_send_frame`] — the i40e `CONTROLLERS` pattern, so a
/// second 82599/X540 on the same machine probes, binds, and carries
/// traffic instead of being dropped by a singleton slot (issue
/// #795). The vec never shrinks: detaches quiesce the device in
/// place instead of removing its slot, so a live controller's
/// cookie stays valid for the kernel lifetime.
static CONTROLLERS: IrqSafeSpinLock<alloc::vec::Vec<TcbArc<Ixgbe>>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// The probed controller at `index`, if it is live (probed and not
/// quiesced by detach/suspend). The index is the cookie probe
/// assigned (see `CONTROLLERS`); it is stable because the vec never
/// shrinks.
fn live_controller(index: usize) -> Option<TcbArc<Ixgbe>> {
    CONTROLLERS
        .lock()
        .get(index)
        .filter(|c| !*c.quiesced.lock())
        .cloned()
}

/// Detach the controller at `index`: quiesce + clear DRV_LOAD on the
/// device, drop the RX mirror note, and unregister the iface so its
/// `eth%d` name can be reused. Idempotent: an out-of-range index or
/// an already-quiesced controller does nothing. Pumps hold `Arc`
/// clones and cannot be cancelled; the quiesced flag makes their
/// tx/rx paths refuse work instead. The `CONTROLLERS` slot is kept
/// so other controllers' cookies stay valid.
pub fn detach_controller(index: usize) {
    let Some(dev) = CONTROLLERS.lock().get(index).cloned() else {
        return;
    };
    if *dev.quiesced.lock() {
        return;
    }
    // Delete every offloaded SA while the device still answers, then
    // drop the tables (`ixgbe_stop_ipsec_offload`).
    if !dev.ifname().is_empty() {
        narf_net::xfrm::device::clear_xfrmdev_ops(dev.ifname());
    }
    *dev.ipsec.lock() = None;
    let phc = dev.phc_index.swap(-1, Ordering::AcqRel);
    if phc >= 0 {
        narf_time::phc::unregister(phc as u32);
    }
    dev.prepare_detach();
    let name = dev.ifname();
    if !name.is_empty() {
        crate::publish::clear_rx_mirror_attached(name);
        let _ = narf_net::iface::unregister(name);
        narf_power::device_pm::unregister_device_pm(name);
    }
}

/// `SendCtxFn` registered with `narf_net::iface` at probe time. Routes
/// the kernel-side TCP stack's outbound frames through `Ixgbe::tx`;
/// the cookie is the controller's index in `CONTROLLERS`. The `Arc`
/// is cloned out rather than holding the IRQ-masking `CONTROLLERS`
/// lock across `tx` (same reasoning as e1000's send path).
fn ixgbe_send_frame(cookie: u64, frame: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let ctrl = live_controller(cookie as usize).ok_or(())?;
    ctrl.tx(frame, &meta).map_err(|_| ())
}
/// Owned-frame send hook: carries `tx_timing()`'s timestamp
/// cookie, which the slice hook cannot. Reserves the TXSTMP
/// register before the frame leaves; on success the request is
/// marked in-progress so the stack keeps it alive until
/// `take_timestamp` delivers (or times out) the stamp.
fn ixgbe_send_frame_owned(
    cookie: u64,
    frame: narf_net::Frame,
    meta: narf_net::TxMeta,
) -> Result<(), ()> {
    let ctrl = live_controller(cookie as usize).ok_or(())?;
    let stamp_cookie = frame.tx_timing().timestamp_cookie;
    let tstamp = frame.tx_tstamp().cloned();
    let reserved = stamp_cookie.is_some_and(|c| ctrl.ptp_reserve_tx(c));
    let result = ctrl.tx(frame.payload(), &meta).map_err(|_| ());
    match (&result, stamp_cookie) {
        (Ok(()), Some(_)) if reserved => {
            if let Some(tstamp) = tstamp {
                tstamp.set_in_progress();
                tstamp.keep();
                tstamp.skb_tx_timestamp();
            }
        }
        (Err(()), Some(c)) if reserved => ctrl.ptp_unreserve_tx(c),
        _ => {}
    }
    result
}

/// Decode a `LINKS` word into a publication sample (82599
/// datasheet §8.2.3.22.20: bit 30 Link Up, bits 29:28 LINK_SPEED
/// 01b = 100 Mb/s, 10b = 1 GbE, 11b = 10 GbE, 00b Reserved).
/// Speed is MAC link speed, so it needs no PHY decode (#790).
/// Duplex stays `None`: LINKS reports no duplex bit, and the
/// 82599's link modes (KX/KR/SFI/SGMII) carry no half-duplex
/// state to publish — the sample says what the register proves
/// and nothing more.
fn ixgbe_link_sample(links: u32) -> crate::publish::LinkSample {
    if links & LINKS_UP == 0 {
        return crate::publish::LinkSample::DOWN;
    }
    let speed_mbps = match links & LINKS_SPEED_MASK {
        LINKS_SPEED_100 => Some(100),
        LINKS_SPEED_1000 => Some(1000),
        LINKS_SPEED_10000 => Some(10000),
        // 00b Reserved: carrier is real, the rate is not proven.
        _ => None,
    };
    crate::publish::LinkSample {
        carrier: true,
        speed_mbps,
        duplex: None,
        media_available: None,
        phy_type: None,
        phy_type_name: None,
    }
}

/// PHC registry handle for one ixgbe port (#4076): weak, so an
/// open `/dev/ptpN` never keeps a detached controller alive.
#[derive(Debug)]
struct IxgbePhcDevice(narf_lib::tcb_arena::TcbWeak<Ixgbe>);
impl narf_time::phc::HardwareClock for IxgbePhcDevice {
    fn read_ns(&self) -> Result<u64, i32> {
        self.0.upgrade().ok_or(19)?.clock_read_ns()
    }
    fn set_ns(&self, ns: u64) -> Result<(), i32> {
        self.0.upgrade().ok_or(19)?.clock_set_ns(ns)
    }
    fn adjust(&self, delta_ns: i64, ppb: i32) -> Result<(), i32> {
        self.0.upgrade().ok_or(19)?.clock_adjust(delta_ns, ppb)
    }
    fn max_adjust_ppb(&self) -> u32 {
        ptp::MAX_PPB as u32
    }
    fn frequency_ppb(&self) -> i32 {
        self.0.upgrade().map_or(0, |c| c.ptp.lock().ppb)
    }
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    // A second probe of the SAME live function is a no-op success
    // (the old idempotent behaviour): the bus re-walks devices, and
    // rebuilding a second `Ixgbe` for the same silicon would let two
    // instances drive one chip's rings. A second FUNCTION binds as a
    // new instance instead of being dropped (issue #795). A quiesced
    // (detached) entry does not block a re-probe of its address, so
    // a hot re-bind after detach can reclaim the function.
    if CONTROLLERS
        .lock()
        .iter()
        .any(|c| c.addr == device.addr && !*c.quiesced.lock())
    {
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

    // SAFETY: `bring_up` requires exclusive ownership of the device's
    // BAR0 for init; we hold the bus `Cap<BusDeviceCap, Write>` and the
    // same-address guard above guarantees no other probe is racing this
    // device, so BAR0 is owned exclusively here.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let dev = match unsafe { Ixgbe::bring_up(&device, &cap) } {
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
        name: alloc::string::String::from(name_for(device.id.device)),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    // Publish to the kernel-side stack (issue #784): a dynamic `eth%d`
    // name + carrier metadata via the shared helper, keyed by the
    // `CONTROLLERS` index so each port's send path resolves to its
    // own NIC (i40e pattern). The frame-ring registration below stays.
    let name = crate::publish::publish_netdev_with_context(
        dev.mac,
        index as u64,
        ixgbe_send_frame,
        ixgbe_link_sample(dev.read_links()),
    );

    // Ethtool surface (what ETHTOOL_GDRVINFO reports): driver,
    // version, bus address, and the offloads the paths actually
    // honor (TX checksum + RX checksum reporting, TSO to the tx()
    // copy-buffer bound, VLAN insertion — see ethtool.rs).
    // Runs before `dev.ifname.set` moves `name`.
    let bus_info = match device.addr {
        narf_bus::BusAddr::Pcie(pci) => alloc::format!("{:?}", pci),
        narf_bus::BusAddr::Mmio(_) => alloc::string::String::new(),
    };
    narf_net::iface::set_driver_info(&name, "ixgbe", Some("0.1.0"), bus_info);
    // `ixgbe_probe`: a port that can wake does so by the magic packet until
    // ethtool says otherwise.
    let wake = crate::wake::WakeFunction::new(cap, device);
    let magic = if dev.wol_supported() {
        crate::wake::WAKE_MAGIC
    } else {
        0
    };
    wake.set(dev.set_wol(magic).unwrap_or(false));
    narf_net::iface::set_device_control(
        &name,
        TcbArc::new(IxgbeMtuControl {
            controller: dev.clone(),
            wake: Some(wake),
        }),
    );
    narf_net::iface::set_offloads(
        &name,
        narf_net::OffloadCapabilities {
            tx_checksum: true,
            rx_checksum: true,
            max_tso_bytes: TX_TSO_MAX_TX as u32,
            vlan_insert: true,
            ..narf_net::OffloadCapabilities::NONE
        },
    );
    narf_net::iface::set_owned_send_context(&name, index as u64, ixgbe_send_frame_owned);
    dev.ifname.set(name);
    // PTP hardware clock (#4076): register before publishing the
    // datapath so ethtool ts_info never reports a clock index
    // that /dev/ptpN cannot open. Detach unregisters it.
    let phc = narf_time::phc::register(narf_lib::sync::shared_arc(IxgbePhcDevice(
        TcbArc::downgrade(&dev),
    )));
    dev.phc_index.store(phc as i32, Ordering::Release);
    narf_filesystem::devfs_ptp::register();
    dev.init_ipsec_offload();

    // Device-PM registration (#793): system suspend fans out
    // through `Ixgbe::suspend` / `Ixgbe::resume` via the
    // `DevicePmOps` impl above. The registry is idempotent on the
    // interface name; detach withdraws the entry. The suspend/resume
    // register plans are fixture-pinned in `ixgbe::pm` (`tests.rs`).
    narf_power::device_pm::register_device_pm_ops(dev.ifname(), TcbArc::new(IxgbePm(dev.clone())));

    // Stage-4 registry (cap-gated)
    let auth = match narf_net::trusted_net_authority() {
        Some(a) => a.derive().ok(),
        None => None,
    };
    if let Some(auth) = auth {
        let _ = narf_net::registry().register(&auth, IxgbeNic { nic: dev.clone() });
    }

    // No pump spawn here: `bring_up` spawned the device's per-queue
    // pump set, fed by the channel pairs whose halves occupy the
    // `rx_ipc_ring`/`tx_ipc_ring` slots (igc's discipline). A second
    // set spawned from probe would drain the same descriptor rings
    // while its mirror sink's consumer is overwritten away — silently
    // losing frames an attached ring consumer must see.

    Ok(())
}

fn spawn_pumps(
    device: TcbArc<Ixgbe>,
    stack_tx_cons: Consumer<Frame, TX_RING_N>,
    tx_prods: Vec<Producer<Frame, TX_RING_N>>,
    tx_cons: Vec<Consumer<Frame, TX_RING_N>>,
) {
    let cfg = device.queue_config;
    // 82599/X540: the link task sets the link up and is the one
    // carrier publisher. Other MACs keep queue 0's pump as the
    // observer.
    let link_task = device.mac_info.lock().kind != link::MacKind::Other;
    // The receive queues are polled, without interrupts that would name their
    // CPUs. Every such pump keeps its CPU busy, so all of a device share one.
    let rx_spec = narf_net::napi::polled_pump_spec();
    for q in 0..cfg.num_rx {
        let d = device.clone();
        // Only one publisher for carrier transitions.
        let observe_link = q == 0 && !link_task;
        narf_scheduler::spawn_with_spec(
            async move {
                ixgbe_rx_pump(d, q, observe_link).await;
            },
            rx_spec,
        );
    }
    if cfg.num_tx == 1 {
        // Single TX queue keeps the direct pump: the stack channel
        // feeds queue 0's pump with no dispatcher hop — the exact
        // 1/1 topology.
        let d = device.clone();
        narf_scheduler::spawn(async move {
            ixgbe_tx_pump(d, 0, stack_tx_cons).await;
        });
    } else {
        let mut prods = tx_prods;
        narf_scheduler::spawn(async move {
            ixgbe_tx_dispatch(stack_tx_cons, &mut prods).await;
        });
        for (q, c) in tx_cons.into_iter().enumerate() {
            let d = device.clone();
            narf_scheduler::spawn(async move {
                ixgbe_tx_pump(d, q, c).await;
            });
        }
    }
    // `dev_watchdog`: a timer every `watchdog_timeo` (5 s) that queues
    // the reset when a transmit is stuck; it stops with the device.
    let weak: narf_lib::tcb_arena::TcbWeak<dyn narf_net::watchdog::NetdevWatchdog> =
        TcbArc::downgrade(&device) as _;
    narf_net::watchdog::DevWatchdog::start_for_device(weak, TX_TIMEOUT_NS);
    if link_task {
        let d = device.clone();
        narf_scheduler::spawn(async move {
            ixgbe_link_task(d).await;
        });
    }
    let d = device;
    narf_scheduler::spawn(async move {
        ixgbe_mailbox_pump(d).await;
    });
}

/// The 82599/X540 link service: the SFP+, link-config, link-check
/// and flow-control parts of Linux's `ixgbe_service_task`, plus the
/// "other" interrupt causes of `ixgbe_msix_other`. A pass runs when
/// the link vector fires or every `link::SERVICE_TICK_MS`, whichever
/// comes first (the timed pass is the whole service without a
/// vector). The task skips its pass while the device is quiesced or
/// `recover` is running, and publishes carrier changes.
async fn ixgbe_link_task(device: TcbArc<Ixgbe>) {
    let mut d = link::AsyncDelay;
    let tick_ns = u64::from(link::SERVICE_TICK_MS) * 1_000_000;
    loop {
        let vector = device.link_vector.load(Ordering::Acquire);
        if vector != 0 {
            let deadline = narf_time::Deadline::after_ms(u64::from(link::SERVICE_TICK_MS));
            // Ok = the vector fired; Err = the tick elapsed.
            let _ = narf_interrupts::wait_for_irq_until(vector, deadline).await;
        } else {
            narf_time::sleep_ms(u64::from(link::SERVICE_TICK_MS)).await;
        }
        if *device.quiesced.lock() {
            continue;
        }
        device.link_busy.store(true, Ordering::SeqCst);
        if device.recovering.load(Ordering::SeqCst) || *device.quiesced.lock() {
            device.link_busy.store(false, Ordering::Release);
            continue;
        }
        let info = *device.mac_info.lock();
        let mut state = *device.link_state.lock();
        let was = (state.link_up, state.link_speed);
        state.tick = (narf_time::monotonic_ns() / tick_ns) as u32;
        if device.relink.swap(false, Ordering::AcqRel) {
            state.relink(&info);
        }
        let pause_request = device.pause_request.lock().take();
        if let Some((mode, disabled)) = pause_request {
            // Re-advertise and restart the link (Linux reinits).
            state.fc.requested_mode = mode;
            state.fc.disable_fc_autoneg = disabled;
            state.fc_applied = false;
            state.need_link_config = !info.is_sfp() || state.sfp.is_some();
            state.next_poll = state.tick;
        }
        if device.fc_dirty.swap(false, Ordering::AcqRel) {
            state.fc_applied = false;
        }
        // One lock at a time: none of these is held across another.
        let (num_tc, pfc) = {
            let dcb = device.dcb_cfg.lock();
            (
                dcb.as_ref().map_or(1, |c| usize::from(c.num_tcs)),
                dcb.as_ref().is_some_and(|c| c.pfc_enable != 0),
            )
        };
        let mtu = *device.mtu.lock();
        let sriov = device.sriov.lock().is_some();
        let env = fc::FcEnv {
            mtu,
            num_tc,
            num_rx: device.queue_config.num_rx,
            sriov,
            pfc,
        };
        let msix = vector != 0;
        let allow = device.allow_unsupported_sfp.load(Ordering::Relaxed);
        let (event, irq, short_pb) = {
            let mut bank = queues::MmioBank::new(&device.mmio);
            let eicr = link::ack_other_causes(&mut bank);
            let irq = link::irq_step(&mut bank, &mut d, &info, &mut state, eicr, msix).await;
            let event = link::service_step(&mut bank, &mut d, &info, &mut state, allow).await;
            let (up, speed) = link::check_link(&mut bank, &mut d, &info).await;
            state.link_up = up;
            state.link_speed = speed;
            link::finish_link_update(&mut bank, &mut state, msix);
            let short_pb = fc::on_link_change(&mut bank, &mut d, &info, &mut state, &env);
            if msix {
                // Re-enable what the vector's auto-mask took
                // (`ixgbe_irq_enable(adapter, false, false)`).
                bank.write32(REG_EIMS, link::other_cause_mask(&info, &state));
            }
            (event, irq, short_pb)
        };
        *device.link_state.lock() = state;
        device.link_busy.store(false, Ordering::Release);
        if let Some(event) = event {
            log_link_event(&device, &info, event, allow);
        }
        if short_pb {
            narf_console::klog!("ixgbe {}: {}", device.ifname(), fc::PB_HEADROOM_MSG);
        }
        if irq.overheated {
            narf_console::klog!("ixgbe {}: {}", device.ifname(), link::OVERHEAT_MSG);
        }
        if (state.link_up, state.link_speed) != was {
            *device.link_up.lock() = state.link_up;
            crate::publish::publish_link(
                device.ifname(),
                link_sample(state.link_up, state.link_speed),
            );
            device.vfs_link_changed();
        }
        if irq.reset_requested {
            narf_console::klog!("ixgbe {}: {}", device.ifname(), link::ECC_RESET_MSG);
            if let Err(e) = device.recover() {
                narf_console::klog!("ixgbe {}: ECC reset failed: {:?}", device.ifname(), e);
            }
        }
    }
}

/// The carrier sample for a link-task result.
fn link_sample(up: bool, speed: u32) -> crate::publish::LinkSample {
    if !up {
        return crate::publish::LinkSample::DOWN;
    }
    let speed_mbps = match speed {
        link::SPEED_10GB_FULL => Some(10000),
        link::SPEED_1GB_FULL => Some(1000),
        link::SPEED_100_FULL => Some(100),
        _ => None,
    };
    crate::publish::LinkSample {
        carrier: true,
        speed_mbps,
        duplex: None,
        media_available: None,
        phy_type: None,
        phy_type_name: None,
    }
}

fn log_link_event(device: &Ixgbe, info: &link::MacInfo, event: link::LinkEvent, allow: bool) {
    let name = device.ifname();
    let cage = if info.media == link::MediaType::FiberQsfp {
        "QSFP+"
    } else {
        "SFP+"
    };
    match event {
        link::LinkEvent::SfpDetected(m) => {
            narf_console::klog!(
                "ixgbe {}: {} module: {}{} (OUI {:06x})",
                name,
                m.form_factor(),
                m.ty.as_str(),
                if m.multispeed { ", dual-rate" } else { "" },
                m.oui >> 8
            );
            if !m.is_da()
                && m.oui != sfp::SFF_VENDOR_OUI_INTEL
                && !info.allow_any_sfp
                && allow
                && m.comp_10g != 0
            {
                narf_console::klog!(
                    "ixgbe {}: warning: untested {} module accepted by allow_unsupported_sfp; \
                     Intel validates only Intel optics with this adapter",
                    name,
                    cage
                );
            }
        }
        link::LinkEvent::SfpRemoved => {
            narf_console::klog!("ixgbe {}: {} module removed", name, cage)
        }
        link::LinkEvent::SfpUnsupported(m) => narf_console::klog!(
            "ixgbe {}: {} module not supported (id 0x{:02x}, {}, OUI {:06x}); \
             set_allow_unsupported_sfp(true) to use it",
            name,
            cage,
            m.identifier,
            m.ty.as_str(),
            m.oui >> 8
        ),
        link::LinkEvent::SetupFailed(e) => {
            narf_console::klog!("ixgbe {}: link setup failed: {}", name, e.as_str())
        }
    }
}

/// Bring-up / recovery error for a failed MAC reset.
fn link_reset_error(e: link::LinkError) -> IxgbeError {
    match e {
        link::LinkError::ResetTimeout => IxgbeError::ResetTimeout,
        e => IxgbeError::Other(e.as_str()),
    }
}

async fn ixgbe_rx_pump(device: TcbArc<Ixgbe>, q: usize, observe_link: bool) {
    // Zero-copy (P-F): take the device-filled DMA buffer straight out of the RX
    // descriptor as a Frame (refilling the slot), with no copy through a scratch
    // buffer + freshly-allocated frame.
    //
    // Carrier refresh (issue #791): on MACs without the link task
    // (whose MSI-X vector carries LSC on 82599/X540) the datapath is
    // polled, so queue 0's already-running pump is the link
    // observer. It re-reads LINKS each pass and republishes only
    // on a transition, so `iface` metadata tracks cable pull/replug
    // instead of staying a probe-time photograph. Seeded from the
    // probe-time sample so a steady link publishes nothing.
    let mut last_sample = ixgbe_link_sample(device.read_links());
    loop {
        if observe_link && !*device.quiesced.lock() {
            let sample = ixgbe_link_sample(device.read_links());
            if sample != last_sample {
                last_sample = sample;
                crate::publish::publish_link(device.ifname(), sample);
                device.vfs_link_changed();
            }
        }
        match device.rx_recv_frame_xfrm_on_queue(q) {
            Some((mut frame, mark)) => {
                if let Some(ts) = device.ptp_rx_timestamp_ns() {
                    let mut meta = frame.rx_meta();
                    meta.timestamp_ns = Some(ts);
                    frame.set_rx_meta(meta);
                }
                // RX fan-out (issue #784), e1000's `dispatch_rx_frame`
                // shape via the shared helper: an attached ring
                // consumer gets a pristine pre-dispatch copy; the
                // original goes to the kernel stack in place. The
                // mirror is non-blocking — a full/closed ring drops
                // its copy, never the stack's packet. All RX pumps
                // fan into the one mirror producer on the device.
                let name = device.ifname();
                let mut deliver = || {
                    crate::publish::dispatch_rx(
                        name,
                        &mut frame,
                        crate::publish::rx_mirror_attached(name),
                        |mirror| {
                            let _ = device.rx_mirror.lock().try_send(mirror);
                        },
                    )
                };
                // A frame the security block decrypted carries its SA
                // for the stack's ESP input (`xo->flags = CRYPTO_DONE`).
                match mark {
                    Some(m) => narf_net::xfrm::device::netif_receive_xfrm(m, deliver),
                    None => deliver(),
                }
            }
            None => narf_scheduler::yield_now().await,
        }
    }
}

async fn ixgbe_tx_pump(device: TcbArc<Ixgbe>, q: usize, mut tx_cons: Consumer<Frame, TX_RING_N>) {
    // Zero-copy (P-F): DMA each frame straight out of its own buffer and honor
    // the TxMeta the stack set, instead of copying the payload into a per-slot
    // buffer and forcing plain metadata.
    while let Ok(frame) = tx_cons.recv().await {
        let _ = device.tx_frame_on_queue(q, frame);
    }
}

/// The VF mailbox pump's firing path (issue #1261): every 10 ms a
/// pending VF message is dispatched and answered —
/// `vt_mailbox_pump_step` no-ops until `configure_vmdq` runs, so the
/// tick costs nothing on a non-VT device. (Linux takes the mailbox
/// interrupt; the transmit watchdog is the core `dev_watchdog`.)
async fn ixgbe_mailbox_pump(device: TcbArc<Ixgbe>) {
    let tick = narf_time::ns_to_cycles(MAILBOX_POLL_NS);
    loop {
        narf_time::sleep_cycles(tick).await;
        device.vt_mailbox_pump_step();
    }
}

/// The core transmit watchdog's view of the device (`dev_watchdog` +
/// `ixgbe_tx_timeout` → `ixgbe_reset_subtask`).
impl narf_net::watchdog::NetdevWatchdog for Ixgbe {
    /// A TX descriptor on any queue waited past `TX_TIMEOUT_NS` with link
    /// up, or, with the link down, any TX descriptor is still
    /// outstanding (Linux `ixgbe_watchdog_flush_tx`: the controller
    /// stops DMA on link loss, so queued TX work never completes and
    /// only a reset frees its descriptors and buffers); and the device
    /// is neither quiesced nor already recovering.
    fn tx_timed_out(&self, now: u64) -> bool {
        if *self.quiesced.lock() || self.recovering.load(Ordering::Acquire) {
            return false;
        }
        if self.read_links() & LINKS_UP == 0 {
            return self.tx_queues.iter().any(TxQueueState::tx_pending);
        }
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        self.tx_queues
            .iter()
            .any(|q| tx_stalled(&q.tx_posted_at.lock(), now, timeout))
    }

    /// Count the timeout and reset the transmit path (task context).
    fn tx_timeout(&self) {
        self.note_tx_timeout();
        let _ = self.recover();
    }
}

/// `skb_tx_hash`: the transmit queue of a frame's flow, one of `n`. Its frames
/// all take the same one, so the queues, whose pumps run on any CPU, cannot
/// reorder a flow.
fn tx_queue_of_flow(frame: &[u8], n: usize) -> usize {
    let ethertype = match frame.get(12..14) {
        Some(b) => u16::from_be_bytes([b[0], b[1]]),
        None => 0,
    };
    let hash = narf_net::rps::skb_get_hash_symmetric(frame, 14, ethertype);
    // `reciprocal_scale`.
    ((u64::from(hash) * n as u64) >> 32) as usize
}

/// TX dispatcher for multi-queue setups: moves frames from the
/// stack-facing channel to the per-queue channel of their flow. A full
/// target queue holds the dispatcher until its pump has made room.
async fn ixgbe_tx_dispatch(
    mut stack_cons: Consumer<Frame, TX_RING_N>,
    prods: &mut [Producer<Frame, TX_RING_N>],
) {
    if prods.is_empty() {
        return;
    }
    while let Ok(frame) = stack_cons.recv().await {
        let q = tx_queue_of_flow(frame.payload(), prods.len());
        // Fails only once the queue's pump is gone; the frame goes with it.
        let _ = prods[q].send(frame).await;
    }
}

pub fn register_pci_driver() {
    for did in ALL_DEV_IDS.iter().filter(|did| claimed_by_builtin(**did)) {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(*did),
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: IXGBE_VENDOR,
                device: *did,
            },
            probe,
        });
    }
}

pub fn name_for(did: u16) -> &'static str {
    match did {
        IXGBE_DEV_82599EB => "ixgbe-82599eb",
        IXGBE_DEV_X540 => "ixgbe-x540",
        IXGBE_DEV_X540_T1 => "ixgbe-x540-t1",
        IXGBE_DEV_82599_KX4 => "ixgbe-82599-kx4",
        IXGBE_DEV_82599_COMBO_BACKPLANE => "ixgbe-82599-combo-backplane",
        IXGBE_DEV_82599_CX4 => "ixgbe-82599-cx4",
        IXGBE_DEV_82599_XAUI_LOM => "ixgbe-82599-xaui-lom",
        IXGBE_DEV_82599_SFP_EM => "ixgbe-82599-sfp-em",
        IXGBE_DEV_82599_KX4_MEZZ => "ixgbe-82599-kx4-mezz",
        IXGBE_DEV_82599_KR => "ixgbe-82599-kr",
        IXGBE_DEV_82599_T3_LOM => "ixgbe-82599-t3-lom",
        IXGBE_DEV_82599_SFP_FCOE => "ixgbe-82599-sfp-fcoe",
        IXGBE_DEV_82599_BACKPLANE_FCOE => "ixgbe-82599-backplane-fcoe",
        IXGBE_DEV_82599_SFP_SF_QP => "ixgbe-82599-sfp-sf-qp",
        IXGBE_DEV_82599_SFP_SF2 => "ixgbe-82599-sfp-sf2",
        IXGBE_DEV_82599_LS => "ixgbe-82599-ls",
        IXGBE_DEV_82599EN_SFP => "ixgbe-82599en-sfp",
        IXGBE_DEV_82599_QSFP_SF_QP => "ixgbe-82599-qsfp",
        IXGBE_DEV_X550 => "ixgbe-x550",
        IXGBE_DEV_X550EM_X => "ixgbe-x550em",
        IXGBE_DEV_X550EM_A_1G_T => "ixgbe-x550em-a-1g-t",
        IXGBE_DEV_X550EM_A_1G_T_L => "ixgbe-x550em-a-1g-t-l",
        IXGBE_DEV_E610_BACKPLANE => "ixgbe-e610-backplane",
        IXGBE_DEV_E610_SFP => "ixgbe-e610-sfp",
        IXGBE_DEV_E610_10G_T => "ixgbe-e610-10g-t",
        IXGBE_DEV_E610_2_5G_T => "ixgbe-e610-2-5g-t",
        _ => "ixgbe",
    }
}

/// Number of live probed controllers (issue #795).
pub fn instance_count() -> usize {
    CONTROLLERS
        .lock()
        .iter()
        .filter(|c| !*c.quiesced.lock())
        .count()
}

/// `true` once at least one controller has been probed and not
/// quiesced by detach/suspend.
pub fn is_probed() -> bool {
    instance_count() > 0
}

/// The live probed controller at `index`, if it exists (see
/// `live_controller`).
pub fn controller(index: usize) -> Option<TcbArc<Ixgbe>> {
    live_controller(index)
}

/// Test-side accessor: run `f` against the live probed controller
/// at `index` (i40e shape).
pub fn with_controller<R>(index: usize, f: impl FnOnce(&Ixgbe) -> R) -> Option<R> {
    live_controller(index).map(|a| f(&a))
}

/// Mutable accessor.
pub fn with_controller_mut<R>(index: usize, f: impl FnOnce(&mut Ixgbe) -> R) -> Option<R> {
    CONTROLLERS
        .lock()
        .get_mut(index)
        .filter(|c| !*c.quiesced.lock())
        .map(|a| f(TcbArc::get_mut(a).expect("Ixgbe static has multiple owners")))
}

/// ixgbe PTP clock codec (#4076): the SYSTIM block igb/igc
/// already drive, at the same offsets on 82599/X540/X550.
/// Pure split/join plus the TIMINCA frequency word, wired to
/// PHC registration at probe (#4076); TX/RX capture delivers through the TSYNC register pair.
pub mod ptp {
    /// `SYSTIML`: nanoseconds; reading it latches `SYSTIMH`
    /// (82599/X540/X550 TSYNC block at 0x8c00, Linux
    /// `ixgbe_type.h` — not the igb 0xb600 block).
    pub const REG_SYSTIML: u64 = 0x8c0c;
    /// `SYSTIMH`: seconds.
    pub const REG_SYSTIMH: u64 = 0x8c10;
    /// `TIMINCA`: increment attributes (rate + sign).
    pub const REG_TIMINCA: u64 = 0x8c14;
    /// Largest |ppb| the TIMINCA encoding accepts (igc bound).
    pub const MAX_PPB: i64 = 999_999_999;
    /// `TSYNCTXCTL`: TX timestamp control.
    pub const REG_TSYNCTXCTL: u64 = 0x8c00;
    /// `TXSTMPL`: captured TX timestamp, nanoseconds.
    pub const REG_TXSTMPL: u64 = 0x8c04;
    /// `TXSTMPH`: captured TX timestamp, seconds; read clears valid.
    pub const REG_TXSTMPH: u64 = 0x8c08;
    /// `TSYNCRXCTL`: RX timestamp control.
    pub const REG_TSYNCRXCTL: u64 = 0x5188;
    /// `RXSTMPL`: captured RX timestamp, nanoseconds.
    pub const REG_RXSTMPL: u64 = 0x51e8;
    /// `RXSTMPH`: captured RX timestamp, seconds; read clears valid.
    pub const REG_RXSTMPH: u64 = 0x51a4;
    /// `TSYNCTXCTL.VALID` / `TSYNCRXCTL.VALID`.
    pub const TSYNC_VALID: u32 = 1 << 0;
    /// `TSYNCTXCTL.ENABLED` / `TSYNCRXCTL.ENABLED`.
    pub const TSYNC_ENABLED: u32 = 1 << 4;
    /// `TSYNCRXCTL.TYPE_ALL`: timestamp every RX frame.
    pub const TSYNCRXCTL_TYPE_ALL: u32 = 0x08;

    /// Split a nanosecond clock reading into SYSTIML/SYSTIMH.
    pub fn systim_split(ns: u64) -> Option<(u32, u32)> {
        let sec = ns / 1_000_000_000;
        if sec > u64::from(u32::MAX) {
            return None;
        }
        Some(((ns % 1_000_000_000) as u32, sec as u32))
    }

    /// Join a SYSTIML/SYSTIMH pair; `None` when the
    /// nanoseconds field is out of range (a torn latch).
    pub fn systim_join(ns_field: u32, sec_field: u32) -> Option<u64> {
        if ns_field >= 1_000_000_000 {
            return None;
        }
        Some(u64::from(sec_field) * 1_000_000_000 + u64::from(ns_field))
    }

    /// TIMINCA word for a frequency adjustment in ppb: the
    /// increment value in the low bits, sign bit for a
    /// negative adjustment. `None` beyond the encodable range
    /// rather than clamping silently.
    pub fn timinca_word(ppb: i64) -> Option<u32> {
        if !(-MAX_PPB..=MAX_PPB).contains(&ppb) {
            return None;
        }
        let magnitude = ppb.unsigned_abs() as u32;
        Some(if ppb < 0 {
            magnitude | (1 << 31)
        } else {
            magnitude
        })
    }
}

#[cfg(test)]
mod w2l5_ixgbe_ptp_tests {
    use super::ptp::*;

    #[test]
    fn systim_round_trip_and_range() {
        assert_eq!(systim_split(1_500_000_001), Some((500_000_001, 1)));
        assert_eq!(systim_join(500_000_001, 1), Some(1_500_000_001));
        assert_eq!(systim_join(1_000_000_000, 1), None);
        assert_eq!(systim_split(u64::MAX), None);
        assert_eq!(REG_SYSTIML + 4, REG_SYSTIMH);
        assert_eq!(REG_SYSTIMH + 4, REG_TIMINCA);
        assert_eq!(timinca_word(0), Some(0));
        assert_eq!(timinca_word(-1), Some(1 | (1 << 31)));
        assert_eq!(timinca_word(MAX_PPB + 1), None);
    }
}

mod tx_steering_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A flow keeps its transmit queue, whatever it sends, and flows spread
    /// over all of them (`skb_tx_hash`).
    fn smoke_ixgbe_tx_flow_keeps_its_queue() -> TestResult {
        const QUEUES: usize = 4;
        let frame = |port: u16, fill: u8| {
            let mut f = [fill; 64];
            f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            f[14..34].copy_from_slice(&[
                0x45, 0, 0, 50, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
            ]);
            f[34..36].copy_from_slice(&port.to_be_bytes());
            f[36..38].copy_from_slice(&53u16.to_be_bytes());
            f
        };
        let mut used = [false; QUEUES];
        for port in 1024..1280 {
            let q = tx_queue_of_flow(&frame(port, 0), QUEUES);
            if q >= QUEUES {
                return TestResult::Fail("ixgbe TX queue out of range");
            }
            if q != tx_queue_of_flow(&frame(port, 0xff), QUEUES) {
                return TestResult::Fail("ixgbe TX queue depends on the payload");
            }
            used[q] = true;
        }
        // 256 flows miss one of four queues with a chance of 1 in 10^31.
        if used.contains(&false) {
            return TestResult::Fail("ixgbe TX flows do not spread over the queues");
        }
        // Shorter than an Ethernet header: any queue, but no fault.
        if tx_queue_of_flow(&[0; 4], QUEUES) >= QUEUES {
            return TestResult::Fail("ixgbe TX queue of a runt out of range");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_tx_flow_keeps_its_queue);
}
