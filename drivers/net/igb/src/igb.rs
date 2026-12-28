// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/igb/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Intel I210 / I211 / 82576 / I350 — 1 GbE — clean-room.
//!
//! Spec: Intel **"Ethernet Controller I210 Datasheet"** rev 3.7
//! (free PDF, intel.com) and the **"82576EB Gigabit Ethernet
//! Controller Datasheet"**. The igb family shares the Foxville /
//! 82575+ advanced descriptor datapath that `igc.rs` (I225/I226)
//! implements: advanced one-buffer RX descriptors, advanced TX
//! data/context descriptors, per-queue `SRRCTL` with
//! `DESCTYPE = ADV_ONEBUF`, the low ICR/IMS cause registers, and
//! the `0x1500` extended MSI-X block (EIMS/GPIE/EITR/IVAR). The basic
//! CTRL/STATUS/RAL/RAH/TCTL/RCTL/TDBAL/RDBAL addresses are the same
//! as the base `e1000` layout.
//!
//! The functional delta vs igc is the **per-queue TXDCTL/RXDCTL
//! ENABLE handshake**: unlike the legacy 8254x path (and unlike
//! igc at Stage-2, which relies on the queue being live out of
//! reset), igb gates each queue's DMA engine on the `ENABLE` bit
//! (bit 25) of its per-queue control register and the driver must
//! spin until the chip reflects the enable before the queue moves
//! descriptors. Linux does this in `igb_configure_tx_ring` /
//! `igb_configure_rx_ring` (`drivers/net/ethernet/intel/igb/igb_main.c`).
//!
//! Register map subset (BAR0 + offset, all 4-byte aligned):
//!
//! | offset  | name   | description                            |
//! |---------|--------|----------------------------------------|
//! | 0x0000  | CTRL   | Device Control                         |
//! | 0x0008  | STATUS | Device Status                          |
//! | 0x00c0  | ICR    | Interrupt Cause Read (legacy)          |
//! | 0x00d0  | IMS    | Interrupt Mask Set/Read (legacy)       |
//! | 0x1524  | EIMS   | Extended Interrupt Mask Set/Read       |
//! | 0x1514  | GPIE   | General Purpose Interrupt Enable       |
//! | 0x1680  | EITR0  | Interrupt Throttle, vector 0           |
//! | 0x1700  | IVAR0  | Queue interrupt-vector allocation      |
//! | 0x0100  | RCTL   | Receive Control                        |
//! | 0x0400  | TCTL   | Transmit Control                       |
//! | 0x2800  | RDBAL/H/LEN/H/T (igb queue-0 RX window)         |
//! | 0x2828  | RXDCTL0 | per-queue RX DMA control (bit 25 = EN) |
//! | 0x3800  | TDBAL/H/LEN/H/T (igb queue-0 TX window)         |
//! | 0x3828  | TXDCTL0 | per-queue TX DMA control (bit 25 = EN) |
//! | 0x5400  | RAL0   | Receive Address Low                    |
//! | 0x5404  | RAH0   | Receive Address High + Address Valid   |

use core::sync::atomic::{compiler_fence, AtomicBool, AtomicI32, AtomicU64, Ordering};

use alloc::{sync::Arc, vec::Vec};
use narf_bus::{enable_msix, map_bar, BusDevice, BusDeviceCap, MmioRegion, MsixTable};
use narf_capabilities::{Cap, Write};
use narf_io::{alloc_coherent, DmaBuffer};
use narf_ipc::{channel, Consumer, Producer};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::{Frame, TxMeta, RX_RING_N, TX_RING_N};

use crate::wake;

/// SR-IOV / VMDq state: VF pools, VF MAC/VLAN filters, and the
/// PF↔VF mailbox dispatcher (issue #1253). Pure register math and
/// shadow state; the wiring below seeds the shadows from live MMIO
/// and applies the dispatcher's programs.
pub mod vmdq;

/// EEE (802.3az) advertisement + ethtool get/set for the copper
/// parts (issue #794): Clause 45 MMD advertisement, IPCNFG/EEER
/// programming, and the `EeeStatus` snapshot (see `eee.rs`).
pub mod eee;

/// Per-family MTU policy (issue #802): maxima, frame accounting and
/// the register program for a requested MTU. Pure — no MMIO.
pub(crate) mod mtu;

/// Which ports can wake the system, from the NVM and the board.
pub mod nvm;

// ── PCI device IDs ──────────────────────────────────────────────────
//
// Mirrors a subset of Linux's `igb_pci_tbl[]` in
// `drivers/net/ethernet/intel/igb/igb_main.c`. These IDs previously
// squatted on the legacy `e1000` driver, which ran them through the
// 8254x legacy-descriptor path; they now bind to this advanced-
// descriptor igb driver instead.

pub const IGB_VENDOR: u16 = 0x8086;

/// I210 Copper.
pub const IGB_I210_COPPER: u16 = 0x1533;
/// I210 Fiber.
pub const IGB_I210_FIBER: u16 = 0x1536;
/// I210 Serdes.
pub const IGB_I210_SERDES: u16 = 0x1537;
/// I210 SGMII.
pub const IGB_I210_SGMII: u16 = 0x1538;
/// I210 Copper flashless.
pub const IGB_I210_COPPER_FLASHLESS: u16 = 0x157B;
/// I210 Serdes flashless.
pub const IGB_I210_SERDES_FLASHLESS: u16 = 0x157C;
/// I211 Copper.
pub const IGB_I211_COPPER: u16 = 0x1539;
/// 82576.
pub const IGB_82576: u16 = 0x10C9;
/// 82576 with NS clock.
pub const IGB_82576_NS: u16 = 0x150A;
/// I350 Copper.
pub const IGB_I350_COPPER: u16 = 0x1521;

// ── Register offsets ────────────────────────────────────────────────

const REG_CTRL: u64 = 0x0000;
const REG_STATUS: u64 = 0x0008;
const REG_CTRL_EXT: u64 = 0x0018;
/// CTRL_EXT: the PF's reset is done (`E1000_CTRL_EXT_PFRSTD`).
const CTRL_EXT_PFRSTD: u32 = 0x0000_4000;
/// MDIC — MDI Control register (PHY register access via MDIO).
const REG_MDIC: u64 = 0x0020;
/// ICR — Interrupt Cause Read. Reading clears all pending cause bits.
/// The legacy cause/mask registers live in the low 0x00c0 block, NOT the
/// 0x1500 extended block (that is EICS/EIMS/EIAC/EIAM/GPIE). igb silicon
/// keeps both: the extended block drives MSI-X, the legacy block carries
/// the ICR cause encoding Linux's `igb_intr`/`igb_msix_other` still read.
/// Linux: drivers/net/ethernet/intel/igb/e1000_regs.h E1000_ICR = 0x000C0.
const REG_ICR: u64 = 0x00C0;
/// IMS — Interrupt Mask Set/Read (legacy).
/// Linux: e1000_regs.h E1000_IMS = 0x000D0.
const REG_IMS: u64 = 0x00D0;
/// IMC — Interrupt Mask Clear (write-1-to-clear).
/// Linux: e1000_regs.h E1000_IMC = 0x000D8.
const REG_IMC: u64 = 0x00D8;
/// Extended MSI-X interrupt mask registers.
const REG_EIMS: u64 = 0x1524;
const REG_EIMC: u64 = 0x1528;
const REG_EIAC: u64 = 0x152C;
const REG_EIAM: u64 = 0x1530;
/// GPIE — General Purpose Interrupt Enable.
const REG_GPIE: u64 = 0x1514;
/// Per-vector interrupt-throttle register for MSI-X table entry 0.
const REG_EITR0: u64 = 0x1680;
/// Queue-0 RX/TX interrupt-vector allocation register.
const REG_IVAR0: u64 = 0x1700;
/// IVAR_MISC — "other" causes to MSI-X vector number.
const REG_IVAR_MISC: u64 = 0x1740;
const REG_RCTL: u64 = 0x0100;
/// RLPML — Receive Long Packet Maximum Length (0x5004): the RX length
/// limit; frames longer than RLPML are dropped by the device. Same
/// register as igc's (`igc/src/igc/hardware.rs` programs
/// `mtu + 14 + 4 + 4` here); the VMOLR RLPML field is the per-VF
/// shadow of the same limit (in-tree `vmdq.rs` `VMOLR_RLPML_MASK`).
const REG_RLPML: u64 = 0x5004;
const REG_TCTL: u64 = 0x0400;
// igb (82575+) queue-0 RX descriptor window. Queues 0..3 use the
// 0x2800 + 0x100*n window; the compact 0xC000 + 0x40*n window is for queues
// 4 and above. QEMU aliases 0xC000 back to queue 0, but real silicon's
// canonical queue-0 registers are these low-window offsets.
// Linux: drivers/net/ethernet/intel/igb/e1000_regs.h E1000_RDBAL/RDBAH/...
const REG_RDBAL: u64 = 0x2800;
const REG_RDBAH: u64 = 0x2804;
const REG_RDLEN: u64 = 0x2808;
const REG_RDH: u64 = 0x2810;
const REG_RDT: u64 = 0x2818;
/// Per-queue RX DMA control — queue 0.
/// Linux: drivers/net/ethernet/intel/igb/e1000_regs.h E1000_RXDCTL.
const REG_RXDCTL0: u64 = 0x2828;
// igb (82575+) queue-0 TX descriptor window. As with RX, queues 0..3 use
// 0x3800 + 0x100*n and the compact 0xE000 window begins at queue 4.
// Linux: drivers/net/ethernet/intel/igb/e1000_regs.h E1000_TDBAL.
const REG_TDBAL: u64 = 0x3800;
const REG_TDBAH: u64 = 0x3804;
const REG_TDLEN: u64 = 0x3808;
const REG_TDH: u64 = 0x3810;
const REG_TDT: u64 = 0x3818;
/// Per-queue TX DMA control — queue 0.
/// Linux: drivers/net/ethernet/intel/igb/e1000_regs.h E1000_TXDCTL.
const REG_TXDCTL0: u64 = 0x3828;
const REG_RAL0: u64 = 0x5400;
const REG_RAH0: u64 = 0x5404;
/// Receive Address High: Address Valid (same register/bit as
/// e1000's `RAH_AV`; 82575/82576 RAH layout).
const RAH_AV: u32 = 1 << 31;
/// SRRCTL — Split-and-Replication Receive Control, queue 0.
/// Linux: drivers/net/ethernet/intel/igb/e1000_regs.h E1000_SRRCTL.
const REG_SRRCTL_Q0: u64 = 0x280C;
/// `SRRCTL_BSIZEPKT_SHIFT` (10) — packet-buffer-size field is in 1 KiB
/// units. Linux: e1000_82575.h E1000_SRRCTL_BSIZEPKT_SHIFT = 10.
const SRRCTL_BSIZEPKT_SHIFT: u32 = 10;
/// `SRRCTL_BSIZEPKT_MASK` = bits[6:0]. QEMU hw/net/igb_regs.h
/// E1000_SRRCTL_BSIZEPKT_MASK = 0x0000007F.
const SRRCTL_BSIZEPKT_MASK: u32 = 0x7F;
/// `SRRCTL_DESCTYPE_MASK` = bits[27:25]. QEMU hw/net/igb_regs.h
/// E1000_SRRCTL_DESCTYPE_MASK = 0x0E000000.
const SRRCTL_DESCTYPE_MASK: u32 = 0x0E00_0000;
/// `SRRCTL_DESCTYPE_ADV_ONEBUF` (1 << 25 = 0x0200_0000) — advanced
/// one-buffer descriptor format.
/// Linux: drivers/net/ethernet/intel/igb/e1000_82575.h
/// E1000_SRRCTL_DESCTYPE_ADV_ONEBUF = 0x02000000.
pub const SRRCTL_DESCTYPE_ADV_ONEBUF: u32 = 1 << 25;

/// Per-queue TXDCTL/RXDCTL ENABLE bit (bit 25 = 0x0200_0000).
/// Linux: drivers/net/ethernet/intel/igb/e1000_82575.h
/// E1000_TXDCTL_QUEUE_ENABLE / E1000_RXDCTL_QUEUE_ENABLE = 0x02000000.
pub const QUEUE_ENABLE: u32 = 0x0200_0000;

// ── Multi-queue register windows ────────────────────────────────────
//
// Linux: drivers/net/ethernet/intel/igb/e1000_regs.h E1000_RDBAL /
// RDBAH / RDLEN / SRRCTL / RDH / RDT / RXDCTL and E1000_TDBAL / TDBAH /
// TDLEN / TDH / TDT / TXDCTL. Queues 0..3 use the 0x2800 (RX) / 0x3800
// (TX) windows with a 0x100 stride; queues 4..7 use the compact 0xC000
// (RX) / 0xE000 (TX) windows with a 0x40 stride. Queue 0 of either window
// is the legacy REG_*0 constant above. Bring-up still arms queue 0 only
// (the QEMU/CI profile is single-queue); these windows are the
// programming surface for queues 1..7, exercised end-to-end by the
// fake-register fixtures in the test module below.

/// Maximum RX/TX queues on the family (I350 / 82576 / 82580 / i354).
/// Linux: drivers/net/ethernet/intel/igb/igb.h IGB_MAX_RX_QUEUES /
/// IGB_MAX_TX_QUEUES = 8.
pub const IGB_MAX_QUEUES: usize = 8;
/// Maximum queues on 82575 and I210 (Linux IGB_MAX_RX_QUEUES_82575 = 4;
/// `igb_get_max_rss_queues` maps both e1000_82575 and e1000_i210 here).
pub const IGB_MAX_QUEUES_82575: usize = 4;
/// Maximum queues on I211 (Linux IGB_MAX_RX_QUEUES_I211 = 2).
pub const IGB_MAX_QUEUES_I211: usize = 2;

/// All BAR0 register offsets of one queue's descriptor windows.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct QueueRegs {
    pub rdbal: u64,
    pub rdbah: u64,
    pub rdlen: u64,
    pub srrctl: u64,
    pub rdh: u64,
    pub rdt: u64,
    pub rxdctl: u64,
    pub tdbal: u64,
    pub tdbah: u64,
    pub tdlen: u64,
    pub tdh: u64,
    pub tdt: u64,
    pub txdctl: u64,
}

const fn rx_queue_base(queue: usize) -> u64 {
    if queue < 4 {
        0x2800 + queue as u64 * 0x100
    } else {
        0xC000 + queue as u64 * 0x40
    }
}

const fn tx_queue_base(queue: usize) -> u64 {
    if queue < 4 {
        0x3800 + queue as u64 * 0x100
    } else {
        0xE000 + queue as u64 * 0x40
    }
}

/// Register window for `queue` (0..7). Queues past the device's
/// `max_queues_for_device` limit have well-defined addresses but must
/// never be programmed: the silicon has no such queue.
pub const fn queue_regs(queue: usize) -> QueueRegs {
    let rx = rx_queue_base(queue);
    let tx = tx_queue_base(queue);
    QueueRegs {
        rdbal: rx,
        rdbah: rx + 0x04,
        rdlen: rx + 0x08,
        srrctl: rx + 0x0C,
        rdh: rx + 0x10,
        rdt: rx + 0x18,
        rxdctl: rx + 0x28,
        tdbal: tx,
        tdbah: tx + 0x04,
        tdlen: tx + 0x08,
        tdh: tx + 0x10,
        tdt: tx + 0x18,
        txdctl: tx + 0x28,
    }
}

/// Maximum RSS queues for a device id, mirroring Linux
/// `igb_get_max_rss_queues` (igb_main.c) first-hand, including the
/// SR-IOV interaction: an I350 with any VF allocated drops to 1 queue
/// ("I350 cannot do RSS and SR-IOV at the same time"), an 82576 with
/// VFs drops to 2, and every other family keeps its full count.
/// `vfs_allocated` is the SR-IOV VF count (0 when SR-IOV is off).
pub fn max_queues_for_device(device_id: u16, vfs_allocated: u16) -> usize {
    match device_id {
        IGB_I211_COPPER => IGB_MAX_QUEUES_I211,
        IGB_I210_COPPER
        | IGB_I210_FIBER
        | IGB_I210_SERDES
        | IGB_I210_SGMII
        | IGB_I210_COPPER_FLASHLESS
        | IGB_I210_SERDES_FLASHLESS => IGB_MAX_QUEUES_82575,
        IGB_82576 | IGB_82576_NS => {
            if vfs_allocated > 0 {
                2
            } else {
                IGB_MAX_QUEUES
            }
        }
        IGB_I350_COPPER => {
            if vfs_allocated > 0 {
                1
            } else {
                IGB_MAX_QUEUES
            }
        }
        // Linux `default:` arm (82580 / i354 / unknown) is 8.
        _ => IGB_MAX_QUEUES,
    }
}

/// Whether TX and RX queues share one MSI-X vector per queue (Linux
/// `igb_set_flag_queue_pairs`: pairs when rss_queues > max/2, so a
/// full 8-queue I350/82576 pairs but a 4-of-8 configuration does not).
pub const fn queue_pairs(queues: usize, max_queues: usize) -> bool {
    queues > max_queues / 2
}

/// TXDCTL/RXDCTL word with the ENABLE bit set, preserving the
/// threshold/other bits the caller already programmed.
pub const fn queue_enable_word(current: u32) -> u32 {
    current | QUEUE_ENABLE
}

/// TXDCTL/RXDCTL word with the ENABLE bit cleared (queue disable).
pub const fn queue_disable_word(current: u32) -> u32 {
    current & !QUEUE_ENABLE
}

/// Whether a TXDCTL/RXDCTL read reflects the ENABLE handshake: the
/// bring-up spin in `Igb::bring_up` polls exactly this predicate, and
/// a queue that never reflects ENABLE is a dead queue
/// (`IgbError::QueueEnableTimeout`).
pub const fn queue_enable_reflected(value: u32) -> bool {
    value & QUEUE_ENABLE != 0
}

/// TXDCTL programming word from Linux's thresholds (igb.h):
/// PTHRESH at bits[7:0], HTHRESH at bits[15:8], WTHRESH at bits[23:16],
/// plus ENABLE. The common (non-82576+MSI-X) values are PTHRESH 8,
/// HTHRESH 1, WTHRESH 16; an 82576 with MSI-X uses WTHRESH 1.
pub const fn txdctl_word(pthresh: u32, hthresh: u32, wthresh: u32) -> u32 {
    (pthresh & 0xFF) | ((hthresh & 0xFF) << 8) | ((wthresh & 0xFF) << 16) | QUEUE_ENABLE
}

/// RXDCTL programming word, same layout as [`txdctl_word`]. The common
/// values are PTHRESH 8, HTHRESH 8, WTHRESH 4; an 82576 with MSI-X uses
/// WTHRESH 1. (i354 raises PTHRESH to 12 TX / 20 RX; NARF claims no
/// i354 device id, so those variants are not encoded.)
pub const fn rxdctl_word(pthresh: u32, hthresh: u32, wthresh: u32) -> u32 {
    (pthresh & 0xFF) | ((hthresh & 0xFF) << 8) | ((wthresh & 0xFF) << 16) | QUEUE_ENABLE
}

// ── MSI-X vector routing (IVAR) ─────────────────────────────────────
//
// Linux `igb_assign_vector` (igb_main.c) routes each queue's RX and TX
// causes to an MSI-X vector through the IVAR table (one 32-bit word
// per row, four byte lanes). The scheme depends on silicon generation:
// 82575 uses an MSIXBM bitmask instead of IVAR; 82576 orders the table
// column-major (low 3 bits = row, bit 3 = column); 82580 and newer
// (I210 / I211 / I350 / i354) order it row-major (bit 0 = column, the
// rest = row). Queue 0 under row-major reproduces the existing shared
// IVAR0 word 0x8080 (RX byte 0, TX byte 1, both vector 0 + VALID).

/// Which IVAR addressing scheme a device id uses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IvarScheme {
    /// 82575: MSIXBM bitmask, no IVAR table. No NARF-claimed id uses
    /// this scheme; it is encoded so the difference is explicit rather
    /// than silently mapped onto a wrong table layout.
    Bitmask82575,
    /// 82576: column-major IVAR table.
    ColumnMajor82576,
    /// 82580 / I210 / I211 / I350 / i354: row-major IVAR table.
    RowMajor82580Plus,
}

/// IVAR scheme for a NARF-claimed igb device id.
pub fn ivar_scheme_for_device(device_id: u16) -> IvarScheme {
    match device_id {
        IGB_82576 | IGB_82576_NS => IvarScheme::ColumnMajor82576,
        // Every other claimed id (I210 family, I211, I350) is 82580+.
        _ => IvarScheme::RowMajor82580Plus,
    }
}

/// (IVAR register address, byte-lane shift) for a queue's RX cause.
pub const fn ivar_rx(queue: usize, scheme: IvarScheme) -> (u64, u32) {
    let (index, shift) = match scheme {
        IvarScheme::Bitmask82575 => (0, 0),
        IvarScheme::ColumnMajor82576 => (queue & 0x7, ((queue & 0x8) << 1) as u32),
        IvarScheme::RowMajor82580Plus => (queue >> 1, ((queue & 0x1) << 4) as u32),
    };
    (REG_IVAR0 + index as u64 * 4, shift)
}

/// (IVAR register address, byte-lane shift) for a queue's TX cause.
pub const fn ivar_tx(queue: usize, scheme: IvarScheme) -> (u64, u32) {
    let (index, shift) = match scheme {
        IvarScheme::Bitmask82575 => (0, 0),
        IvarScheme::ColumnMajor82576 => (queue & 0x7, (((queue & 0x8) << 1) + 8) as u32),
        IvarScheme::RowMajor82580Plus => (queue >> 1, (((queue & 0x1) << 4) + 8) as u32),
    };
    (REG_IVAR0 + index as u64 * 4, shift)
}

/// Apply one queue cause's vector to an IVAR word: clear only that byte
/// lane, then set `vector | VALID`. Other lanes are untouched, so RX
/// and TX of a queue pair compose into one word write each.
pub const fn ivar_apply(current: u32, shift: u32, vector: u8) -> u32 {
    (current & !(0xFF << shift)) | (((vector as u32) | IVAR_VALID) << shift)
}

/// EITR register for an MSI-X vector: 0x1680 + 4 * vector (Linux
/// E1000_EITR(n)). Queue pairs share one vector, so one EITR programs
/// the throttle for both directions of the pair.
pub const fn eitr_reg(vector: usize) -> u64 {
    REG_EITR0 + vector as u64 * 4
}

// ── Receive Side Scaling (RSS) ──────────────────────────────────────
//
// Linux `igb_setup_mrqc` + `igb_write_rss_key` +
// `igb_write_rss_indir_tbl` (igb_main.c / igb_ethtool.c). The 40-byte
// RSS key feeds RSSRK, the 128-entry indirection table feeds RETA
// (32 registers × 4 one-byte queue entries, little-endian packed),
// and MRQC selects the hash fields and the queueing mode. Live
// bring-up does not program MRQC yet: it stays queue-0-only, and
// programming RXCSUM.PCSD would repurpose the RX descriptor's lower
// word from checksum to hash — that switch belongs to the
// multi-queue activation step, not to a single-queue bring-up.

/// MRQC — Multiple Receive Queue Control.
const REG_MRQC: u64 = 0x5818;
/// RXCSUM — Receive Checksum Control.
const REG_RXCSUM: u64 = 0x5000;
/// RETA base — RSS indirection table, 32 registers.
const REG_RETA_BASE: u64 = 0x5C00;
/// RSSRK base — RSS random key, 10 registers.
const REG_RSSRK_BASE: u64 = 0x5C80;

/// RETA entries (Linux IGB_RETA_SIZE = 128).
pub const RETA_SIZE: usize = 128;
/// RSS key bytes (Linux IGB_RSS_KEY_SIZE = 40).
pub const RSS_KEY_SIZE: usize = 40;
/// RETA registers (128 entries / 4 per register).
pub const RETA_REGS: usize = 32;

/// MRQC hash-field bits (Linux e1000_defines.h / e1000_82575.h).
pub const MRQC_FIELD_IPV4_TCP: u32 = 0x0001_0000;
pub const MRQC_FIELD_IPV4: u32 = 0x0002_0000;
pub const MRQC_FIELD_IPV6_TCP_EX: u32 = 0x0004_0000;
pub const MRQC_FIELD_IPV6: u32 = 0x0010_0000;
pub const MRQC_FIELD_IPV6_TCP: u32 = 0x0020_0000;
pub const MRQC_FIELD_IPV4_UDP: u32 = 0x0040_0000;
pub const MRQC_FIELD_IPV6_UDP: u32 = 0x0080_0000;
pub const MRQC_FIELD_IPV6_UDP_EX: u32 = 0x0100_0000;
/// MRQC queueing modes.
pub const MRQC_ENABLE_RSS_MQ: u32 = 0x0000_0002;
pub const MRQC_ENABLE_VMDQ: u32 = 0x0000_0003;
pub const MRQC_ENABLE_VMDQ_RSS_MQ: u32 = 0x0000_0005;
/// RXCSUM bits Linux sets alongside MRQC: PCSD puts the RSS hash (not
/// the packet checksum) in the RX descriptor's lower word; CRCOFL
/// enables SCTP CRC offload (all NARF-claimed ids are >= 82576).
pub const RXCSUM_PCSD: u32 = 0x0000_2000;
pub const RXCSUM_CRCOFL: u32 = 0x0000_0800;

/// RETA register for indirection-table word `i` (0..32).
pub const fn reta_reg(i: usize) -> u64 {
    REG_RETA_BASE + i as u64 * 4
}

/// RSSRK register for key word `i` (0..10).
pub const fn rssrk_reg(i: usize) -> u64 {
    REG_RSSRK_BASE + i as u64 * 4
}

/// Default RETA entry for `index`: Linux's `(j * num_rx_queues) /
/// IGB_RETA_SIZE` spread, so a 4-queue table cycles 0,0,..1,1,.. and
/// an 8-queue table cycles twice as fast. Every queue gets an equal
/// share of the 128 slots.
pub const fn reta_entry(queue_count: usize, index: usize) -> u8 {
    ((index * queue_count) / RETA_SIZE) as u8
}

/// Default RETA table for `queue_count` queues.
pub const fn reta_table(queue_count: usize) -> [u8; RETA_SIZE] {
    let mut table = [0u8; RETA_SIZE];
    let mut i = 0;
    while i < RETA_SIZE {
        table[i] = reta_entry(queue_count, i);
        i += 1;
    }
    table
}

/// Pack four RETA entries into one register word, little-endian
/// (entry `i` at byte `i`), as Linux's `igb_write_rss_indir_tbl`
/// does before the shift below.
pub const fn reta_word(entries: [u8; 4]) -> u32 {
    entries[0] as u32
        | ((entries[1] as u32) << 8)
        | ((entries[2] as u32) << 16)
        | ((entries[3] as u32) << 24)
}

/// RETA value shift for a device: 0, except 82576 with VFs allocated,
/// where Linux shifts by 3 (the 82575 shift of 6 belongs to a silicon
/// generation NARF claims no id for and is deliberately not encoded).
pub fn reta_shift(device_id: u16, vfs_allocated: u16) -> u32 {
    match device_id {
        IGB_82576 | IGB_82576_NS if vfs_allocated > 0 => 3,
        _ => 0,
    }
}

/// One RSSRK word from a 40-byte key: little-endian, key bytes
/// `[4*i .. 4*i+4]` (Linux `get_unaligned_le32(&rss_key[i * 4])`).
pub const fn rss_key_word(key: &[u8; RSS_KEY_SIZE], i: usize) -> u32 {
    (key[i * 4] as u32)
        | ((key[i * 4 + 1] as u32) << 8)
        | ((key[i * 4 + 2] as u32) << 16)
        | ((key[i * 4 + 3] as u32) << 24)
}

/// MRQC word: the fixed hash fields Linux always enables (IPv4,
/// IPv4/TCP, IPv6, IPv6/TCP, IPv6/TCP-extended), optional UDP fields,
/// and the queueing mode — RSS multi-queue without VMDq, VMDq+RSS
/// when VMDq is active with more than one RSS queue, plain VMDq
/// otherwise.
pub const fn mrqc_word(udp_v4: bool, udp_v6: bool, vmdq: bool, rss_queues: usize) -> u32 {
    let mut word = MRQC_FIELD_IPV4
        | MRQC_FIELD_IPV4_TCP
        | MRQC_FIELD_IPV6
        | MRQC_FIELD_IPV6_TCP
        | MRQC_FIELD_IPV6_TCP_EX;
    if udp_v4 {
        word |= MRQC_FIELD_IPV4_UDP;
    }
    if udp_v6 {
        word |= MRQC_FIELD_IPV6_UDP;
    }
    word |= if !vmdq {
        MRQC_ENABLE_RSS_MQ
    } else if rss_queues > 1 {
        MRQC_ENABLE_VMDQ_RSS_MQ
    } else {
        MRQC_ENABLE_VMDQ
    };
    word
}

/// RXCSUM word for RSS operation: PCSD + CRCOFL over whatever the
/// caller already programmed.
pub const fn rxcsum_rss_word(current: u32) -> u32 {
    current | RXCSUM_PCSD | RXCSUM_CRCOFL
}

/// RX queue selected by an RSS hash through a RETA table: the low 7
/// hash bits index the 128-entry table.
pub fn rss_queue_for_hash(hash: u32, reta: &[u8; RETA_SIZE]) -> u8 {
    reta[(hash & 0x7F) as usize]
}

// ── VLAN filtering and insertion ────────────────────────────────────
//
// Linux `igb_vlan_rx_add_vid` / `igb_restore_vlan` (igb_main.c) and
// the TX context-descriptor VLAN field (`IGB_TX_FLAGS_VLAN_MASK` /
// `IGB_TX_FLAGS_VLAN_SHIFT` in igb.h: the tag rides in bits[31:16]
// of the context descriptor's `vlan_macip_lens`). RX filtering is a
// 4096-bit table (VFTA, 128 words at 0x5600): VID `v` sets word
// `v / 32`, bit `v % 32`. Linux always restores VID 0 (priority-tagged
// frames share the untagged path); the shadow here starts empty and
// `restore_default` adds VID 0, mirroring that restore step. The live
// device programs no VFTA word at bring-up — filtering is opt-in
// through [`Igb::vlan_filter_add`], so the single-queue QEMU path
// keeps its current accept-all behaviour until a caller opts in.

/// VET — VLAN Ether Type. Linux programs 0x8100 ("enable h/w to
/// recognize an 802.1Q VLAN Ethernet packet").
const REG_VET: u64 = 0x038;
/// VET value for 802.1Q.
const VET_8021Q: u32 = 0x8100;
/// VFTA base — VLAN Filter Table Array, 128 words.
const REG_VFTA_BASE: u64 = 0x5600;
/// VFTA words (4096 VIDs / 32 bits).
pub const VFTA_WORDS: usize = 128;
/// Maximum valid VID (12-bit field).
pub const VLAN_VID_MAX: u16 = 4095;
/// RX descriptor status bit: IEEE VLAN packet (Linux E1000_RXD_STAT_VP).
pub const ADV_RXD_STAT_VP: u32 = 1 << 3;
/// TX context-descriptor VLAN tag shift/mask (Linux IGB_TX_FLAGS_*).
pub const TX_CTXT_VLAN_SHIFT: u32 = 16;
pub const TX_CTXT_VLAN_MASK: u32 = 0xFFFF_0000;

/// VFTA word index for a VID.
pub const fn vfta_word(vid: u16) -> usize {
    (vid as usize) / 32
}

/// VFTA bit within its word for a VID.
pub const fn vfta_bit(vid: u16) -> u32 {
    (vid as usize % 32) as u32
}

/// Shadow of the hardware VFTA plus the opt-in filter state. A VID is
/// accepted by the filter iff its bit is set; VID 0 is special (see
/// [`VlanFilter::restore_default`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VlanFilter {
    words: [u32; VFTA_WORDS],
}

impl VlanFilter {
    /// Empty filter: no tagged VID accepted.
    pub const fn new() -> Self {
        Self {
            words: [0; VFTA_WORDS],
        }
    }

    /// Linux restore default: VID 0 is always present.
    pub fn restore_default(&mut self) {
        self.add(0);
    }

    /// Add a VID. Returns false (and changes nothing) for VID > 4095.
    pub fn add(&mut self, vid: u16) -> bool {
        if vid > VLAN_VID_MAX {
            return false;
        }
        self.words[vfta_word(vid)] |= 1 << vfta_bit(vid);
        true
    }

    /// Remove a VID. Returns false for VID > 4095.
    pub fn remove(&mut self, vid: u16) -> bool {
        if vid > VLAN_VID_MAX {
            return false;
        }
        self.words[vfta_word(vid)] &= !(1 << vfta_bit(vid));
        true
    }

    /// Whether a VID is in the filter (false for VID > 4095).
    pub fn contains(&self, vid: u16) -> bool {
        if vid > VLAN_VID_MAX {
            return false;
        }
        self.words[vfta_word(vid)] & (1 << vfta_bit(vid)) != 0
    }

    /// Accept every VID (VLAN promiscuous, Linux `IGB_FLAG_VLAN_PROMISC`
    /// set-VFTA step).
    pub fn set_promiscuous(&mut self) {
        self.words = [!0u32; VFTA_WORDS];
    }

    /// Shadow word `i` — the value programmed to VFTA register `i`.
    pub const fn word(&self, i: usize) -> u32 {
        self.words[i]
    }
}

impl Default for VlanFilter {
    fn default() -> Self {
        Self::new()
    }
}

/// VLAN tag decoded from an RX write-back descriptor: present iff the
/// VP status bit is set, in which case `tag` is the descriptor's
/// `vlan` field (12-bit VID + PCP + CFI, as received on the wire).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RxVlan {
    pub present: bool,
    pub tag: u16,
}

/// Strip an 802.1Q tag from an Ethernet frame in place: with a tag the
/// frame is `dst(6) src(6) TPID(2) TCI(2) ethertype(2) payload`, and
/// stripping deletes the 4 TPID/TCI bytes, returning the new length.
/// Returns `None` (frame untouched) when the frame is too short or
/// carries no 0x8100 TPID at bytes 12..14. This is the software half
/// of VLAN stripping; the hardware half is the VFTA filter above plus
/// the caller's decision to strip before handing the frame to the
/// stack (the live drain currently passes tag bytes through, as
/// before — stripping is opt-in, not a silent frame rewrite).
pub fn strip_vlan_tag_in_place(frame: &mut [u8], len: usize) -> Option<usize> {
    if len < 18 || len > frame.len() {
        return None;
    }
    if frame[12] != 0x81 || frame[13] != 0x00 {
        return None;
    }
    frame.copy_within(16..len, 12);
    Some(len - 4)
}

// ── Wake-on-LAN ─────────────────────────────────────────────────────
//
// Linux `igb_init_wol` / `__igb_shutdown` / resume WUS drain
// (igb_main.c) and `igb_get_wol` / `igb_set_wol` (igb_ethtool.c).
// WUC arms PME, WUFC selects the wake filters, WUS reports which
// filter fired (write-1-to-clear; Linux clears it with ~0 on resume).
// The live device does not arm WoL at bring-up: arming belongs to
// the suspend sequence (`Igb::suspend` programs WUC/WUFC via
// `wol_suspend_program`). Probe asks `nvm::wol_board` whether the
// port can wake at all, and ethtool changes the filters.

/// WUC — Wakeup Control.
const REG_WUC: u64 = 0x5800;
/// WUFC — Wakeup Filter Control.
const REG_WUFC: u64 = 0x5808;
/// WUS — Wakeup Status (W1C).
const REG_WUS: u64 = 0x5810;
/// WUC PME enable (Linux E1000_WUC_PME_EN).
pub const WUC_PME_EN: u32 = 0x0000_0002;
/// CTRL bit: advertise D3 wake capability (Linux E1000_CTRL_ADVD3WUC).
pub const CTRL_ADVD3WUC: u32 = 0x0010_0000;
/// WUFC/WUS filter bits (Linux E1000_WUFC_* / E1000_WUS_*).
pub const WUFC_LNKC: u32 = 0x0000_0001;
pub const WUFC_MAG: u32 = 0x0000_0002;
pub const WUFC_EX: u32 = 0x0000_0004;
pub const WUFC_MC: u32 = 0x0000_0008;
pub const WUFC_BC: u32 = 0x0000_0010;
/// WUS directed-packet bits (Linux E1000_WUS_ARPD/IPV4/IPV6/NSD).
pub const WUS_ARPD: u32 = 0x0000_0020;
pub const WUS_IPV4: u32 = 0x0000_0040;
pub const WUS_IPV6: u32 = 0x0000_0080;
pub const WUS_NSD: u32 = 0x0000_0400;
/// WUS bits that mean a wake packet was delivered to the host
/// (Linux WAKE_PKT_WUS: EX | ARPD | IPV4 | IPV6 | NSD).
pub const WUS_WAKE_PKT: u32 = WUFC_EX | WUS_ARPD | WUS_IPV4 | WUS_IPV6 | WUS_NSD;
/// EEPROM APME bit (Linux IGB_EEPROM_APME = 0x0400): set in NVM init
/// control word 3 when the part may wake the system.
pub const EEPROM_APME: u16 = 0x0400;

/// Wake filters a caller may arm, mirroring Linux's `adapter->wol`
/// WUFC word without exposing raw bit positions to callers.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WolFilters {
    pub link_change: bool,
    pub magic: bool,
    pub directed_exact: bool,
    pub multicast: bool,
    pub broadcast: bool,
}

impl WolFilters {
    /// Every `WAKE_*` option that has a filter.
    pub const ALL_WOLOPTS: u32 =
        wake::WAKE_PHY | wake::WAKE_UCAST | wake::WAKE_MCAST | wake::WAKE_BCAST | wake::WAKE_MAGIC;

    /// The filters for `ethtool_wolinfo.wolopts`. `None` when an option has
    /// none.
    pub const fn from_wolopts(wolopts: u32) -> Option<Self> {
        if wolopts & !Self::ALL_WOLOPTS != 0 {
            return None;
        }
        Some(Self {
            link_change: wolopts & wake::WAKE_PHY != 0,
            magic: wolopts & wake::WAKE_MAGIC != 0,
            directed_exact: wolopts & wake::WAKE_UCAST != 0,
            multicast: wolopts & wake::WAKE_MCAST != 0,
            broadcast: wolopts & wake::WAKE_BCAST != 0,
        })
    }

    /// The filters as `ethtool_wolinfo.wolopts`.
    pub const fn wolopts(&self) -> u32 {
        (if self.link_change { wake::WAKE_PHY } else { 0 })
            | (if self.magic { wake::WAKE_MAGIC } else { 0 })
            | (if self.directed_exact {
                wake::WAKE_UCAST
            } else {
                0
            })
            | (if self.multicast { wake::WAKE_MCAST } else { 0 })
            | (if self.broadcast { wake::WAKE_BCAST } else { 0 })
    }

    /// Magic-packet-only, Linux's default when WoL is supported.
    pub const fn magic_only() -> Self {
        Self {
            link_change: false,
            magic: true,
            directed_exact: false,
            multicast: false,
            broadcast: false,
        }
    }

    /// Encode as a WUFC word.
    pub const fn to_wufc(&self) -> u32 {
        (if self.link_change { WUFC_LNKC } else { 0 })
            | (if self.magic { WUFC_MAG } else { 0 })
            | (if self.directed_exact { WUFC_EX } else { 0 })
            | (if self.multicast { WUFC_MC } else { 0 })
            | (if self.broadcast { WUFC_BC } else { 0 })
    }

    /// Decode a WUFC word (unknown bits are dropped).
    pub const fn from_wufc(word: u32) -> Self {
        Self {
            link_change: word & WUFC_LNKC != 0,
            magic: word & WUFC_MAG != 0,
            directed_exact: word & WUFC_EX != 0,
            multicast: word & WUFC_MC != 0,
            broadcast: word & WUFC_BC != 0,
        }
    }
}

/// Whether WoL is supported, from Linux `igb_init_wol`'s two main
/// gates: port A supports wake by default, other ports need the NVM
/// APME bit, and the platform must be able to wake at all
/// (`device_can_wakeup`). NOT encoded here: the fiber/quad-port
/// special cases (dual-fiber port B, quad-copper non-A ports), which
/// need multi-port topology the NARF probe does not track — a caller
/// with that topology must clear support explicitly. When this
/// returns true, Linux's default armed filter is magic-only.
pub fn wol_supported(port_is_a: bool, eeprom_apme: bool, device_can_wakeup: bool) -> bool {
    (port_is_a || eeprom_apme) && device_can_wakeup
}

/// Suspend-time WoL programming, from Linux `__igb_shutdown`: the
/// runtime-suspend path arms link-change only; the system-suspend
/// path arms the caller's filters, except link-change is dropped when
/// the link is already up (an up link cannot be a wake event). When
/// the resulting filter word is zero, WUC/WUFC are both cleared and
/// the link is powered down instead of armed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WolSuspendProgram {
    /// Set CTRL.ADVD3WUC when arming.
    pub advd3wuc: bool,
    /// Value for WUC (PME_EN when arming, 0 otherwise).
    pub wuc: u32,
    /// Value for WUFC (the armed filters, or 0).
    pub wufc: u32,
    /// Power the link down (true only when nothing is armed).
    pub power_down_link: bool,
}

/// Compute the suspend-time WoL program. `runtime` selects the
/// runtime-suspend filter (link-change only); otherwise the caller's
/// filters apply, minus link-change when `link_up`.
pub fn wol_suspend_program(filters: WolFilters, link_up: bool, runtime: bool) -> WolSuspendProgram {
    let mut wufc = if runtime {
        WUFC_LNKC
    } else {
        filters.to_wufc()
    };
    if link_up {
        wufc &= !WUFC_LNKC;
    }
    if wufc != 0 {
        WolSuspendProgram {
            advd3wuc: true,
            wuc: WUC_PME_EN,
            wufc,
            power_down_link: false,
        }
    } else {
        WolSuspendProgram {
            advd3wuc: false,
            wuc: 0,
            wufc: 0,
            power_down_link: true,
        }
    }
}

/// Whether a WUS word reports a delivered wake packet.
pub const fn wus_delivered_wake_packet(wus: u32) -> bool {
    wus & WUS_WAKE_PKT != 0
}

/// WUS clear word: WUS is write-1-to-clear, and Linux clears all
/// pending status with ~0 on resume.
pub const fn wus_clear_word() -> u32 {
    !0u32
}

// ── ethtool surface ─────────────────────────────────────────────────
//
// NARF has no ethtool ABI (the only in-tree mention is a comment in
// `drivers/net/core` about future rtnetlink/ethtool consumers), so
// this is a driver-local query surface shaped on Linux's
// `igb_ethtool_ops` read side — drvinfo, link settings, ring
// parameters, coalesce, pause parameters, WoL, RSS sizes, and the
// statistics set — rather than a wire protocol. Counters are real:
// the RX drain and the TX completion paths below bump them, so the
// snapshot reports observed traffic, not constants. Set-side ops
// (set_rxfh, set_coalesce, set_ringparam) are deliberately
// absent (pause and WoL are wired through NicControl, #4075): changing rings or the RETA table on a live device needs
// the stop/reconfigure sequence the PM commit adds, and advertising
// setters before it would be a lie. EEE set is the exception (see
// `Igb::set_eee`): it programs PHY advertisement + MAC LPI live
// with no datapath stop, the way Linux's `igb_set_eee` does.

/// Driver version reported by the ethtool surface (matches the
/// module version in `lib.rs`).
pub const IGB_DRIVER_VERSION: &str = "0.1.0";

/// Link settings in Linux `igb_get_link_ksettings` shape. NARF
/// forces 1 GbE full-duplex at bring-up (CTRL_FRCSPD/FRCDPLX), so
/// autoneg is reported off — not guessed on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EthtoolLink {
    pub speed_mbps: Option<u32>,
    pub duplex_full: bool,
    pub autoneg: bool,
}

/// Ring parameters in Linux `igb_get_ringparam` shape. `tx_usable`
/// is the sentinel-adjusted capacity (one slot is never posted).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EthtoolRings {
    pub tx_count: usize,
    pub tx_usable: usize,
    pub rx_count: usize,
}

/// Coalesce parameters in Linux `igb_get_coalesce` shape. NARF
/// routes RX and TX through one shared vector with one EITR, so both
/// directions report the same interval.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EthtoolCoalesce {
    pub rx_usecs: u32,
    pub tx_usecs: u32,
}

/// Pause parameters in Linux `igb_get_pauseparam` shape: the
/// configured policy (default all off — bring-up programs no
/// flow control until userspace asks).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EthtoolPause {
    pub autoneg: bool,
    pub rx_pause: bool,
    pub tx_pause: bool,
}

/// Statistics snapshot. Names match [`IGB_STAT_NAMES`] order.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EthtoolStats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub tx_errors: u64,
    /// TX stall recoveries (Linux `tx_timeout_count`).
    pub tx_timeouts: u64,
    /// Controller resets performed by [`Igb::recover`].
    pub tx_resets: u64,
}

/// Statistic names in snapshot order (Linux `igb_get_strings` shape,
/// restricted to the counters this driver actually maintains).
pub const IGB_STAT_NAMES: [&str; 7] = [
    "rx_packets",
    "rx_bytes",
    "tx_packets",
    "tx_bytes",
    "tx_errors",
    "tx_timeouts",
    "tx_resets",
];

/// Whole ethtool read surface for one igb device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EthtoolInfo {
    pub driver: &'static str,
    pub version: &'static str,
    pub link: EthtoolLink,
    pub rings: EthtoolRings,
    pub coalesce: EthtoolCoalesce,
    pub pause: EthtoolPause,
    /// The port can wake the system (`IGB_FLAG_WOL_SUPPORTED`).
    pub wol_supported: bool,
    pub wol: WolFilters,
    pub rss_indir_size: usize,
    pub rss_key_size: usize,
    /// EEE status from a live PHY/MAC read (issue #794): `None`
    /// while the part is not EEE-capable (fiber/SerDes/SGMII) or
    /// the PHY does not answer MDIC — unknown, not disabled.
    /// A live read costs up to 16 MDIC transactions; the snapshot
    /// is a control-plane query, not a datapath read.
    pub eee: Option<narf_net::nic::EeeStatus>,
    pub stats: EthtoolStats,
}

/// EITR interval (256 ns units, Linux EITR encoding) to whole
/// microseconds, masking the CNT_IGNR flag bit first.
pub const fn eitr_to_usecs(eitr: u32) -> u32 {
    ((eitr & !EITR_CNT_IGNR) * 256) / 1000
}

/// Whole microseconds to an EITR interval (floor; the 256 ns unit
/// cannot represent every microsecond value exactly).
pub const fn usecs_to_eitr(usecs: u32) -> u32 {
    (usecs * 1000) / 256
}

/// Live counters backing [`EthtoolStats`]. Bumped with relaxed
/// atomics from the datapath; the snapshot is informational, not a
/// billing record, so relaxed ordering is sufficient.
#[derive(Debug, Default)]
pub struct IgbStats {
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    tx_errors: AtomicU64,
    tx_timeouts: AtomicU64,
    tx_resets: AtomicU64,
}

impl IgbStats {
    fn note_rx(&self, len: u64) {
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(len, Ordering::Relaxed);
    }

    fn note_tx_ok(&self, len: u64) {
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(len, Ordering::Relaxed);
    }

    fn note_tx_error(&self) {
        self.tx_errors.fetch_add(1, Ordering::Relaxed);
    }

    fn note_tx_timeout(&self) {
        self.tx_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    fn note_tx_reset(&self) {
        self.tx_resets.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> EthtoolStats {
        EthtoolStats {
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            tx_errors: self.tx_errors.load(Ordering::Relaxed),
            tx_timeouts: self.tx_timeouts.load(Ordering::Relaxed),
            tx_resets: self.tx_resets.load(Ordering::Relaxed),
        }
    }
}

// ── Power management and detach ─────────────────────────────────────
//
// Linux `__igb_close(suspending)` + `__igb_shutdown` + `igb_resume`
// (igb_main.c) and the detach contract in `drivers/net/specification`
// §3 (issue #789): a detach path must call
// `publish::clear_rx_mirror_attached` for the interface name when it
// unregisters the interface, because `eth%d` names are
// lowest-free-allocated and reused. Suspend order here: mask
// interrupts, disable the queue-0 DMA engines, then either arm WoL
// (RCTL restored for wake filtering, CTRL.ADVD3WUC, WUC/WUFC) or
// stop DMA and power the PHY down. Resume reverses it: clear WUS,
// re-kick the PHY, restore RCTL/TCTL, re-run the per-queue ENABLE
// handshake, unmask the MSI-X block, republish link. Deliberately
// NOT programmed: firmware handoff via CTRL_EXT.DRV_LOAD (NARF's igb
// never claims DRV_LOAD, so there is nothing to release) and PTP
// suspend (no PTP clock exists in this driver). The async pumps are
// not torn down on detach — they hold an `Arc<Igb>` — but every
// datapath entry point fails fast once `detached` is set, so a
// parked pump can no longer touch the device.

/// PHY BMCR power-down bit (IEEE 802.3 clause 22, bit 11).
const PHY_BMCR_PWRDOWN: u16 = 0x0800;

/// RCTL word for a WoL-armed suspend: the bring-up receive value,
/// kept so wake filtering still receives.
const RCTL_SUSPEND_ARMED: u32 =
    RCTL_EN | RCTL_BAM | RCTL_UPE | RCTL_MPE | RCTL_LPE | RCTL_SECRC | RCTL_BSIZE_2K;

/// RCTL word for an unarmed suspend: receive DMA stopped.
const RCTL_SUSPEND_OFF: u32 = RCTL_BAM | RCTL_UPE | RCTL_MPE | RCTL_SECRC | RCTL_BSIZE_2K;

/// TCTL word for suspend: transmit DMA stopped, PSP kept.
const TCTL_SUSPEND_OFF: u32 = TCTL_PSP;

/// Whether the datapath may run: false while suspended or detached.
/// Factored pure so the fixture pins the gate the live paths use.
pub const fn datapath_allowed(detached: bool, suspended: bool) -> bool {
    !detached && !suspended
}

// CTRL bits.
const CTRL_RST: u32 = 1 << 26;
const CTRL_SLU: u32 = 1 << 6;
const CTRL_FD: u32 = 1 << 0; // Full duplex.
const CTRL_SPEED_1000: u32 = 0b10 << 8; // Speed 1000 Mb/s.
const CTRL_FRCSPD: u32 = 1 << 11; // Force speed.
const CTRL_FRCDPLX: u32 = 1 << 12; // Force duplex.

// MDIC (PHY access). opcode: 01=write, 10=read. PHY addr 1 (internal).
const MDIC_PHY_ADDR: u32 = 1 << 21; // phyaddr = 1 at bits[25:21]
const MDIC_OP_WRITE: u32 = 0b01 << 26;
const MDIC_OP_READ: u32 = 0b10 << 26;
const MDIC_READY: u32 = 1 << 28;
/// MDIC transaction-error bit (bit 30, read path only) — the
/// e1000 crate's `MDIC_ERROR` / Linux `E1000_MDIC_ERROR`. Used
/// by the EEE MDIO path (`igb/eee.rs`).
const MDIC_ERROR: u32 = 1 << 30;
// PHY BMCR (reg 0): autoneg enable + restart kicks QEMU igb's PHY to
// complete negotiation and raise BMSR link status → STATUS.LU.
const PHY_BMCR: u32 = 0;
const PHY_BMCR_ANENABLE: u16 = 0x1000;
const PHY_BMCR_ANRESTART: u16 = 0x0200;

// IMS/ICR cause bits — igb keeps the legacy e1000 IMS/ICR cause encoding
// for the legacy cause register; single-vector MSI-X uses the same bits.
// Linux: drivers/net/ethernet/intel/igb/e1000_defines.h E1000_ICR_* /
// E1000_IMS_* (IMS_* alias the ICR_* bits).
pub const IMS_TXDW: u32 = 1 << 0; // E1000_ICR_TXDW   0x00000001
pub const IMS_RXSEQ: u32 = 1 << 3; // E1000_ICR_RXSEQ  0x00000008
pub const IMS_LSC: u32 = 1 << 2; // E1000_ICR_LSC    0x00000004
pub const IMS_RXDMT0: u32 = 1 << 4; // E1000_ICR_RXDMT0 0x00000010
pub const IMS_RXT0: u32 = 1 << 7; // E1000_ICR_RXT0   0x00000080
pub const IMS_VMMB: u32 = 1 << 8; // E1000_ICR_VMMB   0x00000100
                                  // Matches Linux's IMS_ENABLE_MASK subset the single-vector path needs:
                                  // RXT0 | TXDW | RXDMT0 | RXSEQ | LSC (DOUTSYNC is DMA-coalescing only).
pub const IMS_DEFAULT: u32 = IMS_TXDW | IMS_LSC | IMS_RXSEQ | IMS_RXDMT0 | IMS_RXT0;

/// One shared MSI-X table/vector entry handles RX0, TX0, and other causes.
const MSIX_VECTOR0_MASK: u32 = 1;
// Linux: e1000_defines.h E1000_IVAR_VALID = 0x80.
const IVAR_VALID: u32 = 0x80;
/// Linux starts igb queue vectors at 648 256-ns units (~6,000 IRQ/s).
/// Linux: drivers/net/ethernet/intel/igb/igb.h IGB_START_ITR = 648.
const EITR_START: u32 = 648;
/// Linux: e1000_defines.h E1000_EITR_CNT_IGNR = 0x80000000 (82576+;
/// "don't reset the ITR counter on write").
const EITR_CNT_IGNR: u32 = 1 << 31;

const fn ivar0_shared_vector(vector: u8) -> u32 {
    let entry = (vector as u32) | IVAR_VALID;
    entry | (entry << 8)
}

const fn ivar_misc_shared_vector(vector: u8) -> u32 {
    ((vector as u32) | IVAR_VALID) << 8
}

// GPIE bits. Linux: drivers/net/ethernet/intel/igb/e1000_defines.h.
pub const GPIE_NSICR: u32 = 1 << 0; // E1000_GPIE_NSICR     0x00000001
pub const GPIE_MULTIPLE_MSIX: u32 = 1 << 4; // E1000_GPIE_MSIX_MODE 0x00000010
pub const GPIE_EIAME: u32 = 1 << 30; // E1000_GPIE_EIAME    0x40000000
pub const GPIE_PBA: u32 = 1 << 31; // E1000_GPIE_PBA       0x80000000

// TCTL bits.
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;

// RCTL bits.
const RCTL_EN: u32 = 1 << 1;
const RCTL_UPE: u32 = 1 << 3; // Unicast promiscuous.
const RCTL_MPE: u32 = 1 << 4; // Multicast promiscuous.
/// Long packet enable (Linux `E1000_RCTL_LPE` 0x20). Without it the
/// MAC drops every frame over 1522 bytes regardless of RLPML; Linux
/// `igb_setup_rctl` sets it unconditionally and lets RLPML bound the
/// accepted size, which is what every receive-enabled RCTL word here
/// does too.
const RCTL_LPE: u32 = 1 << 5;
const RCTL_BAM: u32 = 1 << 15; // Broadcast accept.
const RCTL_BSIZE_2K: u32 = 0; // bits[17:16] = 0 → 2 KiB
const RCTL_BSIZE_16K: u32 = 0x3 << 16; // bits[17:16] = 3 → 16 KiB
const RCTL_SECRC: u32 = 1 << 26; // Strip Ethernet CRC.

/// RCTL.BSIZE field for a programmed MTU: 16K for any jumbo MTU
/// (Linux `igb_setup_rctl` workaround — the controller does not
/// receive jumbo frames unless the RCTL buffer-size field is 16K
/// when jumbo is in use), 2K otherwise.
const fn rctl_bsize(mtu: u32) -> u32 {
    if mtu > mtu::STD_MTU {
        RCTL_BSIZE_16K
    } else {
        RCTL_BSIZE_2K
    }
}

// TX descriptor Done bit (bit 0 of the write-back status byte at
// descriptor offset 12 — same for the advanced write-back form).
const TXD_STAT_DD: u8 = 1 << 0;

// Ring sizes — must be a multiple of 8.
const TX_RING_LEN: usize = 8;
const TX_RING_USABLE: usize = TX_RING_LEN - 1;

/// TX watchdog timeout (Linux `dev->watchdog_timeo` is 5 s by
/// default, and igc's supervisor uses the same 5 s): a TX descriptor
/// posted longer ago than this with no DD is a wedged ring, not
/// congestion.
const TX_TIMEOUT_NS: u64 = 5_000_000_000;
const RX_RING_LEN: usize = 256;
/// Per-slot DMA buffer size for the TX copy pool and the RX ring.
/// Fixed at the family's max-frame size (issue #802): 10240 covers
/// the 9238-byte max RX frame, so an MTU change never reallocates —
/// it only reprograms RCTL/SRRCTL/RLPML. The TX cap is the
/// *programmed MTU's* frame size, not this buffer size.
const FRAME_SIZE: usize = mtu::RX_BUF_BYTES;

fn previous_rx_slot(next_head: usize) -> usize {
    (next_head + RX_RING_LEN - 1) % RX_RING_LEN
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IgbError {
    BarMapFailed,
    ResetTimeout,
    TxTimeout,
    QueueEnableTimeout,
    QueueTooSmall,
    UnsupportedOffload,
    /// SR-IOV bus-half failure, carrying the bus error (no SR-IOV
    /// cap, bad VF count against TotalVFs, revoked authority…).
    SriovBus(narf_bus::sriov::SriovError),
    /// No probe-retained bus authority (fixture device).
    SriovNoAuthority,
    /// Catch-all.
    Other(&'static str),
}

/// Outcome of one [`Igb::vt_mailbox_pump_step`]: which VFs had a
/// message dispatched, an ack consumed, a reset event processed,
/// or an ack-NACK sent. Bit `vf` set = VF `vf` took that path.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct MailboxPumpOutcome {
    /// VFs whose pending message was dispatched (reply written or
    /// mailbox unlocked).
    pub msgs: u8,
    /// VFs whose VFACK bit was consumed.
    pub acks: u8,
    /// VFs whose VFLRE reset event was processed.
    pub resets: u8,
    /// VFs sent an ack-NACK (non-CTS VF acking a PF message).
    pub ack_nacks: u8,
}

impl MailboxPumpOutcome {
    /// No VF took any path.
    pub const fn is_empty(&self) -> bool {
        self.msgs == 0 && self.acks == 0 && self.resets == 0 && self.ack_nacks == 0
    }
}

/// Sync ISR, demultiplexed by vector: `install_handler_named`
/// passes the vector back as the cookie, and the handler acks only
/// the controllers bound to that vector — the igc `ISR_HW` pattern,
/// without the table, since the vector already lives on the
/// controller. The old static `ISR_MMIO_BASE` could only ack one
/// NIC: a second igb overwrote it, leaving the first device's
/// level-triggered INTx unacknowledged (issue #795). Detached
/// controllers are skipped: detach masks the device, so a stale
/// in-flight interrupt must not revive it. The dispatch layer bumps
/// the per-vector fire-count and wakes any waiter.
fn igb_isr(cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    let vector = cookie as u8;
    for dev in CONTROLLERS.lock().iter() {
        if dev.detached.load(Ordering::Acquire) || dev.irq_vector != Some(vector) {
            continue;
        }
        // SAFETY: `dev.mmio` is the device's BAR0 mapping, valid for
        // the controller lifetime; ICR (0x00c0) is inside the igb
        // register window. The read auto-clears pending cause bits.
        let icr = unsafe { narf_arch::mmio::read32(dev.mmio.virt + REG_ICR) };
        // LSC is in the default IMS mask, so a link transition reaches
        // this read; record it for the pump instead of discarding the
        // cause word (issue #791).
        if icr & IMS_LSC != 0 {
            dev.lsc_pending.store(true, Ordering::Release);
        }
        // VMMB reaches this read once `vt_allocate` adds it to IMS;
        // record it for the mailbox pump the same way.
        if icr & IMS_VMMB != 0 {
            dev.mb_pending.store(true, Ordering::Release);
        }
    }
    narf_interrupts::dispatch::IrqStatus::Handled
}

/// STATUS bits (Intel 82576 datasheet §8.2.2; same register on
/// 82575/i210/i350). FD/LU/SPEED are what the LSC drain and probe
/// publish — the speed field is the negotiated link rate, not a
/// headline maximum.
const STATUS_FD: u32 = 1 << 0;
const STATUS_LU: u32 = 1 << 1;
/// SPEED field (bits 7:6): 00b = 10 Mb/s, 01b = 100 Mb/s,
/// 10b = 1000 Mb/s, 11b = 1000 Mb/s.
const STATUS_SPEED_MASK: u32 = 0b11 << 6;
const STATUS_SPEED_100: u32 = 0b01 << 6;
const STATUS_SPEED_1000: u32 = 0b10 << 6;
const STATUS_SPEED_1000_ALT: u32 = 0b11 << 6;

/// Decode a STATUS word into a publication sample (82576
/// datasheet §8.2.2). Shared by probe (initial state) and the RX
/// pump's LSC drain (every transition). Was a hardcoded
/// 1000/Full whenever LU read — a 10/100M link was published as
/// 1 GbE full duplex (issue #791).
fn igb_link_sample_from_status(status: u32) -> crate::publish::LinkSample {
    if status & STATUS_LU == 0 {
        return crate::publish::LinkSample::DOWN;
    }
    let speed_mbps = match status & STATUS_SPEED_MASK {
        STATUS_SPEED_1000 | STATUS_SPEED_1000_ALT => 1000,
        STATUS_SPEED_100 => 100,
        _ => 10,
    };
    let duplex = if status & STATUS_FD != 0 {
        narf_net::iface::LinkDuplex::Full
    } else {
        narf_net::iface::LinkDuplex::Half
    };
    crate::publish::LinkSample {
        carrier: true,
        speed_mbps: Some(speed_mbps),
        duplex: Some(duplex),
        // STATUS reports no media state; igb parts are fixed
        // copper/fiber/SerDes, not caged modules (issue #791).
        media_available: None,
        phy_type: None,
        phy_type_name: None,
    }
}

/// The family's publication sample: one STATUS read, decoded.
/// Shared by probe (initial state) and the RX pump's LSC drain
/// (every transition).
fn igb_link_sample(dev: &Igb) -> crate::publish::LinkSample {
    igb_link_sample_from_status(dev.read_status())
}

/// Advanced RX descriptor — "read" form (driver → chip).
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
struct AdvRxDescRead {
    /// Packet buffer DMA address.
    pkt_addr: u64,
    /// Header buffer DMA address — zero in single-buffer mode.
    hdr_addr: u64,
}

/// Advanced RX descriptor — "write-back" form (chip → driver).
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
struct AdvRxDescWb {
    /// Lower 64 bits — RSS hash + ext-status.
    lower: u64,
    /// Status/error field (bits 0..19), VLAN (bits 20..31).
    status_error: u32,
    /// Frame length.
    length: u16,
    /// VLAN tag (ignored by this driver).
    vlan: u16,
}

const _: () = assert!(core::mem::size_of::<AdvRxDescRead>() == 16);
const _: () = assert!(core::mem::size_of::<AdvRxDescWb>() == 16);

impl AdvRxDescWb {
    /// Sample an RX ring slot the chip may be completing right now.
    /// `word(i)` reads little-endian qword `i` of the 16-byte slot.
    ///
    /// The chip writes the descriptor back while the host polls it, so a
    /// sample must never pair a fresh DD with fields of the slot's previous
    /// contents. Qword 1 carries status/error (with DD), the frame length
    /// and the VLAN tag: it is taken first and as ONE load, so a set DD
    /// always comes with the length written with it. Qword 0 (RSS hash +
    /// packet info) is loaded only after DD was seen, when the whole
    /// write-back is in place. `None` means "not completed": nothing else
    /// of the slot was read. Linux `igb_clean_rx_irq` does the same: it
    /// tests `wb.upper.length`, then `dma_rmb()`, then reads the rest.
    ///
    /// A whole-struct `read_volatile` gives no such order: the compiler
    /// lowers it to separate field loads in an order of its choosing, and
    /// loading `length` before `status_error` shows a stale length under a
    /// DD posted between the two loads.
    #[inline]
    fn sample(mut word: impl FnMut(usize) -> u64) -> Option<Self> {
        let upper = word(1);
        if upper as u32 & ADV_RXD_STAT_DD == 0 {
            return None;
        }
        // Pair the chip's DD write with the loads that follow it.
        compiler_fence(Ordering::SeqCst);
        let lower = word(0);
        Some(Self {
            lower,
            status_error: upper as u32,
            length: (upper >> 32) as u16,
            vlan: (upper >> 48) as u16,
        })
    }
}

/// Bit 0 of `AdvRxDescWb::status_error` — Descriptor Done.
const ADV_RXD_STAT_DD: u32 = 1 << 0;
/// Bit 1 — End of Packet.
const ADV_RXD_STAT_EOP: u32 = 1 << 1;
/// Error bits 24..31 that mark a frame the MAC received damaged:
/// CE (0x0100_0000) | SE (0x0200_0000) | SEQ (0x0400_0000) |
/// CXE (0x1000_0000) | RXE (0x8000_0000). Linux: e1000_defines.h
/// E1000_RXDEXT_ERR_FRAME_ERR_MASK, checked on the EOP descriptor
/// by `igb_cleanup_headers`.
const ADV_RXD_ERR_FRAME_ERR_MASK: u32 = 0x9700_0000;

/// Drop verdict for one completed RX descriptor, with `discarding`
/// the per-ring chain state carried between descriptors (and drain
/// calls). Every frame must fit one RX buffer: a descriptor without
/// EOP starts a discard that runs through the next EOP descriptor,
/// so a frame that spilled into several buffers is dropped whole
/// rather than delivered as separate frames (its later buffers are
/// only payload bytes). Linux `igb_is_non_eop` chains such buffers
/// into one skb; this driver hands the stack single buffers, so it
/// drops the chain instead. A single-buffer frame with any frame
/// error bit set is dropped like Linux `igb_cleanup_headers` does.
fn rx_desc_dropped(discarding: &mut bool, desc: &AdvRxDescWb) -> bool {
    if desc.status_error & ADV_RXD_STAT_EOP == 0 {
        *discarding = true;
        return true;
    }
    if *discarding {
        *discarding = false;
        return true;
    }
    desc.status_error & ADV_RXD_ERR_FRAME_ERR_MASK != 0
}

// ── TX advanced descriptor offload bits ─────────────────────────────

/// Advanced TX data descriptor type (bits[21:20] = 0b11).
pub const ADVTXD_DTYP_DATA: u32 = 0x0030_0000;
/// Advanced TX context descriptor type (bits[21:20] = 0b10).
pub const ADVTXD_DTYP_CTXT: u32 = 0x0020_0000;
/// VLE — VLAN packet enable (bit 30 of cmd_type_len): insert the
/// context descriptor's VLAN tag. Linux: e1000_82575.h
/// E1000_ADVTXD_DCMD_VLE = 0x40000000, set by `igb_tx_cmd_type`.
pub const ADVTXD_DCMD_VLE: u32 = 1 << 30;
pub const ADVTXD_DCMD_DEXT: u32 = 1 << 29;
pub const ADVTXD_DCMD_RS: u32 = 1 << 27;
pub const ADVTXD_DCMD_IFCS: u32 = 1 << 25;
pub const ADVTXD_DCMD_EOP: u32 = 1 << 24;
/// TSE — TCP Segmentation Enable (bit 31 of cmd_type_len).
pub const ADVTXD_DCMD_TSE: u32 = 1 << 31;
/// PAYLEN shift — payload length sits at bits[31:14] of olinfo_status.
pub const ADVTXD_PAYLEN_SHIFT: u32 = 14;
/// Insert IP checksum (bit 8 of olinfo_status POPTS field).
pub const TXD_POPTS_IXSM: u32 = 0x0100;
/// Insert TCP/UDP checksum (bit 9 of olinfo_status POPTS field).
pub const TXD_POPTS_TXSM: u32 = 0x0200;
/// MAC length shift in vlan_macip_lens (bits[18:9]).
pub const ADVTXD_MACLEN_SHIFT: u32 = 9;
/// TUCMD: IPv4 packet.
pub const ADVTXD_TUCMD_IPV4: u32 = 0x400;
/// TUCMD: L4 type = TCP.
pub const ADVTXD_TUCMD_L4T_TCP: u32 = 0x800;
/// L4 length shift in mss_l4len_idx (bits[15:8]).
pub const ADVTXD_L4LEN_SHIFT: u32 = 8;
/// MSS shift in mss_l4len_idx (bits[31:16]).
pub const ADVTXD_MSS_SHIFT: u32 = 16;

// ── RX advanced descriptor checksum bits ────────────────────────────

/// status bit 4 — UDP checksum calculated.
/// Linux: e1000_defines.h E1000_RXD_STAT_UDPCS = 0x10.
#[allow(dead_code)]
const ADV_RXD_STAT_UDPCS: u32 = 1 << 4;
/// status bit 5 — TCP checksum calculated.
/// Linux: e1000_defines.h E1000_RXD_STAT_TCPCS = 0x20.
#[allow(dead_code)]
const ADV_RXD_STAT_TCPCS: u32 = 1 << 5;
/// status bit 6 — IP checksum calculated.
/// Linux: e1000_defines.h E1000_RXD_STAT_IPCS = 0x40.
#[allow(dead_code)]
const ADV_RXD_STAT_IPCS: u32 = 1 << 6;
/// stat/err bit 29 — TCP/UDP (L4) checksum error.
/// Linux: e1000_defines.h E1000_RXDEXT_STATERR_TCPE = 0x20000000.
#[allow(dead_code)]
const ADV_RXD_ERR_TCPE: u32 = 0x2000_0000;
/// stat/err bit 30 — IP checksum error.
/// Linux: e1000_defines.h E1000_RXDEXT_STATERR_IPE = 0x40000000.
#[allow(dead_code)]
const ADV_RXD_ERR_IPE: u32 = 0x4000_0000;

/// RX checksum verification result decoded from an igb AdvRxDescWb.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RxCsumResult {
    /// Hardware did not compute a checksum for this frame.
    None,
    /// Hardware computed and verified the checksum — no errors.
    Ok,
    /// Hardware detected a checksum error.
    Fail,
}

/// Advanced TX context descriptor. Precedes the data descriptor for
/// TSO; carries MSS / L4len / TUCMD.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct AdvTxCtxtDesc {
    pub vlan_macip_lens: u32,
    pub launch_time: u32,
    pub type_tucmd_mlhl: u32,
    pub mss_l4len_idx: u32,
}

/// Advanced TX data descriptor — replaces the legacy 8-byte descriptor
/// on igb hardware when DEXT is set. Used for both plain sends and TSO.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct AdvTxDataDesc {
    pub buffer_addr: u64,
    pub cmd_type_len: u32,
    pub olinfo_status: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct TxTicket {
    slot: usize,
    generation: u64,
    /// Ring epoch at reservation time: a watchdog recovery resets
    /// the cursor and advances the epoch, so a ticket from before
    /// the reset never compares as completed — its frame was dropped
    /// with the ring, and its `wait_for_tx` must time out rather
    /// than report a success it did not earn.
    epoch: u64,
}

/// Producer/consumer bookkeeping for the queue-0 TX ring. One descriptor is
/// left unused so equal head/tail values remain unambiguous to the hardware.
/// A VLAN-insertion frame occupies two slots — a context descriptor
/// immediately followed by its data descriptor — tracked via
/// `is_context`: context descriptors carry no buffer and no waiter, so
/// reclaim completes one only once its following data descriptor shows
/// DD (the chip fetches descriptors in ring order, so data DD implies
/// the context was consumed; completing it any earlier could let a
/// wrap-around reservation overwrite a context the chip has not
/// fetched yet).
#[derive(Debug)]
struct TxRingCursor {
    next_to_use: usize,
    next_to_clean: usize,
    in_flight: usize,
    generations: [u64; TX_RING_LEN],
    is_context: [bool; TX_RING_LEN],
    /// Cycle counter at which each slot was posted (`0` = no
    /// descriptor outstanding). The watchdog treats an aged entry
    /// as a wedged ring.
    posted_at: [u64; TX_RING_LEN],
    /// Ring epoch, advanced by [`TxRingCursor::reset`] on every
    /// watchdog recovery and every resume. A ticket from an earlier
    /// epoch belongs to a ring whose descriptors were discarded with
    /// the reset.
    epoch: u64,
}

impl TxRingCursor {
    const fn new() -> Self {
        Self {
            next_to_use: 0,
            next_to_clean: 0,
            in_flight: 0,
            generations: [0; TX_RING_LEN],
            is_context: [false; TX_RING_LEN],
            posted_at: [0; TX_RING_LEN],
            epoch: 0,
        }
    }

    /// Reset after the device was reset: no posted descriptor will
    /// ever complete, so every slot is free again, no post time
    /// survives, and no slot is a stale context descriptor. The
    /// epoch advances so tickets issued before the reset never
    /// compare as completed — their frames were dropped with the
    /// ring. Generations are preserved: a stale ticket's generation
    /// still matches only if its slot was never re-reserved, and the
    /// epoch gate in `tx_ticket_done` decides the rest.
    fn reset(&mut self) {
        self.next_to_use = 0;
        self.next_to_clean = 0;
        self.in_flight = 0;
        self.is_context = [false; TX_RING_LEN];
        self.posted_at = [0; TX_RING_LEN];
        self.epoch = self.epoch.wrapping_add(1);
    }

    fn reserve(&mut self) -> Option<TxTicket> {
        self.reserve_at(narf_time::now_cycles())
    }

    /// Reserve with an explicit post time, so the fixture can age a
    /// descriptor without waiting out a real 5 s stall.
    fn reserve_at(&mut self, now: u64) -> Option<TxTicket> {
        if self.in_flight >= TX_RING_USABLE {
            return None;
        }
        let slot = self.next_to_use;
        self.next_to_use = (slot + 1) % TX_RING_LEN;
        self.in_flight += 1;
        self.generations[slot] = self.generations[slot].wrapping_add(1);
        self.is_context[slot] = false;
        self.posted_at[slot] = now;
        Some(TxTicket {
            slot,
            generation: self.generations[slot],
            epoch: self.epoch,
        })
    }

    /// Reserve a (context, data) slot pair for one VLAN-insertion
    /// frame. Both slots count against the usable capacity, and the
    /// pair may wrap across the ring end (context in the last slot,
    /// data in slot 0).
    fn reserve_pair(&mut self) -> Option<(TxTicket, TxTicket)> {
        self.reserve_pair_at(narf_time::now_cycles())
    }

    /// Reserve a pair with an explicit post time (see `reserve_at`).
    fn reserve_pair_at(&mut self, now: u64) -> Option<(TxTicket, TxTicket)> {
        if self.in_flight + 2 > TX_RING_USABLE {
            return None;
        }
        let ctx_slot = self.next_to_use;
        let data_slot = (ctx_slot + 1) % TX_RING_LEN;
        self.next_to_use = (data_slot + 1) % TX_RING_LEN;
        self.in_flight += 2;
        self.generations[ctx_slot] = self.generations[ctx_slot].wrapping_add(1);
        self.generations[data_slot] = self.generations[data_slot].wrapping_add(1);
        self.is_context[ctx_slot] = true;
        self.is_context[data_slot] = false;
        self.posted_at[ctx_slot] = now;
        self.posted_at[data_slot] = now;
        Some((
            TxTicket {
                slot: ctx_slot,
                generation: self.generations[ctx_slot],
                epoch: self.epoch,
            },
            TxTicket {
                slot: data_slot,
                generation: self.generations[data_slot],
                epoch: self.epoch,
            },
        ))
    }

    /// Slot following the oldest outstanding descriptor — the data
    /// descriptor of a context slot at the clean head.
    fn following_slot(&self) -> usize {
        (self.next_to_clean + 1) % TX_RING_LEN
    }

    fn complete_oldest(&mut self) {
        debug_assert!(self.in_flight != 0);
        self.is_context[self.next_to_clean] = false;
        self.posted_at[self.next_to_clean] = 0;
        self.next_to_clean = (self.next_to_clean + 1) % TX_RING_LEN;
        self.in_flight -= 1;
    }

    /// True when any posted descriptor has waited longer than
    /// `timeout` cycles for its DD bit — the ring is wedged (igc
    /// `Queue::stalled` shape, per-slot so a later post cannot mask
    /// an older stuck one).
    fn stalled(&self, now: u64, timeout: u64) -> bool {
        self.posted_at
            .iter()
            .any(|&posted| posted != 0 && now.saturating_sub(posted) > timeout)
    }

    fn ticket_was_reused(&self, ticket: TxTicket) -> bool {
        ticket.epoch == self.epoch && self.generations[ticket.slot] != ticket.generation
    }
}

// ── Descriptor offload impl blocks ──────────────────────────────────

impl AdvRxDescWb {
    /// RSS hash for this frame: once RXCSUM.PCSD is set (see
    /// [`rxcsum_rss_word`]), the descriptor's lower word carries the
    /// RSS hash instead of the packet checksum. Only meaningful for
    /// descriptors written back after MRQC programming.
    #[allow(dead_code)]
    pub fn rss_hash(&self) -> u32 {
        self.lower as u32
    }

    /// VLAN tag for this frame: present iff the VP status bit is set,
    /// with the tag taken from the descriptor's `vlan` field. When VP
    /// is clear the `vlan` field is meaningless and `present` is
    /// false, even if the field happens to be non-zero.
    #[allow(dead_code)]
    pub fn rx_vlan(&self) -> RxVlan {
        RxVlan {
            present: self.status_error & ADV_RXD_STAT_VP != 0,
            tag: self.vlan,
        }
    }

    /// Decode the RX checksum result from `status_error`.
    #[allow(dead_code)]
    pub fn csum_result(&self) -> RxCsumResult {
        let ip_computed = self.status_error & ADV_RXD_STAT_IPCS != 0;
        let l4_computed = self.status_error & (ADV_RXD_STAT_TCPCS | ADV_RXD_STAT_UDPCS) != 0;
        if !ip_computed && !l4_computed {
            return RxCsumResult::None;
        }
        let ip_err = self.status_error & ADV_RXD_ERR_IPE != 0;
        let tcp_err = self.status_error & ADV_RXD_ERR_TCPE != 0;
        if ip_err || tcp_err {
            RxCsumResult::Fail
        } else {
            RxCsumResult::Ok
        }
    }
}

impl AdvTxCtxtDesc {
    /// Build a VLAN-insertion context descriptor: the tag rides in
    /// bits[31:16] of `vlan_macip_lens` (Linux `IGB_TX_FLAGS_VLAN_MASK`
    /// / `IGB_TX_FLAGS_VLAN_SHIFT`). The following data descriptor
    /// must set DCMD.VLE ([`ADVTXD_DCMD_VLE`]) for the chip to insert
    /// the tag on the wire. A combined TSO+VLAN descriptor ORs the tag into
    /// [`AdvTxCtxtDesc::new_tso_v4`]'s `vlan_macip_lens`.
    pub fn new_vlan(tag: u16) -> Self {
        AdvTxCtxtDesc {
            vlan_macip_lens: ((tag as u32) << TX_CTXT_VLAN_SHIFT) & TX_CTXT_VLAN_MASK,
            launch_time: 0,
            type_tucmd_mlhl: ADVTXD_DCMD_DEXT | ADVTXD_DTYP_CTXT,
            mss_l4len_idx: 0,
        }
    }

    /// Build a TSO context descriptor for an IPv4/TCP frame.
    pub fn new_tso_v4(mac_len: u8, ip_len: u8, l4_len: u8, mss: u16) -> Self {
        let vlan_macip_lens = (ip_len as u32) | ((mac_len as u32) << ADVTXD_MACLEN_SHIFT);
        let type_tucmd_mlhl =
            ADVTXD_DCMD_DEXT | ADVTXD_DTYP_CTXT | ADVTXD_TUCMD_IPV4 | ADVTXD_TUCMD_L4T_TCP;
        let mss_l4len_idx =
            ((l4_len as u32) << ADVTXD_L4LEN_SHIFT) | ((mss as u32) << ADVTXD_MSS_SHIFT);
        AdvTxCtxtDesc {
            vlan_macip_lens,
            launch_time: 0,
            type_tucmd_mlhl,
            mss_l4len_idx,
        }
    }
}

impl AdvTxDataDesc {
    /// Build a plain advanced data descriptor (no checksum / no TSO).
    /// QEMU's igb model — like real 82575+/i210 silicon — only accepts
    /// advanced TX descriptors (DEXT set); it has no legacy TX path, so
    /// even an offload-free send must use this advanced form.
    pub fn plain(addr: u64, len: u16) -> Self {
        let cmd_type_len = (len as u32)
            | ADVTXD_DTYP_DATA
            | ADVTXD_DCMD_DEXT
            | ADVTXD_DCMD_RS
            | ADVTXD_DCMD_IFCS
            | ADVTXD_DCMD_EOP;
        let olinfo_status = (len as u32) << ADVTXD_PAYLEN_SHIFT;
        AdvTxDataDesc {
            buffer_addr: addr,
            cmd_type_len,
            olinfo_status,
        }
    }

    /// Build a data descriptor with IP + TCP/UDP checksum offload.
    pub fn with_csum(addr: u64, len: u16) -> Self {
        let cmd_type_len = (len as u32)
            | ADVTXD_DTYP_DATA
            | ADVTXD_DCMD_DEXT
            | ADVTXD_DCMD_RS
            | ADVTXD_DCMD_IFCS
            | ADVTXD_DCMD_EOP;
        let olinfo_status = ((len as u32) << ADVTXD_PAYLEN_SHIFT) | TXD_POPTS_IXSM | TXD_POPTS_TXSM;
        AdvTxDataDesc {
            buffer_addr: addr,
            cmd_type_len,
            olinfo_status,
        }
    }

    /// Build a data descriptor with TSO enabled.
    pub fn with_tso(addr: u64, len: u16, _mss: u16) -> Self {
        let cmd_type_len = (len as u32)
            | ADVTXD_DTYP_DATA
            | ADVTXD_DCMD_DEXT
            | ADVTXD_DCMD_RS
            | ADVTXD_DCMD_IFCS
            | ADVTXD_DCMD_EOP
            | ADVTXD_DCMD_TSE;
        let olinfo_status = ((len as u32) << ADVTXD_PAYLEN_SHIFT) | TXD_POPTS_IXSM | TXD_POPTS_TXSM;
        AdvTxDataDesc {
            buffer_addr: addr,
            cmd_type_len,
            olinfo_status,
        }
    }
}

pub struct Igb {
    dma_device: narf_io::DmaDevice,
    mmio: MmioRegion,
    mac: [u8; 6],
    tx_ring_buf: DmaBuffer,
    rx_ring_buf: DmaBuffer,
    /// The DMA buffer currently armed in each RX descriptor slot.
    rx_buf_pool: IrqSafeSpinLock<alloc::vec::Vec<DmaBuffer>>,
    /// One persistent copy-mode DMA buffer per TX descriptor. A slot is not
    /// reused until hardware writes DD, so concurrent senders never overwrite
    /// a buffer still owned by the device.
    tx_buf_pool: alloc::vec::Vec<DmaBuffer>,
    tx_state: IrqSafeSpinLock<TxRingCursor>,
    /// Opt-in VLAN filter shadow; no VFTA word is programmed at
    /// bring-up (see [`VlanFilter`]).
    vlan_filter: IrqSafeSpinLock<VlanFilter>,
    /// PCI device id (from probe), for VT family selection.
    device_id: u16,
    /// Programmed MTU (payload bytes), issue #802. Probe default
    /// 1500; changed only by [`Igb::set_mtu`], which reprograms
    /// RCTL.BSIZE, SRRCTL.BSIZEPKT and RLPML before storing it.
    mtu: IrqSafeSpinLock<u32>,
    /// SR-IOV / VMDq allocation, `None` until [`Igb::vt_allocate`].
    /// Lock order everywhere: `vt` before `vlan_filter`, never reversed.
    vt: IrqSafeSpinLock<Option<vmdq::VtState>>,
    /// Wired SR-IOV geometry from the bus half
    /// (`narf_bus::sriov::SriovEnabled`), `None` while SR-IOV is
    /// off. Set only by [`Igb::sriov_enable_with`] after both
    /// halves succeed, cleared only by [`Igb::sriov_disable_with`];
    /// the enumeration lane (#1568) reads the VF offset/stride/BAR
    /// geometry from here. Never held across the `vt` lock.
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
    /// Live counters for the ethtool surface.
    stats: IgbStats,
    /// WoL filters the suspend sequence will arm (default: none).
    wol_filters: IrqSafeSpinLock<WolFilters>,
    /// `IGB_FLAG_WOL_SUPPORTED`, set once at probe.
    wol_supported: AtomicBool,
    /// Configured pause policy (`igb_get/set_pauseparam`),
    /// programmed into CTRL.RFCE/TFCE, FCRTL/FCRTH and the PHY
    /// advertisement by [`Igb::set_pause`].
    pause: IrqSafeSpinLock<EthtoolPause>,
    /// Datapath gates (see [`datapath_allowed`]).
    suspended: AtomicBool,
    detached: AtomicBool,
    /// Set while [`Igb::recover`] owns the reset sequence: TX posts
    /// fail fast and the RX drains take nothing instead of racing the
    /// ring reprogram (the fresh ring's TDT is re-zeroed by recovery,
    /// so a post landing mid-reset would be silently dropped). Both
    /// re-check it under their ring lock (`tx_state` / `rx_head`),
    /// which `recover` takes once after raising it.
    recovering: AtomicBool,
    rx_head: IrqSafeSpinLock<u16>,
    /// Reject nested/concurrent drains while an RX callback owns the current
    /// descriptor. A callback may synchronously transmit, whose responsive
    /// wait pumps RX again; returning from that nested pump avoids recursively
    /// taking `rx_head`/`rx_buf_pool` while the outer callback holds them.
    rx_draining: AtomicBool,
    /// `true` while the RX paths are dropping the descriptors of a
    /// frame that spilled across buffers ([`rx_desc_dropped`]).
    /// Read and written only with `rx_head` held, so `Relaxed`
    /// suffices; it persists across drain calls because a chain can
    /// straddle one.
    rx_discarding: AtomicBool,
    pub ready: bool,
    /// MSI-X table mapping when MSI-X is enabled.
    _msix: Option<MsixTable>,
    /// IDT vector bound to the device's MSI-X table[0]. `None` means
    /// polled-only completion.
    pub irq_vector: Option<u8>,
    /// PCI address of the function this instance drives. Probe
    /// refuses a second bind of the same live address (issue #795):
    /// two `Igb`s for one chip would drive one set of rings.
    pub addr: narf_bus::BusAddr,
    /// Interface name `publish_netdev_with_context` assigned this
    /// instance (`eth%d`). Per-instance (i40e/igc pattern): the old
    /// module-level `IGB_IFNAME` static could only name one NIC.
    ifname: crate::publish::IfName,
    /// Link Status Change pending, set by the ISR when ICR reports
    /// LSC. Per-instance: the old module-level `LSC_PENDING` could
    /// only flag one NIC's transition (issue #791).
    lsc_pending: AtomicBool,
    /// Mailbox event pending, set by the ISR when ICR reports VMMB.
    /// Per-instance, same shape as `lsc_pending` (issue #1253).
    mb_pending: AtomicBool,
    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    /// PTP clock state (#4076): hwtstamp config + dialed frequency.
    ptp: IrqSafeSpinLock<PtpState>,
    /// Registered PHC index (`/dev/ptpN`), -1 before probe registers
    /// it / after detach unregisters it.
    phc_index: AtomicI32,
}

/// igb PTP clock state (Linux `igb_ptp.c`): the SYSTIM block at
/// `0xb600` driven through [`ptp_codec`], registered as a PHC at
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

impl core::fmt::Debug for Igb {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Igb")
            .field("mac", &self.mac)
            .field("ready", &self.ready)
            .field("irq_vector", &self.irq_vector)
            .finish_non_exhaustive()
    }
}

impl Igb {
    /// Bring up the controller.
    ///
    /// # Safety
    /// Caller owns BAR0 exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Arc<Self>, IgbError> {
        let dma_device = narf_bus::dma::configure_masked(device, u64::MAX)
            .map_err(|_| IgbError::BarMapFailed)?;

        // SAFETY: caller-asserted.
        let mmio = unsafe { map_bar(device, 0) }.map_err(|_| IgbError::BarMapFailed)?;

        // 1. Master reset.
        // SAFETY: mapped MMIO.
        let ctrl = unsafe { mmio.read32(REG_CTRL) };
        // SAFETY: same.
        unsafe {
            mmio.write32(REG_CTRL, ctrl | CTRL_RST);
        }
        // SAFETY: mapped MMIO; responsive_spin_until ticks sleep_pumps.
        // I210 datasheet §3.3.1: CTRL.RST self-clears within ~1 ms;
        // 100 ms is the wedge threshold.
        narf_scheduler::responsive_spin_until(
            // SAFETY: mapped MMIO.
            || unsafe { mmio.read32(REG_CTRL) } & CTRL_RST == 0,
            narf_time::Deadline::after_ms(100),
        );
        // SAFETY: same.
        let after = unsafe { mmio.read32(REG_CTRL) };
        if after & CTRL_RST != 0 {
            return Err(IgbError::ResetTimeout);
        }

        // 2. Mask legacy and extended interrupt causes during bring-up.
        //    The legacy cause/mask pair lives in the low block (ICR 0x00c0,
        //    IMS 0x00d0, IMC 0x00d8); the extended MSI-X block lives at
        //    0x1500+ (EICS/EIMS/EIMC/EIAC/EIAM/GPIE). We clear both.
        // SAFETY: same.
        unsafe {
            mmio.write32(REG_IMC, !0u32);
            mmio.write32(REG_EIMC, !0u32);
            let _ = mmio.read32(REG_ICR);
        }

        // 3. Set link up. Force 1 GbE full-duplex so QEMU's igb model
        //    (and real silicon with a trivial copper partner) reports
        //    STATUS.LU — QEMU's igb gates RX delivery on LU, so an
        //    SLU-only write leaves RX dead (link stays down, DD never set).
        // SAFETY: same.
        let ctrl = unsafe { mmio.read32(REG_CTRL) };
        // SAFETY: same.
        unsafe {
            mmio.write32(
                REG_CTRL,
                ctrl | CTRL_SLU | CTRL_FD | CTRL_SPEED_1000 | CTRL_FRCSPD | CTRL_FRCDPLX,
            );
        }
        // Kick the internal PHY to (re)start auto-negotiation. QEMU's igb
        // keeps STATUS.LU clear until the PHY's BMSR link bit is set,
        // which this BMCR write drives; without it RX is silently dropped.
        // SAFETY: mapped MMIO.
        unsafe {
            Self::phy_write(&mmio, PHY_BMCR, PHY_BMCR_ANENABLE | PHY_BMCR_ANRESTART);
        }
        // Give QEMU a moment to raise link before RX enable (bounded).
        narf_scheduler::responsive_spin_until(
            // SAFETY: mapped MMIO.
            || unsafe { mmio.read32(REG_STATUS) } & (1 << 1) != 0,
            narf_time::Deadline::after_ms(50),
        );

        // 4. Read MAC from RAL/RAH.
        // SAFETY: same.
        let ral = unsafe { mmio.read32(REG_RAL0) };
        // SAFETY: same.
        let rah = unsafe { mmio.read32(REG_RAH0) };
        let mac = [
            (ral & 0xFF) as u8,
            ((ral >> 8) & 0xFF) as u8,
            ((ral >> 16) & 0xFF) as u8,
            ((ral >> 24) & 0xFF) as u8,
            (rah & 0xFF) as u8,
            ((rah >> 8) & 0xFF) as u8,
        ];

        // 5. Allocate ring + buffer pools.
        let tx_ring_buf = dma_device
            .alloc_coherent(4096, DomainId::DRIVER_0)
            .map_err(|_| IgbError::BarMapFailed)?;
        let rx_ring_buf = dma_device
            .alloc_coherent(4096, DomainId::DRIVER_0)
            .map_err(|_| IgbError::BarMapFailed)?;
        let mut tx_buf_pool: alloc::vec::Vec<DmaBuffer> =
            alloc::vec::Vec::with_capacity(TX_RING_LEN);
        for _ in 0..TX_RING_LEN {
            tx_buf_pool.push(
                dma_device
                    .alloc_coherent(FRAME_SIZE, DomainId::DRIVER_0)
                    .map_err(|_| IgbError::BarMapFailed)?,
            );
        }
        let mut rx_buf_pool: alloc::vec::Vec<DmaBuffer> =
            alloc::vec::Vec::with_capacity(RX_RING_LEN);
        for _ in 0..RX_RING_LEN {
            rx_buf_pool.push(
                dma_device
                    .alloc_coherent(FRAME_SIZE, DomainId::DRIVER_0)
                    .map_err(|_| IgbError::BarMapFailed)?,
            );
        }

        // 6. Initialise TX descriptors (zeroed by alloc_coherent) and
        //    enable the per-queue TX DMA engine. Queue 0 is programmed
        //    through the multi-queue window helper; `queue_regs(0)`
        //    reproduces the legacy REG_TDBAL/REG_TXDCTL0 addresses
        //    exactly (asserted by the multi-queue fixture below), so
        //    this refactor changes no live register traffic.
        let q0 = queue_regs(0);
        let tx_phys = tx_ring_buf.dma_addr().raw();
        let tx_len = (TX_RING_LEN * 16) as u32;
        // SAFETY: mapped DMA, freshly zeroed.
        unsafe {
            mmio.write32(q0.tdbal, (tx_phys & 0xFFFF_FFFF) as u32);
            mmio.write32(q0.tdbah, (tx_phys >> 32) as u32);
            mmio.write32(q0.tdlen, tx_len);
            mmio.write32(q0.tdh, 0);
            mmio.write32(q0.tdt, 0);
            mmio.write32(REG_TCTL, TCTL_EN | TCTL_PSP);
        }
        // igb per-queue enable: set TXDCTL.ENABLE then spin until the
        // chip reflects it. Linux `igb_configure_tx_ring`.
        // SAFETY: mapped MMIO.
        unsafe {
            let txdctl = queue_enable_word(mmio.read32(q0.txdctl));
            mmio.write32(q0.txdctl, txdctl);
        }
        let tx_on = narf_scheduler::responsive_spin_until(
            // SAFETY: mapped MMIO.
            || unsafe { queue_enable_reflected(mmio.read32(q0.txdctl)) },
            narf_time::Deadline::after_ms(100),
        );
        if !tx_on {
            // QEMU's igb model reflects the bit immediately; a real
            // part that never reflects ENABLE is a dead queue.
            return Err(IgbError::QueueEnableTimeout);
        }

        // 7. Initialise RX descriptors using the *advanced* descriptor
        //    format. hdr_addr = 0 (single-buffer mode).
        let rx_phys = rx_ring_buf.dma_addr().raw();
        // SAFETY: mapped DMA, freshly zeroed.
        unsafe {
            for (i, buf) in rx_buf_pool.iter().enumerate().take(RX_RING_LEN) {
                let desc = (rx_ring_buf).cpu_mut_ptr_at::<AdvRxDescRead>(
                    (rx_phys + (i * 16) as u64) - (rx_ring_buf).dma_addr().raw(),
                );
                core::ptr::write_volatile(
                    desc,
                    AdvRxDescRead {
                        pkt_addr: buf.dma_addr().raw(),
                        hdr_addr: 0,
                    },
                );
            }
            mmio.write32(q0.rdbal, (rx_phys & 0xFFFF_FFFF) as u32);
            mmio.write32(q0.rdbah, (rx_phys >> 32) as u32);
            mmio.write32(q0.rdlen, (RX_RING_LEN * 16) as u32);
            mmio.write32(q0.rdh, 0);
            mmio.write32(q0.rdt, (RX_RING_LEN - 1) as u32);

            // SRRCTL — per-queue: buffer-size from the MTU program
            // (2 KiB at the 1500 default; 10 KiB at 9216),
            // descriptor type = ADV_ONEBUF. Linux
            // `igb_setup_srrctl`; queue 0 only. NOTE: BSIZEPKT is
            // bits[6:0] in 1 KiB units — the value goes in
            // unshifted; SRRCTL_BSIZEPKT_SHIFT is the *unit*
            // conversion (value × 1024 = bytes), not a bit shift.
            let program = mtu::mtu_transition(mtu::STD_MTU).expect("1500 is in range");
            let mut srrctl = mmio.read32(q0.srrctl);
            srrctl &= !(SRRCTL_BSIZEPKT_MASK | SRRCTL_DESCTYPE_MASK);
            srrctl |= program.srrctl_bsize & SRRCTL_BSIZEPKT_MASK;
            srrctl |= SRRCTL_DESCTYPE_ADV_ONEBUF;
            mmio.write32(q0.srrctl, srrctl);

            mmio.write32(
                REG_RCTL,
                RCTL_EN
                    | RCTL_BAM
                    | RCTL_UPE
                    | RCTL_MPE
                    | RCTL_LPE
                    | RCTL_SECRC
                    | rctl_bsize(mtu::STD_MTU),
            );

            // RLPML — RX length limit for the programmed MTU (1522
            // at 1500; 9238 at 9216). Bring-up previously left the
            // reset default in place; programming it explicitly makes
            // the acceptance limit follow the MTU instead of the
            // reset value.
            mmio.write32(REG_RLPML, program.rx_frame);

            // VET — tell the hardware 0x8100 is the VLAN EtherType so
            // tagged frames are recognised for VFTA filtering and the
            // RX descriptor VP bit. This matches Linux's configure
            // step and QEMU's default; it changes no acceptance
            // behaviour while the VFTA shadow stays unprogrammed.
            mmio.write32(REG_VET, VET_8021Q);
        }
        // igb per-queue enable: set RXDCTL.ENABLE then spin until the
        // chip reflects it. Linux `igb_configure_rx_ring`.
        // SAFETY: mapped MMIO.
        unsafe {
            let rxdctl = queue_enable_word(mmio.read32(q0.rxdctl));
            mmio.write32(q0.rxdctl, rxdctl);
        }
        let rx_on = narf_scheduler::responsive_spin_until(
            // SAFETY: mapped MMIO.
            || unsafe { queue_enable_reflected(mmio.read32(q0.rxdctl)) },
            narf_time::Deadline::after_ms(100),
        );
        if !rx_on {
            return Err(IgbError::QueueEnableTimeout);
        }

        // 8. Try MSI-X (single vector covering all causes); polling is
        //    the fallback so bring-up tests work without an IRQ vector.
        let (msix, irq_vector) = match Self::try_enable_msix(cap, device) {
            Ok((tbl, v)) => (Some(tbl), Some(v)),
            Err(_) => (None, None),
        };

        // Install the ISR with the vector as its cookie, so the
        // handler can demultiplex by vector (see `igb_isr`). An early
        // interrupt racing bring-up finds no controller bound to the
        // vector yet and is ignored; IMS is programmed below, so no
        // cause can fire before the device is up.
        if let Some(v) = irq_vector {
            narf_interrupts::dispatch::install_handler_named_domain(
                v,
                "igb",
                u64::from(v),
                igb_isr,
                9,
            );
        }

        // 9. Program the extended interrupt block. Queue 0 RX and TX
        //    occupy IVAR0 bytes 0 and 1; "other" causes occupy
        //    IVAR_MISC byte 1. All three target MSI-X table entry 0.
        if irq_vector.is_some() {
            // SAFETY: mapped MMIO.
            unsafe {
                mmio.write32(
                    REG_GPIE,
                    GPIE_NSICR | GPIE_MULTIPLE_MSIX | GPIE_EIAME | GPIE_PBA,
                );
                mmio.write32(REG_IVAR0, ivar0_shared_vector(0));
                mmio.write32(REG_IVAR_MISC, ivar_misc_shared_vector(0));
                mmio.write32(REG_EITR0, EITR_START | EITR_CNT_IGNR);
                mmio.write32(REG_EIAC, MSIX_VECTOR0_MASK);
                mmio.write32(REG_EIAM, MSIX_VECTOR0_MASK);
                mmio.write32(REG_EIMS, MSIX_VECTOR0_MASK);
                mmio.write32(REG_IMS, IMS_DEFAULT);
            }
        }

        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
        // Keep the RX producer alive for the optional `Interface`/registry
        // consumer path, but do NOT spawn an RX pump that drains the
        // hardware ring: the kernel-side TCP stack drains RX synchronously
        // via `install_rx_drain` → `rx_recv_in_place`, and a second async
        // consumer on the same ring would split frames between the two.
        core::mem::drop(rx_prod);

        let igb = Arc::new(Self {
            dma_device,
            mmio,
            mac,
            tx_ring_buf,
            rx_ring_buf,
            rx_buf_pool: IrqSafeSpinLock::new(rx_buf_pool),
            tx_buf_pool,
            tx_state: IrqSafeSpinLock::new(TxRingCursor::new()),
            vlan_filter: IrqSafeSpinLock::new(VlanFilter::new()),
            device_id: device.id.device,
            mtu: IrqSafeSpinLock::new(mtu::STD_MTU),
            vt: IrqSafeSpinLock::new(None),
            sriov: IrqSafeSpinLock::new(None),
            sriov_auth: IrqSafeSpinLock::new(Some((*device, *cap))),
            stats: IgbStats::default(),
            wol_filters: IrqSafeSpinLock::new(WolFilters::default()),
            wol_supported: AtomicBool::new(false),
            pause: IrqSafeSpinLock::new(EthtoolPause::default()),
            suspended: AtomicBool::new(false),
            detached: AtomicBool::new(false),
            recovering: AtomicBool::new(false),
            rx_head: IrqSafeSpinLock::new(0),
            rx_draining: AtomicBool::new(false),
            rx_discarding: AtomicBool::new(false),
            ready: true,
            _msix: msix,
            irq_vector,
            addr: device.addr,
            ifname: crate::publish::IfName::new(),
            lsc_pending: AtomicBool::new(false),
            mb_pending: AtomicBool::new(false),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
            ptp: IrqSafeSpinLock::new(PtpState::new()),
            phc_index: AtomicI32::new(-1),
        });

        // TX async pump: drains the TX IPC ring for any registry
        // `Interface` producer. The kernel stack uses the synchronous
        // `igb_send_frame` SendFn instead, so this is idle under the
        // net-smoke profile.
        spawn_tx_pump(igb.clone(), tx_cons);

        Ok(igb)
    }

    /// Walk the controller's MSI-X capability, allocate an IDT vector +
    /// table slot, activate slot 0 and flip the global MSI-X enable.
    /// Failure leaves the device polled-only.
    ///
    /// Linux `igb_set_interrupt_capability` (`pci_enable_msix_range`) and
    /// `igb_request_msix` (`request_irq`) set no affinity: the interrupt
    /// core places the vector.
    fn try_enable_msix(
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<(MsixTable, u8), IgbError> {
        let mut msix = enable_msix(cap, device).map_err(|_| IgbError::BarMapFailed)?;
        let v = narf_interrupts::vector::alloc().map_err(|_| IgbError::BarMapFailed)?;
        let _ = msix.alloc_vector().ok_or(IgbError::BarMapFailed)?;
        // SAFETY: caller holds the BusDeviceCap; we own the MSI-X table;
        // this write precedes the global enable.
        let _ = unsafe { msix.activate_vector(0, v, None) }.map_err(|_| IgbError::BarMapFailed)?;
        // SAFETY: cfg-space write to a known cap-list offset.
        unsafe { msix.enable() }.map_err(|_| IgbError::BarMapFailed)?;
        Ok((msix, v))
    }

    /// Write a 16-bit value to an internal-PHY register via MDIC.
    ///
    /// # Safety
    /// Caller owns BAR0; `mmio` is mapped.
    unsafe fn phy_write(mmio: &MmioRegion, reg: u32, data: u16) {
        let cmd = (data as u32) | ((reg & 0x1F) << 16) | MDIC_PHY_ADDR | MDIC_OP_WRITE;
        // SAFETY: caller-asserted mapped MMIO.
        unsafe {
            mmio.write32(REG_MDIC, cmd);
        }
        // Wait for the transaction to retire (READY set). QEMU completes
        // synchronously; a short bounded spin covers real silicon.
        narf_scheduler::responsive_spin_until(
            // SAFETY: mapped MMIO.
            || unsafe { mmio.read32(REG_MDIC) } & MDIC_READY != 0,
            narf_time::Deadline::after_ms(10),
        );
    }

    /// Read a 16-bit internal-PHY register via MDIC; `None` on
    /// timeout or the MDIC error bit.
    ///
    /// # Safety
    /// Caller owns BAR0; `mmio` is mapped.
    unsafe fn phy_read(mmio: &MmioRegion, reg: u32) -> Option<u16> {
        let cmd = ((reg & 0x1F) << 16) | MDIC_PHY_ADDR | MDIC_OP_READ;
        // SAFETY: caller-asserted mapped MMIO.
        unsafe {
            mmio.write32(REG_MDIC, cmd);
        }
        narf_scheduler::responsive_spin_until(
            // SAFETY: mapped MMIO.
            || unsafe { mmio.read32(REG_MDIC) } & MDIC_READY != 0,
            narf_time::Deadline::after_ms(10),
        );
        // SAFETY: mapped MMIO.
        let value = unsafe { mmio.read32(REG_MDIC) };
        (value & MDIC_READY != 0 && value & MDIC_ERROR == 0).then_some(value as u16)
    }

    /// `igb_set_pauseparam`: store the policy, program the MAC
    /// flow-control enables (CTRL.RFCE/TFCE) and the RX FIFO
    /// thresholds (FCRTL/FCRTH, igc's watermark math over the PBA
    /// packet buffer), and rewrite the PHY pause advertisement
    /// (MII_ADVERTISE Annex 28B bits) when autoneg is on. The
    /// forced-link bring-up means the advertisement takes effect
    /// on the next autoneg the PHY runs; the MAC enables are live
    /// immediately, which is what forced rx/tx pause needs.
    pub fn set_pause(&self, pause: EthtoolPause) {
        *self.pause.lock() = pause;
        // SAFETY: this controller owns BAR0.
        unsafe {
            let ctrl = self.mmio.read32(REG_CTRL);
            let ctrl = (ctrl & !0x1800_0000)
                | if pause.rx_pause { 0x0800_0000 } else { 0 }
                | if pause.tx_pause { 0x1000_0000 } else { 0 };
            self.mmio.write32(REG_CTRL, ctrl);
            if pause.tx_pause {
                let high = ((self.mmio.read32(0x2404) & 63) * 1024)
                    .saturating_sub(*self.mtu.lock() + 22 + 9728)
                    & !15;
                self.mmio
                    .write32(0x2160, high.saturating_sub(16) | 0x8000_0000);
                self.mmio.write32(0x2168, high | 0x8000_0000);
            } else {
                self.mmio.write32(0x2160, 0);
                self.mmio.write32(0x2168, 0);
            }
            if pause.autoneg {
                if let Some(adv) = Self::phy_read(&self.mmio, 4) {
                    let bits = match (pause.rx_pause, pause.tx_pause) {
                        (true, true) => 0x0400,
                        (true, false) => 0x0c00,
                        (false, true) => 0x0800,
                        (false, false) => 0,
                    };
                    Self::phy_write(&self.mmio, 4, (adv & !0x0c00) | bits);
                }
            }
        }
    }

    /// The configured pause policy (`igb_get_pauseparam`).
    pub fn pause(&self) -> EthtoolPause {
        *self.pause.lock()
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Set the WoL filters the suspend sequence will arm.
    pub fn set_wol_filters(&self, filters: WolFilters) {
        *self.wol_filters.lock() = filters;
    }

    /// The Wake-on-LAN half of `igb_probe`. Returns whether the function may
    /// wake the system with the filters it starts with.
    fn init_wol(&self, id: narf_bus::DeviceId, func: u8, can_wake: bool) -> bool {
        let board = nvm::wol_board(
            &pm::MmioBank::new(&self.mmio),
            id.device,
            func,
            (id.subsystem_vendor, id.subsystem_id),
            can_wake,
        );
        self.wol_supported.store(board.supported, Ordering::Release);
        if board.magic {
            self.set_wol_filters(WolFilters::magic_only());
        }
        board.supported
    }

    /// Linux `igb_get_wol`: the supported and the armed `WAKE_*` options.
    pub fn wol(&self) -> (u32, u32) {
        if self.wol_supported.load(Ordering::Acquire) {
            (WolFilters::ALL_WOLOPTS, self.wol_filters.lock().wolopts())
        } else {
            (0, 0)
        }
    }

    /// Linux `igb_set_wol`: the next system sleep arms these filters. Returns
    /// whether the port may wake the system with them.
    pub fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        const EOPNOTSUPP: i32 = 95;
        let filters = WolFilters::from_wolopts(wolopts).ok_or(EOPNOTSUPP)?;
        if !self.wol_supported.load(Ordering::Acquire) {
            return if wolopts == 0 {
                Ok(false)
            } else {
                Err(EOPNOTSUPP)
            };
        }
        self.set_wol_filters(filters);
        Ok(wolopts != 0)
    }

    /// Whole ethtool read surface for this device, from live state.
    pub fn ethtool_info(&self) -> EthtoolInfo {
        let link_up = self.link_up();
        EthtoolInfo {
            driver: "igb",
            version: IGB_DRIVER_VERSION,
            link: EthtoolLink {
                speed_mbps: if link_up { Some(1000) } else { None },
                duplex_full: link_up,
                autoneg: false,
            },
            rings: EthtoolRings {
                tx_count: TX_RING_LEN,
                tx_usable: TX_RING_USABLE,
                rx_count: RX_RING_LEN,
            },
            coalesce: EthtoolCoalesce {
                rx_usecs: eitr_to_usecs(EITR_START | EITR_CNT_IGNR),
                tx_usecs: eitr_to_usecs(EITR_START | EITR_CNT_IGNR),
            },
            pause: *self.pause.lock(),
            wol_supported: self.wol_supported.load(Ordering::Acquire),
            wol: *self.wol_filters.lock(),
            rss_indir_size: RETA_SIZE,
            rss_key_size: RSS_KEY_SIZE,
            eee: self.eee_status().ok(),
            stats: self.stats.snapshot(),
        }
    }

    /// EEE status from live PHY/MAC registers (issue #794; see
    /// `igb/eee.rs`). `Err` on fiber/SerDes/SGMII parts (no copper
    /// PHY to negotiate EEE on) and on MDIC timeout/completion
    /// errors. This is a live read, not a stored shadow — it
    /// reflects what the hardware advertises right now.
    pub fn eee_status(&self) -> Result<narf_net::nic::EeeStatus, IgbError> {
        if !eee::eee_capable_device(self.device_id) {
            return Err(IgbError::Other("eee requires copper media"));
        }
        eee::eee_status(&eee::MmioEeeRegs(&self.mmio))
    }

    /// Enable or disable EEE advertisement (issue #794; see
    /// `igb/eee.rs`): programs the MMD advertisement, the IPCNFG
    /// advertise bits and the EEER LPI bits, then restarts PHY
    /// autoneg so the new advertisement goes on the wire. This is
    /// the exception to the "no set-side ethtool ops" rule in the
    /// surface comment above: unlike ring/RETA changes it needs no
    /// stop/reconfigure sequence — Linux's `igb_set_eee` applies
    /// it live the same way. `Err` on non-copper parts and on
    /// MDIC errors. See `eee.rs` for the forced-link caveat: the
    /// advertisement is programmed and reported, while `active`
    /// stays false until a partner negotiates EEE.
    pub fn set_eee(&self, enable: bool) -> Result<(), IgbError> {
        if !eee::eee_capable_device(self.device_id) {
            return Err(IgbError::Other("eee requires copper media"));
        }
        eee::set_eee(&eee::MmioEeeRegs(&self.mmio), enable)
    }

    /// Read the PTP clock (SYSTIML latch + SYSTIMH, #4076).
    /// `Err(ENODEV)` while detached or when the nanoseconds field
    /// reads out of range (clock unavailable / floating bus).
    pub fn clock_read_ns(&self) -> Result<u64, i32> {
        if self.detached.load(Ordering::Acquire) {
            return Err(19);
        }
        let _ptp = self.ptp.lock();
        // SAFETY: mapped BAR0, owned by this controller.
        let ns = unsafe { self.mmio.read32(ptp_codec::REG_SYSTIML) };
        // SAFETY: same mapping; low read latches high.
        let sec = unsafe { self.mmio.read32(ptp_codec::REG_SYSTIMH) };
        ptp_codec::systim_join(ns, sec).ok_or(19)
    }

    /// Set the PTP clock. `Err(EINVAL)` past the 32-bit seconds
    /// field, `Err(ENODEV)` while detached.
    pub fn clock_set_ns(&self, ns: u64) -> Result<(), i32> {
        if self.detached.load(Ordering::Acquire) {
            return Err(19);
        }
        let (ns_field, sec_field) = ptp_codec::systim_split(ns).ok_or(22)?;
        let _ptp = self.ptp.lock();
        // SAFETY: mapped BAR0, owned by this controller.
        unsafe {
            self.mmio.write32(ptp_codec::REG_SYSTIML, ns_field);
            self.mmio.write32(ptp_codec::REG_SYSTIMH, sec_field);
        }
        Ok(())
    }

    /// Adjust the PTP clock: `delta_ns` steps SYSTIM, `ppb`
    /// programs TIMINCA (Linux `igb_ptp_adjfine`/`adjtime`).
    /// `Err(ERANGE)` past the TIMINCA ppb bound, with nothing
    /// programmed.
    pub fn clock_adjust(&self, delta_ns: i64, ppb: i32) -> Result<(), i32> {
        if self.detached.load(Ordering::Acquire) {
            return Err(19);
        }
        let word = ptp_codec::timinca_word(ppb).ok_or(34)?;
        if delta_ns != 0 {
            let now = self.clock_read_ns()?;
            let next = i128::from(now) + i128::from(delta_ns);
            let next = u64::try_from(next).map_err(|_| 22)?;
            self.clock_set_ns(next)?;
        }
        let mut ptp = self.ptp.lock();
        // SAFETY: mapped BAR0, owned by this controller.
        unsafe { self.mmio.write32(ptp_codec::REG_TIMINCA, word) };
        ptp.ppb = ppb;
        Ok(())
    }

    /// Current hwtstamp config.
    pub fn ptp_config(&self) -> narf_net::nic::TimestampConfig {
        self.ptp.lock().config
    }

    /// Apply an hwtstamp config (Linux `igb_ptp_set_timestamp_mode`):
    /// TX enables TSYNCTXCTL, RX enables TSYNCRXCTL with TYPE_ALL
    /// (every frame, reported as `HWTSTAMP_FILTER_ALL`). Disabling
    /// TX cancels an outstanding request with ECANCELED.
    pub fn set_ptp_config(&self, config: narf_net::nic::TimestampConfig) -> Result<(), i32> {
        if self.detached.load(Ordering::Acquire) {
            return Err(19);
        }
        let mut ptp = self.ptp.lock();
        if !config.tx && ptp.config.tx {
            ptp.cancel_pending(125);
        }
        // SAFETY: mapped BAR0, owned by this controller.
        unsafe {
            self.mmio.write32(
                ptp_codec::REG_TSYNCTXCTL,
                if config.tx {
                    ptp_codec::TSYNC_ENABLED
                } else {
                    0
                },
            );
            self.mmio.write32(
                ptp_codec::REG_TSYNCRXCTL,
                if config.rx {
                    ptp_codec::TSYNC_ENABLED | ptp_codec::TSYNCRXCTL_TYPE_ALL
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
            let ctl = unsafe { self.mmio.read32(ptp_codec::REG_TSYNCTXCTL) };
            if ctl & ptp_codec::TSYNC_VALID != 0 {
                // SAFETY: same mapping; TXSTMPH read clears valid.
                let (lo, hi) = unsafe {
                    (
                        self.mmio.read32(ptp_codec::REG_TXSTMPL),
                        self.mmio.read32(ptp_codec::REG_TXSTMPH),
                    )
                };
                ptp.pending_tx = None;
                let ns = ptp_codec::systim_join(lo, hi);
                ptp.events.push_back(narf_net::nic::Timestamp {
                    cookie,
                    nanoseconds: ns.unwrap_or(0),
                    transmit: true,
                    error: ns.is_none().then_some(5),
                });
            } else if narf_time::monotonic_ns().saturating_sub(start) > 1_000_000_000 {
                // SAFETY: same mapping; clears a late lock.
                let _ = unsafe { self.mmio.read32(ptp_codec::REG_TXSTMPH) };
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
        let ctl = unsafe { self.mmio.read32(ptp_codec::REG_TSYNCRXCTL) };
        if ctl & ptp_codec::TSYNC_VALID == 0 {
            return None;
        }
        // SAFETY: same mapping; RXSTMPH read clears valid.
        let (lo, hi) = unsafe {
            (
                self.mmio.read32(ptp_codec::REG_RXSTMPL),
                self.mmio.read32(ptp_codec::REG_RXSTMPH),
            )
        };
        ptp_codec::systim_join(lo, hi)
    }

    /// Opt a VID into the hardware VLAN filter: update the shadow and
    /// program that one VFTA word (Linux `igb_vlan_rx_add_vid` writes
    /// the shadow word to the device). Returns false for VID > 4095.
    /// The caller owns the policy question of whether enabling any
    /// filter also needs VID 0 restored (see
    /// [`VlanFilter::restore_default`]).
    ///
    /// With a VT allocation active, the PF add goes through the
    /// VMDq-aware path instead (Linux `igb_vlan_rx_add_vid` with
    /// VFs): the PF pool bit is programmed in VLVF, bypassing to
    /// VFTA-only when no slot is free, and the VFTA word is written
    /// only when the VFTA bit actually changes.
    pub fn vlan_filter_add(&self, vid: u16) -> bool {
        // VMDq-aware path (lock order vt -> vlan_filter).
        {
            let mut vt_guard = self.vt.lock();
            if let Some(vt) = vt_guard.as_mut() {
                let mut filter = self.vlan_filter.lock();
                let bit_set = filter.contains(vid);
                let Ok(out) = vt.vfta_set(vid, vmdq::pf_pool(vt.num_vfs), true, vid != 0, bit_set)
                else {
                    return false;
                };
                if let Some((idx, value)) = out.vlvf_write {
                    // SAFETY: mapped MMIO; VLVF index is within 0..32.
                    unsafe {
                        self.mmio.write32(vmdq::vlvf_addr(idx), value);
                    }
                }
                if out.vfta_changed {
                    filter.add(vid);
                    let word = vfta_word(vid);
                    let value = filter.word(word);
                    drop(filter);
                    drop(vt_guard);
                    // SAFETY: mapped MMIO; VFTA word `word` is within
                    // the 128-word table for any valid VID.
                    unsafe {
                        self.mmio.write32(REG_VFTA_BASE + word as u64 * 4, value);
                    }
                }
                return true;
            }
        }
        let mut filter = self.vlan_filter.lock();
        if !filter.add(vid) {
            return false;
        }
        let word = vfta_word(vid);
        let value = filter.word(word);
        drop(filter);
        // SAFETY: mapped MMIO; VFTA word `word` is within the 128-word
        // table for any valid VID.
        unsafe {
            self.mmio.write32(REG_VFTA_BASE + word as u64 * 4, value);
        }
        true
    }

    /// Remove a VID from the hardware VLAN filter (shadow + the one
    /// VFTA word). Returns false for VID > 4095.
    ///
    /// With a VT allocation active, the PF remove goes through the
    /// VMDq-aware path (Linux `igb_vlan_rx_kill_vid` with VFs):
    /// the PF pool bit clears in VLVF, the PF entry is cleaned up,
    /// and the VFTA word is written only when the VFTA bit changes.
    pub fn vlan_filter_remove(&self, vid: u16) -> bool {
        // VMDq-aware path (lock order vt -> vlan_filter).
        {
            let mut vt_guard = self.vt.lock();
            if let Some(vt) = vt_guard.as_mut() {
                let mut filter = self.vlan_filter.lock();
                let bit_set = filter.contains(vid);
                let Ok(out) = vt.vfta_set(vid, vmdq::pf_pool(vt.num_vfs), false, true, bit_set)
                else {
                    return false;
                };
                // Last-pool remove: the VFTA bit clears BEFORE the
                // entry is disabled (Linux `igb_vfta_set` ordering —
                // otherwise a packet for this VID could leak into the
                // PF via the default pool in between). Every other
                // case programs the entry first, then the VFTA word.
                let last_pool_out = out.vfta_changed && matches!(out.vlvf_write, Some((_, 0)));
                if last_pool_out {
                    filter.remove(vid);
                    let word = vfta_word(vid);
                    let value = filter.word(word);
                    // SAFETY: mapped MMIO; VFTA word is within the
                    // 128-word table for any valid VID.
                    unsafe {
                        self.mmio.write32(REG_VFTA_BASE + word as u64 * 4, value);
                    }
                }
                if let Some((idx, value)) = out.vlvf_write {
                    // SAFETY: mapped MMIO; VLVF index is within 0..32.
                    unsafe {
                        self.mmio.write32(vmdq::vlvf_addr(idx), value);
                    }
                }
                if let Some((idx, value)) = vt.update_pf_vlvf(vid) {
                    // SAFETY: mapped MMIO; VLVF index is within 0..32.
                    unsafe {
                        self.mmio.write32(vmdq::vlvf_addr(idx), value);
                    }
                }
                if out.vfta_changed && !last_pool_out {
                    filter.remove(vid);
                    let word = vfta_word(vid);
                    let value = filter.word(word);
                    drop(filter);
                    drop(vt_guard);
                    // SAFETY: mapped MMIO; see `vlan_filter_add`.
                    unsafe {
                        self.mmio.write32(REG_VFTA_BASE + word as u64 * 4, value);
                    }
                }
                return true;
            }
        }
        let mut filter = self.vlan_filter.lock();
        if !filter.remove(vid) {
            return false;
        }
        let word = vfta_word(vid);
        let value = filter.word(word);
        drop(filter);
        // SAFETY: mapped MMIO; see `vlan_filter_add`.
        unsafe {
            self.mmio.write32(REG_VFTA_BASE + word as u64 * 4, value);
        }
        true
    }

    /// Allocate SR-IOV / VMDq state for `num_vfs` VFs (Linux
    /// `igb_enable_sriov` device-side half): 1..=7 VFs (more is
    /// refused, matching `IGB_MAX_VF_FUNCTIONS` minus the PF pool),
    /// MSI-X required, one allocation per device. Seeds the VLVF /
    /// VMOLR / VFRE / VFTE shadows from live MMIO, programs the
    /// VT_CTL default pool (the PF pool) and the per-family switch
    /// registers (Linux `igb_vmm_control`: 82576 gets DTXCTL
    /// VLAN_ADDED + RPLOLR STRVLAN; I350 neither; I210/I211 none of
    /// the switch registers), and programs MRQC into VMDq mode with
    /// RXCSUM PCSD (Linux `igb_setup_mrqc`).
    ///
    /// What this does NOT do (remainders, see the spec): PCI SR-IOV
    /// config-space enablement and VF BAR exposure — the caller
    /// enables the bus half first via `narf_bus::sriov::enable_sriov`
    /// (cap + device from bring-up); [`Igb::sriov_enable`] owns that
    /// order plus rollback, and is the production entry point — and
    /// live PF queue relocation to `rbase_offset` (bring-up is
    /// queue-0-only; the pool math itself is fixture-proven in
    /// `vmdq`). The mailbox pump IS wired here: MBVFIMR is unmasked
    /// and IMS gains VMMB, and the RX pump drains the ISR's flag
    /// through [`Igb::vt_mailbox_pump_step`].
    ///
    /// Later RSS reprogramming of MRQC must pass `vmdq = true` and
    /// the actual RSS queue count to [`mrqc_word`]; with VFs
    /// allocated, [`max_queues_for_device`] already pins I350 to 1
    /// RSS queue and 82576 to 2.
    pub fn vt_allocate(&self, num_vfs: usize) -> Result<(), IgbError> {
        // Linux `igb_enable_sriov` requires MSI-X.
        if self._msix.is_none() {
            return Err(IgbError::Other("igb VT allocation requires MSI-X"));
        }
        let mut vt_guard = self.vt.lock();
        if vt_guard.is_some() {
            return Err(IgbError::Other("igb VT already allocated"));
        }
        let mut state = vmdq::VtState::new(self.device_id, num_vfs)
            .map_err(|_| IgbError::Other("igb VT VF count or device unsupported"))?;
        // SAFETY: mapped MMIO throughout; every address is a
        // documented igb register for this device family.
        unsafe {
            // Seed shadows from live registers (reset values are
            // assumed 0 only when no live read is possible — here the
            // reads are possible, so the shadows track the device).
            for i in 0..32 {
                state.vlvf.entries[i] = self.mmio.read32(vmdq::vlvf_addr(i));
            }
            for p in 0..8 {
                state.vmolr[p] = self.mmio.read32(vmdq::vmolr_addr(p));
            }
            state.vfre = self.mmio.read32(vmdq::REG_VFRE);
            state.vfte = self.mmio.read32(vmdq::REG_VFTE);
            // Pre-images for `vt_free`: the exact program this
            // allocation is about to replace.
            state.pre_mrqc = self.mmio.read32(REG_MRQC);
            state.pre_rxcsum = self.mmio.read32(REG_RXCSUM);
            state.pre_vt_ctl = self.mmio.read32(vmdq::REG_VT_CTL);
            match vmdq::switch_family_for_device(self.device_id) {
                Some(vmdq::SwitchFamily::Dtxswc82576) => {
                    state.pre_dtxctl = self.mmio.read32(vmdq::REG_DTXCTL);
                    state.pre_rplolr = self.mmio.read32(vmdq::REG_RPLOLR);
                    state.pre_dtxswc = self.mmio.read32(vmdq::REG_DTXSWC);
                }
                Some(vmdq::SwitchFamily::TxswcI350) => {
                    state.pre_txswc = self.mmio.read32(vmdq::REG_TXSWC);
                }
                _ => {}
            }
        }
        self.program_vt_switch(num_vfs);
        // SAFETY: mapped MMIO, as above.
        unsafe {
            // Mailbox interrupts (Linux `igb_irq_enable`, MSI-X
            // branch, `vfs_allocated_count != 0`): unmask every VF
            // in MBVFIMR and add VMMB to the legacy cause mask so
            // the ISR sees VF mail and flags it for the pump.
            self.mmio.write32(vmdq::REG_MBVFIMR, vmdq::MBVFIMR_ALL_VFS);
            let ims = self.mmio.read32(REG_IMS);
            self.mmio.write32(REG_IMS, ims | IMS_VMMB);
        }
        *vt_guard = Some(state);
        Ok(())
    }

    /// The pool and switch registers for `num_vfs` VFs (Linux
    /// `igb_setup_mrqc` and `igb_vmm_control`).
    fn program_vt_switch(&self, num_vfs: usize) {
        let family = vmdq::switch_family_for_device(self.device_id);
        // SAFETY: mapped MMIO throughout; every address is a
        // documented igb register for this device family.
        unsafe {
            // VT_CTL: PF default pool + replication (replication only
            // for families whose switch programming exists — see
            // `igb_vmm_control`'s early return for I210/I211).
            let vt_ctl = self.mmio.read32(vmdq::REG_VT_CTL);
            let vt_ctl = vmdq::vt_ctl_default_pool_word(vt_ctl, vmdq::pf_pool(num_vfs));
            let vt_ctl = match family {
                Some(vmdq::SwitchFamily::Dtxswc82576) | Some(vmdq::SwitchFamily::TxswcI350) => {
                    vmdq::vt_ctl_replication_word(vt_ctl, true)
                }
                _ => vt_ctl,
            };
            self.mmio.write32(vmdq::REG_VT_CTL, vt_ctl);
            // Per-family switch programming.
            match family {
                Some(vmdq::SwitchFamily::Dtxswc82576) => {
                    let dtxctl = self.mmio.read32(vmdq::REG_DTXCTL);
                    self.mmio
                        .write32(vmdq::REG_DTXCTL, dtxctl | vmdq::DTXCTL_VLAN_ADDED);
                    let rplolr = self.mmio.read32(vmdq::REG_RPLOLR);
                    self.mmio
                        .write32(vmdq::REG_RPLOLR, rplolr | vmdq::RPLOLR_STRVLAN);
                    let dtxswc = self.mmio.read32(vmdq::REG_DTXSWC);
                    let dtxswc = vmdq::switch_loopback_word(dtxswc, true);
                    let dtxswc = vmdq::switch_antispoof_word(dtxswc, vmdq::pf_pool(num_vfs));
                    self.mmio.write32(vmdq::REG_DTXSWC, dtxswc);
                }
                Some(vmdq::SwitchFamily::TxswcI350) => {
                    let txswc = self.mmio.read32(vmdq::REG_TXSWC);
                    let txswc = vmdq::switch_loopback_word(txswc, true);
                    let txswc = vmdq::switch_antispoof_word(txswc, vmdq::pf_pool(num_vfs));
                    self.mmio.write32(vmdq::REG_TXSWC, txswc);
                }
                _ => {}
            }
            // MRQC VMDq mode + RXCSUM PCSD. Live bring-up never
            // programs MRQC, so the builder word is the whole
            // register; RXCSUM keeps its current bits.
            self.mmio
                .write32(REG_MRQC, mrqc_word(false, false, true, 1));
            let rxcsum = self.mmio.read32(REG_RXCSUM);
            self.mmio.write32(REG_RXCSUM, rxcsum_rss_word(rxcsum));
        }
    }

    /// Before a reset or a sleep (Linux `igb_reset`): no VF is clear to send
    /// any more, each VF's driver hears so, and the VFs' receive and transmit
    /// go off. Nothing without VFs.
    fn vt_down(&self) {
        let num_vfs = {
            let mut guard = self.vt.lock();
            let Some(vt) = guard.as_mut() else {
                return;
            };
            for vf in 0..vt.num_vfs {
                vt.revoke_cts(vf);
            }
            vt.vfre = 0;
            vt.vfte = 0;
            vt.num_vfs
        };
        self.vt_ping(num_vfs);
        // SAFETY: mapped MMIO.
        unsafe {
            self.mmio.write32(vmdq::REG_VFRE, 0);
            self.mmio.write32(vmdq::REG_VFTE, 0);
        }
    }

    /// The VFs after a reset, which took the pools, the switch and the VLAN
    /// pool filters (Linux `igb_configure` and `igb_up`). Each VF keeps what
    /// the administrator set for it. Its driver hears that it is not clear to
    /// send and sends RESET, which programs its address and switches it on
    /// ([`vmdq::VtState::vf_reset_msg`]). Nothing without VFs.
    fn vt_up(&self) {
        let num_vfs = {
            let mut guard = self.vt.lock();
            let Some(vt) = guard.as_mut() else {
                return;
            };
            self.program_vt_switch(vt.num_vfs);
            vt.dvmolr = [0; 8];
            // SAFETY: mapped MMIO; every address is a documented igb
            // register for this device family.
            unsafe {
                self.mmio.write32(vmdq::REG_VFRE, 0);
                self.mmio.write32(vmdq::REG_VFTE, 0);
                for (pool, word) in vt.vmolr.iter_mut().enumerate() {
                    *word = self.mmio.read32(vmdq::vmolr_addr(pool));
                }
                for (index, entry) in vt.vlvf.entries.iter().enumerate() {
                    self.mmio.write32(vmdq::vlvf_addr(index), *entry);
                }
            }
            let mut filter = self.vlan_filter.lock();
            for vf in 0..vt.num_vfs {
                // Fails only for a VF that is not there or a full VLAN table;
                // the VF's own RESET then answers with the same error.
                if let Ok(program) = vt.vf_reset(vf, vmdq::pf_filter_contains(&filter)) {
                    self.apply_vt_program(&program, &mut filter);
                }
            }
            let _ = self.vt_flush_mta_and_restore_vf_multicasts(vt, &mut filter);
            vt.num_vfs
        };
        self.vt_link_changed();
        // SAFETY: mapped MMIO. Tells the VFs that the PF's reset is over.
        unsafe {
            let ctrl_ext = self.mmio.read32(REG_CTRL_EXT);
            self.mmio.write32(REG_CTRL_EXT, ctrl_ext | CTRL_EXT_PFRSTD);
        }
        self.vt_ping(num_vfs);
    }

    /// Tell each VF's driver to look at the PF (Linux `igb_ping_all_vfs`).
    fn vt_ping(&self, num_vfs: usize) {
        for vf in 0..num_vfs {
            let cts = self.vt.lock().as_ref().is_some_and(|vt| vt.vfs[vf].cts);
            let ping = if cts {
                vmdq::PF_CONTROL_MSG | vmdq::VT_MSGTYPE_CTS
            } else {
                vmdq::PF_CONTROL_MSG
            };
            // A VF that holds its mailbox misses the ping, as in Linux.
            let _ = self.mailbox_write_reply(vf, &[ping]);
        }
    }

    /// The VFs' rate limits once the link is up (Linux `igb_watchdog_task`).
    fn vt_link_changed(&self) {
        if self.link_up() && self.vt.lock().is_some() {
            let _ = self.vt_check_vf_rate_limit();
        }
    }

    /// Free the VT allocation (device-side half of SR-IOV disable,
    /// Linux `igb_disable_sriov` minus the reset): mask the VF
    /// mailbox, clear IMS.VMMB, restore the switch / MRQC / RXCSUM
    /// pre-images [`Igb::vt_allocate`] saved, and drop the
    /// `VtState`. The mailbox pump then has nothing to drain and
    /// [`Igb::resume`] skips the VT re-arm (`vt_allocated` is
    /// false). Fails when nothing is allocated.
    pub fn vt_free(&self) -> Result<(), IgbError> {
        let mut vt_guard = self.vt.lock();
        let Some(state) = vt_guard.take() else {
            return Err(IgbError::Other("igb VT not allocated"));
        };
        // SAFETY: mapped MMIO throughout; every address is a
        // documented igb register for this device family.
        unsafe {
            self.mmio.write32(vmdq::REG_MBVFIMR, 0);
            // IMC clears mask bits: one bit, not the `!0` blanket
            // detach / suspend use, so the PF's other causes stay
            // unmasked.
            self.mmio.write32(REG_IMC, IMS_VMMB);
            self.mmio.write32(vmdq::REG_VT_CTL, state.pre_vt_ctl);
            match vmdq::switch_family_for_device(self.device_id) {
                Some(vmdq::SwitchFamily::Dtxswc82576) => {
                    self.mmio.write32(vmdq::REG_DTXCTL, state.pre_dtxctl);
                    self.mmio.write32(vmdq::REG_RPLOLR, state.pre_rplolr);
                    self.mmio.write32(vmdq::REG_DTXSWC, state.pre_dtxswc);
                }
                Some(vmdq::SwitchFamily::TxswcI350) => {
                    self.mmio.write32(vmdq::REG_TXSWC, state.pre_txswc);
                }
                _ => {}
            }
            self.mmio.write32(REG_MRQC, state.pre_mrqc);
            self.mmio.write32(REG_RXCSUM, state.pre_rxcsum);
        }
        Ok(())
    }

    /// VFs currently enabled through the admin path (0 = SR-IOV off).
    pub fn sriov_num_vfs(&self) -> u16 {
        self.sriov.lock().map(|s| s.num_vfs).unwrap_or(0)
    }

    /// Wired VF geometry from the bus half, if SR-IOV is enabled:
    /// VF offset / stride / device id plus the programmed VF BAR
    /// windows. Read by the VF enumeration lane (#1568).
    pub fn sriov_geometry(&self) -> Option<narf_bus::sriov::SriovEnabled> {
        *self.sriov.lock()
    }

    /// Enable SR-IOV over an injected bus half: the fixture seam
    /// for the admin path (the real bus half needs live ECAM, so
    /// fixtures pass recording closures instead). Order is the
    /// issue's prescription, grounded on Linux `igb_enable_sriov`
    /// and the PCI IOV howto (`pci_enable_sriov` first, device-side
    /// allocation second): bus half first, then `vt_allocate`; a
    /// device-half failure rolls the bus half back via
    /// `bus_disable` and stores no geometry. A repeat enable with
    /// the same count is an idempotent no-op returning the stored
    /// geometry (Linux `sriov_configure` returns the existing count
    /// when it matches); a different count while enabled is refused
    /// — disable first, then enable. Counts outside 1..=7 are
    /// refused before either half runs. The `sriov` lock is never
    /// held across the `vt` lock.
    fn sriov_enable_with(
        &self,
        num_vfs: u16,
        bus_enable: impl FnOnce() -> Result<narf_bus::sriov::SriovEnabled, narf_bus::sriov::SriovError>,
        bus_disable: impl FnOnce(),
    ) -> Result<narf_bus::sriov::SriovEnabled, IgbError> {
        if num_vfs == 0 || num_vfs as usize > vmdq::MAX_VFS {
            return Err(IgbError::Other("igb SR-IOV VF count outside 1..=7"));
        }
        if let Some(enabled) = *self.sriov.lock() {
            if enabled.num_vfs == num_vfs {
                return Ok(enabled);
            }
            return Err(IgbError::Other(
                "igb SR-IOV already enabled with a different VF count (disable first)",
            ));
        }
        let enabled = bus_enable().map_err(IgbError::SriovBus)?;
        if let Err(e) = self.vt_allocate(num_vfs as usize) {
            bus_disable();
            return Err(e);
        }
        *self.sriov.lock() = Some(enabled);
        Ok(enabled)
    }

    /// Enable SR-IOV with `num_vfs` VFs through the production bus
    /// half (Linux `igb_sriov_configure` / `sriov_numvfs` write):
    /// bus half first over the probe-retained authority
    /// (`narf_bus::sriov::enable_sriov` — programs the SR-IOV cap,
    /// sizes + programs the VF BARs, writes NumVFs and sets VF
    /// Enable), then the device half ([`Igb::vt_allocate`] — VMDq
    /// pools, VT_CTL, MRQC, mailbox unmask). A device-half failure
    /// rolls the bus half back (`disable_sriov`); the error is the
    /// device half's. Requires MSI-X (checked by `vt_allocate`,
    /// after the bus half — the rollback covers it) and a retained
    /// bus authority (fixtures have none; they use
    /// `sriov_enable_with`). The resulting VF geometry is stored
    /// for the enumeration lane; see [`Igb::sriov_geometry`].
    pub fn sriov_enable(&self, num_vfs: u16) -> Result<narf_bus::sriov::SriovEnabled, IgbError> {
        let Some((device, cap)) = *self.sriov_auth.lock() else {
            return Err(IgbError::SriovNoAuthority);
        };
        self.sriov_enable_with(
            num_vfs,
            || narf_bus::sriov::enable_sriov(&cap, &device, num_vfs),
            || {
                let _ = narf_bus::sriov::disable_sriov(&cap, &device);
            },
        )
    }

    /// Disable SR-IOV over an injected bus half (fixture seam,
    /// mirror of [`Igb::sriov_enable_with`]): device half first
    /// ([`Igb::vt_free`] — mailbox masked, switch / MRQC program
    /// restored), then the bus half (`disable_sriov` — VF Enable +
    /// Memory Space Enable cleared, NumVFs zeroed), mirroring Linux
    /// `igb_disable_sriov` (device teardown before
    /// `pci_disable_sriov`). Idempotent: disabling with nothing
    /// enabled succeeds, and a device-only allocation (the test-only
    /// `vt_allocate` shape, no bus half) is freed without calling
    /// the bus half. A bus-half failure is reported, but the device
    /// half is already torn down and the stored geometry is cleared
    /// — the driver no longer tracks VFs it cannot address, and the
    /// caller must treat config space as possibly still enabled.
    fn sriov_disable_with(
        &self,
        bus_disable: impl FnOnce() -> Result<(), narf_bus::sriov::SriovError>,
    ) -> Result<(), IgbError> {
        let had_geometry = self.sriov.lock().is_some();
        let had_vt = self.vt.lock().is_some();
        if !had_geometry && !had_vt {
            return Ok(());
        }
        if had_vt {
            // Best-effort: a racing disable may have freed it first.
            let _ = self.vt_free();
        }
        if had_geometry {
            let result = bus_disable().map_err(IgbError::SriovBus);
            *self.sriov.lock() = None;
            result?;
        }
        Ok(())
    }

    /// Disable SR-IOV through the production bus half (Linux
    /// `sriov_numvfs` write of 0 / `igb_sriov_configure(0)`):
    /// device half first, then the bus half; see
    /// [`Igb::sriov_disable_with`]. Idempotent when already off.
    pub fn sriov_disable(&self) -> Result<(), IgbError> {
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

    /// Run one PF↔VF mailbox message for `vf` through the VT
    /// dispatcher (Linux `igb_rcv_msg_from_vf`) and apply its
    /// program to the device: register writes directly, MTA sets as
    /// read-OR-write, and VFTA consequences through the VLAN filter
    /// shadow (the same single word write `vlan_filter_add` /
    /// `vlan_filter_remove` perform, applied inline because the
    /// filter lock is already held — lock order vt -> vlan_filter).
    /// A RESET message additionally flushes the MTA and restores
    /// every VF's multicast state (Linux `igb_vf_reset` ends in
    /// `igb_set_rx_mode`, whose MTA rewrite is followed by
    /// `igb_restore_vf_multicasts`; see
    /// [`Igb::vt_flush_mta_and_restore_vf_multicasts`]). Returns
    /// the dispatcher's reply words;
    /// [`Igb::vt_mailbox_pump_step`] writes them to VMBMEM and
    /// rings P2VMAILBOX (Linux `igb_write_mbx`).
    pub fn vt_dispatch_mailbox(
        &self,
        vf: usize,
        msg: &[u32],
    ) -> Result<vmdq::DispatchOutcome, IgbError> {
        let mut vt_guard = self.vt.lock();
        let Some(vt) = vt_guard.as_mut() else {
            return Err(IgbError::Other("igb VT not allocated"));
        };
        let mut filter = self.vlan_filter.lock();
        let outcome = vt
            .dispatch(vf, msg, &filter)
            .map_err(|_| IgbError::Other("igb VT mailbox message invalid"))?;
        self.apply_vt_program(&outcome.program, &mut filter);
        // The dispatcher exact-matches RESET the same way; a
        // refused dispatch returned above, so reaching here with
        // a RESET word means the function-level reset ran and its
        // `igb_set_rx_mode` tail is owed.
        if msg.first() == Some(&vmdq::VF_RESET) {
            self.vt_flush_mta_and_restore_vf_multicasts(vt, &mut filter)?;
        }
        Ok(outcome)
    }

    /// Apply a VT program to MMIO + VLAN filter shadow. Caller
    /// holds the `vt` lock and the `vlan_filter` lock (order vt ->
    /// vlan_filter, never reversed). Application order is
    /// load-bearing (see `vmdq::Program`): VFTA clears for removes
    /// first (a last-pool remove must clear its VFTA bit before its
    /// entry is disabled), then register writes and MTA sets, then
    /// VFTA sets for adds.
    fn apply_vt_program(&self, program: &vmdq::Program, filter: &mut VlanFilter) {
        for vid in &program.vlan_removes[..program.n_vlan_removes] {
            filter.remove(*vid);
            let word = vfta_word(*vid);
            let value = filter.word(word);
            // SAFETY: mapped MMIO; VFTA word is within the table.
            unsafe {
                self.mmio.write32(REG_VFTA_BASE + word as u64 * 4, value);
            }
        }
        // SAFETY: mapped MMIO throughout; every address comes from
        // the bounded program.
        unsafe {
            for w in &program.writes[..program.n_writes] {
                self.mmio.write32(w.addr, w.value);
            }
            for (addr, bit) in &program.mta_sets[..program.n_mta_sets] {
                let cur = self.mmio.read32(*addr);
                self.mmio.write32(*addr, cur | bit);
            }
        }
        for vid in &program.vlan_adds[..program.n_vlan_adds] {
            filter.add(*vid);
            let word = vfta_word(*vid);
            let value = filter.word(word);
            // SAFETY: mapped MMIO; VFTA word is within the table.
            unsafe {
                self.mmio.write32(REG_VFTA_BASE + word as u64 * 4, value);
            }
        }
    }

    /// Run one VF reset event through the VT state machine (Linux
    /// `igb_vf_reset_event`) and apply its program to the device,
    /// then flush the MTA and restore every VF's multicast state
    /// (the `igb_set_rx_mode` tail of Linux `igb_vf_reset`; see
    /// [`Igb::vt_flush_mta_and_restore_vf_multicasts`]). Shares
    /// the dispatcher's application order via
    /// [`Igb::apply_vt_program`].
    pub fn vt_reset_event(&self, vf: usize) -> Result<(), IgbError> {
        let mut vt_guard = self.vt.lock();
        let Some(vt) = vt_guard.as_mut() else {
            return Err(IgbError::Other("igb VT not allocated"));
        };
        let mut filter = self.vlan_filter.lock();
        let program = vt
            .vf_reset_event(vf, vmdq::pf_filter_contains(&filter))
            .map_err(|_| IgbError::Other("igb VT reset event invalid"))?;
        self.apply_vt_program(&program, &mut filter);
        self.vt_flush_mta_and_restore_vf_multicasts(vt, &mut filter)
    }

    /// PF admin: set a VF's TX rate limit (Linux
    /// `igb_ndo_set_vf_bw`). Reads STATUS once for the link-up bit
    /// and the negotiated speed (Linux `igb_link_mbps`: 100 ->
    /// 100, 1000 -> 1000, anything else, including 10 Mb/s, -> 0
    /// — deliberately not the publish decoder, which reports
    /// 10 Mb/s for the 00b field) and applies the VT program.
    /// There is no VF mailbox message for rate limits, so this is
    /// PF-admin only.
    pub fn vt_set_vf_bw(
        &self,
        vf: usize,
        min_tx_rate: i32,
        max_tx_rate: i32,
    ) -> Result<(), IgbError> {
        let status = self.read_status();
        let link_up = status & STATUS_LU != 0;
        let link_speed_mbps = match status & STATUS_SPEED_MASK {
            STATUS_SPEED_1000 | STATUS_SPEED_1000_ALT => 1000,
            STATUS_SPEED_100 => 100,
            _ => 0,
        };
        let mut vt_guard = self.vt.lock();
        let Some(vt) = vt_guard.as_mut() else {
            return Err(IgbError::Other("igb VT not allocated"));
        };
        let mut filter = self.vlan_filter.lock();
        let program = vt
            .set_vf_bw(vf, min_tx_rate, max_tx_rate, link_speed_mbps, link_up)
            .map_err(|e| match e {
                vmdq::VmdqError::Unsupported => {
                    IgbError::Other("igb VF rate limit unsupported on this device")
                }
                _ => IgbError::Other("igb VF rate limit refused (bad VF, rate, or link down)"),
            })?;
        self.apply_vt_program(&program, &mut filter);
        Ok(())
    }

    /// Re-apply every VF's stored TX rate limit after a link-speed
    /// change (Linux `igb_check_vf_rate_limit`, the watchdog half
    /// of rate limiting). No-op when no rate was ever set.
    pub fn vt_check_vf_rate_limit(&self) -> Result<(), IgbError> {
        let status = self.read_status();
        let link_speed_mbps = match status & STATUS_SPEED_MASK {
            STATUS_SPEED_1000 | STATUS_SPEED_1000_ALT => 1000,
            STATUS_SPEED_100 => 100,
            _ => 0,
        };
        let mut vt_guard = self.vt.lock();
        let Some(vt) = vt_guard.as_mut() else {
            return Err(IgbError::Other("igb VT not allocated"));
        };
        let mut filter = self.vlan_filter.lock();
        let program = vt
            .check_vf_rate_limit(link_speed_mbps)
            .map_err(|_| IgbError::Other("igb VF rate limit re-check failed"))?;
        self.apply_vt_program(&program, &mut filter);
        Ok(())
    }

    /// Restore every VF's multicast state after the MTA was
    /// rewritten (Linux `igb_restore_vf_multicasts`, called from
    /// `igb_set_rx_mode` / `igb_write_mc_addr_list` after the PF
    /// MTA rewrite). Applies one per-VF program at a time — a
    /// single program cannot hold all VFs' MTA sets. The reset
    /// paths reach this through
    /// [`Igb::vt_flush_mta_and_restore_vf_multicasts`]; the PF
    /// multicast-list path, when it lands, must call this (or
    /// that helper, extended with its PF entries) after its MTA
    /// rewrite, or VF multicast entries will be silently dropped
    /// by that rewrite.
    pub fn vt_restore_vf_multicasts(&self) -> Result<(), IgbError> {
        let mut vt_guard = self.vt.lock();
        let Some(vt) = vt_guard.as_mut() else {
            return Err(IgbError::Other("igb VT not allocated"));
        };
        let mut filter = self.vlan_filter.lock();
        self.vt_restore_vf_multicasts_locked(vt, &mut filter)
    }

    /// [`Igb::vt_restore_vf_multicasts`] with the `vt` and
    /// `vlan_filter` locks already held (lock order vt ->
    /// vlan_filter), for callers mid-reset.
    fn vt_restore_vf_multicasts_locked(
        &self,
        vt: &mut vmdq::VtState,
        filter: &mut VlanFilter,
    ) -> Result<(), IgbError> {
        for vf in 0..vt.num_vfs {
            let program = vt
                .restore_vf_multicast(vf)
                .map_err(|_| IgbError::Other("igb VF multicast restore failed"))?;
            self.apply_vt_program(&program, filter);
        }
        Ok(())
    }

    /// Flush the 128-word MTA, then restore every VF's multicast
    /// state into it — the tail of Linux `igb_vf_reset`, which
    /// zeroes the resetting VF's `num_vf_mc_hashes` and then calls
    /// `igb_set_rx_mode`: the MTA is rewritten from the PF list
    /// (dropping every VF hash bit, including the reset VF's) and
    /// `igb_restore_vf_multicasts` replays each VF's saved hashes
    /// and VMOLR ROMPE/MPME bits. The resetting VF therefore
    /// restores to empty (its driver re-issues SET_MULTICAST after
    /// RESET); the other VFs' entries come back. Caller holds the
    /// `vt` and `vlan_filter` locks and has already applied the
    /// reset program.
    ///
    /// NARF has no PF multicast list / `set_rx_mode` writer yet,
    /// and the only in-tree MTA writer is the VF SET_MULTICAST
    /// path, so the PF half of the rewrite is an all-zero flush
    /// today. When a PF multicast-list path lands it must rewrite
    /// its entries between the flush and the restore here (and on
    /// its own list changes), or this flush will drop them.
    fn vt_flush_mta_and_restore_vf_multicasts(
        &self,
        vt: &mut vmdq::VtState,
        filter: &mut VlanFilter,
    ) -> Result<(), IgbError> {
        // SAFETY: mapped MMIO; every MTA word is within the
        // 128-word table.
        unsafe {
            for word in 0..vmdq::MTA_WORDS {
                self.mmio.write32(vmdq::mta_addr(word), 0);
            }
        }
        self.vt_restore_vf_multicasts_locked(vt, filter)
    }

    /// Whether the pump owes VF `vf` an ack-NACK: the VF acked a PF
    /// message without CTS and has not been NACKed yet this epoch
    /// (Linux `igb_rcv_ack_from_vf`, whose 2 s `last_nack` throttle
    /// is a one-shot latch here — see
    /// `vmdq::VfState::ack_nack_sent`). Records the latch when it
    /// returns true.
    fn vt_ack_nack_needed(&self, vf: usize) -> bool {
        let mut vt_guard = self.vt.lock();
        let Some(vt) = vt_guard.as_mut() else {
            return false;
        };
        if vf >= vt.num_vfs || vt.vfs[vf].cts || vt.vfs[vf].ack_nack_sent {
            return false;
        }
        vt.vfs[vf].ack_nack_sent = true;
        true
    }

    /// Revoke a VF's clear-to-send (pump lock-failure path).
    fn vt_revoke_cts(&self, vf: usize) {
        if let Some(vt) = self.vt.lock().as_mut() {
            vt.revoke_cts(vf);
        }
    }

    /// Take the PF side of a VF mailbox (Linux
    /// `igb_obtain_mbx_lock_pf`): write PFU, read it back, retry
    /// up to 10 times. Linux waits 1 ms between tries (`udelay`);
    /// this pump re-reads immediately — the VF raises VFREQ only
    /// after releasing the buffer, so a contended first try is a
    /// transient race, not a wait.
    fn mailbox_obtain_lock(&self, vf: usize) -> bool {
        // SAFETY: mapped MMIO; P2VMAILBOX is in range for vf.
        unsafe {
            for _ in 0..10 {
                self.mmio
                    .write32(vmdq::p2vmailbox_addr(vf), vmdq::P2VMAILBOX_PFU);
                if self.mmio.read32(vmdq::p2vmailbox_addr(vf)) & vmdq::P2VMAILBOX_PFU != 0 {
                    return true;
                }
            }
        }
        false
    }

    /// Write reply words to a VF (Linux `igb_write_mbx_pf`): take
    /// the lock, flush any stale message/ack bits for the VF, copy
    /// the words to VMBMEM, and ring P2VMAILBOX STS to hand the
    /// buffer to the VF. Returns false when the lock could not be
    /// taken (no write performed). Words past the mailbox size are
    /// dropped, never written into the next VF's window.
    fn mailbox_write_reply(&self, vf: usize, words: &[u32]) -> bool {
        if !self.mailbox_obtain_lock(vf) {
            return false;
        }
        // SAFETY: mapped MMIO throughout; VMBMEM/P2VMAILBOX are in
        // range for vf.
        unsafe {
            // Flush stale message/ack bits (Linux `igb_write_mbx_pf`
            // calls `igb_check_for_msg_pf` + `igb_check_for_ack_pf`
            // here); the VF waits for this reply before posting
            // another message, so no live bit is lost.
            let bit = 1u32 << vf;
            self.mmio.write32(vmdq::REG_MBVFICR, bit | (bit << 16));
            for (w, word) in words.iter().enumerate().take(vmdq::VFMAILBOX_WORDS) {
                self.mmio.write32(vmdq::vmbmem_addr(vf, w), *word);
            }
            self.mmio
                .write32(vmdq::p2vmailbox_addr(vf), vmdq::P2VMAILBOX_STS);
        }
        true
    }

    /// Release the PF side of a VF mailbox (Linux `igb_unlock_mbx`):
    /// clear PFU, leaving the other control bits (e.g. ACK) as
    /// they are.
    fn mailbox_unlock(&self, vf: usize) {
        // SAFETY: mapped MMIO; P2VMAILBOX is in range for vf.
        unsafe {
            let cur = self.mmio.read32(vmdq::p2vmailbox_addr(vf));
            self.mmio
                .write32(vmdq::p2vmailbox_addr(vf), cur & !vmdq::P2VMAILBOX_PFU);
        }
    }

    /// Dispatch one pending message for `vf`: take the mailbox
    /// lock, copy the 16-word message out of VMBMEM, ack-and-hold
    /// (Linux `igb_read_mbx_pf` with `unlock = false`), run the
    /// dispatcher, then write the reply back (or unlock when the
    /// dispatcher says the message was already processed). Returns
    /// false only when the mailbox lock could not be taken — the
    /// message is lost and CTS is revoked, exactly Linux's
    /// read-failure path.
    fn mailbox_dispatch_one(&self, vf: usize) -> bool {
        if !self.mailbox_obtain_lock(vf) {
            self.vt_revoke_cts(vf);
            return false;
        }
        let mut msg = [0u32; vmdq::VFMAILBOX_WORDS];
        // SAFETY: mapped MMIO; VMBMEM words are in range for vf.
        unsafe {
            for (w, slot) in msg.iter_mut().enumerate() {
                *slot = self.mmio.read32(vmdq::vmbmem_addr(vf, w));
            }
            // Acknowledge + keep the PF lock (unlock = false).
            self.mmio.write32(
                vmdq::p2vmailbox_addr(vf),
                vmdq::P2VMAILBOX_ACK | vmdq::P2VMAILBOX_PFU,
            );
        }
        match self.vt_dispatch_mailbox(vf, &msg) {
            Ok(outcome) => {
                if outcome.reply_len == 0 {
                    // Already processed: unlock only.
                    self.mailbox_unlock(vf);
                } else if !self.mailbox_write_reply(vf, &outcome.reply[..outcome.reply_len]) {
                    // Lock lost between read and write; the reply is
                    // dropped and CTS revoked (same as a read
                    // failure — the VF re-initiates with RESET).
                    self.vt_revoke_cts(vf);
                    return false;
                }
                true
            }
            Err(_) => {
                // Dispatcher refused the message: NACK it (Linux
                // `igb_rcv_msg_from_vf` `out:` path).
                let nack = msg[0] | vmdq::VT_MSGTYPE_CTS | vmdq::VT_MSGTYPE_NACK;
                if !self.mailbox_write_reply(vf, &[nack]) {
                    self.vt_revoke_cts(vf);
                    return false;
                }
                true
            }
        }
    }

    /// Run one mailbox-pump pass (Linux `igb_msg_task`): consume
    /// MBVFICR / VFLRE, dispatch each pending VF message through
    /// [`Igb::vt_dispatch_mailbox`], and write the reply back with
    /// the `igb_write_mbx` lock dance. Also processes VF reset
    /// events (`igb_vf_reset_event`) and VF acks
    /// (`igb_rcv_ack_from_vf`). Callable from task context (the RX
    /// pump drains `mb_pending` into this) and from fixtures; the
    /// ISR itself only sets the flag.
    ///
    /// Fails fast with an empty outcome when the datapath gate is
    /// closed (detached/suspended) or no VT is allocated — a parked
    /// pump can no longer touch the device, and MBVFICR is never
    /// read before VT exists.
    pub fn vt_mailbox_pump_step(&self) -> MailboxPumpOutcome {
        let mut outcome = MailboxPumpOutcome::default();
        if !datapath_allowed(
            self.detached.load(Ordering::Acquire),
            self.suspended.load(Ordering::Acquire),
        ) {
            return outcome;
        }
        let num_vfs = {
            let guard = self.vt.lock();
            let Some(vt) = guard.as_ref() else {
                return outcome;
            };
            vt.num_vfs
        };
        let vf_mask: u32 = (1u32 << num_vfs) - 1;
        // SAFETY: mapped MMIO; MBVFICR/VFLRE have no read side
        // effects (both are write-1-to-clear).
        let mbvficr = unsafe { self.mmio.read32(vmdq::REG_MBVFICR) };
        // SAFETY: mapped MMIO; VFLRE has no read side effects (write-1-to-clear).
        let vflre = unsafe { self.mmio.read32(vmdq::REG_VFLRE) };
        let reqs = mbvficr & vmdq::MBVFICR_VFREQ_MASK & vf_mask;
        let acks = (mbvficr & vmdq::MBVFICR_VFACK_MASK) >> 16 & vf_mask;
        let resets = vflre & vf_mask;
        if reqs == 0 && acks == 0 && resets == 0 {
            return outcome;
        }
        for vf in 0..num_vfs {
            let bit = 1u32 << vf;
            // Linux `igb_msg_task` order per VF: reset, message, ack.
            if resets & bit != 0 {
                // SAFETY: mapped MMIO; W1C clear of this VF's bit.
                unsafe { self.mmio.write32(vmdq::REG_VFLRE, bit) };
                if self.vt_reset_event(vf).is_ok() {
                    outcome.resets |= bit as u8;
                }
            }
            if reqs & bit != 0 {
                // SAFETY: mapped MMIO; W1C clear of this VF's
                // request bit (Linux `igb_check_for_bit_pf`).
                unsafe { self.mmio.write32(vmdq::REG_MBVFICR, bit) };
                if self.mailbox_dispatch_one(vf) {
                    outcome.msgs |= bit as u8;
                }
            }
            if acks & bit != 0 {
                // SAFETY: mapped MMIO; W1C clear of this VF's ack
                // bit (Linux `igb_check_for_bit_pf`).
                unsafe {
                    self.mmio.write32(vmdq::REG_MBVFICR, bit << 16);
                }
                outcome.acks |= bit as u8;
                if self.vt_ack_nack_needed(vf)
                    && self.mailbox_write_reply(vf, &[vmdq::VT_MSGTYPE_NACK])
                {
                    outcome.ack_nacks |= bit as u8;
                }
            }
        }
        outcome
    }

    /// Suspend the device (Linux `__igb_shutdown` order): mask
    /// interrupts, disable the queue-0 DMA engines, then arm WoL or
    /// stop DMA and power the PHY down. `runtime` selects the
    /// runtime-suspend filter (link-change only); otherwise the
    /// filters set by [`Igb::set_wol_filters`] apply. While suspended
    /// the datapath gates refuse TX and RX (see [`datapath_allowed`])
    /// and the interface publishes link down. A second suspend is a
    /// no-op success; suspending a detached device fails.
    pub fn suspend(&self, runtime: bool) -> Result<(), IgbError> {
        if self.detached.load(Ordering::Acquire) {
            return Err(IgbError::Other("igb device detached"));
        }
        if self.suspended.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        // The register program lives in `pm::suspend_plan` so
        // fixtures drive the exact conversation against a fake
        // bank (issue #793); the live path runs it via `MmioBank`.
        // Suspend keeps the programmed BSIZE (issue #802) so resume
        // restores the jumbo program, not the 1500 default.
        self.vt_down();
        let program = wol_suspend_program(*self.wol_filters.lock(), self.link_up(), runtime);
        pm::suspend_plan(
            &pm::MmioBank::new(&self.mmio),
            &program,
            rctl_bsize(*self.mtu.lock()),
        );
        crate::publish::publish_link(self.ifname(), crate::publish::LinkSample::DOWN);
        Ok(())
    }

    /// Resume a suspended device (Linux `igb_resume` order): clear
    /// WUS, re-kick the PHY out of power-down, rebuild the queue-0
    /// rings (descriptor memory, base/length/head/tail registers and
    /// the software cursors), restore RCTL/TCTL, re-run the queue-0
    /// ENABLE handshake, unmask the MSI-X block,
    /// and republish link. Resuming a running device is a no-op
    /// success; resuming a detached device fails. A handshake that
    /// never reflects leaves the device suspended and reports
    /// `QueueEnableTimeout`.
    pub fn resume(&self) -> Result<(), IgbError> {
        if self.detached.load(Ordering::Acquire) {
            return Err(IgbError::Other("igb device detached"));
        }
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        // The register program lives in `pm::resume_plan` so
        // fixtures drive the exact conversation against a fake
        // bank (issue #793); the live path runs it via `MmioBank`.
        // A handshake that never reflects leaves the device
        // suspended and reports `QueueEnableTimeout`.
        // Restore the MTU program (issue #802): RCTL.BSIZE from
        // the stored MTU, SRRCTL.BSIZEPKT and RLPML likewise. A
        // D3 transition may have reset SRRCTL/RLPML, and RCTL
        // is rewritten here unconditionally, so all three must
        // follow the programmed MTU rather than the 1500 default
        // — otherwise resume silently shrinks the device back
        // to standard frames while the pools stay jumbo-sized.
        let vt_allocated = self.vt.lock().is_some();
        let program = mtu::mtu_transition(*self.mtu.lock()).expect("stored MTU is always in range");
        // Rebuild the descriptor rings the plan reprograms (Linux
        // `__igb_shutdown` -> `__igb_close` -> `igb_down` cleans both
        // rings, and `igb_resume` -> `__igb_open` -> `igb_configure`
        // sets them up again from slot 0): TX zeroed so a stale DD
        // cannot pass for a fresh completion, every RX slot re-armed with
        // its pool buffer, and the software cursors back at slot 0
        // to match the head/tail the plan writes. The datapath gates
        // stay closed (`suspended`) until the plan succeeds.
        self.rebuild_ring_memory();
        self.tx_state.lock().reset();
        {
            // A fresh ring holds no half-received chain.
            let mut head = self.rx_head.lock();
            *head = 0;
            self.rx_discarding.store(false, Ordering::Relaxed);
        }
        // `igb_reset`: D3 may have reset these as well.
        self.program_station();
        self.program_vlan_filter();
        pm::resume_plan(
            &pm::MmioBank::new(&self.mmio),
            self.irq_vector.is_some(),
            vt_allocated,
            &program,
            pm::RingBases {
                tx: self.tx_ring_buf.dma_addr().raw(),
                rx: self.rx_ring_buf.dma_addr().raw(),
            },
        )
        .map_err(|_| IgbError::QueueEnableTimeout)?;
        self.vt_up();
        self.suspended.store(false, Ordering::Release);
        crate::publish::publish_link(self.ifname(), igb_link_sample(self));
        Ok(())
    }

    /// Zero the TX descriptor ring and re-arm every RX descriptor
    /// with its slot's pool buffer (bring-up step 7 shape), for a
    /// ring the device is about to be pointed at from slot 0.
    fn rebuild_ring_memory(&self) {
        // SAFETY: coherent DMA ring via the kernel direct map.
        unsafe {
            for i in 0..(TX_RING_LEN * 16) {
                core::ptr::write_volatile(self.tx_ring_buf.cpu_mut_ptr_at::<u8>(i as u64), 0);
            }
        }
        let rx_phys = self.rx_ring_buf.dma_addr().raw();
        let pool = self.rx_buf_pool.lock();
        for (i, buf) in pool.iter().enumerate().take(RX_RING_LEN) {
            let desc = (self.rx_ring_buf).cpu_mut_ptr_at::<AdvRxDescRead>(
                (rx_phys + (i * 16) as u64) - (self.rx_ring_buf).dma_addr().raw(),
            );
            // SAFETY: mapped DMA; slot bounded by the ring length.
            unsafe {
                core::ptr::write_volatile(
                    desc,
                    AdvRxDescRead {
                        pkt_addr: buf.dma_addr().raw(),
                        hdr_addr: 0,
                    },
                );
            }
        }
        drop(pool);
        compiler_fence(Ordering::SeqCst);
    }

    /// Program a validated MTU (issue #802): SRRCTL.BSIZEPKT and
    /// RLPML for the new frame size, RCTL.BSIZE via RMW (the
    /// BSIZE field is the `0x3 << 16` bits, i.e. `RCTL_BSIZE_16K`
    /// doubles as the field mask) with RCTL.LPE kept set so RLPML,
    /// not the 1522-byte legacy limit, bounds reception. Queue 0
    /// only, like bring-up.
    /// Safe to call while suspended — resume re-applies the stored
    /// program from `self.mtu` unconditionally.
    fn program_mtu(&self, program: mtu::MtuProgram) {
        let q0 = queue_regs(0);
        // SAFETY: mapped MMIO; SRRCTL/RCTL/RLPML are valid 32-bit
        // registers in the igb window.
        unsafe {
            let mut srrctl = self.mmio.read32(q0.srrctl);
            srrctl &= !(SRRCTL_BSIZEPKT_MASK | SRRCTL_DESCTYPE_MASK);
            srrctl |= program.srrctl_bsize & SRRCTL_BSIZEPKT_MASK;
            srrctl |= SRRCTL_DESCTYPE_ADV_ONEBUF;
            self.mmio.write32(q0.srrctl, srrctl);
            let rctl = self.mmio.read32(REG_RCTL);
            let rctl = (rctl & !RCTL_BSIZE_16K) | RCTL_LPE | rctl_bsize(program.mtu);
            self.mmio.write32(REG_RCTL, rctl);
            self.mmio.write32(REG_RLPML, program.rx_frame);
        }
    }

    /// Change the MTU (issue #802). Validates via the pure policy
    /// module first (EINVAL 22 outside 68..=9216), no-ops when the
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
        Ok(())
    }

    /// Device half of detach: set the datapath gate and drop the
    /// ISR's MMIO base first (so no new datapath work or late
    /// interrupt can race the teardown), then mask interrupts, stop
    /// the TX/RX units, disable the queue-0 DMA engines, and clear
    /// any WoL arming. The registry half lives in [`igb_detach`].
    fn detach_device(&self) {
        self.detached.store(true, Ordering::Release);
        let q0 = queue_regs(0);
        // SAFETY: mapped MMIO.
        unsafe {
            self.mmio.write32(REG_IMC, !0u32);
            self.mmio.write32(REG_EIMC, !0u32);
            self.mmio.write32(q0.txdctl, 0);
            self.mmio.write32(q0.rxdctl, 0);
            self.mmio.write32(REG_RCTL, RCTL_SUSPEND_OFF);
            self.mmio.write32(REG_TCTL, TCTL_SUSPEND_OFF);
            self.mmio.write32(REG_WUC, 0);
            self.mmio.write32(REG_WUFC, 0);
        }
    }

    /// TX stall recoveries (Linux `tx_timeout_count`).
    pub fn tx_timeouts(&self) -> u64 {
        self.stats.tx_timeouts.load(Ordering::Relaxed)
    }

    /// Controller resets performed by [`Igb::recover`].
    pub fn tx_resets(&self) -> u64 {
        self.stats.tx_resets.load(Ordering::Relaxed)
    }

    /// One watchdog pass, synchronously (the fixture): the core
    /// watchdog's check, then `ndo_tx_timeout` if it fired. Returns
    /// true when recovery fired and succeeded.
    fn check_tx_watchdog_at(&self, now: u64) -> bool {
        use narf_net::watchdog::NetdevWatchdog;
        if !self.tx_timed_out(now) {
            return false;
        }
        self.stats.note_tx_timeout();
        self.recover().is_ok()
    }

    /// TX-timeout recovery (Linux `igb_tx_timeout` + `igb_reset`
    /// shape): stop the queue-0 DMA engines and the TX/RX units,
    /// master-reset the MAC, reprogram the rings and filters from
    /// the bring-up values, the stored MTU program and the live
    /// shadows, and restart. The
    /// TX cursor is reset — descriptors posted before the reset
    /// will never complete. A reset that never self-clears reports
    /// `ResetTimeout`; a queue whose ENABLE never reflects reports
    /// `QueueEnableTimeout`; a concurrent recovery reports `Other`
    /// without touching the device. The VFs go down before the reset
    /// and come back through their own RESET, as on `resume()`.
    pub fn recover(&self) -> Result<(), IgbError> {
        if self.detached.load(Ordering::Acquire) || self.suspended.load(Ordering::Acquire) {
            return Err(IgbError::Other("igb device detached or suspended"));
        }
        if self.recovering.swap(true, Ordering::AcqRel) {
            return Err(IgbError::Other("igb TX recovery already in progress"));
        }
        // Quiesce the datapath before touching the device (Linux
        // `igb_down`: `netif_tx_disable` takes the TX queue lock and
        // `napi_disable` waits out the RX poll before the rings are
        // cleaned and the MAC reset). TX posting and the RX drains
        // check `recovering` under `tx_state` / `rx_head`, so taking
        // each lock once here waits out the one already inside — its
        // descriptor and doorbell land before the reset — and every
        // later one backs off until recovery ends. Without this a TX
        // post still spinning for ring space could ring TDT with its
        // stale cursor against the zeroed, reprogrammed ring, and the
        // RX drain could re-arm slots and move RDT under the rebuild
        // (or run nested in this reset's own spin-waits).
        drop(self.tx_state.lock());
        drop(self.rx_head.lock());
        let result = self.recover_inner();
        self.recovering.store(false, Ordering::Release);
        if result.is_ok() {
            self.stats.note_tx_reset();
        }
        result
    }

    /// The live station address and the link settings (bring-up steps 3
    /// and 4), which a reset takes away.
    fn program_station(&self) {
        let ral = self.mac[0] as u32
            | ((self.mac[1] as u32) << 8)
            | ((self.mac[2] as u32) << 16)
            | ((self.mac[3] as u32) << 24);
        let rah = self.mac[4] as u32 | ((self.mac[5] as u32) << 8) | RAH_AV;
        // SAFETY: mapped MMIO.
        unsafe {
            self.mmio.write32(REG_RAL0, ral);
            self.mmio.write32(REG_RAH0, rah);
            let ctrl = self.mmio.read32(REG_CTRL);
            self.mmio.write32(
                REG_CTRL,
                ctrl | CTRL_SLU | CTRL_FD | CTRL_SPEED_1000 | CTRL_FRCSPD | CTRL_FRCDPLX,
            );
        }
    }

    /// The VLAN ethertype and the filter table from its shadow.
    fn program_vlan_filter(&self) {
        // SAFETY: mapped MMIO.
        unsafe {
            self.mmio.write32(REG_VET, VET_8021Q);
            for word in 0..VFTA_WORDS {
                self.mmio.write32(
                    REG_VFTA_BASE + word as u64 * 4,
                    self.vlan_filter.lock().word(word),
                );
            }
        }
    }

    fn recover_inner(&self) -> Result<(), IgbError> {
        let q0 = queue_regs(0);
        self.vt_down();
        // 1. Stop the queue-0 DMA engines and the TX/RX units, and
        // mask interrupts (suspend order).
        // SAFETY: mapped MMIO.
        unsafe {
            self.mmio.write32(REG_IMC, !0u32);
            self.mmio.write32(REG_EIMC, !0u32);
            self.mmio
                .write32(q0.txdctl, queue_disable_word(self.mmio.read32(q0.txdctl)));
            self.mmio
                .write32(q0.rxdctl, queue_disable_word(self.mmio.read32(q0.rxdctl)));
            self.mmio.write32(REG_TCTL, TCTL_SUSPEND_OFF);
            self.mmio.write32(REG_RCTL, RCTL_SUSPEND_OFF);
        }
        // 2. Master reset (CTRL.RST = 1; cleared by hardware after
        // reset). I210 datasheet §3.3.1: RST self-clears within
        // ~1 ms; 100 ms is the wedge threshold (same bound as
        // bring-up).
        // SAFETY: mapped MMIO.
        unsafe {
            let ctrl = self.mmio.read32(REG_CTRL);
            self.mmio.write32(REG_CTRL, ctrl | CTRL_RST);
        }
        let cleared = narf_scheduler::responsive_spin_until(
            // SAFETY: mapped MMIO.
            || unsafe { self.mmio.read32(REG_CTRL) } & CTRL_RST == 0,
            narf_time::Deadline::after_ms(100),
        );
        if !cleared {
            return Err(IgbError::ResetTimeout);
        }
        // 3. Reprogram the station address and restart link
        // (bring-up steps 3–4): CTRL.RST reloads RAL0/RAH0 from
        // EEPROM, but re-writing the live MAC keeps recovery
        // identical to bring-up, and re-kicks autonegotiation.
        self.program_station();
        // SAFETY: mapped MMIO.
        unsafe {
            Self::phy_write(&self.mmio, PHY_BMCR, PHY_BMCR_ANENABLE | PHY_BMCR_ANRESTART);
        }
        // Bounded wait for link (bring-up step 3); the result is
        // ignored — a wedged cable must not fail the recovery.
        narf_scheduler::responsive_spin_until(
            // SAFETY: mapped MMIO.
            || unsafe { self.mmio.read32(REG_STATUS) } & (1 << 1) != 0,
            narf_time::Deadline::after_ms(50),
        );
        // 4. Zero the TX ring (stale DD bits would make a fresh
        // post look instantly complete) and reprogram the TX ring
        // + per-queue ENABLE handshake (bring-up step 6).
        // SAFETY: coherent DMA ring via the kernel direct map.
        unsafe {
            for i in 0..(TX_RING_LEN * 16) {
                core::ptr::write_volatile(self.tx_ring_buf.cpu_mut_ptr_at::<u8>(i as u64), 0);
            }
        }
        let tx_phys = self.tx_ring_buf.dma_addr().raw();
        // SAFETY: mapped MMIO.
        unsafe {
            self.mmio.write32(q0.tdbal, (tx_phys & 0xFFFF_FFFF) as u32);
            self.mmio.write32(q0.tdbah, (tx_phys >> 32) as u32);
            self.mmio.write32(q0.tdlen, (TX_RING_LEN * 16) as u32);
            self.mmio.write32(q0.tdh, 0);
            self.mmio.write32(q0.tdt, 0);
            self.mmio.write32(REG_TCTL, TCTL_EN | TCTL_PSP);
            let txdctl = queue_enable_word(self.mmio.read32(q0.txdctl));
            self.mmio.write32(q0.txdctl, txdctl);
        }
        let tx_on = narf_scheduler::responsive_spin_until(
            // SAFETY: mapped MMIO.
            || unsafe { queue_enable_reflected(self.mmio.read32(q0.txdctl)) },
            narf_time::Deadline::after_ms(100),
        );
        if !tx_on {
            return Err(IgbError::QueueEnableTimeout);
        }
        // 5. Re-prime the RX descriptors from the pool and
        // reprogram the RX ring + SRRCTL + RCTL + RLPML + VET +
        // VFTA (bring-up step 7), then the RX ENABLE handshake.
        // CTRL.RST reset SRRCTL/RCTL/RLPML, so the buffer sizes and
        // the length limit come from the stored MTU program (as on
        // resume), not the bring-up default.
        let program = mtu::mtu_transition(*self.mtu.lock()).expect("stored MTU is always in range");
        let rx_phys = self.rx_ring_buf.dma_addr().raw();
        {
            let pool = self.rx_buf_pool.lock();
            for (i, buf) in pool.iter().enumerate().take(RX_RING_LEN) {
                let desc = (self.rx_ring_buf).cpu_mut_ptr_at::<AdvRxDescRead>(
                    (rx_phys + (i * 16) as u64) - (self.rx_ring_buf).dma_addr().raw(),
                );
                // SAFETY: mapped DMA; slot bounded.
                unsafe {
                    core::ptr::write_volatile(
                        desc,
                        AdvRxDescRead {
                            pkt_addr: buf.dma_addr().raw(),
                            hdr_addr: 0,
                        },
                    );
                }
            }
        }
        // SAFETY: mapped MMIO.
        unsafe {
            self.mmio.write32(q0.rdbal, (rx_phys & 0xFFFF_FFFF) as u32);
            self.mmio.write32(q0.rdbah, (rx_phys >> 32) as u32);
            self.mmio.write32(q0.rdlen, (RX_RING_LEN * 16) as u32);
            self.mmio.write32(q0.rdh, 0);
            self.mmio.write32(q0.rdt, (RX_RING_LEN - 1) as u32);
            let mut srrctl = self.mmio.read32(q0.srrctl);
            srrctl &= !(SRRCTL_BSIZEPKT_MASK | SRRCTL_DESCTYPE_MASK);
            srrctl |= program.srrctl_bsize & SRRCTL_BSIZEPKT_MASK;
            srrctl |= SRRCTL_DESCTYPE_ADV_ONEBUF;
            self.mmio.write32(q0.srrctl, srrctl);
            self.mmio.write32(
                REG_RCTL,
                RCTL_EN
                    | RCTL_BAM
                    | RCTL_UPE
                    | RCTL_MPE
                    | RCTL_LPE
                    | RCTL_SECRC
                    | rctl_bsize(program.mtu),
            );
            self.mmio.write32(REG_RLPML, program.rx_frame);
        }
        self.program_vlan_filter();
        // SAFETY: mapped MMIO.
        unsafe {
            let rxdctl = queue_enable_word(self.mmio.read32(q0.rxdctl));
            self.mmio.write32(q0.rxdctl, rxdctl);
        }
        let rx_on = narf_scheduler::responsive_spin_until(
            // SAFETY: mapped MMIO.
            || unsafe { queue_enable_reflected(self.mmio.read32(q0.rxdctl)) },
            narf_time::Deadline::after_ms(100),
        );
        if !rx_on {
            return Err(IgbError::QueueEnableTimeout);
        }
        // 6. Re-enable the interrupt block (resume order) and reset
        // the software cursors now that the rings are fresh.
        if self.irq_vector.is_some() {
            // SAFETY: mapped MMIO.
            unsafe {
                self.mmio.write32(
                    REG_GPIE,
                    GPIE_NSICR | GPIE_MULTIPLE_MSIX | GPIE_EIAME | GPIE_PBA,
                );
                self.mmio.write32(REG_IVAR0, ivar0_shared_vector(0));
                self.mmio.write32(REG_IVAR_MISC, ivar_misc_shared_vector(0));
                self.mmio.write32(REG_EITR0, EITR_START | EITR_CNT_IGNR);
                self.mmio.write32(REG_EIAC, MSIX_VECTOR0_MASK);
                self.mmio.write32(REG_EIAM, MSIX_VECTOR0_MASK);
                self.mmio.write32(REG_EIMS, MSIX_VECTOR0_MASK);
                if self.vt.lock().is_some() {
                    self.mmio.write32(vmdq::REG_MBVFIMR, vmdq::MBVFIMR_ALL_VFS);
                    self.mmio.write32(REG_IMS, IMS_DEFAULT | IMS_VMMB);
                } else {
                    self.mmio.write32(REG_IMS, IMS_DEFAULT);
                }
            }
        }
        self.tx_state.lock().reset();
        {
            // A fresh ring holds no half-received chain.
            let mut head = self.rx_head.lock();
            *head = 0;
            self.rx_discarding.store(false, Ordering::Relaxed);
        }
        self.vt_up();
        crate::publish::publish_link(self.ifname(), igb_link_sample(self));
        Ok(())
    }

    /// Read STATUS (0x0008) once. The LSC drain and probe publish
    /// through [`igb_link_sample_from_status`]; [`Self::link_up`]
    /// is the LU-only view of the same word.
    pub fn read_status(&self) -> u32 {
        // SAFETY: mapped MMIO; STATUS is inside the igb register window.
        unsafe { self.mmio.read32(REG_STATUS) }
    }

    pub fn link_up(&self) -> bool {
        // STATUS bit 1 = LU (link up).
        self.read_status() & STATUS_LU != 0
    }

    fn tx_desc_done(&self, slot: usize) -> bool {
        let status_off = (slot * core::mem::size_of::<AdvTxDataDesc>()) as u64 + 12;
        // SAFETY: `slot` is ring-bounded and the coherent descriptor ring is
        // mapped for the controller's lifetime.
        let status =
            unsafe { core::ptr::read_volatile(self.tx_ring_buf.cpu_ptr_at::<u8>(status_off)) };
        status & TXD_STAT_DD != 0
    }

    fn reclaim_tx_locked(&self, state: &mut TxRingCursor) {
        while state.in_flight != 0 {
            // A context descriptor at the clean head has no DD of its
            // own: it completes only once its following data descriptor
            // shows DD (in-order fetch makes that a sound proxy).
            if state.is_context[state.next_to_clean] {
                if !self.tx_desc_done(state.following_slot()) {
                    break;
                }
            } else if !self.tx_desc_done(state.next_to_clean) {
                break;
            }
            // Pair the device's DD write with subsequent slot/buffer reuse.
            compiler_fence(Ordering::SeqCst);
            state.complete_oldest();
        }
    }

    fn tx_descriptor(buf_phys: u64, len: usize) -> AdvTxDataDesc {
        AdvTxDataDesc::plain(buf_phys, len as u16)
    }

    fn post_tx_locked(&self, state: &TxRingCursor, ticket: TxTicket, descriptor: AdvTxDataDesc) {
        let desc_off = (ticket.slot * core::mem::size_of::<AdvTxDataDesc>()) as u64;
        // SAFETY: `ticket.slot` was reserved from this ring under `tx_state`.
        unsafe {
            core::ptr::write_volatile(
                self.tx_ring_buf.cpu_mut_ptr_at::<AdvTxDataDesc>(desc_off),
                descriptor,
            );
        }
        compiler_fence(Ordering::SeqCst);
        // SAFETY: mapped MMIO; every preceding descriptor through
        // `next_to_use` was posted while holding the same `tx_state` lock.
        unsafe {
            self.mmio.write32(REG_TDT, state.next_to_use as u32);
        }
    }

    /// Post a VLAN-insertion pair: context descriptor first, data
    /// descriptor second, then a single TDT doorbell past both. The
    /// context slot uses no TX buffer (its slot's persistent buffer
    /// stays untouched for the data descriptor's own slot).
    fn post_tx_pair_locked(
        &self,
        state: &TxRingCursor,
        ctx_ticket: TxTicket,
        ctx: AdvTxCtxtDesc,
        data_ticket: TxTicket,
        data: AdvTxDataDesc,
    ) {
        let ctx_off = (ctx_ticket.slot * core::mem::size_of::<AdvTxCtxtDesc>()) as u64;
        let data_off = (data_ticket.slot * core::mem::size_of::<AdvTxDataDesc>()) as u64;
        // SAFETY: both tickets were reserved from this ring under
        // `tx_state`; context and data descriptors are both 16 bytes.
        unsafe {
            core::ptr::write_volatile(
                self.tx_ring_buf.cpu_mut_ptr_at::<AdvTxCtxtDesc>(ctx_off),
                ctx,
            );
            core::ptr::write_volatile(
                self.tx_ring_buf.cpu_mut_ptr_at::<AdvTxDataDesc>(data_off),
                data,
            );
        }
        compiler_fence(Ordering::SeqCst);
        // SAFETY: mapped MMIO; every preceding descriptor through
        // `next_to_use` was posted while holding the same `tx_state` lock.
        unsafe {
            self.mmio.write32(REG_TDT, state.next_to_use as u32);
        }
    }

    fn tx_ticket_done(&self, ticket: TxTicket) -> bool {
        let state = self.tx_state.lock();
        // A ticket from before a watchdog recovery belongs to a ring
        // whose descriptors were discarded: its frame never went
        // out, and no later frame's DD bit on the same slot may
        // stand in for it. It stays "not done" so its `wait_for_tx`
        // times out honestly instead of reporting a success it did
        // not earn.
        ticket.epoch == state.epoch
            && (state.ticket_was_reused(ticket) || self.tx_desc_done(ticket.slot))
    }

    fn wait_for_tx(&self, ticket: TxTicket) -> Result<(), IgbError> {
        let done = narf_scheduler::responsive_spin_until(
            || self.tx_ticket_done(ticket),
            narf_time::Deadline::after_ms(250),
        );
        if !done {
            return Err(IgbError::TxTimeout);
        }
        let mut state = self.tx_state.lock();
        self.reclaim_tx_locked(&mut state);
        Ok(())
    }

    /// Transmit a single Ethernet frame. Posting is serialized briefly, but
    /// no IRQ-safe lock spans the responsive completion wait: its sleep-pump
    /// may re-enter RX and synchronously transmit an ARP-released packet.
    pub fn tx(&self, frame: &[u8], meta: &TxMeta) -> Result<(), IgbError> {
        if !datapath_allowed(
            self.detached.load(Ordering::Acquire),
            self.suspended.load(Ordering::Acquire),
        ) {
            return Err(IgbError::Other("igb device suspended or detached"));
        }
        if self.recovering.load(Ordering::Acquire) {
            return Err(IgbError::Other("igb TX recovery in progress"));
        }
        if frame.is_empty() || frame.len() > mtu::frame_size(*self.mtu.lock()) as usize {
            return Err(IgbError::QueueTooSmall);
        }
        if let Some(tag) = meta.vlan_tag {
            return self.tx_vlan(frame, tag);
        }
        if meta.csum_l4.is_some() || meta.tso_mss.is_some() {
            return Err(IgbError::UnsupportedOffload);
        }
        let mut ticket = None;
        let mut quiesced = false;
        let posted = narf_scheduler::responsive_spin_until(
            || {
                let mut state = self.tx_state.lock();
                // Re-checked under the ring lock on every try: `recover`
                // takes this lock after raising the flag, so a post
                // either lands before the reset or never.
                if self.recovering.load(Ordering::Acquire) {
                    quiesced = true;
                    return true;
                }
                self.reclaim_tx_locked(&mut state);
                let Some(reserved) = state.reserve() else {
                    return false;
                };
                let buffer = &self.tx_buf_pool[reserved.slot];
                // SAFETY: one persistent FRAME_SIZE allocation backs this
                // reserved slot and cannot be reused until DD completion.
                unsafe {
                    for (i, byte) in frame.iter().enumerate() {
                        core::ptr::write_volatile(buffer.cpu_mut_ptr_at::<u8>(i as u64), *byte);
                    }
                }
                let descriptor = Self::tx_descriptor(buffer.dma_addr().raw(), frame.len());
                self.post_tx_locked(&state, reserved, descriptor);
                ticket = Some(reserved);
                true
            },
            narf_time::Deadline::after_ms(250),
        );
        if quiesced {
            return Err(IgbError::Other("igb TX recovery in progress"));
        }
        if !posted {
            self.stats.note_tx_error();
            return Err(IgbError::TxTimeout);
        }
        let result = self.wait_for_tx(ticket.ok_or(IgbError::Other("TX reservation lost"))?);
        match &result {
            Ok(()) => self.stats.note_tx_ok(frame.len() as u64),
            Err(IgbError::TxTimeout) => self.stats.note_tx_error(),
            Err(_) => {}
        }
        result
    }

    /// Transmit a single Ethernet frame with VLAN insertion: a context
    /// descriptor carrying the tag precedes a data descriptor with
    /// DCMD.VLE set, and completion waits on the data descriptor's DD
    /// (which also releases the context slot through reclaim). The
    /// plain path is untouched — only a frame that actually requests a
    /// tag takes the two-slot path.
    fn tx_vlan(&self, frame: &[u8], tag: u16) -> Result<(), IgbError> {
        // The TX cap is the programmed MTU's wire size (issue #802):
        // the VLAN tag rides in a context descriptor, never in the
        // data buffer, so the cap is MTU + 18, not MTU + 22.
        if frame.is_empty() || frame.len() > mtu::frame_size(*self.mtu.lock()) as usize {
            return Err(IgbError::QueueTooSmall);
        }
        let mut data_ticket = None;
        let mut quiesced = false;
        let posted = narf_scheduler::responsive_spin_until(
            || {
                let mut state = self.tx_state.lock();
                // Re-checked under the ring lock (see `tx`).
                if self.recovering.load(Ordering::Acquire) {
                    quiesced = true;
                    return true;
                }
                self.reclaim_tx_locked(&mut state);
                let Some((ctx_ticket, data)) = state.reserve_pair() else {
                    return false;
                };
                let buffer = &self.tx_buf_pool[data.slot];
                // SAFETY: one persistent FRAME_SIZE allocation backs this
                // reserved data slot and cannot be reused until DD
                // completion; the context slot has no buffer.
                unsafe {
                    for (i, byte) in frame.iter().enumerate() {
                        core::ptr::write_volatile(buffer.cpu_mut_ptr_at::<u8>(i as u64), *byte);
                    }
                }
                let mut descriptor = Self::tx_descriptor(buffer.dma_addr().raw(), frame.len());
                // DCMD.VLE makes the chip insert the context's tag (Linux
                // `igb_tx_cmd_type`); without it the tag is ignored and
                // the frame leaves untagged.
                descriptor.cmd_type_len |= ADVTXD_DCMD_VLE;
                self.post_tx_pair_locked(
                    &state,
                    ctx_ticket,
                    AdvTxCtxtDesc::new_vlan(tag),
                    data,
                    descriptor,
                );
                data_ticket = Some(data);
                true
            },
            narf_time::Deadline::after_ms(250),
        );
        if quiesced {
            return Err(IgbError::Other("igb TX recovery in progress"));
        }
        if !posted {
            self.stats.note_tx_error();
            return Err(IgbError::TxTimeout);
        }
        let result =
            self.wait_for_tx(data_ticket.ok_or(IgbError::Other("TX VLAN reservation lost"))?);
        match &result {
            Ok(()) => self.stats.note_tx_ok(frame.len() as u64),
            Err(IgbError::TxTimeout) => self.stats.note_tx_error(),
            Err(_) => {}
        }
        result
    }

    /// Frame compatibility wrapper. Copying into the descriptor's persistent
    /// DMA buffer keeps timeout handling safe: a timed-out descriptor never
    /// retains a DMA reference to a `Frame` the caller may immediately drop.
    pub fn tx_frame(&self, frame: &Frame) -> Result<(), IgbError> {
        let meta = frame.tx_meta();
        self.tx(frame.payload(), &meta)
    }

    /// Receive a single frame using the advanced RX descriptor format;
    /// returns the byte count copied into `out`, or 0 if none pending.
    /// Descriptors the drop verdict rejects ([`rx_desc_dropped`]) are
    /// re-armed and skipped on the way to the next good frame.
    pub fn rx(&self, out: &mut [u8]) -> usize {
        if !datapath_allowed(
            self.detached.load(Ordering::Acquire),
            self.suspended.load(Ordering::Acquire),
        ) {
            return 0;
        }
        let mut head = self.rx_head.lock();
        // `recover` rebuilds the ring and resets the head: receive
        // nothing while it owns the device (it takes this lock once
        // after raising the flag).
        if self.recovering.load(Ordering::Acquire) {
            return 0;
        }
        let mut idx = *head as usize;
        let ring_phys = self.rx_ring_buf.dma_addr().raw();
        // Chain-discard state, guarded by `rx_head` (held above).
        let mut discarding = self.rx_discarding.load(Ordering::Relaxed);
        let mut consumed = 0usize;
        let mut len = 0usize;
        while consumed < RX_RING_LEN {
            let desc_ptr = (self.rx_ring_buf).cpu_mut_ptr_at::<AdvRxDescWb>(
                (ring_phys + (idx * 16) as u64) - (self.rx_ring_buf).dma_addr().raw(),
            );
            let Some(desc) = self.rx_completed_desc(idx) else {
                break;
            };
            let deliver = self.rx_deliver(&mut discarding, &desc);
            let slots = self.rx_buf_pool.lock();
            let buf_phys = slots[idx].dma_addr().raw();
            if deliver {
                len = (desc.length as usize).min(out.len()).min(FRAME_SIZE);
                for (i, b) in out.iter_mut().enumerate().take(len) {
                    // SAFETY: `buf_phys` is the mapped DMA address of this RX
                    // slot's packet buffer; `i < len <= FRAME_SIZE`.
                    *b = unsafe { core::ptr::read_volatile(slots[idx].cpu_ptr_at::<u8>(i as u64)) };
                }
            }
            drop(slots);
            let read_form = AdvRxDescRead {
                pkt_addr: buf_phys,
                hdr_addr: 0,
            };
            // SAFETY: mapped DMA; AdvRxDescRead is the same 16 bytes as
            // AdvRxDescWb (the chip selects interpretation via SRRCTL).
            unsafe {
                core::ptr::write_volatile(
                    (self.rx_ring_buf).cpu_mut_ptr_at::<AdvRxDescRead>(
                        (desc_ptr) as u64 - (self.rx_ring_buf).dma_addr().raw(),
                    ),
                    read_form,
                );
            }
            idx = (idx + 1) % RX_RING_LEN;
            consumed += 1;
            if deliver {
                break;
            }
        }
        self.rx_discarding.store(discarding, Ordering::Relaxed);
        if consumed != 0 {
            *head = idx as u16;
            compiler_fence(Ordering::SeqCst);
            // SAFETY: mapped MMIO; `previous_rx_slot(idx)` is the last
            // descriptor re-armed above.
            unsafe {
                self.mmio.write32(REG_RDT, previous_rx_slot(idx) as u32);
            }
        }
        len
    }

    /// Drain up to `budget` completed RX descriptors **in place** — zero
    /// copy — dispatching each frame to `f` straight out of its RX DMA
    /// page before re-arming the slot (same buffer address) and publishing
    /// the whole rearmed run with a single RDT doorbell.
    ///
    /// This is the one true drain: both the async RX pump and the
    /// synchronous `rx_recv_in_place` / `igb_rx_pump_step` busy-wait drain
    /// funnel through it, so a descriptor is consumed and dispatched exactly
    /// once and the RDT tail advances monotonically under a single
    /// `rx_head` lock. Mirrors e1000's `rx_drain_in_place`; replaces the
    /// earlier split design (an owned-`Frame` batch drain racing an in-place
    /// single drain on the same ring), which left late single frames — e.g.
    /// a DNS-server ARP reply — undelivered.
    ///
    /// Descriptors the drop verdict rejects ([`rx_desc_dropped`]: every
    /// buffer of a frame that spilled past one descriptor, and frames
    /// with a frame-error bit) are re-armed and counted in the return
    /// value like delivered ones, but `f` never sees them.
    fn rx_drain_in_place<F: FnMut(&mut [u8])>(&self, budget: usize, mut f: F) -> usize {
        if !datapath_allowed(
            self.detached.load(Ordering::Acquire),
            self.suspended.load(Ordering::Acquire),
        ) {
            return 0;
        }
        let limit = budget.min(RX_RING_LEN);
        if limit == 0 {
            return 0;
        }
        if self
            .rx_draining
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return 0;
        }
        let mut head = self.rx_head.lock();
        // Drain nothing while `recover` owns the ring (see `rx`).
        let limit = if self.recovering.load(Ordering::Acquire) {
            0
        } else {
            limit
        };
        let mut idx = *head as usize;
        let ring_phys = self.rx_ring_buf.dma_addr().raw();
        let mut drained = 0usize;
        // Chain-discard state, guarded by `rx_head` (held above).
        let mut discarding = self.rx_discarding.load(Ordering::Relaxed);
        while drained < limit {
            let desc_ptr = (self.rx_ring_buf).cpu_mut_ptr_at::<AdvRxDescWb>(
                (ring_phys + (idx * 16) as u64) - (self.rx_ring_buf).dma_addr().raw(),
            );
            let Some(desc) = self.rx_completed_desc(idx) else {
                break;
            };
            let deliver = self.rx_deliver(&mut discarding, &desc);
            // Re-arm keeps the slot's own buffer address — the slot<->buffer
            // pairing is stable for the device's lifetime (set at probe).
            let buf_phys = {
                let slots = self.rx_buf_pool.lock();
                let buf_phys = slots[idx].dma_addr().raw();
                if deliver {
                    let len = (desc.length as usize).min(FRAME_SIZE);
                    // SAFETY: `slots[idx]` is this RX slot's packet buffer; the
                    // chip has completed it (DD set); `len <= FRAME_SIZE`. `f`
                    // may rewrite header bytes in the DMA page we own until the
                    // re-arm below.
                    let frame = unsafe {
                        core::slice::from_raw_parts_mut(slots[idx].cpu_mut_ptr_at::<u8>(0), len)
                    };
                    f(frame);
                    self.stats.note_rx(len as u64);
                }
                buf_phys
            };
            let read_form = AdvRxDescRead {
                pkt_addr: buf_phys,
                hdr_addr: 0,
            };
            // SAFETY: mapped DMA; AdvRxDescRead is the same 16 bytes as
            // AdvRxDescWb (the chip selects interpretation via SRRCTL);
            // idx is ring-bounded.
            unsafe {
                core::ptr::write_volatile(
                    (self.rx_ring_buf).cpu_mut_ptr_at::<AdvRxDescRead>(
                        (desc_ptr) as u64 - (self.rx_ring_buf).dma_addr().raw(),
                    ),
                    read_form,
                );
            }
            idx = (idx + 1) % RX_RING_LEN;
            drained += 1;
        }
        self.rx_discarding.store(discarding, Ordering::Relaxed);
        if drained != 0 {
            *head = idx as u16;
            compiler_fence(Ordering::SeqCst);
            // SAFETY: mapped MMIO; `previous_rx_slot(idx)` is the last
            // descriptor re-armed in this batch.
            unsafe {
                self.mmio.write32(REG_RDT, previous_rx_slot(idx) as u32);
            }
        }
        drop(head);
        self.rx_draining.store(false, Ordering::Release);
        drained
    }

    /// Drain up to `budget` completed RX descriptors, swapping a fresh
    /// DMA buffer into each slot and publishing the rearmed run with one
    /// RDT write. The returned frames own the device-filled buffers.
    /// Retained only for the optional `Interface`/registry owned-`Frame`
    /// consumer path; the live kernel-stack datapath uses the unified
    /// `rx_drain_in_place` above.
    #[allow(dead_code)]
    fn rx_drain_frames(&self, budget: usize) -> Vec<Frame> {
        let mut frames = Vec::new();
        let limit = budget.min(RX_RING_LEN);
        if limit == 0 {
            return frames;
        }
        let mut head = self.rx_head.lock();
        // Drain nothing while `recover` owns the ring (see `rx`).
        let limit = if self.recovering.load(Ordering::Acquire) {
            0
        } else {
            limit
        };
        let mut idx = *head as usize;
        let ring_phys = self.rx_ring_buf.dma_addr().raw();
        // Chain-discard state, guarded by `rx_head` (held above).
        let mut discarding = self.rx_discarding.load(Ordering::Relaxed);
        // Descriptors handed back to the chip, delivered or dropped.
        let mut consumed = 0usize;
        while frames.len() < limit && consumed < RX_RING_LEN {
            let desc_ptr = (self.rx_ring_buf).cpu_mut_ptr_at::<AdvRxDescWb>(
                (ring_phys + (idx * 16) as u64) - (self.rx_ring_buf).dma_addr().raw(),
            );
            let Some(desc) = self.rx_completed_desc(idx) else {
                break;
            };
            if !self.rx_deliver(&mut discarding, &desc) {
                // Dropped: re-arm the slot with its own buffer.
                let buf_phys = self.rx_buf_pool.lock()[idx].dma_addr().raw();
                let read_form = AdvRxDescRead {
                    pkt_addr: buf_phys,
                    hdr_addr: 0,
                };
                // SAFETY: mapped DMA; AdvRxDescRead is the same 16 bytes as
                // AdvRxDescWb and `idx` is ring-bounded.
                unsafe {
                    core::ptr::write_volatile(
                        (self.rx_ring_buf).cpu_mut_ptr_at::<AdvRxDescRead>(
                            (desc_ptr) as u64 - (self.rx_ring_buf).dma_addr().raw(),
                        ),
                        read_form,
                    );
                }
                idx = (idx + 1) % RX_RING_LEN;
                consumed += 1;
                continue;
            }
            let len = (desc.length as usize).min(FRAME_SIZE);
            let replacement = match self
                .dma_device
                .alloc_coherent(FRAME_SIZE, DomainId::DRIVER_0)
            {
                Ok(replacement) => replacement,
                Err(_) => break,
            };
            let repl_phys = replacement.dma_addr().raw();
            let filled = {
                let mut slots = self.rx_buf_pool.lock();
                core::mem::replace(&mut slots[idx], replacement)
            };
            let read_form = AdvRxDescRead {
                pkt_addr: repl_phys,
                hdr_addr: 0,
            };
            // SAFETY: mapped DMA; AdvRxDescRead is the same 16 bytes as
            // AdvRxDescWb and `idx` is ring-bounded.
            unsafe {
                core::ptr::write_volatile(
                    (self.rx_ring_buf).cpu_mut_ptr_at::<AdvRxDescRead>(
                        (desc_ptr) as u64 - (self.rx_ring_buf).dma_addr().raw(),
                    ),
                    read_form,
                );
            }
            frames.push(Frame::new(filled, len as u32));
            idx = (idx + 1) % RX_RING_LEN;
            consumed += 1;
        }
        self.rx_discarding.store(discarding, Ordering::Relaxed);
        if consumed != 0 {
            *head = idx as u16;
            compiler_fence(Ordering::SeqCst);
            // SAFETY: mapped MMIO; every descriptor through this slot has
            // been returned to read form above.
            unsafe {
                self.mmio.write32(REG_RDT, previous_rx_slot(idx) as u32);
            }
        }
        frames
    }

    /// Zero-copy single-frame receive compatibility wrapper (owned-`Frame`
    /// form for the optional registry consumer path).
    #[allow(dead_code)]
    pub fn rx_recv_frame(&self) -> Option<Frame> {
        self.rx_drain_frames(1).into_iter().next()
    }

    /// Drain one completed RX descriptor in place and hand the frame
    /// bytes to `f` before re-arming the slot. Returns true iff a
    /// descriptor was consumed (its frame dispatched, or dropped by
    /// [`rx_desc_dropped`]). This is the synchronous path the kernel-side TCP
    /// stack's busy-wait (`install_rx_drain`) uses — it must not depend
    /// on the async RX pump getting CPU. Shares the single unified
    /// `rx_drain_in_place` drain with the async pump so the two never
    /// double-consume or desynchronize the ring. Mirrors e1000's
    /// `rx_recv_in_place`.
    pub fn rx_recv_in_place<F: FnMut(&mut [u8])>(&self, f: F) -> bool {
        self.rx_drain_in_place(1, f) != 0
    }

    /// Apply [`rx_desc_dropped`] to the completed descriptor `desc`,
    /// counting a dropped frame once, on the descriptor that ends it
    /// (Linux `rx_dropped`). Returns whether the buffer is delivered.
    fn rx_deliver(&self, discarding: &mut bool, desc: &AdvRxDescWb) -> bool {
        if !rx_desc_dropped(discarding, desc) {
            return true;
        }
        if desc.status_error & ADV_RXD_STAT_EOP != 0 {
            narf_net::iface::note_rx_drop(self.ifname(), 1);
        }
        false
    }

    /// The completed write-back of RX slot `idx`, or `None` while the chip
    /// still owns it. DD-first, see [`AdvRxDescWb::sample`].
    fn rx_completed_desc(&self, idx: usize) -> Option<AdvRxDescWb> {
        debug_assert!(idx < RX_RING_LEN);
        AdvRxDescWb::sample(|word| {
            // SAFETY: coherent RX ring mapped for the controller's lifetime;
            // `idx < RX_RING_LEN` at every caller and `word` is 0 or 1, so
            // the aligned qword lies inside slot `idx`.
            u64::from_le(unsafe {
                core::ptr::read_volatile(
                    self.rx_ring_buf
                        .cpu_ptr_at::<u64>((idx * 16 + word * 8) as u64),
                )
            })
        })
    }

    /// Whether queue 0 has a completed descriptor at the software head.
    /// False while `recover` owns the ring, whose drains take nothing
    /// then, so the NAPI loop waits instead of polling it.
    fn rx_has_pending(&self) -> bool {
        if self.recovering.load(Ordering::Acquire) {
            return false;
        }
        let idx = *self.rx_head.lock() as usize;
        // SAFETY: coherent RX ring; `idx < RX_RING_LEN`. The status/error
        // dword (with DD) sits at byte 8 of the slot and is the only field
        // sampled.
        let status_error = u32::from_le(unsafe {
            core::ptr::read_volatile(self.rx_ring_buf.cpu_ptr_at::<u32>((idx * 16 + 8) as u64))
        });
        status_error & ADV_RXD_STAT_DD != 0
    }

    /// Re-enable the shared MSI-X vector after a NAPI-style drain.
    fn rearm_msix(&self) {
        // The register does not answer in D3; the resume unmasks it.
        let awake = datapath_allowed(
            self.detached.load(Ordering::Acquire),
            self.suspended.load(Ordering::Acquire),
        );
        if awake && self.irq_vector.is_some() {
            compiler_fence(Ordering::SeqCst);
            // SAFETY: mapped BAR0; vector 0 is the only configured entry.
            unsafe {
                self.mmio.write32(REG_EIMS, MSIX_VECTOR0_MASK);
            }
        }
    }
}

// ── MTU control hook ────────────────────────────────────────────────

/// `DeviceControl` adapter for the stack's MTU switch (issue #802):
/// the hook only acts on MTU — MAC, promiscuous and multicast pass
/// through untouched. Installed by `probe` after `iface::register`.
#[derive(Debug)]
pub struct IgbMtuControl {
    controller: Arc<Igb>,
    /// `None` for a register model.
    wake: Option<wake::WakeFunction>,
}

impl narf_net::iface::DeviceControl for IgbMtuControl {
    fn configure(&self, config: &narf_net::iface::DeviceConfig) -> Result<(), i32> {
        self.controller.set_mtu(config.mtu)
    }
    fn nic(&self) -> Option<&dyn narf_net::nic::NicControl> {
        Some(self)
    }
}

impl narf_net::nic::NicControl for IgbMtuControl {
    /// Linux `igb_get_wol`.
    fn wol(&self) -> narf_net::nic::Result<narf_net::nic::WolInfo> {
        let (supported, wolopts) = self.controller.wol();
        Ok(narf_net::nic::WolInfo {
            supported,
            wolopts,
            sopass: [0; 6],
        })
    }

    /// Linux `igb_set_wol`.
    fn set_wol(&self, wol: narf_net::nic::WolInfo) -> narf_net::nic::Result<()> {
        let may_wake = self.controller.set_wol(wol.wolopts)?;
        if let Some(function) = &self.wake {
            function.set(may_wake);
        }
        Ok(())
    }

    /// Linux `igb_get_pauseparam`: the configured policy.
    fn pause_status(&self) -> narf_net::nic::Result<narf_net::nic::Pause> {
        let p = self.controller.pause();
        Ok(narf_net::nic::Pause {
            autoneg: p.autoneg,
            rx: p.rx_pause,
            tx: p.tx_pause,
        })
    }

    /// Linux `igb_set_pauseparam`.
    fn set_pauseparam(&self, pause: narf_net::nic::Pause) -> narf_net::nic::Result<()> {
        self.controller.set_pause(EthtoolPause {
            autoneg: pause.autoneg,
            rx_pause: pause.rx,
            tx_pause: pause.tx,
        });
        Ok(())
    }

    /// ethtool `ts_info` (#4076): software timestamping plus
    /// `SOF_TIMESTAMPING_RAW_HARDWARE` for the registered PHC;
    /// TX_ON + FILTER_ALL capture claimed (delivery below).
    fn timestamp_info(&self) -> (u32, u32, u32) {
        // igc's tuple for the same TSYNC block: TX_OFF|TX_ON,
        // FILTER_NONE|FILTER_ALL, RAW_HARDWARE PHC.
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

    /// Linux `sriov_numvfs` read: VFs enabled through the admin path.
    fn sriov_num_vfs(&self) -> narf_net::nic::Result<u16> {
        Ok(self.controller.sriov_num_vfs())
    }

    /// Linux `sriov_numvfs` write: enable `num_vfs` VFs, or disable
    /// SR-IOV with 0. Errno mapping: EINVAL (22) for a count outside
    /// 1..=7, EBUSY (16) for a resize while enabled (disable first),
    /// EOPNOTSUPP (95) when MSI-X is absent or the bus half reports
    /// no SR-IOV capability / no retained authority, EIO (5) for any
    /// other bus- or device-half failure.
    fn set_sriov_num_vfs(&self, num_vfs: u16) -> narf_net::nic::Result<()> {
        if num_vfs > vmdq::MAX_VFS as u16 {
            return Err(22);
        }
        if num_vfs == 0 {
            return self.controller.sriov_disable().map_err(|_| 5);
        }
        let current = self.controller.sriov_num_vfs();
        if current != 0 && current != num_vfs {
            return Err(16);
        }
        // MSI-X is the device half's gate (`vt_allocate`); refuse
        // before the bus half runs so a polled-only PF never
        // enables VFs in config space it cannot serve.
        if self.controller._msix.is_none() {
            return Err(95);
        }
        self.controller
            .sriov_enable(num_vfs)
            .map(|_| ())
            .map_err(|e| match e {
                IgbError::SriovNoAuthority
                | IgbError::SriovBus(narf_bus::sriov::SriovError::CapNotPresent)
                | IgbError::SriovBus(narf_bus::sriov::SriovError::NotPcie)
                | IgbError::SriovBus(narf_bus::sriov::SriovError::AuthorityRevoked) => 95,
                IgbError::SriovBus(narf_bus::sriov::SriovError::AlreadyEnabled) => 16,
                IgbError::SriovBus(narf_bus::sriov::SriovError::BadVfCount) => 22,
                _ => 5,
            })
    }
}

// ── HwNic adapter ───────────────────────────────────────────────────

/// One probed port, as the net stack sees it.
///
/// This owns its `Arc<Igb>` rather than looking the controller up
/// in a module-level static. That is what makes multiple ports work:
/// `Interface::rx_ring` / `tx_ring` return references borrowed from
/// `&self`, so an interface with no storage of its own has to hand
/// back a `static` — and every instance would then share one pair of
/// rings, with the second port's frames landing in the first port's
/// queue (i40e's `I40eNicIface` pattern).
#[derive(Debug)]
pub struct IgbNic {
    /// This port's controller; the rings are borrowed out of it.
    nic: Arc<Igb>,
    /// Pre-publish fallback name, used by [`narf_net::Interface::name`]
    /// before probe publishes the dynamic `eth%d` name.
    name: &'static str,
}

impl narf_net::Interface for IgbNic {
    fn name(&self) -> &str {
        // The dynamic `eth%d` name once published (issue #784); the
        // frame-ring name before probe gets that far.
        let n = self.nic.ifname();
        if n.is_empty() {
            self.name
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.mac()
    }
    fn mtu(&self) -> u32 {
        // Per-port programmed MTU (#802): read off this Nic's own
        // controller, not the `CONTROLLERS` registry — the old
        // singleton `with_controller` lookup is gone on main (#1633)
        // and would report the wrong port's MTU on a second 8257x.
        *self.nic.mtu.lock()
    }
    fn link_up(&self) -> bool {
        self.nic.link_up()
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        // Ring consumer attached: record it under this port's own
        // name, so detach can clear it (net spec §3: `eth%d` names
        // are lowest-free-allocated and reused). igb has no RX
        // mirror copy of its own — frames go straight to the stack
        // — so this is bookkeeping only.
        crate::publish::note_rx_mirror_attached(self.nic.ifname());
        &self.nic.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.nic.tx_ipc_ring
    }
}

impl crate::HwNic for IgbNic {
    fn name(&self) -> &'static str {
        let n = self.nic.ifname();
        if n.is_empty() {
            self.name
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.mac()
    }
    fn mtu(&self) -> u32 {
        // Per-port programmed MTU (#802): read off this Nic's own
        // controller — see the `Interface` impl above.
        *self.nic.mtu.lock()
    }
    fn link_up(&self) -> bool {
        self.nic.link_up()
    }
    fn model(&self) -> crate::NicModel {
        crate::NicModel::IntelIgb
    }
    fn caps(&self) -> crate::NicCaps {
        // The advanced descriptor helpers are present, but checksum/TSO
        // requests need a matching context descriptor before they are a
        // supported public capability. Keep the stack on its verified
        // software-checksum path until that two-descriptor sequence lands.
        crate::NicCaps::NONE
    }
    fn ring_capacity(&self) -> usize {
        TX_RING_USABLE
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        <Self as narf_net::Interface>::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        <Self as narf_net::Interface>::tx_ring(self)
    }
}

// ── Suspend/resume register plans (issue #793) ───────────────────────
//
// The register conversation `Igb::suspend` / `Igb::resume` run,
// factored over a minimal bank so fixtures drive the exact program
// against a fake bank (end-to-end register writes, no silicon) while
// the live path runs it against BAR0 via [`MmioBank`]. Same shape as
// igc's `hardware::Registers` (read/write/wait/delay over `&self`,
// so the wait predicate can read the bank it polls) and ixgbe's
// `pm` plans. No new constants: every word is the driver's existing
// bring-up / suspend word, so the plan cannot drift from the live
// sequence it factors out of.
//
// Deliberate deltas (unchanged from the methods above, spec §3):
// no PCI power-state transition — the bus layer owns PCI config;
// suspend arms WoL or stops DMA and powers the PHY down; resume
// clears WUS, re-kicks the PHY (ANENABLE + ANRESTART), reprograms
// the queue-0 ring registers, restores RCTL/TCTL, re-runs the
// queue-0 ENABLE handshake, and unmasks MSI-X. A handshake that never reflects leaves the device
// suspended.
mod pm {
    use super::mtu;
    use super::vmdq;
    use super::{
        ivar0_shared_vector, ivar_misc_shared_vector, queue_enable_reflected, queue_enable_word,
        queue_regs, rctl_bsize, wus_clear_word, MmioRegion, WolSuspendProgram, CTRL_ADVD3WUC,
        EITR_CNT_IGNR, EITR_START, GPIE_EIAME, GPIE_MULTIPLE_MSIX, GPIE_NSICR, GPIE_PBA,
        IMS_DEFAULT, IMS_VMMB, MDIC_OP_WRITE, MDIC_PHY_ADDR, MDIC_READY, MSIX_VECTOR0_MASK,
        PHY_BMCR, PHY_BMCR_ANENABLE, PHY_BMCR_ANRESTART, PHY_BMCR_PWRDOWN, RCTL_BAM, RCTL_EN,
        RCTL_LPE, RCTL_MPE, RCTL_SECRC, RCTL_SUSPEND_ARMED, RCTL_SUSPEND_OFF, RCTL_UPE, REG_CTRL,
        REG_EIAC, REG_EIAM, REG_EIMC, REG_EIMS, REG_EITR0, REG_GPIE, REG_IMC, REG_IMS, REG_IVAR0,
        REG_IVAR_MISC, REG_MDIC, REG_RCTL, REG_RLPML, REG_TCTL, REG_WUC, REG_WUFC, REG_WUS,
        RX_RING_LEN, SRRCTL_BSIZEPKT_MASK, SRRCTL_DESCTYPE_ADV_ONEBUF, SRRCTL_DESCTYPE_MASK,
        TCTL_EN, TCTL_PSP, TCTL_SUSPEND_OFF, TX_RING_LEN,
    };

    /// Queue-0 descriptor ring DMA bases for [`resume_plan`].
    #[derive(Clone, Copy, Debug)]
    pub struct RingBases {
        pub tx: u64,
        pub rx: u64,
    }

    /// Minimal register-bank abstraction so the register conversation
    /// can be exercised against a fake bank in fixtures and against
    /// real MMIO in the driver via [`MmioBank`]. All access is
    /// through `&self` (igc shape): the live bank's MMIO handle is
    /// `Copy`-like and the fixture bank uses interior mutability, so
    /// a wait predicate can read the bank it polls.
    pub trait RegBank {
        fn read32(&self, offset: u64) -> u32;
        fn write32(&self, offset: u64, value: u32);
        /// Bounded wait for `ready` to become true. Live banks spin
        /// to the deadline; fixtures evaluate the predicate once
        /// (the fake models the device acking on the command write).
        fn wait(&self, us: u64, ready: impl FnMut() -> bool) -> bool;
    }

    /// [`RegBank`] over a real BAR0 mapping.
    #[derive(Debug)]
    pub struct MmioBank<'a> {
        mmio: &'a MmioRegion,
    }

    impl<'a> MmioBank<'a> {
        pub fn new(mmio: &'a MmioRegion) -> Self {
            Self { mmio }
        }
    }

    impl RegBank for MmioBank<'_> {
        fn read32(&self, offset: u64) -> u32 {
            // SAFETY: the driver owns BAR0 exclusively; the caller
            // guarantees `offset` is a valid device register.
            unsafe { self.mmio.read32(offset) }
        }
        fn write32(&self, offset: u64, value: u32) {
            // SAFETY: same as above.
            unsafe { self.mmio.write32(offset, value) }
        }
        fn wait(&self, us: u64, ready: impl FnMut() -> bool) -> bool {
            narf_scheduler::responsive_spin_until(ready, narf_time::Deadline::after_us(us))
        }
    }

    /// MDIC PHY write over the bank: command word, then a bounded
    /// wait for the transaction to retire (READY set). QEMU
    /// completes synchronously; a short bounded spin covers real
    /// silicon. The fixture bank models the synchronous completion,
    /// so the wait returns at once there.
    fn phy_write(bank: &impl RegBank, reg: u32, data: u16) {
        let cmd = (data as u32) | ((reg & 0x1F) << 16) | MDIC_PHY_ADDR | MDIC_OP_WRITE;
        bank.write32(REG_MDIC, cmd);
        let _ = bank.wait(10_000, || bank.read32(REG_MDIC) & MDIC_READY != 0);
    }

    /// Suspend register program (Linux `igb_suspend` order): mask
    /// legacy + extended interrupts, disable the queue-0 DMA
    /// engines, then arm WoL or stop DMA and power the PHY down.
    /// Transmit DMA stops in both branches (`__igb_close` has
    /// already stopped the TX unit before Linux arms wake
    /// filtering); only the receive side differs. The RCTL word
    /// keeps the programmed BSIZE (issue #802): the caller passes
    /// `rctl_bsize` for its stored MTU so suspend preserves the
    /// jumbo program for resume.
    pub fn suspend_plan(bank: &impl RegBank, program: &WolSuspendProgram, rctl_bsize: u32) {
        let q0 = queue_regs(0);
        bank.write32(REG_IMC, !0u32);
        bank.write32(REG_EIMC, !0u32);
        bank.write32(q0.txdctl, 0);
        bank.write32(q0.rxdctl, 0);
        bank.write32(REG_TCTL, TCTL_SUSPEND_OFF);
        if program.wufc != 0 {
            bank.write32(REG_RCTL, RCTL_SUSPEND_ARMED | rctl_bsize);
            let ctrl = bank.read32(REG_CTRL);
            bank.write32(REG_CTRL, ctrl | CTRL_ADVD3WUC);
            bank.write32(REG_WUC, program.wuc);
            bank.write32(REG_WUFC, program.wufc);
        } else {
            bank.write32(REG_WUC, 0);
            bank.write32(REG_WUFC, 0);
            bank.write32(REG_RCTL, RCTL_SUSPEND_OFF | rctl_bsize);
            phy_write(bank, PHY_BMCR, PHY_BMCR_PWRDOWN);
        }
    }

    /// Resume register program (Linux `igb_resume` order): clear
    /// WUS, re-kick the PHY out of power-down (ANENABLE +
    /// ANRESTART, so the link re-negotiates), reprogram the queue-0
    /// rings from `rings` (base, length, head 0, TX tail 0, RX tail
    /// one short of the ring: the caller zeroed the TX descriptors,
    /// re-armed the RX ones and reset its cursors to match), restore
    /// RCTL/TCTL, re-run the queue-0 ENABLE handshake, then unmask
    /// the MSI-X block (same program as bring-up step 9) — re-arming the
    /// mailbox cause only when VT is allocated. A handshake that
    /// never reflects returns `Err` before any unmasking, so the
    /// caller leaves the device suspended. The MTU program
    /// (issue #802) drives RCTL.BSIZE, SRRCTL.BSIZEPKT and RLPML
    /// from the programmed MTU: a D3 transition may have reset
    /// SRRCTL/RLPML, so all three follow the MTU rather than the
    /// 1500 default.
    pub fn resume_plan(
        bank: &impl RegBank,
        irq_bound: bool,
        vt_allocated: bool,
        mtu: &mtu::MtuProgram,
        rings: RingBases,
    ) -> Result<(), ()> {
        let q0 = queue_regs(0);
        bank.write32(REG_WUS, wus_clear_word());
        bank.write32(REG_WUC, 0);
        bank.write32(REG_WUFC, 0);
        phy_write(bank, PHY_BMCR, PHY_BMCR_ANENABLE | PHY_BMCR_ANRESTART);
        // Rebuild the rings with both queues still disabled (Linux
        // `igb_resume` -> `igb_reset` + `__igb_open` ->
        // `igb_configure_tx_ring` / `igb_configure_rx_ring`): a D3
        // transition can return the base, length, head and tail
        // registers to their defaults, and a ring left as suspend
        // found it would resume at stale head/tail positions against
        // software cursors the caller has reset. Same program as
        // bring-up and `recover`.
        bank.write32(q0.tdbal, (rings.tx & 0xFFFF_FFFF) as u32);
        bank.write32(q0.tdbah, (rings.tx >> 32) as u32);
        bank.write32(q0.tdlen, (TX_RING_LEN * 16) as u32);
        bank.write32(q0.tdh, 0);
        bank.write32(q0.tdt, 0);
        bank.write32(q0.rdbal, (rings.rx & 0xFFFF_FFFF) as u32);
        bank.write32(q0.rdbah, (rings.rx >> 32) as u32);
        bank.write32(q0.rdlen, (RX_RING_LEN * 16) as u32);
        bank.write32(q0.rdh, 0);
        bank.write32(q0.rdt, (RX_RING_LEN - 1) as u32);
        bank.write32(
            REG_RCTL,
            RCTL_EN | RCTL_BAM | RCTL_UPE | RCTL_MPE | RCTL_LPE | RCTL_SECRC | rctl_bsize(mtu.mtu),
        );
        bank.write32(REG_TCTL, TCTL_EN | TCTL_PSP);
        let mut srrctl = bank.read32(q0.srrctl);
        srrctl &= !(SRRCTL_BSIZEPKT_MASK | SRRCTL_DESCTYPE_MASK);
        srrctl |= mtu.srrctl_bsize & SRRCTL_BSIZEPKT_MASK;
        srrctl |= SRRCTL_DESCTYPE_ADV_ONEBUF;
        bank.write32(q0.srrctl, srrctl);
        bank.write32(REG_RLPML, mtu.rx_frame);
        let txdctl = queue_enable_word(bank.read32(q0.txdctl));
        bank.write32(q0.txdctl, txdctl);
        let rxdctl = queue_enable_word(bank.read32(q0.rxdctl));
        bank.write32(q0.rxdctl, rxdctl);
        let tx_on = bank.wait(100_000, || queue_enable_reflected(bank.read32(q0.txdctl)));
        let rx_on = bank.wait(100_000, || queue_enable_reflected(bank.read32(q0.rxdctl)));
        if !tx_on || !rx_on {
            return Err(());
        }
        if irq_bound {
            bank.write32(
                REG_GPIE,
                GPIE_NSICR | GPIE_MULTIPLE_MSIX | GPIE_EIAME | GPIE_PBA,
            );
            bank.write32(REG_IVAR0, ivar0_shared_vector(0));
            bank.write32(REG_IVAR_MISC, ivar_misc_shared_vector(0));
            bank.write32(REG_EITR0, EITR_START | EITR_CNT_IGNR);
            bank.write32(REG_EIAC, MSIX_VECTOR0_MASK);
            bank.write32(REG_EIAM, MSIX_VECTOR0_MASK);
            bank.write32(REG_EIMS, MSIX_VECTOR0_MASK);
            // Re-arm the mailbox cause when VT is allocated
            // (Linux `igb_irq_enable` adds VMMB and unmasks
            // MBVFIMR only with VFs; a D3 transition may have
            // reset both).
            if vt_allocated {
                bank.write32(vmdq::REG_MBVFIMR, vmdq::MBVFIMR_ALL_VFS);
                bank.write32(REG_IMS, IMS_DEFAULT | IMS_VMMB);
            } else {
                bank.write32(REG_IMS, IMS_DEFAULT);
            }
        }
        Ok(())
    }
}

impl narf_power::device_pm::DevicePmOps for Igb {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        // System suspend: not a runtime suspend, so the caller's
        // WoL filters apply (minus link-change when the link is up).
        self.suspend(false)
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.resume()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
}
impl Igb {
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
/// [`igb_send_frame`] — the i40e `CONTROLLERS` pattern, so a second
/// I210/I350 on the same machine probes, binds, and carries traffic
/// instead of being dropped by a singleton slot (issue #795). The
/// vec never shrinks: detaches mark the device in place instead of
/// removing its slot, so a live controller's cookie stays valid for
/// the kernel lifetime.
static CONTROLLERS: IrqSafeSpinLock<alloc::vec::Vec<Arc<Igb>>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// The probed controller at `index`, if it is live (probed and not
/// detached). The index is the cookie probe assigned (see
/// `CONTROLLERS`); it is stable because the vec never shrinks.
fn live_controller(index: usize) -> Option<Arc<Igb>> {
    CONTROLLERS
        .lock()
        .get(index)
        .filter(|c| !c.detached.load(Ordering::Acquire))
        .cloned()
}

/// PHC registry handle for one igb port (#4076): weak, so an open
/// `/dev/ptpN` never keeps a detached controller alive; reads
/// after detach fail ENODEV through the clock methods.
#[derive(Debug)]
struct IgbPhcDevice(alloc::sync::Weak<Igb>);
impl narf_time::phc::HardwareClock for IgbPhcDevice {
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
        ptp_codec::MAX_PPB
    }
    fn frequency_ppb(&self) -> i32 {
        self.0.upgrade().map_or(0, |c| c.ptp.lock().ppb)
    }
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    // A second probe of the SAME live function is a no-op success
    // (the old idempotent behaviour): the bus re-walks devices, and
    // rebuilding a second `Igb` for the same silicon would let two
    // instances drive one chip's rings. A second FUNCTION binds as a
    // new instance instead of being dropped (issue #795). A detached
    // entry does not block a re-probe of its address, so a hot
    // re-bind after detach can reclaim the function.
    if CONTROLLERS
        .lock()
        .iter()
        .any(|c| c.addr == device.addr && !c.detached.load(Ordering::Acquire))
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
    // SAFETY: caller-authority.
    let dev = match unsafe { Igb::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    let mac = dev.mac;
    let link_sample = igb_link_sample(&dev);
    // Retain before any ring DMA address reaches the device; the
    // index is this instance's send-path cookie (see `CONTROLLERS`).
    let index = {
        let mut g = CONTROLLERS.lock();
        g.push(dev.clone());
        g.len() - 1
    };
    let func = match device.addr {
        narf_bus::BusAddr::Pcie(pci) => pci.function,
        narf_bus::BusAddr::Mmio(_) => 0,
    };
    let wake = wake::WakeFunction::new(cap, device);
    wake.set(dev.init_wol(device.id, func, wake.can_wake()));
    // MTU hook (issue #802): clone for the hook before `dev` is
    // shared; installed after `iface::register` below.
    let mtu_control = Arc::new(IgbMtuControl {
        controller: dev.clone(),
        wake: Some(wake),
    });
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from(name_for(device.id.device)),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    // Register with the kernel-side TCP stack: hand it a `(mac, send_fn)`
    // pair + a name, and install the synchronous RX drain so busy-wait
    // paths (ARP / TCP handshake) can pull frames off the ring directly
    // while the parked syscall spins. Mirrors e1000's probe. The send
    // hook carries this instance's `CONTROLLERS` index as its cookie,
    // so each port's outbound frames resolve to its own NIC.
    let name =
        crate::publish::publish_netdev_with_context(mac, index as u64, igb_send_frame, link_sample);
    let bus_info = match device.addr {
        narf_bus::BusAddr::Pcie(pci) => alloc::format!("{:?}", pci),
        narf_bus::BusAddr::Mmio(_) => alloc::string::String::new(),
    };
    narf_net::iface::set_driver_info(&name, "igb", None, bus_info);
    narf_net::iface::set_device_control(&name, mtu_control);
    narf_net::iface::set_owned_send_context(&name, index as u64, igb_send_frame_owned);
    crate::publish::publish_link(&name, link_sample);
    narf_net::iface::set_offloads(
        &name,
        narf_net::OffloadCapabilities {
            ..Default::default()
        },
    );
    dev.ifname.set(name);
    // PTP hardware clock (#4076): register before publishing the
    // datapath so ethtool ts_info never reports a clock index
    // that /dev/ptpN cannot open. Detach unregisters it.
    let phc = narf_time::phc::register(Arc::new(IgbPhcDevice(Arc::downgrade(&dev))));
    dev.phc_index.store(phc as i32, Ordering::Release);
    narf_filesystem::devfs_ptp::register();
    // Device-PM registration (#793): system suspend fans out
    // through `Igb::suspend(false)` / `Igb::resume` via the
    // `DevicePmOps` impl above. The registry is idempotent on the
    // interface name; detach withdraws the entry.
    narf_power::device_pm::register_device_pm_ops(dev.ifname(), dev.clone());
    narf_net::iface::install_rx_drain(igb_rx_pump_step);

    // Stage-4 registry (cap-gated) — the newer `Interface` consumer path.
    let auth = match narf_net::trusted_net_authority() {
        Some(a) => a.derive().ok(),
        None => None,
    };
    if let Some(auth) = auth {
        let _ = narf_net::registry().register(
            &auth,
            IgbNic {
                nic: dev.clone(),
                name: "igb",
            },
        );
    }

    Ok(())
}

/// `SendCtxFn` registered with `narf_net::iface` at probe. Routes the
/// kernel-side TCP stack's outbound frames through `Igb::tx`; the
/// cookie is the controller's index in `CONTROLLERS`. We clone the
/// `Arc` out rather than hold the IRQ-masking `CONTROLLERS` lock
/// across `tx`, which busy-polls the DD bit for up to 250 ms.
fn igb_send_frame(cookie: u64, frame: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let ctrl = live_controller(cookie as usize).ok_or(())?;
    ctrl.tx(frame, &meta).map_err(|_| ())
}
/// Owned-frame send hook: carries `tx_timing()`'s timestamp
/// cookie, which the slice hook cannot. Reserves the TXSTMP
/// register before the frame leaves; on success the request is
/// marked in-progress so the stack keeps it alive until
/// `take_timestamp` delivers (or times out) the stamp.
fn igb_send_frame_owned(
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

/// Detach the bound igb device at `index`, if any: device half (mask,
/// disable queues, clear WoL, set the datapath gate), then the
/// registry half the net spec §3 obliges — publish link down, clear
/// the RX-mirror attach note for the interface name (names are
/// lowest-free-allocated and reused), and unregister the interface.
/// Idempotent: an out-of-range index or an already-detached device
/// does nothing. The async pumps are not joined (they hold `Arc<Igb>`
/// clones), but every datapath entry point fails fast once detached,
/// so a parked pump can no longer touch the device. The
/// `CONTROLLERS` slot is kept so other controllers' cookies stay
/// valid.
pub fn igb_detach(index: usize) {
    let Some(device) = CONTROLLERS.lock().get(index).cloned() else {
        return;
    };
    if device.detached.load(Ordering::Acquire) {
        return;
    }
    device.detach_device();
    let phc = device.phc_index.swap(-1, Ordering::AcqRel);
    if phc >= 0 {
        narf_time::phc::unregister(phc as u32);
    }
    let name = device.ifname();
    crate::publish::publish_link(name, crate::publish::LinkSample::DOWN);
    crate::publish::clear_rx_mirror_attached(name);
    let _ = narf_net::iface::unregister(name);
    narf_power::device_pm::unregister_device_pm(name);
}

/// Drain one frame from each live controller's RX ring and dispatch
/// it through the network stack's RX handler. Returns true iff a
/// frame was processed. Called from the kernel-side polling task +
/// busy-wait drains. Every live port is drained (not just the
/// first): with one global drain step, a second NIC's replies would
/// otherwise stall until its async pump gets CPU — which never
/// happens while the syscall is parked (issue #795).
pub fn igb_rx_pump_step() -> bool {
    // Clone the handles out first so no `CONTROLLERS` lock is held
    // across the synchronous stack dispatch: ARP dispatch can
    // synchronously send a queued packet, and a drain step that held
    // the vec lock across it would deadlock reacquiring it.
    let controllers: alloc::vec::Vec<Arc<Igb>> = CONTROLLERS
        .lock()
        .iter()
        .filter(|c| !c.detached.load(Ordering::Acquire))
        .cloned()
        .collect();
    let mut any = false;
    for c in controllers {
        if c.rx_recv_in_place(|frame| {
            let ts = c.ptp_rx_timestamp_ns();
            narf_net::iface::on_native_rx_timestamped(c.ifname(), frame, ts);
        }) {
            any = true;
        }
    }
    any
}

/// Every Intel device id this driver claims.
pub const SUPPORTED_DEVICE_IDS: &[u16] = &[
    IGB_I210_COPPER,
    IGB_I210_FIBER,
    IGB_I210_SERDES,
    IGB_I210_SGMII,
    IGB_I210_COPPER_FLASHLESS,
    IGB_I210_SERDES_FLASHLESS,
    IGB_I211_COPPER,
    IGB_82576,
    IGB_82576_NS,
    IGB_I350_COPPER,
];

pub fn register_pci_driver() {
    for did in SUPPORTED_DEVICE_IDS.iter().copied() {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(did),
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: IGB_VENDOR,
                device: did,
            },
            probe,
        });
    }
}

fn name_for(did: u16) -> &'static str {
    match did {
        IGB_I210_COPPER => "igb-i210-copper",
        IGB_I210_FIBER => "igb-i210-fiber",
        IGB_I210_SERDES => "igb-i210-serdes",
        IGB_I210_SGMII => "igb-i210-sgmii",
        IGB_I210_COPPER_FLASHLESS => "igb-i210-copper-flashless",
        IGB_I210_SERDES_FLASHLESS => "igb-i210-serdes-flashless",
        IGB_I211_COPPER => "igb-i211-copper",
        IGB_82576 => "igb-82576",
        IGB_82576_NS => "igb-82576-ns",
        IGB_I350_COPPER => "igb-i350-copper",
        _ => "igb",
    }
}

/// Number of live probed controllers (issue #795).
pub fn instance_count() -> usize {
    CONTROLLERS
        .lock()
        .iter()
        .filter(|c| !c.detached.load(Ordering::Acquire))
        .count()
}

/// `true` once at least one controller has been probed and not
/// detached.
pub fn is_probed() -> bool {
    instance_count() > 0
}

/// The live probed controller at `index`, if it exists (see
/// `live_controller`).
pub fn controller(index: usize) -> Option<Arc<Igb>> {
    live_controller(index)
}

/// Test-side accessor: run `f` against the live probed controller
/// at `index` (i40e shape).
pub fn with_controller<R>(index: usize, f: impl FnOnce(&Igb) -> R) -> Option<R> {
    live_controller(index).map(|a| f(&a))
}

/// The task specs of the receive pump and of its deferral task on `cpu`,
/// the CPU the device's vector is delivered to.
pub(crate) fn rx_task_specs(
    cpu: u32,
) -> (narf_scheduler::TaskSpec, Option<narf_scheduler::TaskSpec>) {
    let pump = narf_net::napi::rx_pump_spec(cpu);
    (pump, narf_net::napi::rx_deferral_spec(cpu))
}

fn spawn_tx_pump(device: Arc<Igb>, tx_cons: Consumer<Frame, TX_RING_N>) {
    // Steady-state RX: an IRQ-driven (polled fallback) task that drains
    // the ring and dispatches each frame into the kernel TCP stack. It
    // shares the `rx_head` lock with the synchronous `igb_rx_pump_step`
    // busy-wait drain, so the two never double-consume a descriptor.
    // NAPI polls on the CPU the vector is delivered to; a polled-only
    // device gets a CPU of its own.
    let cpu = device
        .irq_vector
        .and_then(narf_interrupts::affinity::irq_effective_cpu)
        .map_or_else(narf_net::napi::polled_pump_cpu, |c| c as u32);
    let (spec, deferral) = rx_task_specs(cpu);
    let handoff = Arc::new(narf_net::napi::SoftirqHandoff::new());
    let deferral_task = deferral.is_some();
    if let Some(deferral) = deferral {
        let d = device.clone();
        let handoff = handoff.clone();
        narf_scheduler::spawn_with_spec(
            async move {
                igb_rx_deferral(d, handoff).await;
            },
            deferral,
        );
    }
    let d_rx = device.clone();
    narf_scheduler::spawn_with_spec(
        async move {
            igb_rx_pump(d_rx, deferral_task, handoff).await;
        },
        spec,
    );

    let d_tx = device.clone();
    narf_scheduler::spawn(async move {
        igb_tx_pump(d_tx, tx_cons).await;
    });

    // `dev_watchdog`: a timer every `watchdog_timeo` (5 s) that queues
    // the reset when a transmit is stuck; it stops with the device.
    let weak: alloc::sync::Weak<dyn narf_net::watchdog::NetdevWatchdog> =
        Arc::downgrade(&device) as _;
    narf_net::watchdog::DevWatchdog::start_for_device(weak, TX_TIMEOUT_NS);
}

/// Frames one NAPI poll hands to the stack (the NAPI weight).
const RX_DRAIN_BUDGET: usize = narf_net::napi::DEFAULT_BUDGET as usize;

/// One NAPI poll (`igb_poll` -> `igb_clean_rx_irq`): dispatch each
/// completed frame straight out of its RX DMA page into the kernel stack
/// through the same unified in-place drain the synchronous
/// `igb_rx_pump_step` uses, so the async pump and the busy-wait drain never
/// race for a descriptor. Returns the frames and whether the poll used its
/// whole budget (work may be left).
fn igb_napi_poll(device: &Igb) -> (u32, bool) {
    let drained = device.rx_drain_in_place(RX_DRAIN_BUDGET, |frame| {
        let ts = device.ptp_rx_timestamp_ns();
        narf_net::iface::on_native_rx_timestamped(device.ifname(), frame, ts);
    });
    (drained as u32, drained == RX_DRAIN_BUDGET)
}

/// `igb_poll` once a poll did not use its budget: `napi_complete_done` and
/// `igb_ring_irq_enable` re-enable the vector (EIAM masked it when it
/// fired). Returns whether a frame completed meanwhile.
fn igb_napi_done(device: &Igb) -> bool {
    device.rearm_msix();
    device.rx_has_pending()
}

/// The receive deferral task (ksoftirqd): takes the ring over when the
/// pump's softirq run ends with work left, polls it in bounded runs while
/// sharing the CPU, and hands it back once a poll leaves budget unused.
async fn igb_rx_deferral(device: Arc<Igb>, handoff: Arc<narf_net::napi::SoftirqHandoff>) {
    loop {
        handoff.taken().await;
        let poll = || igb_napi_poll(&device);
        narf_net::napi::deferral_run(poll, &handoff, narf_time::monotonic_ns).await;
    }
}

async fn igb_rx_pump(
    device: Arc<Igb>,
    deferral_task: bool,
    handoff: Arc<narf_net::napi::SoftirqHandoff>,
) {
    use narf_net::napi::{deferral_run, softirq_run, SoftirqEnd};
    const IRQ_FALLBACK_MS: u64 = 10;
    let poll_fallback_cycles = narf_time::ns_to_cycles(1_000_000);

    loop {
        // Link Status Change drain (issue #791): the ISR flagged a
        // transition; re-sample STATUS in task context and republish.
        // The pump wakes on the same interrupt (LSC is in IMS_DEFAULT)
        // or on the 10 ms fallback, so this adds no polling loop.
        if device.lsc_pending.swap(false, Ordering::AcqRel) {
            crate::publish::publish_link(device.ifname(), igb_link_sample(&device));
            device.vt_link_changed();
        }
        // Mailbox drain (issue #1253): the ISR flagged a VF
        // mailbox event; run the pump step in task context. The
        // pump fails fast when no VT is allocated, so this costs
        // one flag check per loop when SR-IOV is off.
        if device.mb_pending.swap(false, Ordering::AcqRel) {
            let _ = device.vt_mailbox_pump_step();
        }
        let irq_waiter = device.irq_vector.map(|vector| {
            narf_interrupts::wait_for_irq_until(
                vector,
                narf_time::Deadline::after_ms(IRQ_FALLBACK_MS),
            )
        });
        // One softirq run: polls ahead of the CPU's tasks until one leaves
        // budget unused and the vector is re-enabled, or until the softirq
        // bound, when the deferral task takes the ring with the vector
        // still masked.
        let end = softirq_run(
            || igb_napi_poll(&device),
            || igb_napi_done(&device),
            &handoff,
            narf_time::monotonic_ns,
        )
        .await;
        if end == SoftirqEnd::Deferred {
            if deferral_task {
                handoff.returned().await;
            } else {
                let poll = || igb_napi_poll(&device);
                deferral_run(poll, &handoff, narf_time::monotonic_ns).await;
            }
            continue;
        }
        match irq_waiter {
            Some(waiter) => {
                let _ = waiter.await;
            }
            None => narf_time::sleep_cycles(poll_fallback_cycles).await,
        }
    }
}

async fn igb_tx_pump(device: Arc<Igb>, mut tx_cons: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = tx_cons.recv().await {
        let _ = device.tx_frame(&frame);
    }
}

/// The core transmit watchdog's view of the device (`dev_watchdog` +
/// `igb_tx_timeout` → `igb_reset_task`).
impl narf_net::watchdog::NetdevWatchdog for Igb {
    /// A TX descriptor waited past `TX_TIMEOUT_NS` with link up, and the
    /// device is attached, awake and not already recovering. Completed
    /// descriptors are reclaimed first, so only one still without DD
    /// counts as stalled.
    fn tx_timed_out(&self, now: u64) -> bool {
        if self.detached.load(Ordering::Acquire)
            || self.suspended.load(Ordering::Acquire)
            || self.recovering.load(Ordering::Acquire)
        {
            return false;
        }
        if !self.link_up() {
            return false;
        }
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        let mut state = self.tx_state.lock();
        // A descriptor the chip completed after its sender stopped
        // waiting (`wait_for_tx` timed out) is reclaimed only by the
        // next post; without one its post time ages into a false
        // stall and a full CTRL.RST recovery. Linux `igb_clean_tx_irq`
        // reclaims on every poll, so its `dev_watchdog` sees only
        // descriptors the hardware really has not completed.
        self.reclaim_tx_locked(&mut state);
        state.stalled(now, timeout)
    }

    /// Count the timeout and reset the transmit path (task context).
    fn tx_timeout(&self) {
        self.stats.note_tx_timeout();
        let _ = self.recover();
    }
}

#[cfg(any(test, feature = "builtin"))]
mod tests {
    use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::{
        alloc_coherent, channel, datapath_allowed, eitr_reg, eitr_to_usecs, ivar0_shared_vector,
        ivar_apply, ivar_misc_shared_vector, ivar_rx, ivar_scheme_for_device, ivar_tx,
        max_queues_for_device, mrqc_word, mtu, previous_rx_slot, queue_disable_word,
        queue_enable_reflected, queue_enable_word, queue_pairs, queue_regs, rctl_bsize, reta_entry,
        reta_reg, reta_shift, reta_table, reta_word, rss_key_word, rss_queue_for_hash, rssrk_reg,
        rxcsum_rss_word, rxdctl_word, strip_vlan_tag_in_place, txdctl_word, usecs_to_eitr,
        vfta_bit, vfta_word, wol_supported, wol_suspend_program, wus_clear_word,
        wus_delivered_wake_packet, AdvRxDescRead, AdvRxDescWb, AdvTxCtxtDesc, AdvTxDataDesc,
        DmaBuffer, DomainId, EthtoolPause, Frame, Igb, IgbStats, IrqSafeSpinLock, IvarScheme,
        MmioRegion, PtpState, TxMeta, TxRingCursor, VlanFilter, WolFilters, ADVTXD_DCMD_DEXT,
        ADVTXD_DTYP_CTXT, ADV_RXD_STAT_VP, CTRL_ADVD3WUC, CTRL_RST, EEPROM_APME, EITR_CNT_IGNR,
        EITR_START, IGB_82576, IGB_82576_NS, IGB_DRIVER_VERSION, IGB_I210_COPPER, IGB_I211_COPPER,
        IGB_I350_COPPER, IGB_MAX_QUEUES, IGB_MAX_QUEUES_82575, IGB_MAX_QUEUES_I211, IGB_STAT_NAMES,
        IVAR_VALID, MRQC_ENABLE_RSS_MQ, MRQC_ENABLE_VMDQ, MRQC_ENABLE_VMDQ_RSS_MQ, MRQC_FIELD_IPV4,
        MRQC_FIELD_IPV4_TCP, MRQC_FIELD_IPV4_UDP, MRQC_FIELD_IPV6, MRQC_FIELD_IPV6_TCP,
        MRQC_FIELD_IPV6_TCP_EX, MRQC_FIELD_IPV6_UDP, PHY_BMCR_PWRDOWN, QUEUE_ENABLE, RAH_AV,
        RCTL_BAM, RCTL_BSIZE_16K, RCTL_EN, RCTL_LPE, RCTL_MPE, RCTL_SECRC, RCTL_SUSPEND_ARMED,
        RCTL_SUSPEND_OFF, RCTL_UPE, REG_CTRL, REG_EIAC, REG_EIAM, REG_EIMC, REG_EIMS, REG_EITR0,
        REG_ICR, REG_IMC, REG_IMS, REG_IVAR0, REG_IVAR_MISC, REG_MRQC, REG_RAH0, REG_RAL0,
        REG_RDBAH, REG_RDBAL, REG_RDH, REG_RDLEN, REG_RDT, REG_RETA_BASE, REG_RLPML,
        REG_RSSRK_BASE, REG_RXCSUM, REG_RXDCTL0, REG_SRRCTL_Q0, REG_STATUS, REG_TDBAH, REG_TDBAL,
        REG_TDH, REG_TDLEN, REG_TDT, REG_TXDCTL0, REG_VET, REG_VFTA_BASE, REG_WUC, REG_WUFC,
        REG_WUS, RETA_REGS, RETA_SIZE, RSS_KEY_SIZE, RXCSUM_CRCOFL, RXCSUM_PCSD, RX_RING_LEN,
        RX_RING_N, SRRCTL_BSIZEPKT_MASK, SRRCTL_DESCTYPE_ADV_ONEBUF, TCTL_EN, TCTL_PSP,
        TCTL_SUSPEND_OFF, TXD_STAT_DD, TX_CTXT_VLAN_MASK, TX_CTXT_VLAN_SHIFT, TX_RING_LEN,
        TX_RING_N, TX_RING_USABLE, TX_TIMEOUT_NS, VET_8021Q, VFTA_WORDS, WUC_PME_EN, WUFC_LNKC,
        WUFC_MAG, WUFC_MC, WUS_ARPD, WUS_IPV6,
    };

    fn smoke_igb_extended_interrupt_layout() -> TestResult {
        if REG_ICR != 0x00c0
            || REG_IMS != 0x00d0
            || REG_IMC != 0x00d8
            || REG_EIMS != 0x1524
            || REG_EIMC != 0x1528
            || REG_EIAC != 0x152c
            || REG_EIAM != 0x1530
            || REG_EITR0 != 0x1680
            || REG_IVAR0 != 0x1700
            || REG_IVAR_MISC != 0x1740
        {
            return TestResult::Fail("igb extended interrupt register offset drift");
        }
        if ivar0_shared_vector(0) != 0x0000_8080 || ivar_misc_shared_vector(0) != 0x0000_8000 {
            return TestResult::Fail("igb queue/other causes do not target shared vector 0");
        }
        if EITR_START != 648 || EITR_CNT_IGNR != 1 << 31 {
            return TestResult::Fail("igb initial interrupt throttle drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_extended_interrupt_layout);

    fn smoke_mtu_register_program() -> TestResult {
        // RLPML is the RX length limit at 0x5004 — the same offset
        // igc programs (its fixture pins 9238 there at MTU 9216).
        if REG_RLPML != 0x5004 {
            return TestResult::Fail("igb RLPML offset drifted from 0x5004");
        }
        // RCTL.BSIZE: 2K at the standard MTU, 16K for any jumbo MTU.
        if rctl_bsize(1500) != 0
            || rctl_bsize(1501) != RCTL_BSIZE_16K
            || rctl_bsize(9216) != RCTL_BSIZE_16K
        {
            return TestResult::Fail("igb RCTL BSIZE program drifted");
        }
        if RCTL_BSIZE_16K != 0x3 << 16 {
            return TestResult::Fail("igb RCTL_BSIZE_16K constant drifted");
        }
        // SRRCTL.BSIZEPKT is bits[6:0] in 1 KiB units, unshifted:
        // 2 at MTU 1500, 10 at MTU 9216 (10240-byte buffers).
        let std = match mtu::mtu_transition(1500) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("igb MTU 1500 rejected"),
        };
        let max = match mtu::mtu_transition(9216) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("igb MTU 9216 rejected"),
        };
        if std.srrctl_bsize != 2 || max.srrctl_bsize != 10 {
            return TestResult::Fail("igb SRRCTL BSIZEPKT program drifted");
        }
        if (std.srrctl_bsize & SRRCTL_BSIZEPKT_MASK) != 2
            || (max.srrctl_bsize & SRRCTL_BSIZEPKT_MASK) != 10
        {
            return TestResult::Fail("igb SRRCTL BSIZEPKT field does not fit bits[6:0]");
        }
        // RLPML program: 1522 at MTU 1500, 9238 at MTU 9216 (the
        // value igc pins at the same offset for the same MTU).
        if mtu::rlpml(1500) != 1522 || mtu::rlpml(9216) != 9238 {
            return TestResult::Fail("igb RLPML program drifted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_mtu_register_program);

    use super::{vmdq, Vec, IMS_VMMB};
    use narf_bus::{msix::__synth_msix_table, BarKind};

    /// Fake-MMIO igb for the mailbox-pump fixtures: a 64 KiB
    /// coherent backing store behind `MmioRegion` (the i40e
    /// fixture pattern), a synthetic MSI-X table (only its
    /// presence matters to `vt_allocate`), and an I350 device id.
    /// Returns the device plus the backing store, which must stay
    /// alive while the device is used.
    fn fixture_igb_vt() -> Option<(Igb, DmaBuffer)> {
        let mut backing = alloc_coherent(0x10000, DomainId::DRIVER_0).ok()?;
        backing.as_mut_slice().fill(0);
        let mmio = MmioRegion {
            phys: backing.phys_addr(),
            virt: backing.as_mut_ptr() as u64,
            len: backing.len() as u64,
            kind: BarKind::Mmio32 {
                prefetchable: false,
            },
        };
        let tx_ring_buf = alloc_coherent(4096, DomainId::DRIVER_0).ok()?;
        let rx_ring_buf = alloc_coherent(4096, DomainId::DRIVER_0).ok()?;
        let igb = Igb {
            dma_device: narf_io::DmaDevice::coherent(),
            mmio,
            mac: [0x02, 0, 0, 0, 0, 0x01],
            tx_ring_buf,
            rx_ring_buf,
            rx_buf_pool: IrqSafeSpinLock::new(Vec::new()),
            tx_buf_pool: Vec::new(),
            tx_state: IrqSafeSpinLock::new(TxRingCursor::new()),
            vlan_filter: IrqSafeSpinLock::new(VlanFilter::new()),
            device_id: IGB_I350_COPPER,
            mtu: IrqSafeSpinLock::new(1500),
            vt: IrqSafeSpinLock::new(None),
            sriov: IrqSafeSpinLock::new(None),
            sriov_auth: IrqSafeSpinLock::new(None),
            stats: IgbStats::default(),
            wol_filters: IrqSafeSpinLock::new(WolFilters::default()),
            wol_supported: AtomicBool::new(false),
            pause: IrqSafeSpinLock::new(EthtoolPause::default()),
            suspended: AtomicBool::new(false),
            detached: AtomicBool::new(false),
            recovering: AtomicBool::new(false),
            rx_head: IrqSafeSpinLock::new(0),
            rx_draining: AtomicBool::new(false),
            rx_discarding: AtomicBool::new(false),
            ready: false,
            _msix: Some(__synth_msix_table(1)),
            irq_vector: None,
            // Fixture-owned MMIO backing is this instance's address;
            // no second fixture shares it, so the probe-time
            // duplicate-bind refusal can never fire here.
            addr: narf_bus::BusAddr::Mmio(backing.phys_addr()),
            ifname: crate::publish::IfName::new(),
            lsc_pending: AtomicBool::new(false),
            mb_pending: AtomicBool::new(false),
            rx_ipc_ring: IrqSafeSpinLock::new(None),
            tx_ipc_ring: IrqSafeSpinLock::new(None),
            ptp: IrqSafeSpinLock::new(PtpState::new()),
            phc_index: AtomicI32::new(-1),
        };
        Some((igb, backing))
    }

    /// #4076: igb PHC clock over fake MMIO — set/read round-trip
    /// through SYSTIML/SYSTIMH, TIMINCA ppb programming with range
    /// refusal, hwtstamp enable refused (capture not delivered),
    /// and PHC registration reporting a live clock index.
    fn smoke_igb_phc_clock() -> TestResult {
        use narf_net::nic::NicControl;
        let Some((igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("igb PHC fixture allocation failed");
        };
        let igb = alloc::sync::Arc::new(igb);
        if igb.clock_set_ns(1_500_000_001).is_err() || igb.clock_read_ns() != Ok(1_500_000_001) {
            return TestResult::Fail("igb SYSTIM set/read round-trip wrong");
        }
        if igb.clock_set_ns(u64::MAX).is_ok() {
            return TestResult::Fail("igb clock accepted out-of-range set");
        }
        if igb.clock_adjust(500_000_000, -1_000).is_err()
            || igb.clock_read_ns() != Ok(2_000_000_001)
            || igb.ptp.lock().ppb != -1_000
        {
            return TestResult::Fail("igb clock adjust step/frequency wrong");
        }
        // SAFETY: fixture-owned MMIO backing.
        let timinca = unsafe { igb.mmio.read32(super::ptp_codec::REG_TIMINCA) };
        if timinca & 0x8000_0000 == 0 {
            return TestResult::Fail("igb TIMINCA sign bit not programmed");
        }
        if igb.clock_adjust(0, 62_500_000).is_ok() || igb.ptp.lock().ppb != -1_000 {
            return TestResult::Fail("igb clock accepted out-of-range ppb");
        }
        let control = super::IgbMtuControl {
            controller: igb.clone(),
            wake: None,
        };
        if control.clock_index() != -1 || control.timestamp_info() != (0x47, 3, 3) {
            return TestResult::Fail("igb ts_info/clock_index wrong before registration");
        }
        // Capture delivery: enable TX+RX, reserve a cookie, plant a
        // valid TXSTMP, and collect it through take_timestamp; RX
        // stamp reads back through ptp_rx_timestamp_ns.
        if control
            .timestamps(narf_net::nic::TimestampConfig { tx: true, rx: true })
            .is_err()
            || !igb.ptp_reserve_tx(77)
            || igb.ptp_reserve_tx(78)
        {
            return TestResult::Fail("igb hwtstamp enable/reserve wrong");
        }
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio.write32(super::ptp_codec::REG_TXSTMPL, 500_000_001);
            igb.mmio.write32(super::ptp_codec::REG_TXSTMPH, 2);
            igb.mmio.write32(
                super::ptp_codec::REG_TSYNCTXCTL,
                super::ptp_codec::TSYNC_ENABLED | super::ptp_codec::TSYNC_VALID,
            );
            igb.mmio.write32(super::ptp_codec::REG_RXSTMPL, 250);
            igb.mmio.write32(super::ptp_codec::REG_RXSTMPH, 3);
            igb.mmio.write32(
                super::ptp_codec::REG_TSYNCRXCTL,
                super::ptp_codec::TSYNC_ENABLED
                    | super::ptp_codec::TSYNCRXCTL_TYPE_ALL
                    | super::ptp_codec::TSYNC_VALID,
            );
        }
        let event = control.take_timestamp();
        if !matches!(event, Ok(Some(e)) if e.cookie == 77
            && e.nanoseconds == 2_500_000_001 && e.error.is_none())
            || igb.ptp_rx_timestamp_ns() != Some(3_000_000_250)
        {
            return TestResult::Fail("igb TX/RX timestamp capture delivery wrong");
        }
        if control
            .timestamps(narf_net::nic::TimestampConfig::default())
            .is_err()
        {
            return TestResult::Fail("igb hwtstamp disable refused");
        }
        let index = narf_time::phc::register(alloc::sync::Arc::new(super::IgbPhcDevice(
            alloc::sync::Arc::downgrade(&igb),
        )));
        igb.phc_index.store(index as i32, Ordering::Release);
        let registered = control.clock_index() == index as i32
            && narf_time::phc::get(index).is_some_and(|c| c.read_ns() == Ok(2_000_000_001));
        narf_time::phc::unregister(index);
        igb.phc_index.store(-1, Ordering::Release);
        if !registered || narf_time::phc::get(index).is_some() {
            return TestResult::Fail("igb PHC registration/unregistration wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_phc_clock);

    fn smoke_igb_mailbox_pump_reset_and_mac() -> TestResult {
        let Some((igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("mailbox pump fixture allocation failed");
        };
        if igb.vt_allocate(2).is_err() {
            return TestResult::Fail("vt_allocate failed on the pump fixture");
        }
        // vt_allocate unmasks the mailbox (Linux `igb_irq_enable`).
        // SAFETY: fixture-owned MMIO backing.
        let mbvfimr = unsafe { igb.mmio.read32(vmdq::REG_MBVFIMR) };
        // SAFETY: fixture-owned MMIO backing; IMS is a mapped status-register read.
        let ims = unsafe { igb.mmio.read32(REG_IMS) };
        if mbvfimr != vmdq::MBVFIMR_ALL_VFS || ims & IMS_VMMB == 0 {
            return TestResult::Fail("vt_allocate did not unmask MBVFIMR / IMS.VMMB");
        }
        // VF 0 posts RESET with no MAC set: NACK reply, CTS earned.
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio.write32(vmdq::vmbmem_addr(0, 0), vmdq::VF_RESET);
            igb.mmio.write32(vmdq::REG_MBVFICR, 1 << 0);
        }
        let outcome = igb.vt_mailbox_pump_step();
        if outcome.msgs != 0x01 || outcome.acks != 0 || outcome.resets != 0 {
            return TestResult::Fail("mailbox pump did not dispatch the RESET");
        }
        // SAFETY: fixture-owned MMIO backing.
        let reply0 = unsafe { igb.mmio.read32(vmdq::vmbmem_addr(0, 0)) };
        // SAFETY: fixture-owned MMIO backing; P2V mailbox for VF 0 is an in-bounds register read.
        let p2v = unsafe { igb.mmio.read32(vmdq::p2vmailbox_addr(0)) };
        if reply0 != vmdq::VF_RESET | vmdq::VT_MSGTYPE_NACK {
            return TestResult::Fail("RESET reply was not NACK (no MAC set)");
        }
        if p2v != vmdq::P2VMAILBOX_STS {
            return TestResult::Fail("P2VMAILBOX was not rung with STS");
        }
        // The plain backing store keeps the last MBVFICR write: the
        // request clear (0x01) then the reply flush (0x0001_0001).
        // SAFETY: fixture-owned MMIO backing; MBVFICR has no read side effects (write-1-to-clear).
        let mbvficr = unsafe { igb.mmio.read32(vmdq::REG_MBVFICR) };
        if mbvficr != 0x0001_0001 {
            return TestResult::Fail("MBVFICR clear/flush write sequence drift");
        }
        // VF 0 posts SET_MAC_ADDR (info 0, valid MAC): ACK reply,
        // primary RAR programmed. msg words carry the MAC
        // little-endian (`msg_mac`); RAR slot 31 is VF 0's primary
        // on a 32-entry I350 table.
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio
                .write32(vmdq::vmbmem_addr(0, 0), vmdq::VF_SET_MAC_ADDR);
            igb.mmio.write32(vmdq::vmbmem_addr(0, 1), 0x0000_0002);
            igb.mmio.write32(vmdq::vmbmem_addr(0, 2), 0x0005_0000);
            igb.mmio.write32(vmdq::REG_MBVFICR, 1 << 0);
        }
        let outcome = igb.vt_mailbox_pump_step();
        if outcome.msgs != 0x01 {
            return TestResult::Fail("mailbox pump did not dispatch SET_MAC_ADDR");
        }
        // SAFETY: fixture-owned MMIO backing.
        let reply0 = unsafe { igb.mmio.read32(vmdq::vmbmem_addr(0, 0)) };
        // SAFETY: fixture-owned MMIO backing; P2V mailbox for VF 0 is an in-bounds register read.
        let p2v = unsafe { igb.mmio.read32(vmdq::p2vmailbox_addr(0)) };
        // SAFETY: fixture-owned MMIO backing; RAL(31) is an in-bounds receive-address register read.
        let ral31 = unsafe { igb.mmio.read32(vmdq::ral_addr(31)) };
        if reply0 != vmdq::VF_SET_MAC_ADDR | vmdq::VT_MSGTYPE_CTS | vmdq::VT_MSGTYPE_ACK {
            return TestResult::Fail("SET_MAC_ADDR reply was not ACK");
        }
        if p2v != vmdq::P2VMAILBOX_STS {
            return TestResult::Fail("SET_MAC_ADDR reply did not ring P2VMAILBOX");
        }
        if ral31 != 0x0000_0002 {
            return TestResult::Fail("SET_MAC_ADDR did not program the VF primary RAR");
        }
        // An already-processed message (ACK bit set) unlocks only:
        // no reply written, P2VMAILBOX ends at ACK (PFU cleared).
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio.write32(
                vmdq::vmbmem_addr(0, 0),
                vmdq::VF_SET_MAC_ADDR | vmdq::VT_MSGTYPE_ACK,
            );
            igb.mmio
                .write32(vmdq::p2vmailbox_addr(0), vmdq::P2VMAILBOX_PFU);
            igb.mmio.write32(vmdq::REG_MBVFICR, 1 << 0);
        }
        let outcome = igb.vt_mailbox_pump_step();
        if outcome.msgs != 0x01 {
            return TestResult::Fail("already-processed message was not counted");
        }
        // SAFETY: fixture-owned MMIO backing.
        let reply0 = unsafe { igb.mmio.read32(vmdq::vmbmem_addr(0, 0)) };
        // SAFETY: fixture-owned MMIO backing; P2V mailbox for VF 0 is an in-bounds register read.
        let p2v = unsafe { igb.mmio.read32(vmdq::p2vmailbox_addr(0)) };
        // SAFETY: fixture-owned MMIO backing; MBVFICR has no read side effects (write-1-to-clear).
        let mbvficr = unsafe { igb.mmio.read32(vmdq::REG_MBVFICR) };
        if reply0 != vmdq::VF_SET_MAC_ADDR | vmdq::VT_MSGTYPE_ACK {
            return TestResult::Fail("already-processed message was overwritten");
        }
        if p2v != vmdq::P2VMAILBOX_ACK {
            return TestResult::Fail("already-processed message did not unlock to ACK");
        }
        if mbvficr != 0x01 {
            return TestResult::Fail("unlock path wrote an unexpected MBVFICR mask");
        }
        // No pending bits (the fake does not model W1C clearing,
        // so drive the cause words to zero first): idle pump.
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio.write32(vmdq::REG_MBVFICR, 0);
            igb.mmio.write32(vmdq::REG_VFLRE, 0);
        }
        if !igb.vt_mailbox_pump_step().is_empty() {
            return TestResult::Fail("idle mailbox pump reported work");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_mailbox_pump_reset_and_mac);

    fn smoke_igb_mailbox_pump_reset_event_and_ack() -> TestResult {
        let Some((igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("mailbox pump fixture allocation failed");
        };
        if igb.vt_allocate(2).is_err() {
            return TestResult::Fail("vt_allocate failed on the pump fixture");
        }
        // VF 1 asserts VFLRE with no CTS and no MAC: the reset
        // event runs and restores VMOLR AUPE for pool 1.
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio.write32(vmdq::REG_VFLRE, 1 << 1);
        }
        let outcome = igb.vt_mailbox_pump_step();
        if outcome.resets != 0x02 || outcome.msgs != 0 || outcome.acks != 0 {
            return TestResult::Fail("reset event was not processed");
        }
        // SAFETY: fixture-owned MMIO backing.
        let vflre = unsafe { igb.mmio.read32(vmdq::REG_VFLRE) };
        // SAFETY: fixture-owned MMIO backing; VMOLR(1) is an in-bounds per-pool register read.
        let vmolr1 = unsafe { igb.mmio.read32(vmdq::vmolr_addr(1)) };
        if vflre != 0x02 {
            return TestResult::Fail("VFLRE clear-write drift");
        }
        // The fake does not model W1C clearing: the pump's
        // `write32(REG_VFLRE, bit)` stored 0x02 instead of clearing
        // the bit, so drive the cause word to zero before the ack
        // steps — otherwise the reset event re-fires on every pump
        // step, rebuilds `VfState`, and clears the ack-NACK latch
        // (issue #2261). Same workaround as
        // `smoke_igb_mailbox_pump_reset_and_mac`'s idle pump.
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio.write32(vmdq::REG_VFLRE, 0);
        }
        if vmolr1 != vmdq::VMOLR_AUPE {
            return TestResult::Fail("reset event did not restore VMOLR AUPE");
        }
        // VF 1 acks a PF message without CTS: one NACK, then the
        // latch suppresses the second.
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio.write32(vmdq::REG_MBVFICR, 1 << (16 + 1));
        }
        let outcome = igb.vt_mailbox_pump_step();
        if outcome.acks != 0x02 || outcome.ack_nacks != 0x02 {
            return TestResult::Fail("non-CTS ack was not NACKed");
        }
        // SAFETY: fixture-owned MMIO backing.
        let reply0 = unsafe { igb.mmio.read32(vmdq::vmbmem_addr(1, 0)) };
        if reply0 != vmdq::VT_MSGTYPE_NACK {
            return TestResult::Fail("ack-NACK word drift");
        }
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio.write32(vmdq::vmbmem_addr(1, 0), 0xDEAD_BEEF);
            igb.mmio.write32(vmdq::REG_MBVFICR, 1 << (16 + 1));
        }
        let outcome = igb.vt_mailbox_pump_step();
        if outcome.acks != 0x02 || outcome.ack_nacks != 0 {
            return TestResult::Fail("ack-NACK latch did not suppress the second NACK");
        }
        // SAFETY: fixture-owned MMIO backing.
        let reply0 = unsafe { igb.mmio.read32(vmdq::vmbmem_addr(1, 0)) };
        if reply0 != 0xDEAD_BEEF {
            return TestResult::Fail("second ack-NACK overwrote the mailbox");
        }
        // Detached gate: a parked pump touches nothing.
        igb.detached.store(true, Ordering::Release);
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio.write32(vmdq::REG_MBVFICR, 1 << 0);
        }
        if !igb.vt_mailbox_pump_step().is_empty() {
            return TestResult::Fail("detached pump step did work");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/igb",
        smoke_igb_mailbox_pump_reset_event_and_ack
    );

    fn smoke_igb_vf_reset_restores_other_vf_multicasts() -> TestResult {
        let Some((igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("mailbox pump fixture allocation failed");
        };
        if igb.vt_allocate(2).is_err() {
            return TestResult::Fail("vt_allocate failed on the pump fixture");
        }
        // MTA bit for `hash` as currently programmed on the fake.
        let mta_bit = |hash: u16| {
            let (word, bit) = vmdq::mta_set(hash);
            // SAFETY: fixture-owned MMIO backing; MTA words are
            // in-bounds register reads.
            unsafe { igb.mmio.read32(vmdq::mta_addr(word)) & bit != 0 }
        };
        // Both VFs earn CTS, then register multicast hashes:
        // VF 0 takes 0x1111, VF 1 takes 0x2222 + 0x4444.
        for vf in 0..2 {
            if igb.vt_dispatch_mailbox(vf, &[vmdq::VF_RESET]).is_err() {
                return TestResult::Fail("RESET dispatch failed");
            }
        }
        let mc0 = [vmdq::VF_SET_MULTICAST | (1 << 16), 0x0000_1111];
        let mc1 = [vmdq::VF_SET_MULTICAST | (2 << 16), 0x4444_2222];
        if igb.vt_dispatch_mailbox(0, &mc0).is_err() || igb.vt_dispatch_mailbox(1, &mc1).is_err() {
            return TestResult::Fail("SET_MULTICAST dispatch failed");
        }
        if !mta_bit(0x1111) || !mta_bit(0x2222) || !mta_bit(0x4444) {
            return TestResult::Fail("SET_MULTICAST did not program the MTA");
        }
        // Pre-seed a stale MTA word no VF owns (word 100; the
        // hashes above land in words 8/17/34): the reset flush
        // must clear it, proving the MTA was rewritten rather
        // than left alone.
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio.write32(vmdq::mta_addr(100), 0xDEAD_BEEF);
        }
        // VF 0 resets by message. Linux `igb_vf_reset` drops
        // VF 0's own hash count before `igb_set_rx_mode` flushes
        // the MTA, and `igb_restore_vf_multicasts` then replays
        // the saved hashes: VF 1's entries come back, VF 0's do
        // not, and the stale word is flushed.
        if igb.vt_dispatch_mailbox(0, &[vmdq::VF_RESET]).is_err() {
            return TestResult::Fail("VF 0 RESET dispatch failed");
        }
        // SAFETY: fixture-owned MMIO backing; MTA/VMOLR reads are
        // in bounds.
        let (stale, vmolr0, vmolr1) = unsafe {
            (
                igb.mmio.read32(vmdq::mta_addr(100)),
                igb.mmio.read32(vmdq::vmolr_addr(0)),
                igb.mmio.read32(vmdq::vmolr_addr(1)),
            )
        };
        if stale != 0 {
            return TestResult::Fail("RESET did not flush the MTA");
        }
        if mta_bit(0x1111) || !mta_bit(0x2222) || !mta_bit(0x4444) {
            return TestResult::Fail("RESET did not restore the other VF's MTA entries");
        }
        if vmolr0 & (vmdq::VMOLR_ROMPE | vmdq::VMOLR_MPME) != 0
            || vmolr1 & vmdq::VMOLR_ROMPE == 0
            || vmolr1 & vmdq::VMOLR_MPME != 0
        {
            return TestResult::Fail("RESET left stale VMOLR multicast bits");
        }
        // VF 0 re-registers (CTS was re-earned by its RESET), a
        // stale word is seeded again, and VF 1 resets by event:
        // the same flush + restore must bring VF 0's entry back
        // and drop VF 1's.
        if igb.vt_dispatch_mailbox(0, &mc0).is_err() {
            return TestResult::Fail("VF 0 SET_MULTICAST re-dispatch failed");
        }
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio.write32(vmdq::mta_addr(100), 0xDEAD_BEEF);
        }
        if igb.vt_reset_event(1).is_err() {
            return TestResult::Fail("VF 1 reset event failed");
        }
        // SAFETY: fixture-owned MMIO backing; MTA/VMOLR reads are
        // in bounds.
        let (stale, vmolr0, vmolr1) = unsafe {
            (
                igb.mmio.read32(vmdq::mta_addr(100)),
                igb.mmio.read32(vmdq::vmolr_addr(0)),
                igb.mmio.read32(vmdq::vmolr_addr(1)),
            )
        };
        if stale != 0 {
            return TestResult::Fail("reset event did not flush the MTA");
        }
        if !mta_bit(0x1111) || mta_bit(0x2222) || mta_bit(0x4444) {
            return TestResult::Fail("reset event did not restore the other VF's MTA entries");
        }
        if vmolr0 & vmdq::VMOLR_ROMPE == 0 || vmolr1 & (vmdq::VMOLR_ROMPE | vmdq::VMOLR_MPME) != 0 {
            return TestResult::Fail("reset event left stale VMOLR multicast bits");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/igb",
        smoke_igb_vf_reset_restores_other_vf_multicasts
    );

    /// Canned bus-half geometry for the SR-IOV admin seam tests
    /// (the bus test's fake VF device id; the values are fixture
    /// constants, not hardware claims).
    fn fake_sriov_enabled(num_vfs: u16) -> narf_bus::sriov::SriovEnabled {
        narf_bus::sriov::SriovEnabled {
            num_vfs,
            vf_offset: 8,
            vf_stride: 1,
            vf_device_id: 0xABCD,
            page_size: 4096,
            vf_bars: [None; 6],
        }
    }

    /// A sleep takes the VT registers. The resume programs them again, keeps
    /// a VF's port VLAN and address, and has each VF start with RESET.
    fn smoke_igb_vfs_come_back_after_a_sleep() -> TestResult {
        let Some((igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("VT fixture allocation failed");
        };
        if igb.vt_allocate(2).is_err() {
            return TestResult::Fail("vt_allocate failed on the fixture");
        }
        let mac = [0x02, 0, 0, 0, 0, 0x22];
        {
            let mut vt = igb.vt.lock();
            let mut filter = igb.vlan_filter.lock();
            let Some(vt) = vt.as_mut() else {
                return TestResult::Fail("no VT state");
            };
            let set_mac = vt.set_vf_mac_admin(0, mac);
            let set_vlan = vt.set_vf_vlan_admin(0, 100, 0, |_| false);
            let (Ok(set_mac), Ok(set_vlan)) = (set_mac, set_vlan) else {
                return TestResult::Fail("administrator's settings refused");
            };
            igb.apply_vt_program(&set_mac, &mut filter);
            igb.apply_vt_program(&set_vlan, &mut filter);
        }
        let reset = |vf: usize| {
            // SAFETY: fixture-owned MMIO backing.
            unsafe {
                igb.mmio.write32(vmdq::vmbmem_addr(vf, 0), vmdq::VF_RESET);
                igb.mmio.write32(vmdq::REG_MBVFICR, 1 << vf);
            }
            igb.vt_mailbox_pump_step().msgs == 1 << vf
        };
        // SAFETY: fixture-owned MMIO backing.
        let read = |at: u64| unsafe { igb.mmio.read32(at) };
        if !reset(0) || read(vmdq::REG_VFRE) != 1 {
            return TestResult::Fail("VF 0 did not start");
        }
        let kept = [
            vmdq::REG_VT_CTL,
            vmdq::REG_TXSWC,
            REG_MRQC,
            REG_RXCSUM,
            vmdq::vmvir_addr(0),
        ];
        let before = kept.map(read);
        if igb.suspend(false).is_err() {
            return TestResult::Fail("suspend with VFs");
        }
        if read(vmdq::REG_VFRE) != 0
            || read(vmdq::REG_VFTE) != 0
            || read(vmdq::vmbmem_addr(0, 0)) != vmdq::PF_CONTROL_MSG
        {
            return TestResult::Fail("the VFs must hear of the sleep and stop");
        }
        // SAFETY: fixture-owned MMIO backing; D3 takes every register.
        unsafe {
            for at in (0..0x10000u64).step_by(4) {
                igb.mmio.write32(at, 0);
            }
        }
        if igb.resume().is_err() {
            return TestResult::Fail("resume with VFs");
        }
        if kept.map(read) != before {
            return TestResult::Fail("pools, switch or port VLAN not programmed again");
        }
        let vlan = (0..32).any(|i| {
            let entry = read(vmdq::vlvf_addr(i));
            entry & vmdq::VLVF_VLANID_MASK == 100
                && entry & vmdq::VLVF_VLANID_ENABLE != 0
                && entry & vmdq::VlvfTable::pool_bit(0) != 0
        });
        if !vlan {
            return TestResult::Fail("the port VLAN lost its pool filter");
        }
        if read(super::REG_CTRL_EXT) & super::CTRL_EXT_PFRSTD == 0
            || read(vmdq::vmbmem_addr(0, 0)) != vmdq::PF_CONTROL_MSG
            || read(vmdq::REG_VFRE) != 0
        {
            return TestResult::Fail("the VFs must hear that the reset is over");
        }
        // The VF's driver answers with RESET and gets its address back.
        if !reset(0)
            || read(vmdq::REG_VFRE) != 1
            || read(vmdq::REG_VFTE) != 1
            || read(vmdq::vmbmem_addr(0, 0)) != vmdq::VF_RESET | vmdq::VT_MSGTYPE_ACK
            || read(vmdq::vmbmem_addr(0, 2)) != 0x2200
        {
            return TestResult::Fail("VF 0 did not start again");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_vfs_come_back_after_a_sleep);

    fn smoke_igb_sriov_admin_enable_disable() -> TestResult {
        let Some((igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("mailbox pump fixture allocation failed");
        };
        let enable_calls = AtomicU64::new(0);
        let disable_calls = AtomicU64::new(0);
        // Bus half runs before the device half: VT must still be
        // free when it is called.
        let enabled = match igb.sriov_enable_with(
            2,
            || {
                if igb.vt.lock().is_some() {
                    return Err(narf_bus::sriov::SriovError::ConfigFailed);
                }
                enable_calls.fetch_add(1, Ordering::SeqCst);
                Ok(fake_sriov_enabled(2))
            },
            || {
                disable_calls.fetch_add(1, Ordering::SeqCst);
            },
        ) {
            Ok(e) => e,
            Err(_) => return TestResult::Fail("sriov_enable_with failed on the fixture"),
        };
        if enabled != fake_sriov_enabled(2)
            || enable_calls.load(Ordering::SeqCst) != 1
            || disable_calls.load(Ordering::SeqCst) != 0
            || igb.sriov_num_vfs() != 2
            || igb.sriov_geometry() != Some(fake_sriov_enabled(2))
        {
            return TestResult::Fail("enable did not wire the VF geometry");
        }
        // SAFETY: fixture-owned MMIO backing.
        let mbvfimr = unsafe { igb.mmio.read32(vmdq::REG_MBVFIMR) };
        // SAFETY: fixture-owned MMIO backing; IMS is a mapped status-register read.
        let ims = unsafe { igb.mmio.read32(REG_IMS) };
        if mbvfimr != vmdq::MBVFIMR_ALL_VFS || ims & IMS_VMMB == 0 {
            return TestResult::Fail("enable did not run the device half");
        }
        // Same-count re-enable is an idempotent no-op: the bus half
        // is not called again.
        if igb
            .sriov_enable_with(
                2,
                || Err(narf_bus::sriov::SriovError::ConfigFailed),
                || {
                    disable_calls.fetch_add(1, Ordering::SeqCst);
                },
            )
            .is_err()
        {
            return TestResult::Fail("same-count re-enable was not an idempotent no-op");
        }
        if enable_calls.load(Ordering::SeqCst) != 1 || disable_calls.load(Ordering::SeqCst) != 0 {
            return TestResult::Fail("same-count re-enable touched the bus half");
        }
        // Resize while enabled, and counts outside 1..=7, are
        // refused before either half runs.
        for bad in [3u16, 0, 8] {
            if igb
                .sriov_enable_with(
                    bad,
                    || {
                        enable_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(fake_sriov_enabled(bad))
                    },
                    || {
                        disable_calls.fetch_add(1, Ordering::SeqCst);
                    },
                )
                .is_ok()
            {
                return TestResult::Fail("bad VF count or resize was accepted");
            }
        }
        if enable_calls.load(Ordering::SeqCst) != 1 || disable_calls.load(Ordering::SeqCst) != 0 {
            return TestResult::Fail("refused enable touched the bus half");
        }
        if igb
            .sriov_disable_with(|| {
                disable_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .is_err()
        {
            return TestResult::Fail("sriov_disable_with failed on the fixture");
        }
        if disable_calls.load(Ordering::SeqCst) != 1
            || igb.sriov_num_vfs() != 0
            || igb.sriov_geometry().is_some()
        {
            return TestResult::Fail("disable did not clear the stored geometry");
        }
        // SAFETY: fixture-owned MMIO backing. Fake MMIO does not
        // model IMC clearing IMS, so the assertion is on the IMC
        // write itself (one VMMB bit, not the blanket mask).
        let (mbvfimr, imc, mrqc, vt_ctl, rxcsum) = unsafe {
            (
                igb.mmio.read32(vmdq::REG_MBVFIMR),
                igb.mmio.read32(REG_IMC),
                igb.mmio.read32(REG_MRQC),
                igb.mmio.read32(vmdq::REG_VT_CTL),
                igb.mmio.read32(REG_RXCSUM),
            )
        };
        if mbvfimr != 0 || imc != IMS_VMMB || mrqc != 0 || vt_ctl != 0 || rxcsum != 0 {
            return TestResult::Fail("disable did not restore the pre-allocation program");
        }
        // Re-enable proves the free left the device reusable, and a
        // disable with nothing enabled is an idempotent no-op.
        if igb
            .sriov_enable_with(
                2,
                || {
                    enable_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(fake_sriov_enabled(2))
                },
                || {
                    disable_calls.fetch_add(1, Ordering::SeqCst);
                },
            )
            .is_err()
        {
            return TestResult::Fail("re-enable after disable failed");
        }
        if enable_calls.load(Ordering::SeqCst) != 2 {
            return TestResult::Fail("re-enable did not run the bus half");
        }
        if igb
            .sriov_disable_with(|| {
                disable_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .is_err()
        {
            return TestResult::Fail("second disable failed");
        }
        if igb
            .sriov_disable_with(|| {
                disable_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .is_err()
        {
            return TestResult::Fail("idempotent disable failed");
        }
        if disable_calls.load(Ordering::SeqCst) != 2 {
            return TestResult::Fail("idempotent disable touched the bus half");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_sriov_admin_enable_disable);

    fn smoke_igb_sriov_admin_rollback() -> TestResult {
        // Device-half failure after a successful bus half rolls the
        // bus half back and stores no geometry.
        let Some((igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("mailbox pump fixture allocation failed");
        };
        if igb.vt_allocate(2).is_err() {
            return TestResult::Fail("vt_allocate failed on the pump fixture");
        }
        let disable_calls = AtomicU64::new(0);
        if igb
            .sriov_enable_with(
                2,
                || Ok(fake_sriov_enabled(2)),
                || {
                    disable_calls.fetch_add(1, Ordering::SeqCst);
                },
            )
            .is_ok()
        {
            return TestResult::Fail("enable succeeded over an already-allocated VT");
        }
        if disable_calls.load(Ordering::SeqCst) != 1 || igb.sriov_num_vfs() != 0 {
            return TestResult::Fail("device-half failure did not roll the bus half back");
        }
        // Bus-half failure: the device half never runs, so there is
        // nothing to roll back.
        let Some((igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("mailbox pump fixture allocation failed");
        };
        let disable_calls = AtomicU64::new(0);
        if igb
            .sriov_enable_with(
                2,
                || Err(narf_bus::sriov::SriovError::CapNotPresent),
                || {
                    disable_calls.fetch_add(1, Ordering::SeqCst);
                },
            )
            .is_ok()
        {
            return TestResult::Fail("enable succeeded without an SR-IOV capability");
        }
        if disable_calls.load(Ordering::SeqCst) != 0 || igb.vt.lock().is_some() {
            return TestResult::Fail("bus-half failure ran the device half or a rollback");
        }
        // MSI-X gate: no MSI-X table, so `vt_allocate` fails after
        // the bus half and the rollback runs.
        let Some((mut igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("mailbox pump fixture allocation failed");
        };
        igb._msix = None;
        let disable_calls = AtomicU64::new(0);
        if igb
            .sriov_enable_with(
                2,
                || Ok(fake_sriov_enabled(2)),
                || {
                    disable_calls.fetch_add(1, Ordering::SeqCst);
                },
            )
            .is_ok()
        {
            return TestResult::Fail("enable succeeded without MSI-X");
        }
        if disable_calls.load(Ordering::SeqCst) != 1 || igb.sriov_num_vfs() != 0 {
            return TestResult::Fail("MSI-X failure did not roll the bus half back");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_sriov_admin_rollback);

    fn smoke_igb_sriov_vt_free_restores() -> TestResult {
        let Some((igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("mailbox pump fixture allocation failed");
        };
        // Seed a distinctive pre-allocation program so the restore
        // is observable (the fixture backing starts zeroed).
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            igb.mmio.write32(REG_MRQC, 0x1234_5678);
            igb.mmio.write32(REG_RXCSUM, 0x0000_00FF);
            igb.mmio.write32(vmdq::REG_VT_CTL, 0xA5A5_0001);
            igb.mmio.write32(vmdq::REG_TXSWC, 0x0000_00F0);
        }
        if igb.vt_allocate(2).is_err() {
            return TestResult::Fail("vt_allocate failed on the pump fixture");
        }
        // The allocation replaced the program (spot-check MRQC).
        // SAFETY: fixture-owned MMIO backing.
        let mrqc = unsafe { igb.mmio.read32(REG_MRQC) };
        if mrqc == 0x1234_5678 {
            return TestResult::Fail("vt_allocate did not program MRQC");
        }
        if igb.vt_free().is_err() {
            return TestResult::Fail("vt_free failed on an allocated VT");
        }
        // SAFETY: fixture-owned MMIO backing.
        let (mrqc, rxcsum, vt_ctl, txswc, mbvfimr, imc) = unsafe {
            (
                igb.mmio.read32(REG_MRQC),
                igb.mmio.read32(REG_RXCSUM),
                igb.mmio.read32(vmdq::REG_VT_CTL),
                igb.mmio.read32(vmdq::REG_TXSWC),
                igb.mmio.read32(vmdq::REG_MBVFIMR),
                igb.mmio.read32(REG_IMC),
            )
        };
        if mrqc != 0x1234_5678
            || rxcsum != 0x0000_00FF
            || vt_ctl != 0xA5A5_0001
            || txswc != 0x0000_00F0
            || mbvfimr != 0
            || imc != IMS_VMMB
        {
            return TestResult::Fail("vt_free did not restore the pre-allocation program");
        }
        // A second free fails, and the device allocates again.
        if igb.vt_free().is_ok() {
            return TestResult::Fail("second vt_free succeeded without an allocation");
        }
        if igb.vt_allocate(2).is_err() {
            return TestResult::Fail("vt_allocate failed after vt_free");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_sriov_vt_free_restores);

    fn smoke_igb_sriov_nic_control() -> TestResult {
        use narf_net::iface::DeviceControl;
        use narf_net::nic::NicControl;
        let Some((igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("mailbox pump fixture allocation failed");
        };
        let ctl = super::IgbMtuControl {
            controller: alloc::sync::Arc::new(igb),
            wake: None,
        };
        if DeviceControl::nic(&ctl).is_none() {
            return TestResult::Fail("IgbMtuControl does not expose NicControl");
        }
        if ctl.sriov_num_vfs() != Ok(0) {
            return TestResult::Fail("sriov_num_vfs was not 0 on a fresh fixture");
        }
        if ctl.set_sriov_num_vfs(8) != Err(22) {
            return TestResult::Fail("VF count 8 was not EINVAL");
        }
        // Fixture has no retained bus authority: enable refuses
        // EOPNOTSUPP instead of touching config space.
        if ctl.set_sriov_num_vfs(2) != Err(95) {
            return TestResult::Fail("enable without bus authority was not EOPNOTSUPP");
        }
        // Disable is an idempotent no-op while off.
        if ctl.set_sriov_num_vfs(0).is_err() {
            return TestResult::Fail("disable while off failed");
        }
        // Polled-only PF: the MSI-X gate refuses before the bus half.
        let Some((mut igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("mailbox pump fixture allocation failed");
        };
        igb._msix = None;
        let ctl = super::IgbMtuControl {
            controller: alloc::sync::Arc::new(igb),
            wake: None,
        };
        if ctl.set_sriov_num_vfs(2) != Err(95) {
            return TestResult::Fail("enable without MSI-X was not EOPNOTSUPP");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_sriov_nic_control);

    fn smoke_igb_per_queue_enable_layout() -> TestResult {
        // The per-queue DMA-enable handshake is the functional delta vs
        // igc. Assert the queue-0 TXDCTL/RXDCTL offsets and the ENABLE
        // bit (bit 25) so a register-map typo is a test failure.
        if REG_TXDCTL0 != 0x3828 || REG_RXDCTL0 != 0x2828 {
            return TestResult::Fail("igb per-queue DMA control offset drift");
        }
        if QUEUE_ENABLE != 1 << 25 {
            return TestResult::Fail("igb queue-enable bit is not bit 25");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_per_queue_enable_layout);

    fn smoke_igb_adv_descriptor_field_math() -> TestResult {
        // Advanced descriptors are 16 bytes; DD/length live where the
        // write-back decode expects them. Also check ADV_ONEBUF select.
        if core::mem::size_of::<AdvRxDescRead>() != 16
            || core::mem::size_of::<AdvRxDescWb>() != 16
            || core::mem::size_of::<AdvTxDataDesc>() != 16
        {
            return TestResult::Fail("igb advanced descriptor is not 16 bytes");
        }
        // length field sits at byte offset 12 in the write-back form —
        // same offset the TX Done poll reads (status byte) and the RX
        // decode reads (length u16). Verify via offset_of-style math.
        let wb = AdvRxDescWb {
            lower: 0,
            status_error: 0x1,
            length: 1500,
            vlan: 0,
        };
        if wb.status_error & 0x1 == 0 || wb.length != 1500 {
            return TestResult::Fail("igb write-back DD/length decode drift");
        }
        // A plain checksum data descriptor must carry PAYLEN in the
        // upper olinfo bits and the DATA/DEXT/EOP command bits.
        let d = AdvTxDataDesc::with_csum(0xDEAD_BEEF, 100);
        if (d.olinfo_status >> 14) != 100 {
            return TestResult::Fail("igb TX PAYLEN shift drift");
        }
        if d.cmd_type_len & 0x0030_0000 == 0 {
            return TestResult::Fail("igb TX DTYP_DATA bits missing");
        }
        if SRRCTL_DESCTYPE_ADV_ONEBUF != 1 << 25 {
            return TestResult::Fail("igb SRRCTL ADV_ONEBUF select drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_adv_descriptor_field_math);

    fn smoke_igb_batched_rx_tail_wrap() -> TestResult {
        if RX_RING_LEN != 256 || previous_rx_slot(1) != 0 || previous_rx_slot(0) != RX_RING_LEN - 1
        {
            return TestResult::Fail("igb batched RDT publication wraps incorrectly");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_batched_rx_tail_wrap);

    fn smoke_igb_tx_cursor_reserves_without_wait_lock() -> TestResult {
        let mut cursor = TxRingCursor::new();
        let first = match cursor.reserve() {
            Some(ticket) => ticket,
            None => return TestResult::Fail("igb TX cursor rejected an empty ring"),
        };
        for _ in 1..TX_RING_USABLE {
            if cursor.reserve().is_none() {
                return TestResult::Fail("igb TX cursor filled before its usable capacity");
            }
        }
        if cursor.reserve().is_some() || cursor.in_flight != TX_RING_USABLE {
            return TestResult::Fail("igb TX cursor did not preserve the sentinel slot");
        }

        // Completion makes one credit available. The next reservation uses
        // slot 7; after one more ordered completion, allocation wraps to slot
        // 0 and the generation tells first's waiter its descriptor was safely
        // reclaimed/reused while that waiter was outside the lock.
        cursor.complete_oldest();
        let last = match cursor.reserve() {
            Some(ticket) => ticket,
            None => return TestResult::Fail("igb TX completion did not return a credit"),
        };
        if last.slot != TX_RING_LEN - 1 || cursor.ticket_was_reused(first) {
            return TestResult::Fail("igb TX cursor advanced or reused a slot out of order");
        }
        cursor.complete_oldest();
        let wrapped = match cursor.reserve() {
            Some(ticket) => ticket,
            None => return TestResult::Fail("igb TX cursor failed to wrap"),
        };
        if wrapped.slot != first.slot || !cursor.ticket_was_reused(first) {
            return TestResult::Fail("igb TX generation did not detect safe slot reuse");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/igb",
        smoke_igb_tx_cursor_reserves_without_wait_lock
    );

    fn smoke_igb_multiqueue_register_windows() -> TestResult {
        // Queue 0 through the window helper must reproduce the legacy
        // queue-0 constants exactly — this is what makes the bring_up
        // refactor a no-op on live register traffic.
        let q0 = queue_regs(0);
        if q0.rdbal != REG_RDBAL
            || q0.rdbah != REG_RDBAH
            || q0.rdlen != REG_RDLEN
            || q0.srrctl != REG_SRRCTL_Q0
            || q0.rdh != REG_RDH
            || q0.rdt != REG_RDT
            || q0.rxdctl != REG_RXDCTL0
            || q0.tdbal != REG_TDBAL
            || q0.tdbah != REG_TDBAH
            || q0.tdlen != REG_TDLEN
            || q0.tdh != REG_TDH
            || q0.tdt != REG_TDT
            || q0.txdctl != REG_TXDCTL0
        {
            return TestResult::Fail("igb queue-0 window drifted from legacy offsets");
        }
        // Low window stride 0x100 for queues 1..3, compact window
        // stride 0x40 from queue 4 (Linux E1000_RDBAL/TDBAL macros).
        let q3 = queue_regs(3);
        if q3.rdbal != 0x2B00 || q3.tdbal != 0x3B00 || q3.rxdctl != 0x2B28 || q3.txdctl != 0x3B28 {
            return TestResult::Fail("igb queue-3 window stride drift");
        }
        let q4 = queue_regs(4);
        if q4.rdbal != 0xC100 || q4.tdbal != 0xE100 || q4.srrctl != 0xC10C || q4.rxdctl != 0xC128 {
            return TestResult::Fail("igb queue-4 compact window drift");
        }
        let q7 = queue_regs(7);
        if q7.rdbal != 0xC1C0 || q7.tdbal != 0xE1C0 || q7.rxdctl != 0xC1E8 || q7.txdctl != 0xE1E8 {
            return TestResult::Fail("igb queue-7 compact window drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_multiqueue_register_windows);

    fn smoke_igb_multiqueue_counts_and_pairs() -> TestResult {
        if IGB_MAX_QUEUES != 8 || IGB_MAX_QUEUES_82575 != 4 || IGB_MAX_QUEUES_I211 != 2 {
            return TestResult::Fail("igb queue-cap constant drift");
        }
        if max_queues_for_device(IGB_I211_COPPER, 0) != 2
            || max_queues_for_device(IGB_I210_COPPER, 0) != 4
            || max_queues_for_device(IGB_82576, 0) != 8
            || max_queues_for_device(IGB_82576_NS, 0) != 8
            || max_queues_for_device(IGB_I350_COPPER, 0) != 8
        {
            return TestResult::Fail("igb per-device queue cap drift");
        }
        // SR-IOV interaction, Linux igb_get_max_rss_queues: I350 with
        // any VF allocated drops to 1 queue, 82576 to 2.
        if max_queues_for_device(IGB_I350_COPPER, 1) != 1
            || max_queues_for_device(IGB_I350_COPPER, 7) != 1
            || max_queues_for_device(IGB_82576, 3) != 2
            || max_queues_for_device(IGB_I211_COPPER, 1) != 2
        {
            return TestResult::Fail("igb SR-IOV queue-cap interaction drift");
        }
        // Queue pairs iff rss_queues > max/2 (Linux igb_set_flag_queue_pairs).
        if !queue_pairs(8, 8) || queue_pairs(4, 8) || !queue_pairs(3, 4) || queue_pairs(2, 4) {
            return TestResult::Fail("igb queue-pair rule drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_multiqueue_counts_and_pairs);

    /// Fake per-queue DMA-control register: the "chip" reflects ENABLE
    /// only after `stale_reads_left` stale reads, so the test exercises
    /// the spin-until-reflected conversation instead of assuming an
    /// instant reflection.
    struct FakeQueueCtl {
        word: u32,
        stale_reads_left: u32,
    }

    impl FakeQueueCtl {
        fn new(stale_reads: u32) -> Self {
            Self {
                word: 0,
                stale_reads_left: stale_reads,
            }
        }

        fn write(&mut self, word: u32) {
            self.word = word;
        }

        fn read(&mut self) -> u32 {
            if self.stale_reads_left > 0 {
                self.stale_reads_left -= 1;
                self.word & !QUEUE_ENABLE
            } else {
                self.word
            }
        }
    }

    fn smoke_igb_queue_enable_handshake() -> TestResult {
        // Enable conversation: driver writes ENABLE, chip reflects it
        // on the third read after the write; the poll predicate must
        // see exactly two stale reads, then reflection — never an
        // instant pass, and never a spin past reflection. The setup
        // read below consumes one stale slot before the write, so the
        // fake needs three stale slots for the poll loop to observe
        // exactly two after the write.
        let mut ctl = FakeQueueCtl::new(3);
        let enabled = queue_enable_word(ctl.read());
        ctl.write(enabled);
        let mut stale_polls = 0u32;
        while !queue_enable_reflected(ctl.read()) {
            stale_polls += 1;
            if stale_polls > 100 {
                return TestResult::Fail("igb queue-enable spin did not terminate");
            }
        }
        if stale_polls != 2 {
            return TestResult::Fail("igb queue-enable reflection count drift");
        }
        // Disable conversation: clearing ENABLE reflects immediately.
        let disabled = queue_disable_word(ctl.read());
        ctl.write(disabled);
        if queue_enable_reflected(ctl.read()) {
            return TestResult::Fail("igb queue-disable did not clear ENABLE");
        }
        // Threshold words: PTHRESH/HTHRESH/WTHRESH fields plus ENABLE.
        if txdctl_word(8, 1, 16) != 0x0210_0108 || rxdctl_word(8, 8, 4) != 0x0204_0808 {
            return TestResult::Fail("igb TXDCTL/RXDCTL threshold word drift");
        }
        if txdctl_word(8, 1, 1) & QUEUE_ENABLE == 0 || rxdctl_word(8, 8, 1) & QUEUE_ENABLE == 0 {
            return TestResult::Fail("igb 82576+MSI-X threshold word lost ENABLE");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_queue_enable_handshake);

    fn smoke_igb_ivar_routing() -> TestResult {
        // Row-major (82580+): queue 0 reproduces the legacy shared word
        // 0x8080; queue 1 RX/TX live in the same IVAR0 word's upper
        // lanes; queue 2 RX starts the next word.
        let scheme = ivar_scheme_for_device(IGB_I350_COPPER);
        if scheme != IvarScheme::RowMajor82580Plus {
            return TestResult::Fail("igb I350 IVAR scheme is not row-major");
        }
        if ivar_scheme_for_device(IGB_82576) != IvarScheme::ColumnMajor82576 {
            return TestResult::Fail("igb 82576 IVAR scheme is not column-major");
        }
        let (rx0_reg, rx0_shift) = ivar_rx(0, scheme);
        let (tx0_reg, tx0_shift) = ivar_tx(0, scheme);
        if rx0_reg != REG_IVAR0 || rx0_shift != 0 || tx0_reg != REG_IVAR0 || tx0_shift != 8 {
            return TestResult::Fail("igb queue-0 IVAR lanes drift");
        }
        let mut word = ivar_apply(0, rx0_shift, 0);
        word = ivar_apply(word, tx0_shift, 0);
        if word != ivar0_shared_vector(0) {
            return TestResult::Fail("igb queue-0 IVAR word does not match legacy shared vector");
        }
        let (rx1_reg, rx1_shift) = ivar_rx(1, scheme);
        let (tx1_reg, tx1_shift) = ivar_tx(1, scheme);
        if rx1_reg != REG_IVAR0 || rx1_shift != 16 || tx1_reg != REG_IVAR0 || tx1_shift != 24 {
            return TestResult::Fail("igb queue-1 row-major IVAR lanes drift");
        }
        let (rx2_reg, rx2_shift) = ivar_rx(2, scheme);
        if rx2_reg != REG_IVAR0 + 4 || rx2_shift != 0 {
            return TestResult::Fail("igb queue-2 row-major IVAR row drift");
        }
        // Column-major (82576): queue 1 RX is row 1, lane 0.
        let col = IvarScheme::ColumnMajor82576;
        let (rx1c_reg, rx1c_shift) = ivar_rx(1, col);
        let (tx1c_reg, tx1c_shift) = ivar_tx(1, col);
        if rx1c_reg != REG_IVAR0 + 4
            || rx1c_shift != 0
            || tx1c_reg != REG_IVAR0 + 4
            || tx1c_shift != 8
        {
            return TestResult::Fail("igb 82576 column-major IVAR lanes drift");
        }
        // Lane isolation: writing the TX lane must not disturb RX.
        let composed = ivar_apply(ivar_apply(0, 0, 3), 8, 3);
        if composed != (3 | IVAR_VALID) | ((3 | IVAR_VALID) << 8) {
            return TestResult::Fail("igb IVAR lane write clobbered a neighbouring lane");
        }
        if eitr_reg(0) != REG_EITR0 || eitr_reg(3) != 0x168C {
            return TestResult::Fail("igb per-vector EITR stride drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_ivar_routing);

    fn smoke_igb_rss_table_and_key() -> TestResult {
        if RETA_SIZE != 128 || RSS_KEY_SIZE != 40 || RETA_REGS != 32 {
            return TestResult::Fail("igb RETA/key size drift");
        }
        if REG_MRQC != 0x5818
            || REG_RXCSUM != 0x5000
            || REG_RETA_BASE != 0x5C00
            || REG_RSSRK_BASE != 0x5C80
        {
            return TestResult::Fail("igb MRQC/RXCSUM/RETA/RSSRK base drift");
        }
        if reta_reg(0) != 0x5C00
            || reta_reg(31) != 0x5C7C
            || rssrk_reg(0) != 0x5C80
            || rssrk_reg(9) != 0x5CA4
        {
            return TestResult::Fail("igb RETA/RSSRK register stride drift");
        }
        // Default spread: 4 queues cycle every 32 slots, 8 queues
        // every 16; the last slot always lands on the last queue.
        if reta_entry(4, 0) != 0
            || reta_entry(4, 31) != 0
            || reta_entry(4, 32) != 1
            || reta_entry(4, 127) != 3
            || reta_entry(8, 15) != 0
            || reta_entry(8, 16) != 1
            || reta_entry(8, 127) != 7
        {
            return TestResult::Fail("igb RETA default spread drift");
        }
        // Fake RETA register file: program the 4-queue table through
        // reta_word, then read the entries back out of the words.
        let table = reta_table(4);
        let mut regs = [0u32; RETA_REGS];
        for (i, reg) in regs.iter_mut().enumerate() {
            let base = i * 4;
            *reg = reta_word([
                table[base],
                table[base + 1],
                table[base + 2],
                table[base + 3],
            ]);
        }
        for (i, entry) in table.iter().enumerate() {
            let back = ((regs[i / 4] >> ((i % 4) * 8)) & 0xFF) as u8;
            if back != *entry {
                return TestResult::Fail("igb RETA register round-trip drift");
            }
        }
        // RSS key words are little-endian slices of the 40-byte key.
        let mut key = [0u8; RSS_KEY_SIZE];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = i as u8;
        }
        if rss_key_word(&key, 0) != 0x0302_0100 || rss_key_word(&key, 9) != 0x2726_2524 {
            return TestResult::Fail("igb RSS key word packing drift");
        }
        // RETA shift: 0 normally, 3 for 82576 with VFs.
        if reta_shift(IGB_I350_COPPER, 0) != 0
            || reta_shift(IGB_82576, 0) != 0
            || reta_shift(IGB_82576_NS, 2) != 3
        {
            return TestResult::Fail("igb RETA shift drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_rss_table_and_key);

    fn smoke_igb_rss_mrqc_and_hash() -> TestResult {
        let base = MRQC_FIELD_IPV4
            | MRQC_FIELD_IPV4_TCP
            | MRQC_FIELD_IPV6
            | MRQC_FIELD_IPV6_TCP
            | MRQC_FIELD_IPV6_TCP_EX;
        if mrqc_word(false, false, false, 1) != base | MRQC_ENABLE_RSS_MQ {
            return TestResult::Fail("igb MRQC single-queue RSS word drift");
        }
        if mrqc_word(true, true, false, 8)
            != base | MRQC_FIELD_IPV4_UDP | MRQC_FIELD_IPV6_UDP | MRQC_ENABLE_RSS_MQ
        {
            return TestResult::Fail("igb MRQC UDP-field word drift");
        }
        if mrqc_word(false, false, true, 4) != base | MRQC_ENABLE_VMDQ_RSS_MQ
            || mrqc_word(false, false, true, 1) != base | MRQC_ENABLE_VMDQ
        {
            return TestResult::Fail("igb MRQC VMDq mode word drift");
        }
        if rxcsum_rss_word(0) != RXCSUM_PCSD | RXCSUM_CRCOFL || rxcsum_rss_word(0x100) & 0x100 == 0
        {
            return TestResult::Fail("igb RXCSUM RSS word drift");
        }
        // Hash steering: low 7 hash bits index RETA; a descriptor's
        // lower word is the hash once PCSD is set.
        let table = reta_table(4);
        let wb = AdvRxDescWb {
            lower: 0xDEAD_BEEF,
            status_error: 0,
            length: 0,
            vlan: 0,
        };
        if wb.rss_hash() != 0xDEAD_BEEF {
            return TestResult::Fail("igb RX descriptor RSS hash decode drift");
        }
        if rss_queue_for_hash(0xDEAD_BEEF, &table) != table[0x6F] {
            return TestResult::Fail("igb RSS hash-to-queue steering drift");
        }
        if rss_queue_for_hash(0, &table) != 0 || rss_queue_for_hash(127, &table) != 3 {
            return TestResult::Fail("igb RSS hash boundary steering drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_rss_mrqc_and_hash);

    fn smoke_igb_vlan_filter_table() -> TestResult {
        if REG_VET != 0x038 || VET_8021Q != 0x8100 || REG_VFTA_BASE != 0x5600 || VFTA_WORDS != 128 {
            return TestResult::Fail("igb VET/VFTA register drift");
        }
        if vfta_word(0) != 0
            || vfta_bit(0) != 0
            || vfta_word(100) != 3
            || vfta_bit(100) != 4
            || vfta_word(4095) != 127
            || vfta_bit(4095) != 31
        {
            return TestResult::Fail("igb VFTA word/bit math drift");
        }
        let mut filter = VlanFilter::new();
        if filter.contains(100) {
            return TestResult::Fail("igb empty VLAN filter accepts a VID");
        }
        if !filter.add(100) || !filter.contains(100) || filter.contains(101) {
            return TestResult::Fail("igb VLAN filter add drift");
        }
        if filter.word(3) != 1 << 4 {
            return TestResult::Fail("igb VLAN filter shadow word drift");
        }
        if !filter.remove(100) || filter.contains(100) || filter.word(3) != 0 {
            return TestResult::Fail("igb VLAN filter remove drift");
        }
        // Out-of-range VIDs are rejected without touching the table.
        if filter.add(4096) || filter.remove(4096) || filter.contains(4096) {
            return TestResult::Fail("igb VLAN filter accepted an out-of-range VID");
        }
        // Linux restore default: VID 0 always present.
        filter.restore_default();
        if !filter.contains(0) || filter.word(0) != 1 {
            return TestResult::Fail("igb VLAN restore-default drift");
        }
        filter.set_promiscuous();
        if filter.word(0) != !0u32 || filter.word(127) != !0u32 || !filter.contains(4095) {
            return TestResult::Fail("igb VLAN promiscuous shadow drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_vlan_filter_table);

    fn smoke_igb_vlan_rx_decode_and_strip() -> TestResult {
        // VP set: tag comes from the descriptor's vlan field.
        let tagged = AdvRxDescWb {
            lower: 0,
            status_error: ADV_RXD_STAT_VP,
            length: 64,
            vlan: 0x1234,
        };
        let decoded = tagged.rx_vlan();
        if !decoded.present || decoded.tag != 0x1234 {
            return TestResult::Fail("igb RX VLAN decode drift");
        }
        // VP clear: a non-zero vlan field is meaningless, not a tag.
        let untagged = AdvRxDescWb {
            lower: 0,
            status_error: 0x1,
            length: 64,
            vlan: 0x1234,
        };
        if untagged.rx_vlan().present {
            return TestResult::Fail("igb RX VLAN decode reported a tag without VP");
        }
        // Strip: dst/src preserved, TPID+TCI deleted, ethertype moves.
        let mut frame = [0u8; 64];
        frame[0..6].copy_from_slice(&[0xAA; 6]);
        frame[6..12].copy_from_slice(&[0xBB; 6]);
        frame[12] = 0x81;
        frame[13] = 0x00;
        frame[14] = 0x00;
        frame[15] = 0x64;
        frame[16] = 0x08;
        frame[17] = 0x00;
        frame[18..22].copy_from_slice(&[0xCC; 4]);
        let stripped = match strip_vlan_tag_in_place(&mut frame, 22) {
            Some(len) => len,
            None => return TestResult::Fail("igb VLAN strip rejected a tagged frame"),
        };
        if stripped != 18 || frame[12] != 0x08 || frame[13] != 0x00 || frame[14] != 0xCC {
            return TestResult::Fail("igb VLAN strip rewrote the frame incorrectly");
        }
        // No TPID, no strip; short frame, no strip.
        let mut plain = [0u8; 64];
        plain[12] = 0x08;
        plain[13] = 0x00;
        if strip_vlan_tag_in_place(&mut plain, 22).is_some()
            || strip_vlan_tag_in_place(&mut frame, 10).is_some()
        {
            return TestResult::Fail("igb VLAN strip fired on an untagged/short frame");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_vlan_rx_decode_and_strip);

    fn smoke_igb_vlan_tx_context_and_pair() -> TestResult {
        // Context descriptor: tag in bits[31:16], DEXT+CTXT type.
        let ctx = AdvTxCtxtDesc::new_vlan(100);
        if ctx.vlan_macip_lens != (100u32 << TX_CTXT_VLAN_SHIFT)
            || ctx.vlan_macip_lens & !TX_CTXT_VLAN_MASK != 0
            || ctx.type_tucmd_mlhl != ADVTXD_DCMD_DEXT | ADVTXD_DTYP_CTXT
        {
            return TestResult::Fail("igb TX VLAN context descriptor drift");
        }
        // Pair reservation: a full-ish ring refuses the pair, and a
        // pair allocated across the ring end wraps (context last,
        // data first) with the context flag only on the first slot.
        let mut cursor = TxRingCursor::new();
        for _ in 0..6 {
            if cursor.reserve().is_none() {
                return TestResult::Fail("igb TX cursor fill failed in VLAN pair test");
            }
        }
        if cursor.reserve_pair().is_some() {
            return TestResult::Fail("igb TX pair over-committed a full ring");
        }
        cursor.complete_oldest();
        let (ctx_ticket, data_ticket) = match cursor.reserve_pair() {
            Some(pair) => pair,
            None => return TestResult::Fail("igb TX pair reservation failed"),
        };
        if ctx_ticket.slot != 6
            || data_ticket.slot != 7
            || !cursor.is_context[6]
            || cursor.is_context[7]
        {
            return TestResult::Fail("igb TX pair slot/context-flag drift");
        }
        for _ in 0..5 {
            cursor.complete_oldest();
        }
        if cursor.next_to_clean != 6 || cursor.following_slot() != 7 {
            return TestResult::Fail("igb TX pair clean-head/following-slot drift");
        }
        cursor.complete_oldest();
        if cursor.is_context[6] || cursor.next_to_clean != 7 || cursor.in_flight != 1 {
            return TestResult::Fail("igb TX context completion drift");
        }
        // Slot 0 re-reserves with a bumped generation.
        let first = match cursor.reserve() {
            Some(ticket) => ticket,
            None => return TestResult::Fail("igb TX wrap reservation failed"),
        };
        if first.slot != 0 || first.generation != 2 {
            return TestResult::Fail("igb TX wrap generation drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_vlan_tx_context_and_pair);

    /// The data descriptor of a VLAN-insertion pair carries DCMD.VLE
    /// (cmd_type_len bit 30, Linux `E1000_ADVTXD_DCMD_VLE` 0x4000_0000,
    /// set by `igb_tx_cmd_type` for a tagged skb): without it the chip
    /// ignores the context descriptor's tag and sends the frame
    /// untagged.
    fn smoke_igb_vlan_tx_data_desc_sets_vle() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        FIXTURE_COMPLETE_TX.store(true, Ordering::Release);
        let mut meta = TxMeta::plain();
        meta.vlan_tag = Some(100);
        if device.tx(&[0xAAu8; 64], &meta).is_err() {
            return TestResult::Fail("igb VLAN TX did not complete on the fake device");
        }
        // Fresh ring: context descriptor in slot 0, data in slot 1;
        // cmd_type_len is the dword at byte 8 of the data descriptor.
        // SAFETY: fixture-owned coherent TX ring; both offsets in slot 0/1.
        let (ctx_vlan_macip, data_cmd) = unsafe {
            (
                core::ptr::read_volatile(device.tx_ring_buf.cpu_ptr_at::<u32>(0)),
                core::ptr::read_volatile(device.tx_ring_buf.cpu_ptr_at::<u32>(16 + 8)),
            )
        };
        if ctx_vlan_macip >> 16 != 100 {
            return TestResult::Fail("igb VLAN TX context descriptor lost the tag");
        }
        if data_cmd & 0x4000_0000 == 0 {
            return TestResult::Fail("igb VLAN TX data descriptor lacks DCMD.VLE");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_vlan_tx_data_desc_sets_vle);

    fn smoke_igb_wol_filters_and_registers() -> TestResult {
        if REG_WUC != 0x5800 || REG_WUFC != 0x5808 || REG_WUS != 0x5810 {
            return TestResult::Fail("igb WUC/WUFC/WUS register drift");
        }
        if WUC_PME_EN != 0x2 || CTRL_ADVD3WUC != 0x0010_0000 {
            return TestResult::Fail("igb WUC/CTRL wake bit drift");
        }
        // Filter encode/decode round-trip, including unknown-bit drop.
        let filters = WolFilters {
            link_change: true,
            magic: true,
            directed_exact: false,
            multicast: true,
            broadcast: false,
        };
        let word = filters.to_wufc();
        if word != WUFC_LNKC | WUFC_MAG | WUFC_MC {
            return TestResult::Fail("igb WUFC encode drift");
        }
        if WolFilters::from_wufc(word) != filters
            || WolFilters::from_wufc(word | 0x8000_0000) != filters
        {
            return TestResult::Fail("igb WUFC decode drift");
        }
        if WolFilters::magic_only().to_wufc() != WUFC_MAG {
            return TestResult::Fail("igb WoL magic-only default drift");
        }
        // Support gates: port A, or APME on other ports, and the
        // platform must be able to wake at all.
        if !wol_supported(true, false, true)
            || !wol_supported(false, true, true)
            || wol_supported(false, false, true)
            || wol_supported(true, false, false)
        {
            return TestResult::Fail("igb WoL support-gate drift");
        }
        if EEPROM_APME != 0x0400 {
            return TestResult::Fail("igb EEPROM APME bit drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_wol_filters_and_registers);

    /// `igb_get_wol` and `igb_set_wol` through the control.
    fn smoke_igb_ethtool_wol() -> TestResult {
        use crate::wake::{WAKE_MAGIC, WAKE_PHY};
        use narf_net::nic::{NicControl, WolInfo};
        let Some((igb, _backing)) = fixture_igb_vt() else {
            return TestResult::Fail("alloc igb WoL fixture");
        };
        let ask = |wolopts| WolInfo {
            supported: 0,
            wolopts,
            sopass: [0; 6],
        };
        let ctl = super::IgbMtuControl {
            controller: alloc::sync::Arc::new(igb),
            wake: None,
        };
        // A port that cannot wake says so, and takes no option.
        if ctl.wol().map(|w| (w.supported, w.wolopts)) != Ok((0, 0))
            || ctl.set_wol(ask(WAKE_MAGIC)) != Err(95)
            || ctl.set_wol(ask(0)) != Ok(())
        {
            return TestResult::Fail("a port without Wake-on-LAN took an option");
        }
        let id = narf_bus::DeviceId {
            vendor: 0x8086,
            device: super::IGB_I350_COPPER,
            class: 0x02_0000,
            subsystem_vendor: 0x8086,
            subsystem_id: 1,
        };
        if !ctl.controller.init_wol(id, 0, true)
            || ctl.wol().map(|w| (w.supported, w.wolopts))
                != Ok((WolFilters::ALL_WOLOPTS, WAKE_MAGIC))
        {
            return TestResult::Fail("port A does not start with the magic packet");
        }
        if ctl.set_wol(ask(WAKE_MAGIC | WAKE_PHY)) != Ok(())
            || ctl.controller.wol_filters.lock().to_wufc() != WUFC_MAG | WUFC_LNKC
            || ctl.set_wol(ask(1 << 4)) != Err(95)
        {
            return TestResult::Fail("ethtool did not change what the sleep arms");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_ethtool_wol);

    fn smoke_igb_wol_suspend_and_status() -> TestResult {
        // System suspend with magic-only arms PME + MAG, keeps the
        // link powered (wake needs it).
        let program = wol_suspend_program(WolFilters::magic_only(), false, false);
        if !program.advd3wuc
            || program.wuc != WUC_PME_EN
            || program.wufc != WUFC_MAG
            || program.power_down_link
        {
            return TestResult::Fail("igb WoL system-suspend program drift");
        }
        // Link already up drops link-change from the armed set.
        let filters = WolFilters {
            link_change: true,
            magic: true,
            directed_exact: false,
            multicast: false,
            broadcast: false,
        };
        let program = wol_suspend_program(filters, true, false);
        if program.wufc != WUFC_MAG {
            return TestResult::Fail("igb WoL link-up LNKC drop drift");
        }
        // Runtime suspend arms link-change only, even with no caller
        // filters — unless the link is up, in which case nothing is
        // armed and the link powers down.
        let program = wol_suspend_program(WolFilters::default(), false, true);
        if program.wufc != WUFC_LNKC || program.power_down_link {
            return TestResult::Fail("igb WoL runtime-suspend program drift");
        }
        let program = wol_suspend_program(WolFilters::default(), true, true);
        if program.wuc != 0 || program.wufc != 0 || !program.power_down_link {
            return TestResult::Fail("igb WoL nothing-armed program drift");
        }
        // WUS: directed-packet bits count as a delivered wake packet;
        // link-change/magic alone do not; clear word is all-ones.
        if !wus_delivered_wake_packet(WUS_ARPD)
            || !wus_delivered_wake_packet(WUS_IPV6)
            || wus_delivered_wake_packet(WUFC_MAG)
            || wus_delivered_wake_packet(WUFC_LNKC)
            || wus_clear_word() != !0u32
        {
            return TestResult::Fail("igb WUS wake-packet decode drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_wol_suspend_and_status);

    fn smoke_igb_ethtool_coalesce_and_rings() -> TestResult {
        // EITR 648 × 256 ns = 165.888 µs, reported as 165 µs; the
        // CNT_IGNR flag bit must not leak into the interval.
        if eitr_to_usecs(EITR_START) != 165
            || eitr_to_usecs(EITR_START | EITR_CNT_IGNR) != 165
            || eitr_to_usecs(0) != 0
        {
            return TestResult::Fail("igb EITR-to-usecs drift");
        }
        // Microsecond-to-EITR conversion floors to the 256 ns unit.
        if usecs_to_eitr(165) != 644 || usecs_to_eitr(0) != 0 {
            return TestResult::Fail("igb usecs-to-EITR drift");
        }
        if TX_RING_LEN != 8 || TX_RING_USABLE != 7 || RX_RING_LEN != 256 {
            return TestResult::Fail("igb ethtool ring-parameter drift");
        }
        if IGB_STAT_NAMES.len() != 7
            || IGB_STAT_NAMES[0] != "rx_packets"
            || IGB_STAT_NAMES[4] != "tx_errors"
            || IGB_STAT_NAMES[5] != "tx_timeouts"
            || IGB_STAT_NAMES[6] != "tx_resets"
        {
            return TestResult::Fail("igb ethtool statistic-name drift");
        }
        if IGB_DRIVER_VERSION != "0.1.0" {
            return TestResult::Fail("igb ethtool driver-version drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_ethtool_coalesce_and_rings);

    fn smoke_igb_ethtool_stats() -> TestResult {
        let stats = IgbStats::default();
        let snap = stats.snapshot();
        if snap.rx_packets != 0 || snap.tx_bytes != 0 || snap.tx_errors != 0 {
            return TestResult::Fail("igb ethtool stats do not start at zero");
        }
        stats.note_rx(1500);
        stats.note_rx(64);
        stats.note_tx_ok(1500);
        stats.note_tx_error();
        stats.note_tx_timeout();
        stats.note_tx_reset();
        let snap = stats.snapshot();
        if snap.rx_packets != 2 || snap.rx_bytes != 1564 {
            return TestResult::Fail("igb ethtool RX counter drift");
        }
        if snap.tx_packets != 1 || snap.tx_bytes != 1500 || snap.tx_errors != 1 {
            return TestResult::Fail("igb ethtool TX counter drift");
        }
        if snap.tx_timeouts != 1 || snap.tx_resets != 1 {
            return TestResult::Fail("igb ethtool TX timeout/reset counter drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_ethtool_stats);

    fn smoke_igb_pm_gates_and_words() -> TestResult {
        // Datapath gate truth table: only running + attached runs.
        if !datapath_allowed(false, false)
            || datapath_allowed(true, false)
            || datapath_allowed(false, true)
            || datapath_allowed(true, true)
        {
            return TestResult::Fail("igb PM datapath gate drift");
        }
        // Suspend words: armed keeps receive on for wake filtering;
        // unarmed stops receive DMA; transmit always stops (PSP kept).
        if RCTL_SUSPEND_ARMED != RCTL_EN | RCTL_BAM | RCTL_UPE | RCTL_MPE | RCTL_LPE | RCTL_SECRC {
            return TestResult::Fail("igb armed-suspend RCTL drift");
        }
        if RCTL_SUSPEND_OFF & RCTL_EN != 0
            || RCTL_SUSPEND_OFF != RCTL_BAM | RCTL_UPE | RCTL_MPE | RCTL_SECRC
        {
            return TestResult::Fail("igb unarmed-suspend RCTL drift");
        }
        if TCTL_SUSPEND_OFF != TCTL_PSP || TCTL_SUSPEND_OFF & TCTL_EN != 0 {
            return TestResult::Fail("igb suspend TCTL drift");
        }
        if PHY_BMCR_PWRDOWN != 0x0800 {
            return TestResult::Fail("igb PHY power-down bit drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_pm_gates_and_words);

    fn smoke_igb_tx_stall_detection() -> TestResult {
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        let mut cursor = TxRingCursor::new();
        if cursor.stalled(1_000_000, timeout) {
            return TestResult::Fail("igb idle TX ring reported stalled");
        }
        let now = 10_000_000u64;
        if cursor.reserve_at(now).is_none() {
            return TestResult::Fail("igb TX reserve failed on an empty ring");
        }
        if cursor.stalled(now + timeout, timeout) {
            return TestResult::Fail("igb TX stall fired at exactly the timeout");
        }
        if !cursor.stalled(now + timeout + 1, timeout) {
            return TestResult::Fail("igb TX stall did not fire past the timeout");
        }
        // A second, later post does not mask the older stuck one...
        if cursor.reserve_at(now + 100).is_none() {
            return TestResult::Fail("igb TX reserve failed with room left");
        }
        if !cursor.stalled(now + timeout + 1, timeout) {
            return TestResult::Fail("igb later TX post masked the stuck descriptor");
        }
        // ...and completing the oldest clears the stall once nothing
        // aged remains.
        cursor.complete_oldest();
        if cursor.stalled(now + timeout + 1, timeout) {
            return TestResult::Fail("igb TX stall survived completing the stuck slot");
        }
        cursor.complete_oldest();
        if cursor.stalled(now + timeout + 1, timeout) {
            return TestResult::Fail("igb empty TX ring reported stalled");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_tx_stall_detection);

    fn smoke_igb_tx_stall_pair_detection() -> TestResult {
        // A VLAN pair stamps both slots: the stall fires on the
        // pair's post time, and completing the pair clears it.
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        let mut cursor = TxRingCursor::new();
        let now = 10_000_000u64;
        let Some((first, _second)) = cursor.reserve_pair_at(now) else {
            return TestResult::Fail("igb TX pair reserve failed on an empty ring");
        };
        if !cursor.stalled(now + timeout + 1, timeout) {
            return TestResult::Fail("igb TX pair stall did not fire past the timeout");
        }
        cursor.complete_oldest();
        cursor.complete_oldest();
        if cursor.stalled(now + timeout + 1, timeout) {
            return TestResult::Fail("igb TX pair stall survived completing the pair");
        }
        if cursor.in_flight != 0 {
            return TestResult::Fail("igb TX pair left the ring non-empty");
        }
        // A reset advances the ring epoch, so the pre-reset ticket
        // is not "reused": its frame (dropped with the ring) can
        // never compare as completed.
        cursor.reset();
        if cursor.ticket_was_reused(first) {
            return TestResult::Fail("igb pre-reset TX ticket compared as reused after reset");
        }
        if cursor.stalled(now + timeout + 1, timeout) {
            return TestResult::Fail("igb TX stall survived the reset");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_tx_stall_pair_detection);

    /// A frame whose `tx` wait gave up but which the chip completed
    /// afterwards is not a stall: the watchdog reclaims it before
    /// judging the ring, so no recovery fires (Linux
    /// `igb_clean_tx_irq` runs before `dev_watchdog` could see it).
    fn smoke_igb_tx_watchdog_reclaims_late_completion() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        let frame = [0xAAu8; 64];
        // The fake device does not complete the descriptor in time,
        // so the synchronous post times out and leaves it in flight.
        if device.tx(&frame, &TxMeta::plain()).is_ok() {
            return TestResult::Fail("igb TX completed against a wedged fake device");
        }
        let posted = device.tx_state.lock().posted_at[0];
        if posted == 0 {
            return TestResult::Fail("igb TX post did not stamp a post time");
        }
        // The chip completes it late: DD (status bit 0, byte 12 of
        // the write-back) lands after the sender stopped waiting.
        // SAFETY: fixture-owned coherent TX ring; slot 0 is in bounds.
        unsafe {
            let status = device.tx_ring_buf.cpu_mut_ptr_at::<u8>(12);
            core::ptr::write_volatile(status, core::ptr::read_volatile(status) | 0x01);
        }
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        if device.check_tx_watchdog_at(posted + timeout + 1) {
            return TestResult::Fail("igb watchdog fired on a completed descriptor");
        }
        if device.tx_timeouts() != 0 || device.tx_resets() != 0 {
            return TestResult::Fail("igb watchdog recovered a ring that was not stalled");
        }
        if device.tx_state.lock().in_flight != 0 {
            return TestResult::Fail("igb watchdog did not reclaim the completed descriptor");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/igb",
        smoke_igb_tx_watchdog_reclaims_late_completion
    );

    /// Fake I210 for the TX-timeout fixture: a 128 KiB MMIO backing
    /// page plus a sleep-pump that emulates the two hardware
    /// behaviours recovery depends on — CTRL.RST self-clear (I210
    /// datasheet §3.3.1) and TX descriptor completion (DD) once the
    /// test arms it. Built from the spec (register offsets, reset
    /// semantics), never from the implementation's constants.
    static FIXTURE_MMIO: AtomicU64 = AtomicU64::new(0);
    static FIXTURE_COMPLETE_TX: AtomicBool = AtomicBool::new(false);
    static FIXTURE_PUMP_REGISTERED: AtomicBool = AtomicBool::new(false);

    fn fixture_pump() {
        let base = FIXTURE_MMIO.load(Ordering::Acquire);
        if base == 0 {
            return;
        }
        // SAFETY: fixture-owned fake MMIO; base is published by the
        // fixture and cleared on drop. The backing page is 128 KiB,
        // so every register offset below is in bounds.
        unsafe {
            let ctrl = core::ptr::read_volatile((base + REG_CTRL) as *const u32);
            if ctrl & CTRL_RST != 0 {
                core::ptr::write_volatile((base + REG_CTRL) as *mut u32, ctrl & !CTRL_RST);
            }
            if FIXTURE_COMPLETE_TX.load(Ordering::Acquire) {
                let tdbal = core::ptr::read_volatile((base + REG_TDBAL) as *const u32) as u64;
                let tdbah = core::ptr::read_volatile((base + REG_TDBAH) as *const u32) as u64;
                let ring = (tdbah << 32) | tdbal;
                if ring != 0 {
                    for slot in 0..TX_RING_LEN {
                        let desc = narf_memory::PhysAddr::new(
                            ring + (slot * core::mem::size_of::<AdvTxDataDesc>()) as u64,
                        );
                        // SAFETY: fixture-owned DMA ring; slot bounded.
                        let addr = core::ptr::read_volatile(desc.kernel_ptr::<u64>());
                        if addr != 0 {
                            let status = desc.kernel_mut_ptr::<u8>().add(12);
                            let s = core::ptr::read_volatile(status);
                            core::ptr::write_volatile(status, s | TXD_STAT_DD);
                        }
                    }
                }
            }
        }
    }

    struct TxTimeoutFixture {
        device: Igb,
        _mmio_mem: DmaBuffer,
    }

    impl TxTimeoutFixture {
        fn new() -> Self {
            // 128 KiB fake BAR0.
            let mut mem = alloc_coherent(128 * 1024, DomainId::DRIVER_0).unwrap();
            mem.as_mut_slice().fill(0);
            let csr = MmioRegion {
                phys: mem.phys_addr(),
                virt: mem.as_mut_ptr() as u64,
                len: mem.len() as u64,
                kind: narf_bus::BarKind::Mmio32 {
                    prefetchable: false,
                },
            };
            // SAFETY: fixture-owned MMIO backing.
            unsafe {
                csr.write32(REG_STATUS, 1 << 1);
            }
            FIXTURE_MMIO.store(csr.virt, Ordering::Release);
            if !FIXTURE_PUMP_REGISTERED.swap(true, Ordering::AcqRel) {
                narf_scheduler::sleep_pumps::register_nested_only(fixture_pump);
            }
            let tx_ring_buf = alloc_coherent(4096, DomainId::DRIVER_0).unwrap();
            let rx_ring_buf = alloc_coherent(4096, DomainId::DRIVER_0).unwrap();
            let mut tx_buf_pool = alloc::vec::Vec::with_capacity(TX_RING_LEN);
            for _ in 0..TX_RING_LEN {
                tx_buf_pool.push(alloc_coherent(super::FRAME_SIZE, DomainId::DRIVER_0).unwrap());
            }
            let mut rx_buf_pool = alloc::vec::Vec::with_capacity(RX_RING_LEN);
            for _ in 0..RX_RING_LEN {
                rx_buf_pool.push(alloc_coherent(super::FRAME_SIZE, DomainId::DRIVER_0).unwrap());
            }
            let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
            let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
            let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
            let device = Igb {
                dma_device: narf_io::DmaDevice::coherent(),
                mmio: csr,
                mac,
                tx_ring_buf,
                rx_ring_buf,
                rx_buf_pool: IrqSafeSpinLock::new(rx_buf_pool),
                tx_buf_pool,
                tx_state: IrqSafeSpinLock::new(TxRingCursor::new()),
                vlan_filter: IrqSafeSpinLock::new(VlanFilter::new()),
                device_id: IGB_I210_COPPER,
                mtu: IrqSafeSpinLock::new(mtu::STD_MTU),
                vt: IrqSafeSpinLock::new(None),
                sriov: IrqSafeSpinLock::new(None),
                sriov_auth: IrqSafeSpinLock::new(None),
                stats: IgbStats::default(),
                wol_filters: IrqSafeSpinLock::new(WolFilters::default()),
                wol_supported: AtomicBool::new(false),
                pause: IrqSafeSpinLock::new(EthtoolPause::default()),
                suspended: AtomicBool::new(false),
                detached: AtomicBool::new(false),
                recovering: AtomicBool::new(false),
                rx_head: IrqSafeSpinLock::new(0),
                rx_draining: AtomicBool::new(false),
                rx_discarding: AtomicBool::new(false),
                ready: true,
                _msix: None,
                irq_vector: None,
                // Fixture-owned MMIO backing is this instance's address;
                // no second fixture shares it, so the probe-time
                // duplicate-bind refusal can never fire here.
                addr: narf_bus::BusAddr::Mmio(mem.phys_addr()),
                ifname: crate::publish::IfName::new(),
                lsc_pending: AtomicBool::new(false),
                mb_pending: AtomicBool::new(false),
                rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
                tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
                ptp: IrqSafeSpinLock::new(PtpState::new()),
                phc_index: AtomicI32::new(-1),
            };
            // Bring-up register program (steps 3, 6–7), minus the
            // IRQ install: link up, rings, filters.
            let q0 = queue_regs(0);
            let ral = mac[0] as u32
                | ((mac[1] as u32) << 8)
                | ((mac[2] as u32) << 16)
                | ((mac[3] as u32) << 24);
            let rah = mac[4] as u32 | ((mac[5] as u32) << 8) | RAH_AV;
            let tx_phys = device.tx_ring_buf.dma_addr().raw();
            let rx_phys = device.rx_ring_buf.dma_addr().raw();
            // SAFETY: fixture-owned fake MMIO.
            unsafe {
                device.mmio.write32(REG_RAL0, ral);
                device.mmio.write32(REG_RAH0, rah);
                let ctrl = device.mmio.read32(REG_CTRL);
                device.mmio.write32(
                    REG_CTRL,
                    ctrl | super::CTRL_SLU
                        | super::CTRL_FD
                        | super::CTRL_SPEED_1000
                        | super::CTRL_FRCSPD
                        | super::CTRL_FRCDPLX,
                );
                device
                    .mmio
                    .write32(q0.tdbal, (tx_phys & 0xFFFF_FFFF) as u32);
                device.mmio.write32(q0.tdbah, (tx_phys >> 32) as u32);
                device.mmio.write32(q0.tdlen, (TX_RING_LEN * 16) as u32);
                device.mmio.write32(q0.tdh, 0);
                device.mmio.write32(q0.tdt, 0);
                device.mmio.write32(super::REG_TCTL, TCTL_EN | TCTL_PSP);
                let txdctl = queue_enable_word(device.mmio.read32(q0.txdctl));
                device.mmio.write32(q0.txdctl, txdctl);
                device
                    .mmio
                    .write32(q0.rdbal, (rx_phys & 0xFFFF_FFFF) as u32);
                device.mmio.write32(q0.rdbah, (rx_phys >> 32) as u32);
                device.mmio.write32(q0.rdlen, (RX_RING_LEN * 16) as u32);
                device.mmio.write32(q0.rdh, 0);
                device.mmio.write32(q0.rdt, (RX_RING_LEN - 1) as u32);
                let mut srrctl = device.mmio.read32(q0.srrctl);
                srrctl &= !(super::SRRCTL_BSIZEPKT_MASK | super::SRRCTL_DESCTYPE_MASK);
                srrctl |= ((super::FRAME_SIZE as u32) >> super::SRRCTL_BSIZEPKT_SHIFT)
                    & super::SRRCTL_BSIZEPKT_MASK;
                srrctl |= super::SRRCTL_DESCTYPE_ADV_ONEBUF;
                device.mmio.write32(q0.srrctl, srrctl);
                device.mmio.write32(
                    super::REG_RCTL,
                    super::RCTL_EN
                        | super::RCTL_BAM
                        | super::RCTL_UPE
                        | super::RCTL_MPE
                        | super::RCTL_SECRC
                        | super::RCTL_BSIZE_2K,
                );
                device.mmio.write32(super::REG_VET, super::VET_8021Q);
            }
            // Prime the RX descriptors from the pool (bring-up step 7).
            {
                let pool = device.rx_buf_pool.lock();
                for (i, buf) in pool.iter().enumerate().take(RX_RING_LEN) {
                    let desc = (device.rx_ring_buf).cpu_mut_ptr_at::<AdvRxDescRead>(
                        (rx_phys + (i * 16) as u64) - (device.rx_ring_buf).dma_addr().raw(),
                    );
                    // SAFETY: fixture-owned DMA ring.
                    unsafe {
                        core::ptr::write_volatile(
                            desc,
                            AdvRxDescRead {
                                pkt_addr: buf.dma_addr().raw(),
                                hdr_addr: 0,
                            },
                        );
                    }
                }
            }
            core::mem::drop(rx_prod);
            core::mem::drop(tx_cons);
            Self {
                device,
                _mmio_mem: mem,
            }
        }
    }

    impl Drop for TxTimeoutFixture {
        fn drop(&mut self) {
            FIXTURE_COMPLETE_TX.store(false, Ordering::Release);
            FIXTURE_MMIO.store(0, Ordering::Release);
        }
    }

    /// Write RX slot `slot` of the fixture ring back as the chip
    /// would: status/error (with DD), frame length, no VLAN.
    fn fixture_rx_writeback(device: &Igb, slot: usize, status_error: u32, length: u16) {
        let desc = (device.rx_ring_buf).cpu_mut_ptr_at::<AdvRxDescWb>(
            (device.rx_ring_buf.dma_addr().raw() + (slot * 16) as u64)
                - (device.rx_ring_buf).dma_addr().raw(),
        );
        // SAFETY: fixture-owned DMA ring; `slot < RX_RING_LEN`.
        unsafe {
            core::ptr::write_volatile(
                desc,
                AdvRxDescWb {
                    lower: 0,
                    status_error,
                    length,
                    vlan: 0,
                },
            );
        }
    }

    /// RX drop verdict (Linux `igb_is_non_eop` + `igb_cleanup_headers`).
    /// At MTU < 1002 SRRCTL.BSIZEPKT is 1 KiB, so a 1514-byte frame
    /// spans two descriptors: DD without EOP (1024 bytes), then the
    /// DD|EOP tail (490 bytes). Neither buffer is a frame of its own —
    /// the tail is pure payload — so both are dropped, even when the
    /// chain straddles two drain calls; frames with a frame-error bit
    /// (E1000_RXDEXT_ERR_FRAME_ERR_MASK) are dropped too. Status bits
    /// from e1000_defines.h: DD 0x01, EOP 0x02; CE 0x0100_0000,
    /// SE 0x0200_0000, SEQ 0x0400_0000, CXE 0x1000_0000,
    /// RXE 0x8000_0000; TCPE 0x2000_0000 is a checksum, not frame, error.
    fn smoke_igb_rx_drops_non_eop_chains_and_frame_errors() -> TestResult {
        const DD: u32 = 0x01;
        const EOP: u32 = 0x02;
        let wb = |status_error: u32| AdvRxDescWb {
            lower: 0,
            status_error,
            length: 60,
            vlan: 0,
        };
        for err in [
            0x0100_0000,
            0x0200_0000,
            0x0400_0000,
            0x1000_0000,
            0x8000_0000,
        ] {
            if !super::rx_desc_dropped(&mut false, &wb(DD | EOP | err)) {
                return TestResult::Fail("igb delivered a frame with a frame-error bit");
            }
        }
        if super::rx_desc_dropped(&mut false, &wb(DD | EOP | 0x2000_0000)) {
            return TestResult::Fail("igb dropped a frame for an L4 checksum error");
        }

        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        let delivered = core::cell::Cell::new(0usize);
        let last_len = core::cell::Cell::new(0usize);
        let drain = |device: &Igb| {
            device.rx_drain_in_place(RX_RING_LEN, |frame: &mut [u8]| {
                delivered.set(delivered.get() + 1);
                last_len.set(frame.len());
            })
        };
        fixture_rx_writeback(device, 0, DD, 1024);
        fixture_rx_writeback(device, 1, DD | EOP, 490);
        if drain(device) != 2 || *device.rx_head.lock() != 2 {
            return TestResult::Fail("igb did not consume the two-descriptor frame");
        }
        if delivered.get() != 0 {
            return TestResult::Fail("igb delivered a buffer of a two-descriptor frame");
        }
        // Both slots are back in read form on their own buffers.
        for slot in 0..2 {
            let buf = device.rx_buf_pool.lock()[slot].dma_addr().raw();
            // SAFETY: fixture-owned DMA ring; slot bounded.
            let (pkt, hdr) = unsafe {
                (
                    core::ptr::read_volatile(
                        device.rx_ring_buf.cpu_ptr_at::<u64>(slot as u64 * 16),
                    ),
                    core::ptr::read_volatile(
                        device.rx_ring_buf.cpu_ptr_at::<u64>(slot as u64 * 16 + 8),
                    ),
                )
            };
            if pkt != buf || hdr != 0 {
                return TestResult::Fail("igb dropped RX slot was not re-armed");
            }
        }
        // A chain split across two drain calls is still dropped whole.
        fixture_rx_writeback(device, 2, DD, 1024);
        drain(device);
        fixture_rx_writeback(device, 3, DD | EOP, 490);
        drain(device);
        // A single-buffer frame with RXE set is dropped.
        fixture_rx_writeback(device, 4, DD | EOP | 0x8000_0000, 60);
        drain(device);
        // A clean single-buffer frame after all that is delivered.
        fixture_rx_writeback(device, 5, DD | EOP, 60);
        drain(device);
        if delivered.get() != 1 || last_len.get() != 60 {
            return TestResult::Fail("igb RX verdict delivered the wrong descriptors");
        }
        // The copying `rx` path skips a dropped chain to the next frame.
        fixture_rx_writeback(device, 6, DD, 1024);
        fixture_rx_writeback(device, 7, DD | EOP, 490);
        fixture_rx_writeback(device, 8, DD | EOP, 64);
        let mut out = [0u8; 2048];
        if device.rx(&mut out) != 64 || *device.rx_head.lock() != 9 {
            return TestResult::Fail("igb rx() did not skip the dropped chain");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/igb",
        smoke_igb_rx_drops_non_eop_chains_and_frame_errors
    );

    fn smoke_igb_tx_timeout_recovery_fixture() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        let frame = [0xAAu8; 64];
        // 1. Stall: the fake device never completes the descriptor,
        // so the synchronous post times out — the wedged ring, as
        // the field sees it.
        if device.tx(&frame, &TxMeta::plain()).is_ok() {
            return TestResult::Fail("igb TX completed against a wedged fake device");
        }
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        let posted = device.tx_state.lock().posted_at[0];
        if posted == 0 {
            return TestResult::Fail("igb TX post did not stamp a post time");
        }
        // 2. The watchdog does not fire inside the grace period...
        if device.check_tx_watchdog_at(posted + timeout) {
            return TestResult::Fail("igb watchdog fired at exactly the timeout");
        }
        if device.tx_resets() != 0 || device.tx_timeouts() != 0 {
            return TestResult::Fail("igb watchdog counted a recovery it did not fire");
        }
        // ...but fires past it, resets the controller, and the ring
        // comes back.
        if !device.check_tx_watchdog_at(posted + timeout + 1) {
            return TestResult::Fail("igb watchdog did not fire past the timeout");
        }
        if device.tx_timeouts() != 1 || device.tx_resets() != 1 {
            return TestResult::Fail("igb watchdog recovery was not counted");
        }
        let q0 = queue_regs(0);
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            if device.mmio.read32(q0.tdt) != 0 {
                return TestResult::Fail("igb recovery left a stale TX tail");
            }
            if device.mmio.read32(super::REG_TCTL) & TCTL_EN == 0 {
                return TestResult::Fail("igb recovery left TX disabled");
            }
            if device.mmio.read32(super::REG_RCTL) & RCTL_EN == 0 {
                return TestResult::Fail("igb recovery left RX disabled");
            }
            if device.mmio.read32(q0.rdt) != (RX_RING_LEN - 1) as u32 {
                return TestResult::Fail("igb recovery left the RX tail unprimed");
            }
        }
        if device
            .tx_state
            .lock()
            .stalled(posted + timeout + 1, timeout)
        {
            return TestResult::Fail("igb TX stall survived the recovery");
        }
        // 3. Traffic resumes: with the fake device completing
        // descriptors again, a fresh post completes, and the
        // counters are visible on the ethtool surface.
        FIXTURE_COMPLETE_TX.store(true, Ordering::Release);
        if device.tx(&frame, &TxMeta::plain()).is_err() {
            return TestResult::Fail("igb TX did not resume after recovery");
        }
        let snap = device.stats.snapshot();
        if snap.tx_timeouts != 1 || snap.tx_resets != 1 {
            return TestResult::Fail("igb recovery counters missing from ethtool snapshot");
        }
        // The completed frame was reclaimed, so nothing aged
        // remains for the watchdog to fire on.
        if device.tx_state.lock().in_flight != 0 {
            return TestResult::Fail("igb completed TX was not reclaimed");
        }
        if device.check_tx_watchdog_at(narf_time::now_cycles()) {
            return TestResult::Fail("igb watchdog fired on an empty ring");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_tx_timeout_recovery_fixture);

    /// While `recover` owns the device the RX drains must not touch
    /// the ring it is rebuilding (Linux `igb_down`: `napi_disable`
    /// before the rings are cleaned and the MAC reset): a completed
    /// descriptor stays put, the head does not move, the NAPI loop
    /// sees nothing pending, and the frame is received once recovery
    /// ends.
    fn smoke_igb_rx_quiesced_during_recovery() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        // Hardware completed slot 0: DD | EOP, 64 bytes (write-back
        // qword 1: status/error at bits 31:0, length at bits 47:32).
        // SAFETY: fixture-owned coherent RX ring; slot 0 is in bounds.
        unsafe {
            let upper = u64::from(super::ADV_RXD_STAT_DD | super::ADV_RXD_STAT_EOP) | (64u64 << 32);
            core::ptr::write_volatile(device.rx_ring_buf.cpu_mut_ptr_at::<u64>(8), upper.to_le());
        }
        device.recovering.store(true, Ordering::Release);
        let mut out = [0u8; 128];
        let copied = device.rx(&mut out);
        let drained = device.rx_drain_in_place(4, |_| {});
        let pending = device.rx_has_pending();
        device.recovering.store(false, Ordering::Release);
        if copied != 0 || drained != 0 {
            return TestResult::Fail("igb RX consumed a descriptor during recovery");
        }
        if pending {
            return TestResult::Fail("igb RX reported work while recovery owns the ring");
        }
        if *device.rx_head.lock() != 0 {
            return TestResult::Fail("igb RX head moved during recovery");
        }
        if device.rx(&mut out) != 64 {
            return TestResult::Fail("igb RX did not resume after recovery");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_rx_quiesced_during_recovery);

    fn smoke_igb_resume_rebuilds_rings() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        let q0 = queue_regs(0);
        let tx_phys = device.tx_ring_buf.dma_addr().raw();
        let rx_phys = device.rx_ring_buf.dma_addr().raw();
        // Traffic before suspend moves both software cursors off
        // slot 0 and leaves completed (DD) descriptors in the ring.
        FIXTURE_COMPLETE_TX.store(true, Ordering::Release);
        let frame = [0x5Au8; 64];
        if device.tx(&frame, &TxMeta::plain()).is_err() {
            return TestResult::Fail("igb fixture TX did not complete before suspend");
        }
        FIXTURE_COMPLETE_TX.store(false, Ordering::Release);
        if device.tx_state.lock().next_to_use == 0 {
            return TestResult::Fail("igb fixture TX did not advance the cursor");
        }
        *device.rx_head.lock() = 7;
        if device.suspend(false).is_err() {
            return TestResult::Fail("igb suspend failed");
        }
        // D3 can return the registers to their reset values.
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            for reg in [
                q0.tdbal, q0.tdbah, q0.tdlen, q0.tdh, q0.tdt, q0.rdbal, q0.rdbah, q0.rdlen, q0.rdh,
                q0.rdt, REG_RAL0, REG_RAH0, REG_CTRL, REG_VET,
            ] {
                device.mmio.write32(reg, 0);
            }
        }
        if device.resume().is_err() {
            return TestResult::Fail("igb resume failed");
        }
        // SAFETY: fixture-owned fake MMIO.
        let (tdbal, tdbah, tdlen, tdh, tdt, rdbal, rdbah, rdlen, rdh, rdt) = unsafe {
            (
                device.mmio.read32(q0.tdbal),
                device.mmio.read32(q0.tdbah),
                device.mmio.read32(q0.tdlen),
                device.mmio.read32(q0.tdh),
                device.mmio.read32(q0.tdt),
                device.mmio.read32(q0.rdbal),
                device.mmio.read32(q0.rdbah),
                device.mmio.read32(q0.rdlen),
                device.mmio.read32(q0.rdh),
                device.mmio.read32(q0.rdt),
            )
        };
        if (((tdbah as u64) << 32) | tdbal as u64) != tx_phys
            || tdlen != (TX_RING_LEN * 16) as u32
            || tdh != 0
            || tdt != 0
        {
            return TestResult::Fail("igb resume did not reprogram the TX ring");
        }
        if (((rdbah as u64) << 32) | rdbal as u64) != rx_phys
            || rdlen != (RX_RING_LEN * 16) as u32
            || rdh != 0
            || rdt != (RX_RING_LEN - 1) as u32
        {
            return TestResult::Fail("igb resume did not reprogram the RX ring");
        }
        {
            let tx = device.tx_state.lock();
            if tx.next_to_use != 0 || tx.next_to_clean != 0 || tx.in_flight != 0 {
                return TestResult::Fail("igb resume left the TX cursor off slot 0");
            }
        }
        if *device.rx_head.lock() != 0 {
            return TestResult::Fail("igb resume left the RX head off slot 0");
        }
        // SAFETY: fixture-owned DMA ring, in bounds.
        let tx_dd = unsafe { core::ptr::read_volatile(device.tx_ring_buf.cpu_ptr_at::<u8>(12)) };
        if tx_dd & TXD_STAT_DD != 0 {
            return TestResult::Fail("igb resume left a stale DD in the TX ring");
        }
        let pkt0 = device.rx_buf_pool.lock()[0].dma_addr().raw();
        // SAFETY: fixture-owned DMA ring, in bounds.
        let desc0 =
            unsafe { core::ptr::read_volatile(device.rx_ring_buf.cpu_ptr_at::<AdvRxDescRead>(0)) };
        if desc0.pkt_addr != pkt0 || desc0.hdr_addr != 0 {
            return TestResult::Fail("igb resume did not re-arm the RX descriptors");
        }
        // SAFETY: fixture-owned fake MMIO.
        let (ral, rah, ctrl, vet) = unsafe {
            (
                device.mmio.read32(REG_RAL0),
                device.mmio.read32(REG_RAH0),
                device.mmio.read32(REG_CTRL),
                device.mmio.read32(REG_VET),
            )
        };
        if ral.to_le_bytes() != device.mac[..4] || rah & RAH_AV == 0 {
            return TestResult::Fail("igb resume did not restore the station address");
        }
        if ctrl & super::CTRL_SLU == 0 || vet != VET_8021Q {
            return TestResult::Fail("igb resume did not restore the link and VLAN setup");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_resume_rebuilds_rings);
    /// Jumbo receive program across set_mtu and recovery. RCTL.LPE
    /// (bit 5, Linux `E1000_RCTL_LPE` 0x20) must be set or the MAC
    /// drops every frame over 1522 bytes regardless of RLPML (Linux
    /// `igb_setup_rctl` sets it unconditionally). CTRL.RST resets
    /// SRRCTL/RCTL/RLPML, so recovery must re-apply the stored MTU
    /// program: SRRCTL.BSIZEPKT ceil((9000 + 22) / 1024) = 9 and
    /// RLPML 9022, not the 10 KiB pool size and the reset default.
    fn smoke_igb_jumbo_rctl_lpe_and_recovery_mtu() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        let q0 = queue_regs(0);
        if device.set_mtu(9000).is_err() {
            return TestResult::Fail("igb set_mtu(9000) rejected");
        }
        // SAFETY: fixture-owned fake MMIO.
        let rctl = unsafe { device.mmio.read32(super::REG_RCTL) };
        if rctl & 0x20 == 0 {
            return TestResult::Fail("igb set_mtu(9000) left RCTL.LPE clear");
        }
        if rctl & RCTL_BSIZE_16K != RCTL_BSIZE_16K {
            return TestResult::Fail("igb set_mtu(9000) left RCTL.BSIZE below 16K");
        }
        // The RAM-backed BAR does not model CTRL.RST clearing the
        // receive registers, so stand in for the reset here.
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            device.mmio.write32(super::REG_RCTL, 0);
            device.mmio.write32(REG_RLPML, 0);
            device.mmio.write32(q0.srrctl, 0);
        }
        if device.recover().is_err() {
            return TestResult::Fail("igb recovery failed on the fake device");
        }
        // SAFETY: fixture-owned fake MMIO.
        let (rctl, rlpml, srrctl) = unsafe {
            (
                device.mmio.read32(super::REG_RCTL),
                device.mmio.read32(REG_RLPML),
                device.mmio.read32(q0.srrctl),
            )
        };
        if rctl & RCTL_EN == 0 || rctl & 0x20 == 0 {
            return TestResult::Fail("igb recovery left RCTL.EN/LPE clear");
        }
        if rctl & RCTL_BSIZE_16K != RCTL_BSIZE_16K {
            return TestResult::Fail("igb recovery dropped RCTL.BSIZE 16K at MTU 9000");
        }
        if rlpml != 9022 {
            return TestResult::Fail("igb recovery did not restore RLPML for MTU 9000");
        }
        if srrctl & SRRCTL_BSIZEPKT_MASK != 9 || srrctl & SRRCTL_DESCTYPE_ADV_ONEBUF == 0 {
            return TestResult::Fail("igb recovery did not restore SRRCTL for MTU 9000");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_jumbo_rctl_lpe_and_recovery_mtu);

    /// STATUS decode fixture (issue #791). The words are built
    /// from the Intel 82576 datasheet §8.2.2 (STATUS 0x00008:
    /// FD bit 0, LU bit 1, SPEED bits 7:6 — 00b = 10 Mb/s,
    /// 01b = 100 Mb/s, 10b/11b = 1000 Mb/s) — never from the
    /// driver's old hardcoded 1000/Full sample, so a 10/100M
    /// link published as 1 GbE fails here instead of on silicon.
    fn smoke_igb_status_link_sample() -> TestResult {
        use super::{
            igb_link_sample_from_status, STATUS_FD, STATUS_LU, STATUS_SPEED_100, STATUS_SPEED_1000,
            STATUS_SPEED_1000_ALT,
        };
        let up_1g = igb_link_sample_from_status(STATUS_LU | STATUS_FD | STATUS_SPEED_1000);
        if !up_1g.carrier
            || up_1g.speed_mbps != Some(1000)
            || up_1g.duplex != Some(narf_net::iface::LinkDuplex::Full)
        {
            return TestResult::Fail("1G full-duplex STATUS word decoded wrong");
        }
        // The 11b encoding is 1000 Mb/s too (datasheet §8.2.2),
        // not the 10 Mb/s e1000's catch-all would give it.
        let up_1g_alt = igb_link_sample_from_status(STATUS_LU | STATUS_FD | STATUS_SPEED_1000_ALT);
        if !up_1g_alt.carrier || up_1g_alt.speed_mbps != Some(1000) {
            return TestResult::Fail("11b STATUS speed must decode 1000 Mb/s");
        }
        let up_100m = igb_link_sample_from_status(STATUS_LU | STATUS_SPEED_100);
        if !up_100m.carrier
            || up_100m.speed_mbps != Some(100)
            || up_100m.duplex != Some(narf_net::iface::LinkDuplex::Half)
        {
            return TestResult::Fail("100M half-duplex STATUS word decoded wrong");
        }
        // SPEED 00b, FD clear: 10 Mb/s half duplex.
        let up_10m = igb_link_sample_from_status(STATUS_LU);
        if !up_10m.carrier
            || up_10m.speed_mbps != Some(10)
            || up_10m.duplex != Some(narf_net::iface::LinkDuplex::Half)
        {
            return TestResult::Fail("10M STATUS word decoded wrong");
        }
        // LU clear, whatever the speed field says: DOWN, no speed.
        let down = igb_link_sample_from_status(STATUS_FD | STATUS_SPEED_1000);
        if down.carrier || down.speed_mbps.is_some() {
            return TestResult::Fail("link-down STATUS word must decode DOWN");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_status_link_sample);
    /// In-memory register bank for the PM fixtures: 24 KiB of BAR0
    /// window, covering every register the suspend/resume plans
    /// touch (highest is WUS at 0x5810). Device behaviour the plans
    /// poll on is modelled, not stubbed: an MDIC write completes
    /// synchronously (READY set, as QEMU does — see `phy_write`),
    /// and a queue-enable write reflects at once unless the bank is
    /// told the queue is stuck, in which case ENABLE never reflects.
    struct FakeBank {
        regs: core::cell::RefCell<alloc::vec::Vec<u32>>,
        stuck_queue: core::cell::Cell<bool>,
    }

    impl FakeBank {
        fn new() -> Self {
            Self {
                regs: core::cell::RefCell::new(alloc::vec![0u32; 0x6000 / 4]),
                stuck_queue: core::cell::Cell::new(false),
            }
        }
        fn value(&self, offset: u64) -> u32 {
            self.regs
                .borrow()
                .get((offset / 4) as usize)
                .copied()
                .unwrap_or(0)
        }
        fn mdic_cmd(data: u16) -> u32 {
            (data as u32) | super::MDIC_PHY_ADDR | super::MDIC_OP_WRITE
        }
    }

    impl super::pm::RegBank for FakeBank {
        fn read32(&self, offset: u64) -> u32 {
            self.value(offset)
        }
        fn write32(&self, offset: u64, value: u32) {
            let q0 = super::queue_regs(0);
            let mut value = value;
            if offset == super::REG_MDIC {
                // Synchronous MDIC completion (QEMU behaviour).
                value |= super::MDIC_READY;
            }
            if self.stuck_queue.get() && (offset == q0.txdctl || offset == q0.rxdctl) {
                value &= !super::QUEUE_ENABLE;
            }
            if let Some(slot) = self.regs.borrow_mut().get_mut((offset / 4) as usize) {
                *slot = value;
            }
        }
        fn wait(&self, _us: u64, mut ready: impl FnMut() -> bool) -> bool {
            ready()
        }
    }

    fn smoke_igb_pm_suspend_unarmed_powers_phy_down() -> TestResult {
        let bank = FakeBank::new();
        let none = super::WolFilters {
            link_change: false,
            magic: false,
            directed_exact: false,
            multicast: false,
            broadcast: false,
        };
        let program = super::wol_suspend_program(none, false, false);
        if !program.power_down_link || program.wufc != 0 {
            return TestResult::Fail("igb unarmed suspend program did not select power-down");
        }
        super::pm::suspend_plan(&bank, &program, super::rctl_bsize(super::mtu::STD_MTU));
        let q0 = super::queue_regs(0);
        if bank.value(super::REG_IMC) != !0u32 || bank.value(super::REG_EIMC) != !0u32 {
            return TestResult::Fail("igb suspend did not mask interrupts");
        }
        if bank.value(q0.txdctl) != 0 || bank.value(q0.rxdctl) != 0 {
            return TestResult::Fail("igb suspend did not disable queue 0");
        }
        if bank.value(super::REG_TCTL) != super::TCTL_SUSPEND_OFF
            || bank.value(super::REG_RCTL) != super::RCTL_SUSPEND_OFF
        {
            return TestResult::Fail("igb suspend did not stop DMA with the suspend words");
        }
        if bank.value(super::REG_WUC) != 0 || bank.value(super::REG_WUFC) != 0 {
            return TestResult::Fail("igb unarmed suspend left WoL filters armed");
        }
        // FakeBank models synchronous MDIC completion: write32 ORs MDIC_READY
        // into the stored word, so expect the completed-transaction word.
        if bank.value(super::REG_MDIC)
            != FakeBank::mdic_cmd(super::PHY_BMCR_PWRDOWN) | super::MDIC_READY
        {
            return TestResult::Fail("igb unarmed suspend did not power the PHY down");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/igb",
        smoke_igb_pm_suspend_unarmed_powers_phy_down
    );

    fn smoke_igb_pm_suspend_armed_keeps_receive() -> TestResult {
        let bank = FakeBank::new();
        let program = super::wol_suspend_program(super::WolFilters::magic_only(), false, false);
        if program.wufc != super::WUFC_MAG || program.power_down_link {
            return TestResult::Fail("igb armed suspend program did not select magic-only");
        }
        super::pm::suspend_plan(&bank, &program, super::rctl_bsize(super::mtu::STD_MTU));
        if bank.value(super::REG_RCTL) != super::RCTL_SUSPEND_ARMED {
            return TestResult::Fail("igb armed suspend did not keep receive on");
        }
        if bank.value(super::REG_CTRL) & super::CTRL_ADVD3WUC == 0 {
            return TestResult::Fail("igb armed suspend did not set CTRL.ADVD3WUC");
        }
        if bank.value(super::REG_WUC) != super::WUC_PME_EN
            || bank.value(super::REG_WUFC) != super::WUFC_MAG
        {
            return TestResult::Fail("igb armed suspend did not program WUC/WUFC");
        }
        if bank.value(super::REG_MDIC) == FakeBank::mdic_cmd(super::PHY_BMCR_PWRDOWN) {
            return TestResult::Fail("igb armed suspend powered the PHY down");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_pm_suspend_armed_keeps_receive);

    fn smoke_igb_pm_resume_renegotiates_and_unmasks() -> TestResult {
        let mtu = super::mtu::mtu_transition(super::mtu::STD_MTU)
            .expect("standard MTU is always in range");
        let rings = super::pm::RingBases {
            tx: 0x1_2345_6000,
            rx: 0x7000,
        };
        let bank = FakeBank::new();
        let none = super::WolFilters {
            link_change: false,
            magic: false,
            directed_exact: false,
            multicast: false,
            broadcast: false,
        };
        super::pm::suspend_plan(
            &bank,
            &super::wol_suspend_program(none, false, false),
            super::rctl_bsize(super::mtu::STD_MTU),
        );
        if super::pm::resume_plan(&bank, true, false, &mtu, rings).is_err() {
            return TestResult::Fail("igb resume failed on a reflecting queue");
        }
        let q0 = super::queue_regs(0);
        if bank.value(super::REG_WUS) != super::wus_clear_word()
            || bank.value(super::REG_WUC) != 0
            || bank.value(super::REG_WUFC) != 0
        {
            return TestResult::Fail("igb resume did not clear wake status");
        }
        let anrestart = super::PHY_BMCR_ANENABLE | super::PHY_BMCR_ANRESTART;
        // As above: the stored word carries MDIC_READY from synchronous
        // completion, so expect the completed-transaction word.
        if bank.value(super::REG_MDIC) != FakeBank::mdic_cmd(anrestart) | super::MDIC_READY {
            return TestResult::Fail("igb resume did not re-kick the PHY (AN restart)");
        }
        if bank.value(q0.tdbal) != 0x2345_6000
            || bank.value(q0.tdbah) != 0x1
            || bank.value(q0.tdlen) != (super::TX_RING_LEN * 16) as u32
            || bank.value(q0.tdh) != 0
            || bank.value(q0.tdt) != 0
        {
            return TestResult::Fail("igb resume did not reprogram the TX ring");
        }
        if bank.value(q0.rdbal) != 0x7000
            || bank.value(q0.rdbah) != 0
            || bank.value(q0.rdlen) != (super::RX_RING_LEN * 16) as u32
            || bank.value(q0.rdh) != 0
            || bank.value(q0.rdt) != (super::RX_RING_LEN - 1) as u32
        {
            return TestResult::Fail("igb resume did not reprogram the RX ring");
        }
        if bank.value(super::REG_RCTL) & super::RCTL_EN == 0
            || bank.value(super::REG_TCTL) & super::TCTL_EN == 0
        {
            return TestResult::Fail("igb resume did not restore RCTL/TCTL");
        }
        // Long packet enable (Linux `igb_setup_rctl`): without it the
        // MAC drops frames over 1522 bytes whatever RLPML says.
        if bank.value(super::REG_RCTL) & 0x20 == 0 {
            return TestResult::Fail("igb resume left RCTL.LPE clear");
        }
        if !super::queue_enable_reflected(bank.value(q0.txdctl))
            || !super::queue_enable_reflected(bank.value(q0.rxdctl))
        {
            return TestResult::Fail("igb resume did not re-enable queue 0");
        }
        if bank.value(super::REG_IMS) != super::IMS_DEFAULT {
            return TestResult::Fail("igb resume did not unmask MSI-X");
        }
        // Polled device: no vector bound, mask stays as suspend left it.
        let polled = FakeBank::new();
        super::pm::suspend_plan(
            &polled,
            &super::wol_suspend_program(none, false, false),
            super::rctl_bsize(super::mtu::STD_MTU),
        );
        if super::pm::resume_plan(&polled, false, false, &mtu, rings).is_err()
            || polled.value(super::REG_IMS) != 0
        {
            return TestResult::Fail("igb resume armed IMS on a polled device");
        }
        // VT allocated: mailbox cause re-armed alongside IMS.
        let vt = FakeBank::new();
        super::pm::suspend_plan(
            &vt,
            &super::wol_suspend_program(none, false, false),
            super::rctl_bsize(super::mtu::STD_MTU),
        );
        if super::pm::resume_plan(&vt, true, true, &mtu, rings).is_err()
            || vt.value(super::REG_IMS) != super::IMS_DEFAULT | super::IMS_VMMB
            || vt.value(super::vmdq::REG_MBVFIMR) != super::vmdq::MBVFIMR_ALL_VFS
        {
            return TestResult::Fail("igb resume did not re-arm the VT mailbox cause");
        }
        // Stuck queue: handshake never reflects, resume fails closed
        // before unmasking.
        let stuck = FakeBank::new();
        stuck.stuck_queue.set(true);
        super::pm::suspend_plan(
            &stuck,
            &super::wol_suspend_program(none, false, false),
            super::rctl_bsize(super::mtu::STD_MTU),
        );
        if super::pm::resume_plan(&stuck, true, false, &mtu, rings).is_ok()
            || stuck.value(super::REG_IMS) != 0
        {
            return TestResult::Fail("igb resume unmasked MSI-X with a stuck queue");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/igb",
        smoke_igb_pm_resume_renegotiates_and_unmasks
    );

    fn smoke_igb_rx_wb_sample_never_mixes_occupants() -> TestResult {
        // An armed RX slot holds the read format (packet buffer address,
        // zero header address) until the chip overwrites it with the
        // write-back, and the host may be sampling the slot at that moment.
        // Model the chip posting the WHOLE write-back after each possible
        // number of host loads. Whatever the interleaving, a sample that
        // reports DD must be the write-back in full: with the armed slot's
        // fields under a fresh DD the driver delivers a frame of the wrong
        // length.
        const ARMED_ADDR: u64 = 0x0000_0001_2345_6000;
        const NEW_LOWER: u64 = 0x5EED_CAFE_0000_0321;
        const NEW_LEN: u16 = 0x05EA;
        const NEW_VLAN: u16 = 0x0123;
        // Datasheet write-back qword 1: status/error at bytes 8..11
        // (DD bit 0, EOP bit 1), length at 12..13, VLAN tag at 14..15.
        let old = [ARMED_ADDR, 0u64];
        let new = [
            NEW_LOWER,
            0x3 | ((NEW_LEN as u64) << 32) | ((NEW_VLAN as u64) << 48),
        ];

        for post_after in 0..=2usize {
            let slot = core::cell::Cell::new(old);
            let loads = core::cell::Cell::new(0usize);
            let sampled = AdvRxDescWb::sample(|word| {
                if loads.get() == post_after {
                    slot.set(new);
                }
                loads.set(loads.get() + 1);
                slot.get()[word]
            });
            let Some(desc) = sampled else {
                // Not completed yet: the driver polls again.
                if post_after == 0 {
                    return TestResult::Fail("a write-back posted before the sample read as armed");
                }
                if loads.get() != 1 {
                    return TestResult::Fail("an incomplete slot was read past its DD word");
                }
                continue;
            };
            if loads.get() != 2 {
                return TestResult::Fail("a completed sample is not exactly two qword loads");
            }
            if desc.status_error != 0x3 || desc.length != NEW_LEN || desc.vlan != NEW_VLAN {
                return TestResult::Fail("fresh DD sampled with a stale length or VLAN tag");
            }
            if desc.lower != NEW_LOWER {
                return TestResult::Fail("fresh DD sampled with the armed slot's qword 0");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/igb",
        smoke_igb_rx_wb_sample_never_mixes_occupants
    );

    /// The receive pump is the softirq model's (`narf_net::napi`): an
    /// Interactive-class pump with a Default-class deferral task, both on
    /// the CPU the device's vector is delivered to.
    fn smoke_igb_softirq_pump_runs_like_napi() -> TestResult {
        use narf_scheduler::affinity::{Affinity, CpuId};
        use narf_scheduler::SchedClass;
        let (pump, deferral) = super::rx_task_specs(2);
        if pump.class != SchedClass::Interactive || pump.affinity != Affinity::pinned(CpuId(2)) {
            return TestResult::Fail("the receive pump does not run ahead of its CPU's tasks");
        }
        let Some(deferral) = deferral else {
            return TestResult::Fail("the receive pump has no deferral task");
        };
        if deferral.class != SchedClass::Default || deferral.affinity != pump.affinity {
            return TestResult::Fail("the deferral task is not Default class on the pump's CPU");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/igb-softirq",
        smoke_igb_softirq_pump_runs_like_napi
    );
}

/// igb PTP clock registers (Linux `igb_ptp.c`, I210/I350 family):
/// the same SYSTIM block the igc driver already drives at
/// `0xb600..0xb60c`. This is the pure codec half of registering
/// an igb PHC (#4076): register offsets, the latched
/// seconds/nanoseconds split, and the TIMINCA frequency word.
/// Wired to `narf_time::phc::register` at probe (#4076); TX/RX
/// TX/RX capture delivers through the TSYNC register pair.
pub mod ptp_codec {
    /// `SYSTIML`: nanoseconds, reading it latches `SYSTIMH`.
    pub const REG_SYSTIML: u64 = 0xb600;
    /// `SYSTIMH`: seconds.
    pub const REG_SYSTIMH: u64 = 0xb604;
    /// `TIMINCA`: increment attributes (rate + sign).
    pub const REG_TIMINCA: u64 = 0xb608;
    /// `TSYNCTXCTL`: TX timestamp control (igc programs 0xb614).
    pub const REG_TSYNCTXCTL: u64 = 0xb614;
    /// `TSYNCRXCTL`: RX timestamp control (igc programs 0xb620).
    pub const REG_TSYNCRXCTL: u64 = 0xb620;
    /// `TXSTMPL`: captured TX timestamp, nanoseconds.
    pub const REG_TXSTMPL: u64 = 0xb618;
    /// `TXSTMPH`: captured TX timestamp, seconds; reading clears valid.
    pub const REG_TXSTMPH: u64 = 0xb61c;
    /// `RXSTMPL`: captured RX timestamp, nanoseconds.
    pub const REG_RXSTMPL: u64 = 0xb624;
    /// `RXSTMPH`: captured RX timestamp, seconds; reading clears valid.
    pub const REG_RXSTMPH: u64 = 0xb628;
    /// `TSYNCTXCTL.VALID` / `TSYNCRXCTL.VALID`: stamp captured.
    pub const TSYNC_VALID: u32 = 1 << 0;
    /// `TSYNCTXCTL.ENABLED` / `TSYNCRXCTL.ENABLED`.
    pub const TSYNC_ENABLED: u32 = 1 << 4;
    /// `TSYNCRXCTL.TYPE_ALL`: timestamp every RX frame.
    pub const TSYNCRXCTL_TYPE_ALL: u32 = 0x08;

    /// Largest |ppb| the TIMINCA encoding accepts (igc bound).
    pub const MAX_PPB: u32 = 62_499_999;

    /// Split a nanosecond clock reading into the SYSTIML/SYSTIMH
    /// pair; `None` past the 32-bit seconds field.
    pub fn systim_split(ns: u64) -> Option<(u32, u32)> {
        let sec = ns / 1_000_000_000;
        if sec > u64::from(u32::MAX) {
            return None;
        }
        Some(((ns % 1_000_000_000) as u32, sec as u32))
    }

    /// Join a SYSTIML/SYSTIMH pair; `None` when the nanoseconds
    /// field is out of range (clock unavailable / floating bus).
    pub fn systim_join(ns_field: u32, sec_field: u32) -> Option<u64> {
        if ns_field >= 1_000_000_000 {
            return None;
        }
        Some(u64::from(sec_field) * 1_000_000_000 + u64::from(ns_field))
    }

    /// TIMINCA word for a frequency adjustment in ppb, sign in
    /// bit 31 (the igc `frequency` encoding); `None` out of range.
    pub fn timinca_word(ppb: i32) -> Option<u32> {
        if ppb.unsigned_abs() > MAX_PPB {
            return None;
        }
        let rate = (u64::from(ppb.unsigned_abs()) * 1_073_741_824 / 78_125_000) as u32;
        Some(rate | if ppb < 0 { 0x8000_0000 } else { 0 })
    }
}

#[cfg(test)]
mod lanef_igb_ptp_tests {
    use super::ptp_codec::*;

    #[test]
    fn systim_round_trip_and_range() {
        assert_eq!(systim_split(1_500_000_001), Some((500_000_001, 1)));
        assert_eq!(systim_join(500_000_001, 1), Some(1_500_000_001));
        assert_eq!(systim_join(1_000_000_000, 1), None);
        assert_eq!(systim_split(u64::MAX), None);
    }

    #[test]
    fn timinca_sign_and_range() {
        assert_eq!(timinca_word(0), Some(0));
        assert!(timinca_word(-1).is_some_and(|w| w & 0x8000_0000 != 0));
        assert_eq!(timinca_word(62_500_000), None);
        assert_eq!(REG_SYSTIML + 4, REG_SYSTIMH);
    }
}
