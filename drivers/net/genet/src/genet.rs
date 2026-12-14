// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/net/ethernet/broadcom/genet/bcmgenet.h (GPL-2.0-only)
//   Register offsets and bit definitions.
// - drivers/net/ethernet/broadcom/genet/bcmgenet.c (GPL-2.0-only)
//   64-byte status-block enable (init_umac), TX checksum-info
//   encoding (bcmgenet_put_tx_csum) and feature set: NETIF_F_HW_CSUM
//   + NETIF_F_RXCSUM, no TSO.
// - arch/arm/boot/dts/broadcom/bcm2711.dtsi, bcm2711-rpi-4-b.dts
//   (GPL-2.0) Node shapes and values mirrored in the fixture tests.
// U-Boot source for portions of this file:
// - drivers/net/bcmgenet.c (GPL-2.0+), GENETv5 on the Raspberry Pi 4,
//   itself derived from the Linux driver. Bring-up, ring-init, MDIO
//   and descriptor sequences follow it.
// Modified for NARF. Attribution updated 2026-12-13.

//! Broadcom GENET v5 Ethernet MAC — BCM2711 (Raspberry Pi 4),
//! issue #3570 (tracker #3565).
//!
//! The hardware supports 16 priority queues plus one default queue
//! for both RX and TX, with 256 DMA descriptors per direction
//! living in MMIO registers. Like U-Boot's Pi 4 driver this slice
//! uses the simplest setup Linux also supports: every descriptor
//! assigned to the default queue (16), RGMII/RGMII-RXID to the
//! external GPHY, Clause-22 MDIO through `UMAC_MDIO_CMD`, and
//! INTRL2 interrupt handling with a NAPI poll. The DT `interrupts`
//! (GIC_SPI 157/158) resolve through the interrupt-parent chain
//! and are bound to dispatch vectors at probe with
//! `IRQF_NO_AUTOEN`; the lines are unmasked at the GIC only after
//! both INTRL2 instances are masked and cleared and the one
//! source set this datapath can quiesce — default-queue RX/TX DMA
//! done on INTRL2_0 — is armed, exactly the order Linux
//! `bcmgenet_intr_disable` / `init_umac` / `bcmgenet_open` use.
//! INTRL2_1 carries the priority queues 0–15, none of which are
//! assigned descriptors here, so it stays fully masked (its GIC
//! line is enabled, as Linux requests both IRQs, but no source
//! can assert it). The hard-IRQ handler masks the DMA-done bits
//! and clears the latched status before returning, then the NAPI
//! pump polls the ring under the shared softirq budget and
//! re-arms the bits on completion (`bcmgenet_isr0` →
//! `bcmgenet_rx_poll` / `bcmgenet_tx_poll`). If the INTRL2_0 line
//! cannot be bound the sources stay masked and the pump falls
//! back to timed polling, so a binding failure degrades latency,
//! never correctness.
//!
//! Checksum offload follows Linux `bcmgenet` (`NETIF_F_HW_CSUM`):
//! the 64-byte status blocks are always enabled in both directions
//! (`RBUF_64B_EN` / `TBUF_64B_EN`, as Linux `init_umac` does), so
//! every TX buffer starts with a zeroed transmit status block
//! (carrying `tx_csum_info` when the stack requests L4 checksum
//! offload, with `DMA_TX_DO_CSUM` in the descriptor) and every RX
//! buffer starts with the receive status block plus the 2-byte
//! alignment prefix. The interface advertises `tx_checksum` only:
//! the receive path delivers plain frame slices with no `RxMeta`
//! channel, so RX checksum results cannot reach the stack and
//! `rx_checksum` stays unadvertised rather than claimed. GENET has
//! no hardware TSO in Linux (TCP segmentation is software GSO
//! there), so a `tso_mss` request is rejected, never silently
//! sent unsegmented; likewise VLAN insertion and SCTP CRC.
//!
//! What this slice does not do, by design:
//! - Multi-queue, RSS, TSO (no such GENET hardware feature in
//!   Linux), VLAN filtering/insertion, WoL, EEE, pause/flow-control
//!   programming beyond the ring-init thresholds U-Boot programs.
//! - A shared MDIO framework (#1056): the MDIO transport here
//!   implements the net-core [`Phy`] trait for this MAC only.
//! - DT `dma-ranges` translation: DMA buffers are allocated below
//!   4 GiB and descriptor addresses are their DMA addresses,
//!   identity-mapped, matching U-Boot on the BCM2711 (whose `scb`
//!   DMA window is identity for RAM). A non-identity window would
//!   need the allocator constrained to it; that is not modelled,
//!   so buffers are kept in the low 4 GiB every BCM2711 window
//!   describes.
//! - MAC address from NVMEM/OTP: the DT `mac-address` /
//!   `local-mac-address` property wins, then the address firmware
//!   left in `UMAC_MAC0/1`; neither valid fails probe rather than
//!   inventing an address.
//! - Hardware validation: fixture-validated only. No QEMU GENET
//!   model is assumed and none was run.

use core::sync::atomic::{compiler_fence, Ordering};

use alloc::sync::Arc;
use narf_bus::MmioRegion;
use narf_firmware_fdt as fdt;
use narf_io::{alloc_coherent_masked, DmaBuffer};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::phy::{phy_id_valid, Phy, PhyLink};
use crate::publish::{publish_link, publish_netdev_with_context, IfName, LinkSample};

/// The `of_device_id.compatible` this driver claims (Linux
/// `bcmgenet_of_match` row for the BCM2711).
pub const DT_COMPATIBLE: [&str; 1] = ["brcm,bcm2711-genet-v5"];

// ── Register map (Linux bcmgenet.h / U-Boot bcmgenet.c) ──────────

const GENET_SYS_OFF: u64 = 0x0000;
const SYS_REV_CTRL: u64 = GENET_SYS_OFF;
const SYS_PORT_CTRL: u64 = GENET_SYS_OFF + 0x04;
const PORT_MODE_EXT_GPHY: u32 = 3;
const SYS_RBUF_FLUSH_CTRL: u64 = GENET_SYS_OFF + 0x08;

const GENET_EXT_OFF: u64 = 0x0080;
const EXT_RGMII_OOB_CTRL: u64 = GENET_EXT_OFF + 0x0c;
const RGMII_LINK: u32 = 1 << 4;
const OOB_DISABLE: u32 = 1 << 5;
const RGMII_MODE_EN: u32 = 1 << 6;
const ID_MODE_DIS: u32 = 1 << 16;

/// INTRL2 interrupt-controller blocks (Linux `GENET_INTRL2_0_OFF`
/// / `GENET_INTRL2_1_OFF`). Instance 0 carries the MAC and
/// default-queue (16) DMA events; instance 1 carries the
/// priority-queue 0–15 DMA events, unused by this datapath.
const GENET_INTRL2_0_OFF: u64 = 0x0200;
const GENET_INTRL2_1_OFF: u64 = 0x0240;
/// INTRL2 register offsets within either instance (Linux
/// `INTRL2_CPU_*`): latched status, set/clear, mask status, and
/// the write-1-to-mask / write-1-to-unmask registers.
const INTRL2_CPU_STAT: u64 = 0x00;
const INTRL2_CPU_CLEAR: u64 = 0x08;
const INTRL2_CPU_MASK_STATUS: u64 = 0x0c;
const INTRL2_CPU_MASK_SET: u64 = 0x10;
const INTRL2_CPU_MASK_CLEAR: u64 = 0x14;
/// INTRL2_0 default-queue DMA-done bits (Linux
/// `UMAC_IRQ_RXDMA_DONE` = `UMAC_IRQ_RXDMA_MBDONE`,
/// `UMAC_IRQ_TXDMA_DONE` = `UMAC_IRQ_TXDMA_MBDONE`): the mbuf-done
/// threshold crossing, programmed to one frame per interrupt in
/// ring init. The PDONE/BDONE bits are not enabled, as in Linux.
const UMAC_IRQ_RXDMA_DONE: u32 = 1 << 13;
const UMAC_IRQ_TXDMA_DONE: u32 = 1 << 16;
/// Every INTRL2_0 source this driver arms. Link/PHY-detect, WoL
/// and MDIO events stay masked: link is observed by polling the
/// PHY (the pump's fallback cadence) and WoL/EEE are out of
/// scope, so no enabled source lacks a quiesce path.
const INTRL2_0_ENABLE: u32 = UMAC_IRQ_RXDMA_DONE | UMAC_IRQ_TXDMA_DONE;

const GENET_RBUF_OFF: u64 = 0x0300;
const RBUF_CTRL: u64 = GENET_RBUF_OFF;
/// Receive status block enable (Linux `RBUF_64B_EN`).
const RBUF_64B_EN: u32 = 1 << 0;
const RBUF_ALIGN_2B: u32 = 1 << 1;
const RBUF_TBUF_SIZE_CTRL: u64 = GENET_RBUF_OFF + 0xb4;

/// Transmit-buffer block (Linux GENET v5 `tbuf_offset`) and its
/// control register; `TBUF_64B_EN` enables the transmit status
/// block Linux `init_umac` turns on unconditionally.
const GENET_TBUF_OFF: u64 = 0x0600;
const TBUF_CTRL: u64 = GENET_TBUF_OFF;
const TBUF_64B_EN: u32 = 1 << 0;

const GENET_UMAC_OFF: u64 = 0x0800;
const UMAC_CMD: u64 = GENET_UMAC_OFF + 0x008;
const CMD_TX_EN: u32 = 1 << 0;
const CMD_RX_EN: u32 = 1 << 1;
const UMAC_SPEED_10: u32 = 0;
const UMAC_SPEED_100: u32 = 1;
const UMAC_SPEED_1000: u32 = 2;
const CMD_SPEED_SHIFT: u32 = 2;
const CMD_SPEED_MASK: u32 = 3;
const CMD_SW_RESET: u32 = 1 << 13;
const CMD_LCL_LOOP_EN: u32 = 1 << 15;
const UMAC_MAC0: u64 = GENET_UMAC_OFF + 0x00c;
const UMAC_MAC1: u64 = GENET_UMAC_OFF + 0x010;
const UMAC_MAX_FRAME_LEN: u64 = GENET_UMAC_OFF + 0x014;
const UMAC_TX_FLUSH: u64 = GENET_UMAC_OFF + 0x334;
const UMAC_MIB_CTRL: u64 = GENET_UMAC_OFF + 0x580;
const MIB_RESET_RX: u32 = 1 << 0;
const MIB_RESET_RUNT: u32 = 1 << 1;
const MIB_RESET_TX: u32 = 1 << 2;
const MDIO_CMD: u64 = GENET_UMAC_OFF + 0x614;
const MDIO_START_BUSY: u32 = 1 << 29;
const MDIO_READ_FAIL: u32 = 1 << 28;
const MDIO_RD: u32 = 2 << 26;
const MDIO_WR: u32 = 1 << 26;
const MDIO_PMD_SHIFT: u32 = 21;
const MDIO_REG_SHIFT: u32 = 16;

/// Body(1500) + EH_SIZE(14) + VLANTAG(4) + BRCMTAG(6) + FCS(4) +
/// ENET_PAD(8) — Linux `ENET_MAX_MTU_SIZE`.
const ENET_MAX_MTU_SIZE: u32 = 1500 + 14 + 4 + 6 + 4 + 8;

// ── DMA rings ─────────────────────────────────────────────────────

/// Total buffer descriptors, same for RX and TX (Linux
/// `TOTAL_DESC`).
pub const TOTAL_DESCS: usize = 256;
/// The default queue every descriptor is assigned to (Linux
/// `DESC_INDEX`, U-Boot `DEFAULT_Q`).
pub const DEFAULT_Q: u64 = 16;
const DMA_DESC_SIZE: u64 = 12;
const DMA_DESC_LENGTH_STATUS: u64 = 0x00;
const DMA_DESC_ADDRESS_LO: u64 = 0x04;
const DMA_DESC_ADDRESS_HI: u64 = 0x08;
const GENET_RX_OFF: u64 = 0x2000;
const GENET_RDMA_REG_OFF: u64 = GENET_RX_OFF + TOTAL_DESCS as u64 * DMA_DESC_SIZE;
const GENET_TX_OFF: u64 = 0x4000;
const GENET_TDMA_REG_OFF: u64 = GENET_TX_OFF + TOTAL_DESCS as u64 * DMA_DESC_SIZE;
const DMA_RING_SIZE: u64 = 0x40;
const DMA_RINGS_SIZE: u64 = DMA_RING_SIZE * (DEFAULT_Q + 1);

const TDMA_RING_REG_BASE: u64 = GENET_TDMA_REG_OFF + DEFAULT_Q * DMA_RING_SIZE;
const TDMA_READ_PTR: u64 = TDMA_RING_REG_BASE;
const TDMA_CONS_INDEX: u64 = TDMA_RING_REG_BASE + 0x08;
const TDMA_PROD_INDEX: u64 = TDMA_RING_REG_BASE + 0x0c;
const TDMA_FLOW_PERIOD: u64 = TDMA_RING_REG_BASE + 0x28;
const TDMA_WRITE_PTR: u64 = TDMA_RING_REG_BASE + 0x2c;

const RDMA_RING_REG_BASE: u64 = GENET_RDMA_REG_OFF + DEFAULT_Q * DMA_RING_SIZE;
const RDMA_WRITE_PTR: u64 = RDMA_RING_REG_BASE;
const RDMA_PROD_INDEX: u64 = RDMA_RING_REG_BASE + 0x08;
const RDMA_CONS_INDEX: u64 = RDMA_RING_REG_BASE + 0x0c;
const RDMA_XON_XOFF_THRESH: u64 = RDMA_RING_REG_BASE + 0x28;
const RDMA_READ_PTR: u64 = RDMA_RING_REG_BASE + 0x2c;

/// Per-ring register offsets shared by RDMA/TDMA ring blocks.
const DMA_RING_BUF_SIZE: u64 = 0x10;
const DMA_START_ADDR: u64 = 0x14;
const DMA_END_ADDR: u64 = 0x1c;
const DMA_MBUF_DONE_THRESH: u64 = 0x24;

const TDMA_REG_BASE: u64 = GENET_TDMA_REG_OFF + DMA_RINGS_SIZE;
const RDMA_REG_BASE: u64 = GENET_RDMA_REG_OFF + DMA_RINGS_SIZE;
const DMA_RING_CFG: u64 = 0x00;
const DMA_CTRL: u64 = 0x04;
const DMA_SCB_BURST_SIZE: u64 = 0x0c;

const DMA_EN: u32 = 1 << 0;
const DMA_RING_BUF_EN_SHIFT: u32 = 1;
const DMA_RING_SIZE_SHIFT: u32 = 16;
/// BCM2711 burst length (Linux `bcm2711_plat_data`
/// `dma_max_burst_length`, U-Boot `DMA_MAX_BURST_LENGTH`).
const DMA_MAX_BURST_LENGTH: u32 = 0x8;
const DMA_FC_THRESH_HI: u32 = (TOTAL_DESCS as u32) >> 4;
const DMA_FC_THRESH_LO: u32 = 5;

// Descriptor length/status bits (low half; length in high half).
const DMA_BUFLENGTH_MASK: u32 = 0x0fff;
const DMA_BUFLENGTH_SHIFT: u32 = 16;
const DMA_OWN: u32 = 0x8000;
const DMA_EOP: u32 = 0x4000;
const DMA_SOP: u32 = 0x2000;
const DMA_TX_APPEND_CRC: u32 = 0x0040;
/// Ask the MAC to insert the L4 checksum described by the
/// transmit status block (Linux `DMA_TX_DO_CSUM`).
const DMA_TX_DO_CSUM: u32 = 0x0010;
const DMA_TX_QTAG_SHIFT: u32 = 7;
/// RX error bits in the descriptor status low half (Linux
/// `DMA_RX_RXER | DMA_RX_CRC_ERROR | DMA_RX_OV`).
const DMA_RX_ERROR_MASK: u32 = 0x0004 | 0x0002 | 0x0001;

/// Per-descriptor buffer size (Linux/U-Boot `RX_BUF_LENGTH`); TX
/// buffers use the same size, so one frame per descriptor. The
/// slot holds the status block plus one frame, so the largest
/// frame is `BUF_LENGTH - STATUS_64_LEN` (TX) — still above the
/// 1514-byte Ethernet maximum this driver programs.
pub const BUF_LENGTH: usize = 2048;
/// The 64-byte receive/transmit status block (Linux
/// `struct status_64`) prepended to every frame in both
/// directions once `RBUF_64B_EN` / `TBUF_64B_EN` are set.
pub const STATUS_64_LEN: usize = 64;
/// Offset of `tx_csum_info` inside `struct status_64` (after
/// `length_status`, `ext_status`, `rx_csum` and nine unused
/// words).
const TX_CSUM_INFO_OFF: usize = 48;
/// `tx_csum_info` fields (Linux `STATUS_TX_CSUM_*`): checksum
/// start offset in the high half, checksum field offset in the
/// low half, the UDP protocol flag, and the length-valid bit
/// Linux sets for TCP and UDP.
const STATUS_TX_CSUM_START_SHIFT: u32 = 16;
const STATUS_TX_CSUM_PROTO_UDP: u32 = 0x8000;
const STATUS_TX_CSUM_LV: u32 = 0x8000_0000;
/// Bytes before the frame in an RX buffer: the receive status
/// block plus the 2-byte `RBUF_ALIGN_2B` prefix (Linux
/// `GENET_RSB_PAD`). The descriptor length includes both.
pub const RX_BUF_OFFSET: usize = STATUS_64_LEN + 2;
/// DMA allocation mask: buffers stay below 4 GiB (see module docs).
const GENET_DMA_MASK: u64 = 0xFFFF_FFFF;

// ── Pure encoders/decoders (fixture-validated) ────────────────────

/// `UMAC_MAC0`/`UMAC_MAC1` packing (U-Boot
/// `bcmgenet_gmac_write_hwaddr`).
pub const fn mac_regs(mac: [u8; 6]) -> (u32, u32) {
    let mac0 =
        ((mac[0] as u32) << 24) | ((mac[1] as u32) << 16) | ((mac[2] as u32) << 8) | mac[3] as u32;
    let mac1 = ((mac[4] as u32) << 8) | mac[5] as u32;
    (mac0, mac1)
}

/// Inverse of [`mac_regs`]: the address firmware left in the MAC.
pub const fn mac_from_regs(mac0: u32, mac1: u32) -> [u8; 6] {
    [
        (mac0 >> 24) as u8,
        (mac0 >> 16) as u8,
        (mac0 >> 8) as u8,
        mac0 as u8,
        (mac1 >> 8) as u8,
        mac1 as u8,
    ]
}

/// `is_valid_ether_addr`: unicast and not all-zero.
pub const fn mac_valid(mac: [u8; 6]) -> bool {
    (mac[0] & 1) == 0 && (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0
}

/// `UMAC_CMD` speed field for a negotiated rate; `None` for a rate
/// GENET v5 cannot express (U-Boot `bcmgenet_adjust_link` rejects
/// anything but 10/100/1000).
pub const fn umac_speed(speed_mbps: u32) -> Option<u32> {
    match speed_mbps {
        10 => Some(UMAC_SPEED_10),
        100 => Some(UMAC_SPEED_100),
        1000 => Some(UMAC_SPEED_1000),
        _ => None,
    }
}

/// MDIO read command word before `MDIO_START_BUSY` is set
/// (U-Boot `bcmgenet_mdio_read`).
pub const fn mdio_read_cmd(phy: u8, reg: u8) -> u32 {
    MDIO_RD | ((phy as u32) << MDIO_PMD_SHIFT) | ((reg as u32) << MDIO_REG_SHIFT)
}

/// MDIO write command word before `MDIO_START_BUSY` is set
/// (U-Boot `bcmgenet_mdio_write`).
pub const fn mdio_write_cmd(phy: u8, reg: u8, value: u16) -> u32 {
    MDIO_WR | ((phy as u32) << MDIO_PMD_SHIFT) | ((reg as u32) << MDIO_REG_SHIFT) | value as u32
}

/// TX descriptor length/status for one whole frame in one
/// descriptor: status-block-plus-frame length, the default-queue
/// tag `0x3f`, append-CRC, SOP+EOP, and `DMA_TX_DO_CSUM` when
/// `do_csum` (Linux `bcmgenet_xmit` sets it for
/// `CHECKSUM_PARTIAL`). `None` when the frame cannot fit one
/// descriptor buffer alongside its status block.
pub const fn tx_desc_status(len: usize, do_csum: bool) -> Option<u32> {
    if len == 0 || len > BUF_LENGTH - STATUS_64_LEN {
        return None;
    }
    let csum = if do_csum { DMA_TX_DO_CSUM } else { 0 };
    Some(
        (((len + STATUS_64_LEN) as u32) << DMA_BUFLENGTH_SHIFT)
            | (0x3f << DMA_TX_QTAG_SHIFT)
            | DMA_TX_APPEND_CRC
            | csum
            | DMA_SOP
            | DMA_EOP,
    )
}

/// The `tx_csum_info` word for a frame whose L4 checksum field
/// carries the stack's pseudo-header seed (Linux
/// `bcmgenet_put_tx_csum`): checksum-start and checksum-field
/// offsets from the frame start, length-valid, plus the UDP
/// protocol flag for UDP. `None` — the caller must reject the
/// offload request rather than send a partial checksum — for
/// anything the MAC cannot be pointed at safely: non-IP or
/// VLAN-stacked beyond one tag, IPv4 fragments, IPv6 extension
/// headers (next-header is not TCP/UDP), a protocol that does
/// not match `kind`, SCTP, or a truncated header.
pub fn tx_csum_info(frame: &[u8], kind: narf_net::L4CsumKind) -> Option<u32> {
    let ethertype = u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]);
    let (eth, ethertype) = match ethertype {
        0x8100 | 0x88a8 => (18, u16::from_be_bytes([*frame.get(16)?, *frame.get(17)?])),
        _ => (14, ethertype),
    };
    let (l4, proto) = match ethertype {
        0x0800 => {
            let ihl = usize::from(frame.get(eth)? & 0x0f) * 4;
            if ihl < 20 {
                return None;
            }
            // Fragmented datagrams have no complete L4 header to
            // checksum in the first fragment's terms; Linux never
            // offers CHECKSUM_PARTIAL for them.
            let frag = u16::from_be_bytes([*frame.get(eth + 6)?, *frame.get(eth + 7)?]);
            if frag & 0x3fff != 0 {
                return None;
            }
            (eth + ihl, *frame.get(eth + 9)?)
        }
        0x86dd => (eth + 40, *frame.get(eth + 6)?),
        _ => return None,
    };
    let (field, udp) = match (kind, proto) {
        (narf_net::L4CsumKind::Tcp, 6) => (l4 + 16, false),
        (narf_net::L4CsumKind::Udp, 17) => (l4 + 6, true),
        _ => return None,
    };
    if frame.len() < field + 2 || l4 > 0x7fff || field > 0x7fff {
        return None;
    }
    let mut info = STATUS_TX_CSUM_LV | ((l4 as u32) << STATUS_TX_CSUM_START_SHIFT) | field as u32;
    if udp {
        info |= STATUS_TX_CSUM_PROTO_UDP;
    }
    Some(info)
}

/// RX descriptor length/status arming one empty buffer for the
/// hardware (U-Boot `rx_descs_init`).
pub const fn rx_desc_status() -> u32 {
    ((BUF_LENGTH as u32) << DMA_BUFLENGTH_SHIFT) | DMA_OWN
}

/// Frame length from a completed RX descriptor, or `None` for a
/// descriptor that is not one whole error-free frame: error bits
/// set, SOP/EOP not both set, or a length outside
/// `(RX_BUF_OFFSET, BUF_LENGTH]`. The returned length excludes
/// the status block and the `RBUF_ALIGN_2B` prefix.
pub const fn rx_frame_len(status: u32) -> Option<usize> {
    if status & DMA_RX_ERROR_MASK != 0 || status & (DMA_SOP | DMA_EOP) != (DMA_SOP | DMA_EOP) {
        return None;
    }
    let len = ((status >> DMA_BUFLENGTH_SHIFT) & DMA_BUFLENGTH_MASK) as usize;
    if len <= RX_BUF_OFFSET || len > BUF_LENGTH {
        return None;
    }
    Some(len - RX_BUF_OFFSET)
}

/// Descriptors free for TX given the producer/consumer indices
/// (both free-running 16-bit counters; U-Boot compares them
/// masked). One descriptor is kept empty so full ≠ empty.
pub const fn tx_free(prod: u32, cons: u32) -> usize {
    let used = (prod.wrapping_sub(cons) & 0xffff) as usize;
    let capped = if used < TOTAL_DESCS - 1 {
        used
    } else {
        TOTAL_DESCS - 1
    };
    TOTAL_DESCS.saturating_sub(1).saturating_sub(capped)
}

/// GENET major revision from `SYS_REV_CTRL`; v5 silicon reports 6
/// (U-Boot `bcmgenet_eth_probe`).
pub const fn rev_is_v5(sys_rev_ctrl: u32) -> bool {
    (sys_rev_ctrl >> 24) & 0x0f == 6
}

// ── INTRL2 handling (Linux bcmgenet_intr_disable / isr0 / isr1) ──

/// The unmasked latched events of one INTRL2 instance: Linux
/// reads `INTRL2_CPU_STAT & ~INTRL2_CPU_MASK_STATUS` in both ISRs,
/// so a bit latched while masked never schedules work.
pub const fn intrl2_status(stat: u32, mask_status: u32) -> u32 {
    stat & !mask_status
}

/// Linux `bcmgenet_intr_disable`: mask every source of both
/// instances, clear every latched event, then write 0 to
/// mask-clear (the sequence as Linux writes it). Run before the
/// DMA/MAC enables in bring-up, so no level source can assert
/// while the GIC lines are still unbound.
pub fn intrl2_disable_all<I: GenetIo>(io: &I) {
    for base in [GENET_INTRL2_0_OFF, GENET_INTRL2_1_OFF] {
        io.write32(base + INTRL2_CPU_MASK_SET, 0xffff_ffff);
        io.write32(base + INTRL2_CPU_CLEAR, 0xffff_ffff);
        io.write32(base + INTRL2_CPU_MASK_CLEAR, 0);
    }
}

/// Arm the default-queue DMA-done sources on INTRL2_0 (the
/// `init_umac` mask-clear, restricted to the bits this datapath
/// services): drop any stale latch first, then unmask. The
/// caller unmasks the GIC line only after this, and the pump's
/// first poll drains whatever the stale latch represented.
pub fn intrl2_0_enable<I: GenetIo>(io: &I) {
    io.write32(GENET_INTRL2_0_OFF + INTRL2_CPU_CLEAR, INTRL2_0_ENABLE);
    io.write32(GENET_INTRL2_0_OFF + INTRL2_CPU_MASK_CLEAR, INTRL2_0_ENABLE);
}

/// One hard-IRQ pass over an INTRL2 instance, returning the
/// unmasked latched status it serviced (0 = not ours / spurious).
/// The scheduled sources (`napi_bits`) are masked before the
/// latch is cleared, so the level line is quiesced before the
/// handler returns and cannot re-assert until the NAPI poll
/// completes and re-arms them; events outside `napi_bits` are
/// cleared without scheduling, since no source outside the armed
/// set can be unmasked in the first place. Linux `bcmgenet_isr0`
/// masks the same bits through `bcmgenet_rx/tx_ring16_int_disable`
/// under `napi_schedule_prep`; masking unconditionally is the
/// same state when the pump is already scheduled.
pub fn intrl2_handle<I: GenetIo>(io: &I, base: u64, napi_bits: u32) -> u32 {
    let status = intrl2_status(
        io.read32(base + INTRL2_CPU_STAT),
        io.read32(base + INTRL2_CPU_MASK_STATUS),
    );
    if status == 0 {
        return 0;
    }
    if status & napi_bits != 0 {
        io.write32(base + INTRL2_CPU_MASK_SET, status & napi_bits);
    }
    io.write32(base + INTRL2_CPU_CLEAR, status);
    status
}

// ── DT parsing ────────────────────────────────────────────────────

/// PHY interface mode from the DT `phy-mode` property. Only the
/// RGMII modes the Pi 4 uses are supported (U-Boot: "We only
/// support RGMII (as used on the RPi4)").
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PhyMode {
    Rgmii,
    RgmiiRxid,
}

impl PhyMode {
    fn of_str(s: &str) -> Option<Self> {
        match s {
            "rgmii" => Some(Self::Rgmii),
            "rgmii-rxid" => Some(Self::RgmiiRxid),
            _ => None,
        }
    }
}

/// One parsed DT node, `reg` already translated to a CPU physical
/// address through ancestor `ranges`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DtNode {
    pub reg: u64,
    pub reg_size: u64,
    /// Raw `interrupts` specifier cells: two GIC specifiers
    /// (`<0 157 4>`, `<0 158 4>` on the Pi 4); binding resolves
    /// them through the interrupt-parent chain at probe.
    pub interrupts: [u32; 6],
    pub interrupt_cells: usize,
    pub phy_mode: PhyMode,
    /// MDIO address of the PHY node `phy-handle` points at
    /// (its `reg`, 1 on the Pi 4).
    pub phy_addr: u8,
    /// DT `mac-address` / `local-mac-address`, when present and
    /// valid.
    pub mac: Option<[u8; 6]>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    NotOurs,
    BadReg,
    BadInterrupts,
    BadPhyMode,
    BadPhyHandle,
}

fn cells_of(value: &[u8]) -> impl Iterator<Item = u32> + '_ {
    value
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

/// The PHY node's MDIO address: first `reg` cell of the node
/// `phy-handle` references.
fn phy_addr_of(blob: &[u8], phandle: u32) -> Option<u8> {
    let mut out = None;
    fdt::for_phandle(blob, phandle, |_, props, _| {
        for (name, value) in props {
            if name == "reg" {
                out = cells_of(value).next().and_then(|c| u8::try_from(c).ok());
            }
        }
    });
    out.filter(|a| *a < 32)
}

/// Parse the GENET node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtNode, DtError> {
    let mut found: Option<Result<DtNode, DtError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() {
            return;
        }
        let mut full = alloc::string::String::new();
        for i in 0..node_path.depth() as usize {
            full.push('/');
            full.push_str(node_path.segment(i).unwrap_or(""));
        }
        if full != path {
            return;
        }
        found = Some(parse_props(blob, props, cells, translator));
    });
    found.unwrap_or(Err(DtError::NotOurs))
}

fn parse_props(
    blob: &[u8],
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
    translator: &fdt::Translator<'_>,
) -> Result<DtNode, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut ours = false;
    let mut reg = None;
    let mut interrupts = None;
    let mut phy_mode = None;
    let mut phy_handle = None;
    let mut mac = None;
    for (name, value) in props {
        match name {
            "compatible" => {
                ours = DT_COMPATIBLE
                    .into_iter()
                    .any(|c| fdt::compatible_matches(value, c));
            }
            "reg" => reg = translator.translate_reg(cells, value, 0),
            "interrupts" => interrupts = Some(value),
            "phy-mode" => {
                phy_mode = core::str::from_utf8(value)
                    .ok()
                    .map(|s| s.trim_end_matches('\0'))
                    .and_then(PhyMode::of_str);
            }
            "phy-handle" => phy_handle = cells_of(value).next(),
            "mac-address" | "local-mac-address" if value.len() >= 6 => {
                let addr = [value[0], value[1], value[2], value[3], value[4], value[5]];
                if mac_valid(addr) {
                    mac = Some(addr);
                }
            }
            _ => {}
        }
    }
    if !ours {
        return Err(DtError::NotOurs);
    }
    // The descriptor blocks end at GENET_TX_OFF + 256*12 + rings;
    // the DT window is 0x10000. Require the whole map we touch.
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= TDMA_REG_BASE + 0x40)
        .ok_or(DtError::BadReg)?;
    let raw = interrupts.ok_or(DtError::BadInterrupts)?;
    if raw.is_empty() || raw.len() % 4 != 0 || raw.len() / 4 > 6 {
        return Err(DtError::BadInterrupts);
    }
    let mut specifier = [0u32; 6];
    for (slot, cell) in specifier.iter_mut().zip(cells_of(raw)) {
        *slot = cell;
    }
    let phy_addr = phy_handle
        .and_then(|ph| phy_addr_of(blob, ph))
        .ok_or(DtError::BadPhyHandle)?;
    Ok(DtNode {
        reg,
        reg_size,
        interrupts: specifier,
        interrupt_cells: raw.len() / 4,
        phy_mode: phy_mode.ok_or(DtError::BadPhyMode)?,
        phy_addr,
        mac,
    })
}

// ── Register access ───────────────────────────────────────────────

/// 32-bit register access over the GENET window. GENET is a
/// 32-bit-only register bus in Linux/U-Boot; every access here is
/// one aligned `readl`/`writel`.
pub trait GenetIo: Send + Sync {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);
}

/// [`GenetIo`] over the ioremapped DT `reg` window.
#[derive(Copy, Clone, Debug)]
pub struct MmioIo {
    pub region: MmioRegion,
}

impl GenetIo for MmioIo {
    fn read32(&self, offset: u64) -> u32 {
        debug_assert!(offset + 4 <= self.region.len);
        // SAFETY: the DT node is this driver's exclusive claim and
        // `parse_node` required a window covering every offset
        // this driver touches; offsets are 4-byte aligned.
        unsafe { self.region.read32(offset) }
    }
    fn write32(&self, offset: u64, value: u32) {
        debug_assert!(offset + 4 <= self.region.len);
        // SAFETY: as `read32`.
        unsafe { self.region.write32(offset, value) }
    }
}

fn delay_us(us: u64) {
    let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_us(us));
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GenetError {
    UnsupportedRevision,
    NoMacAddress,
    PhyNotFound,
    MdioTimeout,
    MdioReadFail,
    NoMemory,
    FrameTooLong,
    /// A transmit offload this MAC/driver does not implement
    /// (TSO, VLAN insertion, SCTP, or a frame `tx_csum_info`
    /// cannot describe). Rejected outright: sending it anyway
    /// would put a partial checksum or an unsegmented frame on
    /// the wire.
    UnsupportedOffload,
    TxRingFull,
    LinkDown,
}

// ── MDIO / PHY ────────────────────────────────────────────────────

/// Clause-22 MDIO transport over `UMAC_MDIO_CMD` for the PHY at
/// one MDIO address (U-Boot `bcmgenet_mdio_read/write`). The
/// transaction is started by setting `MDIO_START_BUSY` in a second
/// write, then polled until hardware clears it.
pub struct Mdio<I: GenetIo> {
    io: I,
    phy_addr: u8,
}

impl<I: GenetIo> core::fmt::Debug for Mdio<I> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mdio")
            .field("phy_addr", &self.phy_addr)
            .finish_non_exhaustive()
    }
}

impl<I: GenetIo> Mdio<I> {
    pub fn new(io: I, phy_addr: u8) -> Self {
        Self { io, phy_addr }
    }

    /// One transaction. `UMAC_MDIO_CMD` is a single register, so
    /// transactions must not interleave: the only callers are
    /// probe (before publication) and the RX pump's link observer,
    /// which are never concurrent. No lock is held across the
    /// completion poll — `responsive_spin_until` may run the pump,
    /// and a lock held here would deadlock against it.
    fn transact(&self, cmd: u32) -> Result<u32, GenetError> {
        self.io.write32(MDIO_CMD, cmd);
        self.io.write32(MDIO_CMD, cmd | MDIO_START_BUSY);
        let done = narf_scheduler::responsive_spin_until(
            || self.io.read32(MDIO_CMD) & MDIO_START_BUSY == 0,
            narf_time::Deadline::after_ms(20),
        );
        if !done {
            return Err(GenetError::MdioTimeout);
        }
        Ok(self.io.read32(MDIO_CMD))
    }
}

impl<I: GenetIo> Phy for Mdio<I> {
    type Error = GenetError;

    fn read_reg(&self, reg: u8) -> Result<u16, GenetError> {
        let value = self.transact(mdio_read_cmd(self.phy_addr, reg & 0x1f))?;
        if value & MDIO_READ_FAIL != 0 {
            return Err(GenetError::MdioReadFail);
        }
        Ok(value as u16)
    }

    fn write_reg(&self, reg: u8, val: u16) -> Result<(), GenetError> {
        self.transact(mdio_write_cmd(self.phy_addr, reg & 0x1f, val))?;
        Ok(())
    }
}

// ── Controller ────────────────────────────────────────────────────

struct RingState {
    /// Next TX descriptor to fill (free-running, mirrors
    /// `TDMA_PROD_INDEX`).
    tx_prod: u32,
    /// Next RX descriptor to drain (mirrors `RDMA_CONS_INDEX`).
    rx_cons: u32,
}

pub struct Genet {
    io: MmioIo,
    mdio: Mdio<MmioIo>,
    mac: [u8; 6],
    phy_mode: PhyMode,
    rx_bufs: DmaBuffer,
    tx_bufs: DmaBuffer,
    state: IrqSafeSpinLock<RingState>,
    ifname: IfName,
}

// SAFETY: `Genet` is only `!Send` because of the raw MMIO/DMA
// pointers in `MmioRegion`/`DmaBuffer`; those regions are owned
// solely by this instance and stay valid for its lifetime.
unsafe impl Send for Genet {}
// SAFETY: ring cursors and MDIO transactions are each guarded by
// an `IrqSafeSpinLock`; the remaining fields are written during
// bring-up and read-only afterwards (MAC speed/link registers are
// written only from the RX pump's link observer and `tx` never
// touches them), so shared `&Genet` access is data-race free.
unsafe impl Sync for Genet {}

impl core::fmt::Debug for Genet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Genet")
            .field("mac", &self.mac)
            .finish_non_exhaustive()
    }
}

impl Genet {
    fn desc_write(&self, base: u64, index: usize, dma_addr: u64, status: u32) {
        let desc = base + index as u64 * DMA_DESC_SIZE;
        self.io.write32(desc + DMA_DESC_ADDRESS_LO, dma_addr as u32);
        self.io
            .write32(desc + DMA_DESC_ADDRESS_HI, (dma_addr >> 32) as u32);
        compiler_fence(Ordering::SeqCst);
        self.io.write32(desc + DMA_DESC_LENGTH_STATUS, status);
    }

    fn buf_addr(&self, bufs: &DmaBuffer, index: usize) -> u64 {
        bufs.dma_addr_at((index * BUF_LENGTH) as u64).raw()
    }

    /// U-Boot `bcmgenet_umac_reset`.
    fn umac_reset(io: &MmioIo) {
        let reg = io.read32(SYS_RBUF_FLUSH_CTRL) | (1 << 1);
        io.write32(SYS_RBUF_FLUSH_CTRL, reg);
        delay_us(10);
        io.write32(SYS_RBUF_FLUSH_CTRL, reg & !(1 << 1));
        delay_us(10);
        io.write32(SYS_RBUF_FLUSH_CTRL, 0);
        delay_us(10);
        io.write32(UMAC_CMD, 0);
        // Soft reset with (R)GMII loopback for a stable rxclk.
        io.write32(UMAC_CMD, CMD_SW_RESET | CMD_LCL_LOOP_EN);
        delay_us(2);
        io.write32(UMAC_CMD, 0);
        io.write32(UMAC_MIB_CTRL, MIB_RESET_RX | MIB_RESET_TX | MIB_RESET_RUNT);
        io.write32(UMAC_MIB_CTRL, 0);
        io.write32(UMAC_MAX_FRAME_LEN, ENET_MAX_MTU_SIZE);
        // Status blocks on in both directions, always (Linux
        // `init_umac`): TX checksum offload needs the TSB, and
        // the RX layout below assumes the RSB is present.
        let reg = io.read32(TBUF_CTRL) | TBUF_64B_EN;
        io.write32(TBUF_CTRL, reg);
        let reg = io.read32(RBUF_CTRL) | RBUF_ALIGN_2B | RBUF_64B_EN;
        io.write32(RBUF_CTRL, reg);
        io.write32(RBUF_TBUF_SIZE_CTRL, 1);
    }

    /// U-Boot `bcmgenet_disable_dma`.
    fn disable_dma(io: &MmioIo) {
        io.write32(
            TDMA_REG_BASE + DMA_CTRL,
            io.read32(TDMA_REG_BASE + DMA_CTRL) & !DMA_EN,
        );
        io.write32(
            RDMA_REG_BASE + DMA_CTRL,
            io.read32(RDMA_REG_BASE + DMA_CTRL) & !DMA_EN,
        );
        io.write32(UMAC_TX_FLUSH, 1);
        delay_us(10);
        io.write32(UMAC_TX_FLUSH, 0);
    }

    /// U-Boot `rx_ring_init` + `rx_descs_init`. Returns the
    /// initial consumer index (aligned on the producer index,
    /// which cannot be written to 0).
    fn rx_ring_init(&self) -> u32 {
        let io = &self.io;
        io.write32(RDMA_REG_BASE + DMA_SCB_BURST_SIZE, DMA_MAX_BURST_LENGTH);
        io.write32(RDMA_RING_REG_BASE + DMA_START_ADDR, 0);
        io.write32(RDMA_READ_PTR, 0);
        io.write32(RDMA_WRITE_PTR, 0);
        io.write32(
            RDMA_RING_REG_BASE + DMA_END_ADDR,
            (TOTAL_DESCS as u32 * DMA_DESC_SIZE as u32) / 4 - 1,
        );
        let cons = io.read32(RDMA_PROD_INDEX);
        io.write32(RDMA_CONS_INDEX, cons);
        io.write32(
            RDMA_RING_REG_BASE + DMA_RING_BUF_SIZE,
            ((TOTAL_DESCS as u32) << DMA_RING_SIZE_SHIFT) | BUF_LENGTH as u32,
        );
        io.write32(
            RDMA_XON_XOFF_THRESH,
            (DMA_FC_THRESH_LO << 16) | DMA_FC_THRESH_HI,
        );
        // One frame per RXDMA mbuf-done interrupt (Linux programs
        // `DMA_MBUF_DONE_THRESH = 1` for the per-packet interrupt;
        // its DIM coalescing that later raises this is not
        // modelled). The TX ring already programs the same 1.
        io.write32(RDMA_RING_REG_BASE + DMA_MBUF_DONE_THRESH, 1);
        io.write32(RDMA_REG_BASE + DMA_RING_CFG, 1 << DEFAULT_Q);
        for i in 0..TOTAL_DESCS {
            let addr = self.buf_addr(&self.rx_bufs, i);
            self.desc_write(GENET_RX_OFF, i, addr, rx_desc_status());
        }
        cons
    }

    /// U-Boot `tx_ring_init`. Returns the initial producer index
    /// (aligned on the consumer index).
    fn tx_ring_init(&self) -> u32 {
        let io = &self.io;
        io.write32(TDMA_REG_BASE + DMA_SCB_BURST_SIZE, DMA_MAX_BURST_LENGTH);
        io.write32(TDMA_RING_REG_BASE + DMA_START_ADDR, 0);
        io.write32(TDMA_READ_PTR, 0);
        io.write32(TDMA_WRITE_PTR, 0);
        io.write32(
            TDMA_RING_REG_BASE + DMA_END_ADDR,
            (TOTAL_DESCS as u32 * DMA_DESC_SIZE as u32) / 4 - 1,
        );
        let prod = io.read32(TDMA_CONS_INDEX);
        io.write32(TDMA_PROD_INDEX, prod);
        io.write32(TDMA_RING_REG_BASE + DMA_MBUF_DONE_THRESH, 1);
        io.write32(TDMA_FLOW_PERIOD, 0);
        io.write32(
            TDMA_RING_REG_BASE + DMA_RING_BUF_SIZE,
            ((TOTAL_DESCS as u32) << DMA_RING_SIZE_SHIFT) | BUF_LENGTH as u32,
        );
        io.write32(TDMA_REG_BASE + DMA_RING_CFG, 1 << DEFAULT_Q);
        prod
    }

    /// U-Boot `bcmgenet_enable_dma`.
    fn enable_dma(io: &MmioIo) {
        let dma_ctrl = (1 << (DEFAULT_Q as u32 + DMA_RING_BUF_EN_SHIFT)) | DMA_EN;
        io.write32(TDMA_REG_BASE + DMA_CTRL, dma_ctrl);
        io.write32(
            RDMA_REG_BASE + DMA_CTRL,
            io.read32(RDMA_REG_BASE + DMA_CTRL) | dma_ctrl,
        );
    }

    /// U-Boot `bcmgenet_adjust_link` for a negotiated rate:
    /// RGMII OOB control, then the UMAC speed field. TX/RX enable
    /// is preserved across the speed change.
    fn adjust_link(&self, speed_mbps: u32) -> Result<(), GenetError> {
        let speed = umac_speed(speed_mbps).ok_or(GenetError::LinkDown)?;
        let mut reg = self.io.read32(EXT_RGMII_OOB_CTRL);
        reg = (reg & !OOB_DISABLE) | RGMII_LINK | RGMII_MODE_EN;
        // Both supported modes are RGMII with the PHY supplying
        // the RX clock delay (rgmii-rxid) or board delay (rgmii);
        // U-Boot sets ID_MODE_DIS for both.
        match self.phy_mode {
            PhyMode::Rgmii | PhyMode::RgmiiRxid => reg |= ID_MODE_DIS,
        }
        self.io.write32(EXT_RGMII_OOB_CTRL, reg);
        let cmd = self.io.read32(UMAC_CMD);
        let cmd = (cmd & !(CMD_SPEED_MASK << CMD_SPEED_SHIFT)) | (speed << CMD_SPEED_SHIFT);
        self.io.write32(UMAC_CMD, cmd);
        Ok(())
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub fn ifname(&self) -> &'static str {
        self.ifname.get()
    }

    /// Live PHY link sample (Clause-22 status through MDIO).
    pub fn link(&self) -> PhyLink {
        self.mdio.read_status().unwrap_or(PhyLink::DOWN)
    }

    /// Transmit one Ethernet frame (one descriptor), honoring
    /// `meta`'s L4 checksum offload request. The zeroed transmit
    /// status block and the frame are copied into the ring
    /// buffer; completion is reaped by the hardware advancing
    /// `TDMA_CONS_INDEX`, observed on the next transmit's
    /// free-space check. Unsupported offload requests are
    /// rejected before anything is queued.
    pub fn tx(&self, frame: &[u8], meta: narf_net::TxMeta) -> Result<(), GenetError> {
        if meta.tso_mss.is_some() || meta.vlan_tag.is_some() {
            return Err(GenetError::UnsupportedOffload);
        }
        let csum_info = match meta.csum_l4 {
            Some(kind) => Some(tx_csum_info(frame, kind).ok_or(GenetError::UnsupportedOffload)?),
            None => None,
        };
        let status =
            tx_desc_status(frame.len(), csum_info.is_some()).ok_or(GenetError::FrameTooLong)?;
        let mut state = self.state.lock();
        let cons = self.io.read32(TDMA_CONS_INDEX);
        if tx_free(state.tx_prod, cons) == 0 {
            return Err(GenetError::TxRingFull);
        }
        let index = (state.tx_prod as usize) & (TOTAL_DESCS - 1);
        let offset = index * BUF_LENGTH;
        // SAFETY: `offset + STATUS_64_LEN + frame.len()` stays
        // inside this slot's BUF_LENGTH buffer by
        // `tx_desc_status`'s bound; the descriptor for this slot
        // is not hardware-owned while `tx_free` reports space.
        // The status block is zeroed except `tx_csum_info`
        // (little-endian, the DMA word order on this SoC), as
        // Linux `bcmgenet_add_tsb` prepends it.
        unsafe {
            let dst = self.tx_bufs.cpu_mut_ptr_at::<u8>(offset as u64);
            core::ptr::write_bytes(dst, 0, STATUS_64_LEN);
            if let Some(info) = csum_info {
                core::ptr::copy_nonoverlapping(
                    info.to_le_bytes().as_ptr(),
                    dst.add(TX_CSUM_INFO_OFF),
                    4,
                );
            }
            core::ptr::copy_nonoverlapping(frame.as_ptr(), dst.add(STATUS_64_LEN), frame.len());
        }
        self.tx_bufs.sync_for_device(
            offset,
            STATUS_64_LEN + frame.len(),
            narf_io::DmaDirection::ToDevice,
        );
        let addr = self.buf_addr(&self.tx_bufs, index);
        self.desc_write(GENET_TX_OFF, index, addr, status);
        state.tx_prod = state.tx_prod.wrapping_add(1) & 0xffff;
        compiler_fence(Ordering::SeqCst);
        self.io.write32(TDMA_PROD_INDEX, state.tx_prod);
        Ok(())
    }

    /// Whether the RX ring holds an unconsumed descriptor (the
    /// producer index has advanced past the consumer index).
    pub fn rx_pending(&self) -> bool {
        let cons = self.state.lock().rx_cons;
        self.io.read32(RDMA_PROD_INDEX) & 0xffff != cons & 0xffff
    }

    /// NAPI completion (`bcmgenet_rx_poll` / `bcmgenet_tx_poll`
    /// re-enabling the ring-16 interrupts after
    /// `napi_complete_done`): unmask the DMA-done sources the ISR
    /// masked. A frame that landed while they were masked has its
    /// status bit latched, so unmasking re-asserts the level line
    /// and the next IRQ schedules the next poll — no wakeup is
    /// lost between drain and re-arm.
    pub fn napi_complete(&self) {
        self.io
            .write32(GENET_INTRL2_0_OFF + INTRL2_CPU_MASK_CLEAR, INTRL2_0_ENABLE);
    }

    /// Drain one received frame into `out`, returning its length
    /// (0 when the ring is empty or the descriptor was dropped as
    /// an error/runt). The descriptor is re-armed and the consumer
    /// index advanced either way, so a bad frame cannot wedge the
    /// ring.
    pub fn rx(&self, out: &mut [u8]) -> usize {
        self.rx_desc(out).unwrap_or(0)
    }

    /// One NAPI poll step: consume one descriptor, returning the
    /// delivered frame length (`Some(0)` for a dropped
    /// error/runt descriptor, which still counts as poll work),
    /// or `None` when the ring is empty.
    pub fn rx_desc(&self, out: &mut [u8]) -> Option<usize> {
        let mut state = self.state.lock();
        let prod = self.io.read32(RDMA_PROD_INDEX);
        if prod & 0xffff == state.rx_cons & 0xffff {
            return None;
        }
        let index = (state.rx_cons as usize) & (TOTAL_DESCS - 1);
        let desc = GENET_RX_OFF + index as u64 * DMA_DESC_SIZE;
        let status = self.io.read32(desc + DMA_DESC_LENGTH_STATUS);
        let mut copied = 0;
        if let Some(len) = rx_frame_len(status) {
            let offset = index * BUF_LENGTH + RX_BUF_OFFSET;
            self.rx_bufs
                .sync_for_cpu(offset, len, narf_io::DmaDirection::FromDevice);
            copied = len.min(out.len());
            // SAFETY: the descriptor is hardware-completed
            // (producer advanced past it) and `offset + len` lies
            // inside this slot's BUF_LENGTH buffer by
            // `rx_frame_len`'s bounds.
            unsafe {
                let src = self.rx_bufs.cpu_ptr_at::<u8>(offset as u64);
                core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), copied);
            }
        }
        // Re-arm before advancing the consumer index: hardware
        // must never see a consumed descriptor still holding the
        // completed status.
        let addr = self.buf_addr(&self.rx_bufs, index);
        self.desc_write(GENET_RX_OFF, index, addr, rx_desc_status());
        state.rx_cons = state.rx_cons.wrapping_add(1) & 0xffff;
        compiler_fence(Ordering::SeqCst);
        self.io.write32(RDMA_CONS_INDEX, state.rx_cons);
        Some(copied)
    }

    /// Bring the controller up over the ioremapped window
    /// (U-Boot `bcmgenet_eth_probe` + `bcmgenet_gmac_eth_start`,
    /// minus its generic-PHY startup: autonegotiation is left to
    /// the PHY's power-on defaults and observed, not restarted).
    pub fn bring_up(region: MmioRegion, node: &DtNode) -> Result<Arc<Self>, GenetError> {
        let io = MmioIo { region };
        if !rev_is_v5(io.read32(SYS_REV_CTRL)) {
            return Err(GenetError::UnsupportedRevision);
        }
        // Quiesce every interrupt source before anything else can
        // assert one (Linux `bcmgenet_intr_disable` in
        // `init_umac`): firmware may have left sources unmasked
        // and latched, and the GIC lines are not bound yet. The
        // DMA-done sources are armed in `dt_probe`, after binding.
        intrl2_disable_all(&io);
        io.write32(SYS_PORT_CTRL, PORT_MODE_EXT_GPHY);
        Self::umac_reset(&io);
        let mac = match node.mac {
            Some(mac) => mac,
            None => {
                let mac = mac_from_regs(io.read32(UMAC_MAC0), io.read32(UMAC_MAC1));
                if !mac_valid(mac) {
                    return Err(GenetError::NoMacAddress);
                }
                mac
            }
        };
        let (mac0, mac1) = mac_regs(mac);
        io.write32(UMAC_MAC0, mac0);
        io.write32(UMAC_MAC1, mac1);
        Self::disable_dma(&io);

        let rx_bufs =
            alloc_coherent_masked(TOTAL_DESCS * BUF_LENGTH, DomainId::DRIVER_0, GENET_DMA_MASK)
                .map_err(|_| GenetError::NoMemory)?;
        let tx_bufs =
            alloc_coherent_masked(TOTAL_DESCS * BUF_LENGTH, DomainId::DRIVER_0, GENET_DMA_MASK)
                .map_err(|_| GenetError::NoMemory)?;

        let dev = Arc::new(Self {
            io,
            mdio: Mdio::new(io, node.phy_addr),
            mac,
            phy_mode: node.phy_mode,
            rx_bufs,
            tx_bufs,
            state: IrqSafeSpinLock::new(RingState {
                tx_prod: 0,
                rx_cons: 0,
            }),
            ifname: IfName::new(),
        });
        let rx_cons = dev.rx_ring_init();
        let tx_prod = dev.tx_ring_init();
        {
            let mut state = dev.state.lock();
            state.rx_cons = rx_cons & 0xffff;
            state.tx_prod = tx_prod & 0xffff;
        }
        Self::enable_dma(&io);

        // The PHY must answer before the MAC is enabled: a dead
        // MDIO bus or wrong PHY address fails probe instead of
        // publishing a link that can never come up.
        let phy_id = dev
            .mdio
            .read_phy_id()
            .map_err(|_| GenetError::PhyNotFound)?;
        if !phy_id_valid(phy_id) {
            return Err(GenetError::PhyNotFound);
        }
        let link = dev.link();
        if let Some(speed) = link.speed_mbps.filter(|_| link.link_up) {
            dev.adjust_link(speed)?;
        }
        io.write32(UMAC_CMD, io.read32(UMAC_CMD) | CMD_TX_EN | CMD_RX_EN);
        Ok(dev)
    }
}

// ── Probe / publication ───────────────────────────────────────────

static CONTROLLER: IrqSafeSpinLock<Option<Arc<Genet>>> = IrqSafeSpinLock::new(None);

/// Bound DT interrupt lines, kept for the kernel's lifetime.
/// Index 0 is INTRL2_0 (default queue), index 1 INTRL2_1
/// (priority queues); a slot stays `None` when that line could
/// not be bound.
static IRQ_LINES: IrqSafeSpinLock<[Option<narf_interrupts::shared_intx::SharedLine>; 2]> =
    IrqSafeSpinLock::new([None, None]);

/// The register window the hard-IRQ handler services, published
/// before the lines are unmasked at the GIC and never cleared
/// (the controller lives for the kernel's lifetime). A copy of
/// the same `MmioIo` the controller owns; INTRL2 registers are
/// touched from IRQ context, the pump, and probe only, and every
/// access is a single aligned 32-bit read/write, so no lock is
/// held across them.
static IRQ_MMIO: IrqSafeSpinLock<Option<MmioIo>> = IrqSafeSpinLock::new(None);

/// INTRL2_0 status latched by the ISR for the pump (Linux
/// `irq0_stat`): diagnostic only — the ring producer index, not
/// this word, decides what the NAPI poll drains.
static IRQ0_STAT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Hard-IRQ handler for both lines; the cookie is the INTRL2
/// instance index. INTRL2_0 masks the DMA-done sources and
/// clears the latch (`bcmgenet_isr0` scheduling the ring-16 RX
/// and TX NAPI polls); the pump is woken through the dispatch
/// vector's waiter. INTRL2_1 has no armed source, so anything
/// latched there is cleared and counted handled without
/// scheduling (`bcmgenet_isr1` with no priority queue enabled).
/// A delivery with no unmasked latched event is not ours and
/// reports `None` for the dispatcher's spurious-IRQ accounting.
fn genet_irq(cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    use narf_interrupts::dispatch::IrqStatus;
    let Some(io) = *IRQ_MMIO.lock() else {
        return IrqStatus::None;
    };
    let (base, napi_bits) = if cookie == 0 {
        (GENET_INTRL2_0_OFF, INTRL2_0_ENABLE)
    } else {
        (GENET_INTRL2_1_OFF, 0)
    };
    let status = intrl2_handle(&io, base, napi_bits);
    if status == 0 {
        return IrqStatus::None;
    }
    if cookie == 0 {
        IRQ0_STAT.fetch_or(status, Ordering::AcqRel);
    }
    IrqStatus::Handled
}

/// INTRL2_0 events the ISR has serviced since probe (Linux
/// `irq0_stat` accumulation), for diagnostics.
pub fn irq0_stat() -> u32 {
    IRQ0_STAT.load(Ordering::Acquire)
}

fn genet_send_frame(_cookie: u64, frame: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let dev = CONTROLLER.lock().clone().ok_or(())?;
    dev.tx(frame, meta).map_err(|_| ())
}

/// One NAPI poll (`bcmgenet_rx_poll` over the default queue):
/// at most `DEFAULT_BUDGET` descriptors handed to the stack.
/// TX completion needs no reclaim — the TX buffers are the
/// static ring and hardware advancing `TDMA_CONS_INDEX` is the
/// completion — so a TX-done wake simply polls RX and completes.
/// Returns the descriptors consumed and whether the ring may
/// hold more.
fn genet_napi_poll(dev: &Genet) -> (u32, bool) {
    let mut buf = [0u8; BUF_LENGTH];
    let mut processed = 0;
    while processed < narf_net::napi::DEFAULT_BUDGET {
        match dev.rx_desc(&mut buf) {
            Some(0) => processed += 1,
            Some(n) => {
                processed += 1;
                crate::publish::deliver_rx(dev.ifname(), &mut buf[..n]);
            }
            None => break,
        }
    }
    (processed, dev.rx_pending())
}

/// The receive deferral task (ksoftirqd): takes the ring over
/// when the pump's softirq run ends with work left, polls it in
/// bounded runs while sharing the CPU, and hands it back once
/// it drains. The DMA-done sources stay masked throughout; the
/// pump re-arms them on completion.
async fn rx_deferral(dev: Arc<Genet>, handoff: Arc<narf_net::napi::SoftirqHandoff>) {
    loop {
        handoff.taken().await;
        let poll = || genet_napi_poll(&dev);
        narf_net::napi::deferral_run(poll, &handoff, narf_time::monotonic_ns).await;
    }
}

/// NAPI pump + link observer: waits on the INTRL2_0 vector,
/// polls the ring under the shared softirq budget, re-arms the
/// DMA-done sources on completion, and republishes
/// carrier/speed on PHY transitions, reprogramming the UMAC
/// speed field to match (Linux `bcmgenet_adjust_link` on link
/// change). The waiter's deadline is the link-observer cadence
/// and the lost-interrupt safety net; with no bound vector the
/// pump polls on the shorter fallback instead and the sources
/// stay masked, so nothing can storm.
async fn rx_pump(
    dev: Arc<Genet>,
    irq_vector: Option<u8>,
    deferral_task: bool,
    handoff: Arc<narf_net::napi::SoftirqHandoff>,
) {
    use narf_net::napi::{deferral_run, softirq_run, SoftirqEnd};
    const IRQ_FALLBACK_MS: u64 = 10;
    let poll_fallback_cycles = narf_time::ns_to_cycles(1_000_000);
    let mut last = dev.link();
    loop {
        let link = dev.link();
        if link != last {
            if let Some(speed) = link.speed_mbps.filter(|_| link.link_up) {
                let _ = dev.adjust_link(speed);
            }
            publish_link(dev.ifname(), link.to_link_sample());
            last = link;
        }
        // Build the IRQ waiter BEFORE polling: it snapshots the
        // vector's fire count, so an interrupt racing the drain
        // or the completion re-arm either makes the waiter
        // immediately ready or invokes its waker.
        let irq_waiter = irq_vector.map(|vector| {
            narf_interrupts::wait_for_irq_until(
                vector,
                narf_time::Deadline::after_ms(IRQ_FALLBACK_MS),
            )
        });
        let end = softirq_run(
            || genet_napi_poll(&dev),
            || {
                // `napi_complete_done` + ring-16 int-enable. The
                // recheck is the ring itself: a descriptor that
                // landed during the re-arm is polled in this run
                // rather than waiting for its IRQ, and the ISR
                // masking the sources again in the meantime is
                // harmless — completion re-arms after the drain.
                // With no bound vector the sources were never
                // armed and stay masked (timed polling only).
                if irq_vector.is_some() {
                    dev.napi_complete();
                }
                dev.rx_pending()
            },
            &handoff,
            narf_time::monotonic_ns,
        )
        .await;
        if end == SoftirqEnd::Deferred {
            if deferral_task {
                handoff.returned().await;
            } else {
                let poll = || genet_napi_poll(&dev);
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

/// Register the DT match. The Stage::Device `probe_all_dt` walk
/// binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "genet",
        compatible: &DT_COMPATIBLE,
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    use core::fmt::Write as _;
    let node = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        _ => narf_bus::ProbeError::BadDevice,
    })?;
    if CONTROLLER.lock().is_some() {
        return Ok(());
    }
    // SAFETY: the DT node is this driver's exclusive claim (the
    // bus DT-match registry binds a node at most once) and `reg`
    // is the firmware-described register window.
    let region = unsafe {
        narf_memory::ioremap::ioremap(
            node.reg,
            node.reg_size,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let mmio = MmioRegion {
        phys: narf_memory::PhysAddr::new(node.reg),
        virt: region.va(),
        len: node.reg_size,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    let dev = match Genet::bring_up(mmio, &node) {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  genet: {} bring_up failed: {:?}",
                path,
                e
            );
            return Err(narf_bus::ProbeError::BadDevice);
        }
    };
    // Publish the register window for the hard-IRQ handler
    // before binding: the handler services INTRL2 through it,
    // and no line is unmasked until it is set.
    *IRQ_MMIO.lock() = Some(dev.io);
    // Bind both DT interrupts to vectors, masked (NO_AUTOEN, see
    // module docs): resolution failure is logged, not fatal —
    // without the INTRL2_0 line the sources stay masked and the
    // pump polls on its fallback cadence. The cookie is the
    // INTRL2 instance index.
    let mut vectors: [Option<u8>; 2] = [None, None];
    for (index, vector) in vectors.iter_mut().enumerate() {
        // SAFETY: GIC init precedes Device-stage DT probes; the
        // handler quiesces its INTRL2 instance before returning,
        // and NO_AUTOEN keeps the line masked at the GIC until
        // the sources are armed below.
        match unsafe {
            narf_interrupts::of_irq::request_of_gic_spi(
                blob,
                path,
                index,
                "genet",
                index as u64,
                genet_irq,
                true,
            )
        } {
            Ok(line) => {
                *vector = Some(line.vector());
                IRQ_LINES.lock()[index] = Some(line);
            }
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  genet: IRQ {index} not bound: {e:?}"
                );
            }
        }
    }
    let initial: LinkSample = dev.link().to_link_sample();
    *CONTROLLER.lock() = Some(dev.clone());
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("genet"),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: None,
        pci_did: None,
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });
    let name = publish_netdev_with_context(dev.mac(), 0, genet_send_frame, initial);
    // ethtool identity + feature advertisement: Linux driver
    // name `bcmgenet`, bus info is the DT node path (a platform
    // device has no PCI address), and TX checksum offload only
    // (see module docs for why RX checksum is not advertised
    // and TSO does not exist on this MAC).
    narf_net::iface::set_driver_info(&name, "bcmgenet", None, alloc::string::String::from(path));
    narf_net::iface::set_offloads(
        &name,
        narf_net::OffloadCapabilities {
            tx_checksum: true,
            ..Default::default()
        },
    );
    dev.ifname.set(name);
    // Arm the DMA-done sources only when their line is bound,
    // while the GIC still masks it; the pump's first poll drains
    // anything already in the ring, and completion re-arms.
    if vectors[0].is_some() {
        intrl2_0_enable(&dev.io);
    }
    // Spawn the NAPI pump and its deferral task before unmasking
    // at the GIC, so the first delivery already has a waiter.
    // The pump runs at softirq priority on the boot CPU (the
    // e1000 single-vector precedent); the waiter is keyed by
    // vector, so delivery to another CPU still wakes it.
    let handoff = Arc::new(narf_net::napi::SoftirqHandoff::new());
    let cpu = narf_scheduler::affinity::CpuId::BOOT.0;
    let deferral = narf_net::napi::rx_deferral_spec(cpu);
    let deferral_task = deferral.is_some();
    if let Some(spec) = deferral {
        let deferral_dev = dev.clone();
        let deferral_handoff = handoff.clone();
        narf_scheduler::spawn_with_spec(
            async move {
                rx_deferral(deferral_dev, deferral_handoff).await;
            },
            spec,
        );
    }
    let pump_dev = dev.clone();
    narf_scheduler::spawn_with_spec(
        async move {
            rx_pump(pump_dev, vectors[0], deferral_task, handoff).await;
        },
        narf_net::napi::rx_pump_spec(cpu),
    );
    // Unmask at the GIC last (Linux `bcmgenet_open` requesting
    // both IRQs after `init_umac` armed the sources): INTRL2_0
    // can now assert only on a DMA-done event the handler
    // quiesces, and INTRL2_1 has every source masked.
    {
        let lines = IRQ_LINES.lock();
        for line in lines.iter().flatten() {
            line.enable();
        }
    }
    Ok(())
}

#[path = "genet_tests.rs"]
mod tests;
