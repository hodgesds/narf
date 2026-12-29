// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GENET v5 register map and pure encoders, shared by the built-in
//! driver (`genet.rs`) and the loadable-module datapath
//! (`module_probe.rs`) so the two builds cannot drift apart in
//! descriptor, MDIO, MAC or INTRL2 encoding. No kernel crates: this
//! file compiles identically in both configurations.

/// L4 checksum kind the MAC can insert (Linux `CHECKSUM_PARTIAL`
/// for TCP/UDP; SCTP has no GENET encoding and is rejected by both
/// callers before reaching [`tx_csum_info`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CsumKind {
    Tcp,
    Udp,
}

/// The `of_device_id.compatible` this driver claims (Linux
/// `bcmgenet_of_match` row for the BCM2711).
pub const DT_COMPATIBLE: [&str; 1] = ["brcm,bcm2711-genet-v5"];

// ── Register map (Linux bcmgenet.h / U-Boot bcmgenet.c) ──────────

pub(crate) const GENET_SYS_OFF: u64 = 0x0000;
pub(crate) const SYS_REV_CTRL: u64 = GENET_SYS_OFF;
pub(crate) const SYS_PORT_CTRL: u64 = GENET_SYS_OFF + 0x04;
pub(crate) const PORT_MODE_INT_EPHY: u32 = 0;
pub(crate) const PORT_MODE_EXT_GPHY: u32 = 3;
pub(crate) const SYS_RBUF_FLUSH_CTRL: u64 = GENET_SYS_OFF + 0x08;

pub(crate) const GENET_EXT_OFF: u64 = 0x0080;
/// The power of the PHY inside the chip.
pub(crate) const EXT_EXT_PWR_MGMT: u64 = GENET_EXT_OFF;
pub(crate) const EXT_PWR_DOWN_BIAS: u32 = 1 << 0;
pub(crate) const EXT_PWR_DOWN_DLL: u32 = 1 << 1;
pub(crate) const EXT_IDDQ_GLBL_PWR: u32 = 1 << 7;
pub(crate) const EXT_PHY_RESET: u32 = 1 << 8;
pub(crate) const EXT_ENERGY_DET_MASK: u32 = 1 << 12;
/// `EXT_PWR_DOWN_PHY_TX`, `_RX`, `_SD`, `_RD` and `_EN`.
pub(crate) const EXT_PWR_DOWN_PHY_ALL: u32 = 0x1f << 16;
pub(crate) const EXT_RGMII_OOB_CTRL: u64 = GENET_EXT_OFF + 0x0c;
pub(crate) const RGMII_LINK: u32 = 1 << 4;
pub(crate) const OOB_DISABLE: u32 = 1 << 5;
pub(crate) const RGMII_MODE_EN: u32 = 1 << 6;
pub(crate) const ID_MODE_DIS: u32 = 1 << 16;

/// INTRL2 interrupt-controller blocks (Linux `GENET_INTRL2_0_OFF`
/// / `GENET_INTRL2_1_OFF`). Instance 0 carries the MAC and
/// default-queue (16) DMA events; instance 1 carries the
/// priority-queue 0–15 DMA events, unused by this datapath.
pub(crate) const GENET_INTRL2_0_OFF: u64 = 0x0200;
pub(crate) const GENET_INTRL2_1_OFF: u64 = 0x0240;
/// INTRL2 register offsets within either instance (Linux
/// `INTRL2_CPU_*`): latched status, set/clear, mask status, and
/// the write-1-to-mask / write-1-to-unmask registers.
pub(crate) const INTRL2_CPU_STAT: u64 = 0x00;
pub(crate) const INTRL2_CPU_CLEAR: u64 = 0x08;
pub(crate) const INTRL2_CPU_MASK_STATUS: u64 = 0x0c;
pub(crate) const INTRL2_CPU_MASK_SET: u64 = 0x10;
pub(crate) const INTRL2_CPU_MASK_CLEAR: u64 = 0x14;
/// INTRL2_0 default-queue DMA-done bits (Linux
/// `UMAC_IRQ_RXDMA_DONE` = `UMAC_IRQ_RXDMA_MBDONE`,
/// `UMAC_IRQ_TXDMA_DONE` = `UMAC_IRQ_TXDMA_MBDONE`): the mbuf-done
/// threshold crossing, programmed to one frame per interrupt in
/// ring init. The PDONE/BDONE bits are not enabled, as in Linux.
pub(crate) const UMAC_IRQ_RXDMA_DONE: u32 = 1 << 13;
pub(crate) const UMAC_IRQ_TXDMA_DONE: u32 = 1 << 16;
/// Every INTRL2_0 source this driver arms. Link/PHY-detect, WoL
/// and MDIO events stay masked: link is observed by polling the
/// PHY (the pump's fallback cadence) and WoL/EEE are out of
/// scope, so no enabled source lacks a quiesce path.
pub(crate) const INTRL2_0_ENABLE: u32 = UMAC_IRQ_RXDMA_DONE | UMAC_IRQ_TXDMA_DONE;

pub(crate) const GENET_RBUF_OFF: u64 = 0x0300;
pub(crate) const RBUF_CTRL: u64 = GENET_RBUF_OFF;
/// Receive status block enable (Linux `RBUF_64B_EN`).
pub(crate) const RBUF_64B_EN: u32 = 1 << 0;
pub(crate) const RBUF_ALIGN_2B: u32 = 1 << 1;
pub(crate) const RBUF_TBUF_SIZE_CTRL: u64 = GENET_RBUF_OFF + 0xb4;

/// Transmit-buffer block (Linux GENET v5 `tbuf_offset`) and its
/// control register; `TBUF_64B_EN` enables the transmit status
/// block Linux `init_umac` turns on unconditionally.
pub(crate) const GENET_TBUF_OFF: u64 = 0x0600;
pub(crate) const TBUF_CTRL: u64 = GENET_TBUF_OFF;
pub(crate) const TBUF_64B_EN: u32 = 1 << 0;

pub(crate) const GENET_UMAC_OFF: u64 = 0x0800;
pub(crate) const UMAC_CMD: u64 = GENET_UMAC_OFF + 0x008;
pub(crate) const CMD_TX_EN: u32 = 1 << 0;
pub(crate) const CMD_RX_EN: u32 = 1 << 1;
pub(crate) const UMAC_SPEED_10: u32 = 0;
pub(crate) const UMAC_SPEED_100: u32 = 1;
pub(crate) const UMAC_SPEED_1000: u32 = 2;
pub(crate) const CMD_SPEED_SHIFT: u32 = 2;
pub(crate) const CMD_SPEED_MASK: u32 = 3;
pub(crate) const CMD_SW_RESET: u32 = 1 << 13;
pub(crate) const CMD_LCL_LOOP_EN: u32 = 1 << 15;
pub(crate) const UMAC_MAC0: u64 = GENET_UMAC_OFF + 0x00c;
pub(crate) const UMAC_MAC1: u64 = GENET_UMAC_OFF + 0x010;
pub(crate) const UMAC_MAX_FRAME_LEN: u64 = GENET_UMAC_OFF + 0x014;
pub(crate) const UMAC_TX_FLUSH: u64 = GENET_UMAC_OFF + 0x334;
pub(crate) const UMAC_MIB_CTRL: u64 = GENET_UMAC_OFF + 0x580;
pub(crate) const MIB_RESET_RX: u32 = 1 << 0;
pub(crate) const MIB_RESET_RUNT: u32 = 1 << 1;
pub(crate) const MIB_RESET_TX: u32 = 1 << 2;
pub(crate) const MDIO_CMD: u64 = GENET_UMAC_OFF + 0x614;
pub(crate) const MDIO_START_BUSY: u32 = 1 << 29;
pub(crate) const MDIO_READ_FAIL: u32 = 1 << 28;
pub(crate) const MDIO_RD: u32 = 2 << 26;
pub(crate) const MDIO_WR: u32 = 1 << 26;
pub(crate) const MDIO_PMD_SHIFT: u32 = 21;
pub(crate) const MDIO_REG_SHIFT: u32 = 16;

/// Body(1500) + EH_SIZE(14) + VLANTAG(4) + BRCMTAG(6) + FCS(4) +
/// ENET_PAD(8) — Linux `ENET_MAX_MTU_SIZE`.
pub(crate) const ENET_MAX_MTU_SIZE: u32 = 1500 + 14 + 4 + 6 + 4 + 8;

// ── DMA rings ─────────────────────────────────────────────────────

/// Total buffer descriptors, same for RX and TX (Linux
/// `TOTAL_DESC`).
pub const TOTAL_DESCS: usize = 256;
/// The default queue every descriptor is assigned to (Linux
/// `DESC_INDEX`, U-Boot `DEFAULT_Q`).
pub const DEFAULT_Q: u64 = 16;
pub(crate) const DMA_DESC_SIZE: u64 = 12;
pub(crate) const DMA_DESC_LENGTH_STATUS: u64 = 0x00;
pub(crate) const DMA_DESC_ADDRESS_LO: u64 = 0x04;
pub(crate) const DMA_DESC_ADDRESS_HI: u64 = 0x08;
pub(crate) const GENET_RX_OFF: u64 = 0x2000;
pub(crate) const GENET_RDMA_REG_OFF: u64 = GENET_RX_OFF + TOTAL_DESCS as u64 * DMA_DESC_SIZE;
pub(crate) const GENET_TX_OFF: u64 = 0x4000;
pub(crate) const GENET_TDMA_REG_OFF: u64 = GENET_TX_OFF + TOTAL_DESCS as u64 * DMA_DESC_SIZE;
pub(crate) const DMA_RING_SIZE: u64 = 0x40;
pub(crate) const DMA_RINGS_SIZE: u64 = DMA_RING_SIZE * (DEFAULT_Q + 1);

pub(crate) const TDMA_RING_REG_BASE: u64 = GENET_TDMA_REG_OFF + DEFAULT_Q * DMA_RING_SIZE;
pub(crate) const TDMA_READ_PTR: u64 = TDMA_RING_REG_BASE;
pub(crate) const TDMA_CONS_INDEX: u64 = TDMA_RING_REG_BASE + 0x08;
pub(crate) const TDMA_PROD_INDEX: u64 = TDMA_RING_REG_BASE + 0x0c;
pub(crate) const TDMA_FLOW_PERIOD: u64 = TDMA_RING_REG_BASE + 0x28;
pub(crate) const TDMA_WRITE_PTR: u64 = TDMA_RING_REG_BASE + 0x2c;

pub(crate) const RDMA_RING_REG_BASE: u64 = GENET_RDMA_REG_OFF + DEFAULT_Q * DMA_RING_SIZE;
pub(crate) const RDMA_WRITE_PTR: u64 = RDMA_RING_REG_BASE;
pub(crate) const RDMA_PROD_INDEX: u64 = RDMA_RING_REG_BASE + 0x08;
pub(crate) const RDMA_CONS_INDEX: u64 = RDMA_RING_REG_BASE + 0x0c;
pub(crate) const RDMA_XON_XOFF_THRESH: u64 = RDMA_RING_REG_BASE + 0x28;
pub(crate) const RDMA_READ_PTR: u64 = RDMA_RING_REG_BASE + 0x2c;

/// Per-ring register offsets shared by RDMA/TDMA ring blocks.
pub(crate) const DMA_RING_BUF_SIZE: u64 = 0x10;
pub(crate) const DMA_START_ADDR: u64 = 0x14;
pub(crate) const DMA_END_ADDR: u64 = 0x1c;
pub(crate) const DMA_MBUF_DONE_THRESH: u64 = 0x24;

pub(crate) const TDMA_REG_BASE: u64 = GENET_TDMA_REG_OFF + DMA_RINGS_SIZE;
pub(crate) const RDMA_REG_BASE: u64 = GENET_RDMA_REG_OFF + DMA_RINGS_SIZE;
pub(crate) const DMA_RING_CFG: u64 = 0x00;
pub(crate) const DMA_CTRL: u64 = 0x04;
pub(crate) const DMA_SCB_BURST_SIZE: u64 = 0x0c;

pub(crate) const DMA_EN: u32 = 1 << 0;
pub(crate) const DMA_RING_BUF_EN_SHIFT: u32 = 1;
pub(crate) const DMA_RING_SIZE_SHIFT: u32 = 16;
/// BCM2711 burst length (Linux `bcm2711_plat_data`
/// `dma_max_burst_length`, U-Boot `DMA_MAX_BURST_LENGTH`).
pub(crate) const DMA_MAX_BURST_LENGTH: u32 = 0x8;
pub(crate) const DMA_FC_THRESH_HI: u32 = (TOTAL_DESCS as u32) >> 4;
pub(crate) const DMA_FC_THRESH_LO: u32 = 5;

// Descriptor length/status bits (low half; length in high half).
pub(crate) const DMA_BUFLENGTH_MASK: u32 = 0x0fff;
pub(crate) const DMA_BUFLENGTH_SHIFT: u32 = 16;
pub(crate) const DMA_OWN: u32 = 0x8000;
pub(crate) const DMA_EOP: u32 = 0x4000;
pub(crate) const DMA_SOP: u32 = 0x2000;
pub(crate) const DMA_TX_APPEND_CRC: u32 = 0x0040;
/// Ask the MAC to insert the L4 checksum described by the
/// transmit status block (Linux `DMA_TX_DO_CSUM`).
pub(crate) const DMA_TX_DO_CSUM: u32 = 0x0010;
pub(crate) const DMA_TX_QTAG_SHIFT: u32 = 7;
/// RX error bits in the descriptor status low half (Linux
/// `DMA_RX_RXER | DMA_RX_CRC_ERROR | DMA_RX_OV`).
pub(crate) const DMA_RX_ERROR_MASK: u32 = 0x0004 | 0x0002 | 0x0001;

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
pub(crate) const TX_CSUM_INFO_OFF: usize = 48;
/// `tx_csum_info` fields (Linux `STATUS_TX_CSUM_*`): checksum
/// start offset in the high half, checksum field offset in the
/// low half, the UDP protocol flag, and the length-valid bit
/// Linux sets for TCP and UDP.
pub(crate) const STATUS_TX_CSUM_START_SHIFT: u32 = 16;
pub(crate) const STATUS_TX_CSUM_PROTO_UDP: u32 = 0x8000;
pub(crate) const STATUS_TX_CSUM_LV: u32 = 0x8000_0000;
/// Bytes before the frame in an RX buffer: the receive status
/// block plus the 2-byte `RBUF_ALIGN_2B` prefix (Linux
/// `GENET_RSB_PAD`). The descriptor length includes both.
pub const RX_BUF_OFFSET: usize = STATUS_64_LEN + 2;
/// DMA allocation mask: buffers stay below 4 GiB (see module docs).
#[cfg(feature = "builtin")]
pub(crate) const GENET_DMA_MASK: u64 = 0xFFFF_FFFF;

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
pub fn tx_csum_info(frame: &[u8], kind: CsumKind) -> Option<u32> {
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
        (CsumKind::Tcp, 6) => (l4 + 16, false),
        (CsumKind::Udp, 17) => (l4 + 6, true),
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
/// 32-bit register access over the GENET window. GENET is a
/// 32-bit-only register bus in Linux/U-Boot; every access here is
/// one aligned `readl`/`writel`.
pub trait GenetIo: Send + Sync {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);
}
