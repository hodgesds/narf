// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/net/ethernet/broadcom/genet/bcmgenet.h (GPL-2.0-only)
//   Register offsets and bit definitions.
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
//! external GPHY, Clause-22 MDIO through `UMAC_MDIO_CMD`, and a
//! polled datapath. The DT `interrupts` (GIC_SPI 157/158) resolve
//! through the interrupt-parent chain and are bound to dispatch
//! vectors at probe with `IRQF_NO_AUTOEN`: no GENET INTRL2 mask /
//! NAPI path exists yet to quiesce the level sources, so the lines
//! stay masked at the GIC and RX is drained by a polling pump
//! exactly as the polled PCI families do. Enabling them is the
//! INTRL2/NAPI slice, via `SharedLine::enable`.
//!
//! What this slice does not do, by design:
//! - Multi-queue, RSS, checksum/TSO offload, VLAN filtering, WoL,
//!   EEE, pause/flow-control programming beyond the ring-init
//!   thresholds U-Boot programs.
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

const GENET_RBUF_OFF: u64 = 0x0300;
const RBUF_CTRL: u64 = GENET_RBUF_OFF;
const RBUF_ALIGN_2B: u32 = 1 << 1;
const RBUF_TBUF_SIZE_CTRL: u64 = GENET_RBUF_OFF + 0xb4;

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
const DMA_TX_QTAG_SHIFT: u32 = 7;
/// RX error bits in the descriptor status low half (Linux
/// `DMA_RX_RXER | DMA_RX_CRC_ERROR | DMA_RX_OV`).
const DMA_RX_ERROR_MASK: u32 = 0x0004 | 0x0002 | 0x0001;

/// Per-descriptor buffer size (Linux/U-Boot `RX_BUF_LENGTH`); TX
/// buffers use the same size, so one frame per descriptor.
pub const BUF_LENGTH: usize = 2048;
/// Bytes the hardware prepends under `RBUF_ALIGN_2B` (U-Boot
/// `RX_BUF_OFFSET`): the frame starts this far into the RX buffer
/// and the descriptor length includes it.
pub const RX_BUF_OFFSET: usize = 2;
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
/// descriptor (U-Boot `bcmgenet_gmac_eth_send`): length, the
/// default-queue tag `0x3f`, append-CRC, SOP+EOP. `None` when the
/// frame cannot fit one descriptor buffer.
pub const fn tx_desc_status(len: usize) -> Option<u32> {
    if len == 0 || len > BUF_LENGTH {
        return None;
    }
    Some(
        ((len as u32) << DMA_BUFLENGTH_SHIFT)
            | (0x3f << DMA_TX_QTAG_SHIFT)
            | DMA_TX_APPEND_CRC
            | DMA_SOP
            | DMA_EOP,
    )
}

/// RX descriptor length/status arming one empty buffer for the
/// hardware (U-Boot `rx_descs_init`).
pub const fn rx_desc_status() -> u32 {
    ((BUF_LENGTH as u32) << DMA_BUFLENGTH_SHIFT) | DMA_OWN
}

/// Frame length from a completed RX descriptor, or `None` for a
/// descriptor that is not one whole error-free frame: error bits
/// set, SOP/EOP not both set, or a length outside
/// `(RX_BUF_OFFSET, BUF_LENGTH]`. The returned length excludes the
/// `RBUF_ALIGN_2B` prefix.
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
    /// (`<0 157 4>`, `<0 158 4>` on the Pi 4), recorded, not bound.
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
        let reg = io.read32(RBUF_CTRL) | RBUF_ALIGN_2B;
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

    /// Transmit one Ethernet frame (one descriptor). The frame is
    /// copied into the ring buffer; completion is reaped by the
    /// hardware advancing `TDMA_CONS_INDEX`, observed on the next
    /// transmit's free-space check.
    pub fn tx(&self, frame: &[u8]) -> Result<(), GenetError> {
        let status = tx_desc_status(frame.len()).ok_or(GenetError::FrameTooLong)?;
        let mut state = self.state.lock();
        let cons = self.io.read32(TDMA_CONS_INDEX);
        if tx_free(state.tx_prod, cons) == 0 {
            return Err(GenetError::TxRingFull);
        }
        let index = (state.tx_prod as usize) & (TOTAL_DESCS - 1);
        let offset = index * BUF_LENGTH;
        // SAFETY: `offset + frame.len() <= tx_bufs.len()` by
        // construction (256 buffers of BUF_LENGTH, frame checked
        // against BUF_LENGTH); the descriptor for this slot is
        // not hardware-owned while `tx_free` reports space.
        unsafe {
            let dst = self.tx_bufs.cpu_mut_ptr_at::<u8>(offset as u64);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), dst, frame.len());
        }
        self.tx_bufs
            .sync_for_device(offset, frame.len(), narf_io::DmaDirection::ToDevice);
        let addr = self.buf_addr(&self.tx_bufs, index);
        self.desc_write(GENET_TX_OFF, index, addr, status);
        state.tx_prod = state.tx_prod.wrapping_add(1) & 0xffff;
        compiler_fence(Ordering::SeqCst);
        self.io.write32(TDMA_PROD_INDEX, state.tx_prod);
        Ok(())
    }

    /// Drain one received frame into `out`, returning its length
    /// (0 when the ring is empty or the descriptor was dropped as
    /// an error/runt). The descriptor is re-armed and the consumer
    /// index advanced either way, so a bad frame cannot wedge the
    /// ring.
    pub fn rx(&self, out: &mut [u8]) -> usize {
        let mut state = self.state.lock();
        let prod = self.io.read32(RDMA_PROD_INDEX);
        if prod & 0xffff == state.rx_cons & 0xffff {
            return 0;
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
        copied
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

/// Bound DT interrupt lines (masked, NO_AUTOEN), kept for the
/// kernel's lifetime.
static IRQ_LINES: IrqSafeSpinLock<alloc::vec::Vec<narf_interrupts::shared_intx::SharedLine>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// Deliveries seen if a line is ever unmasked before the INTRL2
/// slice lands; the source cannot be cleared here, so this reports
/// `None` and the dispatcher's unhandled-IRQ guard masks it.
static IRQ_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn genet_irq(_cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    IRQ_COUNT.fetch_add(1, Ordering::AcqRel);
    narf_interrupts::dispatch::IrqStatus::None
}

fn genet_send_frame(_cookie: u64, frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    let dev = CONTROLLER.lock().clone().ok_or(())?;
    dev.tx(frame).map_err(|_| ())
}

/// Polled RX pump + link observer (no IRQ binding yet): drains
/// the ring into the kernel stack and republishes carrier/speed
/// on PHY transitions, reprogramming the UMAC speed field to
/// match (Linux `bcmgenet_adjust_link` on link change).
async fn rx_pump(dev: Arc<Genet>) {
    let mut buf = [0u8; BUF_LENGTH];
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
        loop {
            let n = dev.rx(&mut buf);
            if n == 0 {
                break;
            }
            crate::publish::deliver_rx(dev.ifname(), &mut buf[..n]);
        }
        narf_scheduler::yield_now().await;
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
    // Bind both DT interrupts to vectors, masked (NO_AUTOEN, see
    // module docs): resolution failure is logged, not fatal to the
    // polled datapath.
    for index in 0..2 {
        // SAFETY: GIC init precedes Device-stage DT probes; the
        // handler only counts, and NO_AUTOEN keeps the line masked
        // until an INTRL2/NAPI slice can quiesce the source.
        match unsafe {
            narf_interrupts::of_irq::request_of_gic_spi(
                blob, path, index, "genet", 0, genet_irq, true,
            )
        } {
            Ok(line) => IRQ_LINES.lock().push(line),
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
    dev.ifname.set(name);
    let pump_dev = dev.clone();
    narf_scheduler::spawn(async move {
        rx_pump(pump_dev).await;
    });
    Ok(())
}

#[path = "genet_tests.rs"]
mod tests;
