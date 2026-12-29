// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/net/ethernet/broadcom/genet/bcmgenet.c (GPL-2.0-only)
//   The stop sequence of a system sleep (bcmgenet_netif_stop,
//   bcmgenet_dma_teardown) and the start after it (bcmgenet_resume), and the
//   power of an internal PHY (bcmgenet_power_down, bcmgenet_power_up).
// - drivers/net/phy/broadcom.c, phy_device.c (GPL-2.0)
//   The power-down bit of the PHY.
// U-Boot source for portions of this file:
// - drivers/net/bcmgenet.c (GPL-2.0+): bring-up and ring-init sequences.
// See LICENSES.md.

//! Register programs of GENET v5, shared by the built-in driver (`genet.rs`)
//! and the loadable module (`module_probe.rs`): bring-up, rings, link, and the
//! stop and the start around a system sleep.

use core::sync::atomic::{compiler_fence, Ordering};

use crate::defs::*;

/// A wait of some microseconds.
pub(crate) type Delay = fn(u64);

/// `DMA_STATUS` of `bcmgenet_dma_regs_v3plus`, and its `DMA_DISABLED`.
pub(crate) const DMA_STATUS: u64 = 0x08;
pub(crate) const DMA_DISABLED: u32 = 1 << 0;
/// `DMA_TIMEOUT_VAL`, and how often `DMA_STATUS` is read in it.
const DMA_TIMEOUT_US: u64 = 5000;
const DMA_POLL_US: u64 = 10;
/// How long a packet and what is left in the rings take.
const PACKET_US: u64 = 1000;
const DRAIN_US: u64 = 10_000;

/// Bits of `BMCR`, the control register of the PHY.
const BMCR_ANRESTART: u16 = 0x0200;
const BMCR_PDOWN: u16 = 0x0800;
const BMCR_ANENABLE: u16 = 0x1000;
/// How long the PHY stays in reset after a power-down.
const PHY_WAKE_US: u64 = 40;

/// How long an internal PHY takes for a change of its power.
const PHY_POWER_US: u64 = 1000;

/// The software side of the two rings.
pub(crate) struct RingState {
    /// Next TX descriptor to fill (free-running, mirrors
    /// `TDMA_PROD_INDEX`).
    pub(crate) tx_prod: u32,
    /// Next RX descriptor to drain (mirrors `RDMA_CONS_INDEX`).
    pub(crate) rx_cons: u32,
}

pub(crate) fn desc_write<I: GenetIo>(io: &I, base: u64, index: usize, dma_addr: u64, status: u32) {
    let desc = base + index as u64 * DMA_DESC_SIZE;
    io.write32(desc + DMA_DESC_ADDRESS_LO, dma_addr as u32);
    io.write32(desc + DMA_DESC_ADDRESS_HI, (dma_addr >> 32) as u32);
    compiler_fence(Ordering::SeqCst);
    io.write32(desc + DMA_DESC_LENGTH_STATUS, status);
}

/// U-Boot `bcmgenet_umac_reset`.
fn umac_reset<I: GenetIo>(io: &I, delay_us: Delay) {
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
    // the RX layout assumes the RSB is present.
    let reg = io.read32(TBUF_CTRL) | TBUF_64B_EN;
    io.write32(TBUF_CTRL, reg);
    let reg = io.read32(RBUF_CTRL) | RBUF_ALIGN_2B | RBUF_64B_EN;
    io.write32(RBUF_CTRL, reg);
    io.write32(RBUF_TBUF_SIZE_CTRL, 1);
}

/// U-Boot `bcmgenet_disable_dma`.
fn disable_dma<I: GenetIo>(io: &I, delay_us: Delay) {
    for base in [TDMA_REG_BASE, RDMA_REG_BASE] {
        io.write32(base + DMA_CTRL, io.read32(base + DMA_CTRL) & !DMA_EN);
    }
    io.write32(UMAC_TX_FLUSH, 1);
    delay_us(10);
    io.write32(UMAC_TX_FLUSH, 0);
}

/// Take the MAC out of whatever state it is in: every interrupt source masked
/// (Linux `bcmgenet_intr_disable` in `init_umac`), the MAC reset, its address
/// set and DMA off. Without `mac` the address is the one that firmware left;
/// `None` when that is not valid. An `internal` PHY has power already
/// ([`internal_phy_power`]).
pub(crate) fn prepare<I: GenetIo>(
    io: &I,
    delay_us: Delay,
    internal: bool,
    mac: Option<[u8; 6]>,
) -> Option<[u8; 6]> {
    intrl2_disable_all(io);
    let port_mode = if internal {
        PORT_MODE_INT_EPHY
    } else {
        PORT_MODE_EXT_GPHY
    };
    io.write32(SYS_PORT_CTRL, port_mode);
    umac_reset(io, delay_us);
    let mac = mac.or_else(|| {
        let mac = mac_from_regs(io.read32(UMAC_MAC0), io.read32(UMAC_MAC1));
        mac_valid(mac).then_some(mac)
    })?;
    let (mac0, mac1) = mac_regs(mac);
    io.write32(UMAC_MAC0, mac0);
    io.write32(UMAC_MAC1, mac1);
    disable_dma(io, delay_us);
    Some(mac)
}

/// U-Boot `rx_ring_init` + `rx_descs_init`. Returns the
/// initial consumer index (aligned on the producer index,
/// which cannot be written to 0).
fn rx_ring_init<I: GenetIo>(io: &I, buffer: impl Fn(usize) -> u64) -> u32 {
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
        desc_write(io, GENET_RX_OFF, i, buffer(i), rx_desc_status());
    }
    cons
}

/// U-Boot `tx_ring_init`. Returns the initial producer index
/// (aligned on the consumer index).
fn tx_ring_init<I: GenetIo>(io: &I) -> u32 {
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

/// Build both rings, every receive descriptor with its `buffer`, and switch DMA
/// on (U-Boot `bcmgenet_enable_dma`).
pub(crate) fn start_rings<I: GenetIo>(io: &I, buffer: impl Fn(usize) -> u64) -> RingState {
    let rings = RingState {
        rx_cons: rx_ring_init(io, buffer) & 0xffff,
        tx_prod: tx_ring_init(io) & 0xffff,
    };
    let dma_ctrl = (1 << (DEFAULT_Q as u32 + DMA_RING_BUF_EN_SHIFT)) | DMA_EN;
    io.write32(TDMA_REG_BASE + DMA_CTRL, dma_ctrl);
    io.write32(
        RDMA_REG_BASE + DMA_CTRL,
        io.read32(RDMA_REG_BASE + DMA_CTRL) | dma_ctrl,
    );
    rings
}

/// U-Boot `bcmgenet_adjust_link` for a negotiated rate:
/// RGMII OOB control, then the UMAC speed field. TX/RX enable
/// is preserved across the speed change. False for a rate that the MAC does
/// not have.
pub(crate) fn adjust_link<I: GenetIo>(io: &I, internal: bool, speed_mbps: u32) -> bool {
    let Some(speed) = umac_speed(speed_mbps) else {
        return false;
    };
    // Both external modes are RGMII with the PHY supplying
    // the RX clock delay (rgmii-rxid) or board delay (rgmii);
    // U-Boot sets ID_MODE_DIS for both.
    let rgmii = if internal {
        0
    } else {
        RGMII_MODE_EN | ID_MODE_DIS
    };
    let reg = io.read32(EXT_RGMII_OOB_CTRL);
    io.write32(
        EXT_RGMII_OOB_CTRL,
        (reg & !OOB_DISABLE) | RGMII_LINK | rgmii,
    );
    let cmd = io.read32(UMAC_CMD);
    let cmd = (cmd & !(CMD_SPEED_MASK << CMD_SPEED_SHIFT)) | (speed << CMD_SPEED_SHIFT);
    io.write32(UMAC_CMD, cmd);
    true
}

pub(crate) fn enable_mac<I: GenetIo>(io: &I) {
    io.write32(UMAC_CMD, io.read32(UMAC_CMD) | CMD_TX_EN | CMD_RX_EN);
}

/// `umac_enable_set` with `enable` false: the MAC stops between two packets.
fn mac_off<I: GenetIo>(io: &I, delay_us: Delay, bits: u32) {
    io.write32(UMAC_CMD, io.read32(UMAC_CMD) & !bits);
    delay_us(PACKET_US);
}

/// `bcmgenet_tdma_disable` and `bcmgenet_rdma_disable`. False on a timeout.
fn dma_off<I: GenetIo>(io: &I, delay_us: Delay, base: u64) -> bool {
    let enabled = (1 << (DEFAULT_Q as u32 + DMA_RING_BUF_EN_SHIFT)) | DMA_EN;
    io.write32(base + DMA_CTRL, io.read32(base + DMA_CTRL) & !enabled);
    (0..DMA_TIMEOUT_US / DMA_POLL_US).any(|_| {
        let stopped = io.read32(base + DMA_STATUS) & DMA_DISABLED != 0;
        if !stopped {
            delay_us(DMA_POLL_US);
        }
        stopped
    })
}

/// `bcmgenet_netif_stop`: receive, both DMA engines, transmit, and then the
/// interrupts. False when an engine did not say that it stopped; as in Linux
/// the rest is done all the same.
pub(crate) fn stop<I: GenetIo>(io: &I, delay_us: Delay) -> bool {
    mac_off(io, delay_us, CMD_RX_EN);
    let transmit = dma_off(io, delay_us, TDMA_REG_BASE);
    delay_us(DRAIN_US);
    let receive = dma_off(io, delay_us, RDMA_REG_BASE);
    mac_off(io, delay_us, CMD_TX_EN);
    intrl2_disable_all(io);
    transmit && receive
}

/// The PHY inside a GENET v5: `bcmgenet_power_down` and `bcmgenet_power_up` for
/// `GENET_POWER_PASSIVE`, with `bcmgenet_phy_power_set`. Off, only leakage flows
/// (`EXT_IDDQ_GLBL_PWR`) and the PHY forgets its settings. The MAC may do nothing
/// while its PHY has no power.
pub(crate) fn internal_phy_power<I: GenetIo>(io: &I, delay_us: Delay, on: bool) {
    let down = EXT_PWR_DOWN_PHY_ALL | EXT_IDDQ_GLBL_PWR | EXT_PWR_DOWN_DLL | EXT_PWR_DOWN_BIAS;
    let reg = io.read32(EXT_EXT_PWR_MGMT);
    if on {
        let reg = reg & !(down | EXT_ENERGY_DET_MASK);
        io.write32(EXT_EXT_PWR_MGMT, reg | EXT_PHY_RESET);
        delay_us(PHY_POWER_US);
        io.write32(EXT_EXT_PWR_MGMT, reg & !EXT_PHY_RESET);
    } else {
        io.write32(EXT_EXT_PWR_MGMT, reg | down);
    }
    delay_us(PHY_POWER_US);
}

/// Power the PHY down for a sleep, or up again with a new negotiation:
/// `bcm54xx_suspend`, and `genphy_resume` with `genphy_config_aneg`.
/// `write_bmcr` writes register 0 of the PHY.
///
/// The deeper state (`bcm54xx_iddq_set`) is left out. Linux resets the PHY
/// after it and then programs it anew (`bcm54xx_config_init`); this driver has
/// the PHY as the firmware set it up, and a reset would lose that.
pub(crate) fn phy_power<E>(
    on: bool,
    delay_us: Delay,
    write_bmcr: impl Fn(u16) -> Result<(), E>,
) -> Result<(), E> {
    if !on {
        return write_bmcr(BMCR_PDOWN);
    }
    // No other bit counts until the power-down is over.
    write_bmcr(0)?;
    delay_us(PHY_WAKE_US);
    write_bmcr(BMCR_ANENABLE | BMCR_ANRESTART)
}
