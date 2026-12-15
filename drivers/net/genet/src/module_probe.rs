// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GENET v5 loadable-module datapath over the DT device KABI
//! (tracker #3944, Lane 8).
//!
//! The same bring-up, ring and descriptor sequences as the built-in
//! driver (`genet.rs`, U-Boot `bcmgenet.c` / Linux `bcmgenet`),
//! sharing every register constant and pure encoder through
//! `defs.rs`. What differs is only how the hardware is reached:
//! the node's `reg` window is BAR handle 1 (`narf_mmio_*`), the
//! rings are `narf_dma_alloc_mapped` buffers below 4 GiB, node
//! properties come from `narf_dt_property` /
//! `narf_dt_phandle_property`, and the interface publishes through
//! the shared wired-NIC module platform.
//!
//! Interrupts: the DT datapath KABI has no GIC-SPI binding export
//! yet, so INTRL2 sources stay masked (exactly the built-in
//! driver's degraded mode when its INTRL2_0 line cannot bind) and
//! the platform's 1 ms budgeted poller drains the ring. Latency
//! degrades, correctness does not; binding GIC SPIs to module
//! pollers is the follow-up that removes the polling.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{compiler_fence, AtomicBool, Ordering};

use crate::defs::*;
use crate::platform::{self, ffi, net::TxMeta, network, BusDevice, DmaBuffer, Lock, MmioRegion};

const NAME: &[u8] = b"genet";
const COMPATIBLE: &[u8] = b"brcm,bcm2711-genet-v5";
/// Descriptor blocks end at `TDMA_REG_BASE + 0x40`; the DT window
/// is 0x10000. Require the whole map this driver touches, as the
/// built-in probe does.
const MIN_REG_LEN: u64 = TDMA_REG_BASE + 0x40;

// ── Register access over BAR handle 1 ─────────────────────────────

#[derive(Debug)]
struct Io {
    region: MmioRegion,
}

impl GenetIo for Io {
    fn read32(&self, offset: u64) -> u32 {
        // SAFETY: offsets are the defs register map, inside the
        // window `bring_up` length-checked, 4-byte aligned.
        unsafe { self.region.read32(offset) }
    }
    fn write32(&self, offset: u64, value: u32) {
        // SAFETY: as `read32`.
        unsafe { self.region.write32(offset, value) }
    }
}

fn delay_us(us: u64) {
    let _ = platform::scheduler::responsive_spin_until(
        || false,
        platform::time::Deadline::after_us(us),
    );
}

// ── PHY (Clause-22 over UMAC_MDIO_CMD) ────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Link {
    up: bool,
    speed_mbps: u32,
    full_duplex: bool,
}

impl Link {
    const DOWN: Link = Link {
        up: false,
        speed_mbps: 0,
        full_duplex: false,
    };
}

/// Negotiated mode from the autonegotiation words, `mii_nway_result`
/// priority (1000FD > 1000HD > 100FD > 100HD > 10FD > 10HD), the
/// same decode the built-in driver's shared PHY layer performs.
/// `None` when no common mode is proven.
pub(crate) fn resolve_aneg(anar: u16, lpa: u16, gbcr: u16, gbsr: u16) -> Option<(u32, bool)> {
    // ANAR/LPA bits: 10HD 0x20, 10FD 0x40, 100HD 0x80, 100FD 0x100.
    // GBCR advertises 1000HD 0x100 / 1000FD 0x200; GBSR reports the
    // partner's 1000HD 0x400 / 1000FD 0x800.
    if gbcr & 0x0200 != 0 && gbsr & 0x0800 != 0 {
        return Some((1000, true));
    }
    if gbcr & 0x0100 != 0 && gbsr & 0x0400 != 0 {
        return Some((1000, false));
    }
    let common = anar & lpa;
    for (bit, speed, full) in [
        (0x0100, 100, true),
        (0x0080, 100, false),
        (0x0040, 10, true),
        (0x0020, 10, false),
    ] {
        if common & bit != 0 {
            return Some((speed, full));
        }
    }
    None
}

struct Mdio {
    phy_addr: u8,
}

impl Mdio {
    fn transact(&self, io: &Io, cmd: u32) -> Result<u32, i32> {
        io.write32(MDIO_CMD, cmd);
        io.write32(MDIO_CMD, cmd | MDIO_START_BUSY);
        let done = platform::scheduler::responsive_spin_until(
            || io.read32(MDIO_CMD) & MDIO_START_BUSY == 0,
            platform::time::Deadline::after_ms(20),
        );
        if !done {
            return Err(-110); // -ETIMEDOUT
        }
        Ok(io.read32(MDIO_CMD))
    }

    fn read(&self, io: &Io, reg: u8) -> Result<u16, i32> {
        let value = self.transact(io, mdio_read_cmd(self.phy_addr, reg & 0x1f))?;
        if value & MDIO_READ_FAIL != 0 {
            return Err(-5);
        }
        Ok(value as u16)
    }

    fn phy_id(&self, io: &Io) -> Result<u32, i32> {
        let hi = self.read(io, 2)?;
        let lo = self.read(io, 3)?;
        Ok((u32::from(hi) << 16) | u32::from(lo))
    }

    /// Clause-22 status: BMSR read twice (link bit is latch-low),
    /// autonegotiation-complete gates the LPA/GBSR resolution, a
    /// disabled autonegotiation falls back to BMCR speed/duplex —
    /// Linux `genphy_read_status`, as the built-in layer does.
    fn link(&self, io: &Io) -> Link {
        let Ok(_) = self.read(io, 1) else {
            return Link::DOWN;
        };
        let Ok(bmsr) = self.read(io, 1) else {
            return Link::DOWN;
        };
        if bmsr & 0x0004 == 0 {
            return Link::DOWN;
        }
        if bmsr & 0x0020 != 0 {
            if let (Ok(anar), Ok(lpa), Ok(gbcr), Ok(gbsr)) = (
                self.read(io, 4),
                self.read(io, 5),
                self.read(io, 9),
                self.read(io, 10),
            ) {
                if let Some((speed, full)) = resolve_aneg(anar, lpa, gbcr, gbsr) {
                    return Link {
                        up: true,
                        speed_mbps: speed,
                        full_duplex: full,
                    };
                }
            }
            return Link {
                up: true,
                speed_mbps: 0,
                full_duplex: false,
            };
        }
        match self.read(io, 0) {
            Ok(bmcr) => {
                let speed = if bmcr & (1 << 6) != 0 {
                    1000
                } else if bmcr & (1 << 13) != 0 {
                    100
                } else {
                    10
                };
                Link {
                    up: true,
                    speed_mbps: speed,
                    full_duplex: bmcr & (1 << 8) != 0,
                }
            }
            Err(_) => Link::DOWN,
        }
    }
}

// ── Controller ────────────────────────────────────────────────────

struct RingState {
    tx_prod: u32,
    rx_cons: u32,
}

struct Genet {
    device: BusDevice,
    io: Io,
    mdio: Mdio,
    mac: [u8; 6],
    rgmii_rxid: bool,
    rx_bufs: DmaBuffer,
    tx_bufs: DmaBuffer,
    state: Lock<RingState>,
    link: Lock<Link>,
    polls: Lock<u32>,
    running: AtomicBool,
}

impl core::fmt::Debug for Genet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Genet")
            .field("mac", &self.mac)
            .finish_non_exhaustive()
    }
}

static DEVICES: Lock<Vec<Arc<Genet>>> = Lock::new(Vec::new());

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

    fn umac_reset(io: &Io) {
        let reg = io.read32(SYS_RBUF_FLUSH_CTRL) | (1 << 1);
        io.write32(SYS_RBUF_FLUSH_CTRL, reg);
        delay_us(10);
        io.write32(SYS_RBUF_FLUSH_CTRL, reg & !(1 << 1));
        delay_us(10);
        io.write32(SYS_RBUF_FLUSH_CTRL, 0);
        delay_us(10);
        io.write32(UMAC_CMD, 0);
        io.write32(UMAC_CMD, CMD_SW_RESET | CMD_LCL_LOOP_EN);
        delay_us(2);
        io.write32(UMAC_CMD, 0);
        io.write32(UMAC_MIB_CTRL, MIB_RESET_RX | MIB_RESET_TX | MIB_RESET_RUNT);
        io.write32(UMAC_MIB_CTRL, 0);
        io.write32(UMAC_MAX_FRAME_LEN, ENET_MAX_MTU_SIZE);
        let reg = io.read32(TBUF_CTRL) | TBUF_64B_EN;
        io.write32(TBUF_CTRL, reg);
        let reg = io.read32(RBUF_CTRL) | RBUF_ALIGN_2B | RBUF_64B_EN;
        io.write32(RBUF_CTRL, reg);
        io.write32(RBUF_TBUF_SIZE_CTRL, 1);
    }

    fn disable_dma(io: &Io) {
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
        io.write32(RDMA_RING_REG_BASE + DMA_MBUF_DONE_THRESH, 1);
        io.write32(RDMA_REG_BASE + DMA_RING_CFG, 1 << DEFAULT_Q);
        for i in 0..TOTAL_DESCS {
            let addr = self.buf_addr(&self.rx_bufs, i);
            self.desc_write(GENET_RX_OFF, i, addr, rx_desc_status());
        }
        cons
    }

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

    fn enable_dma(io: &Io) {
        let dma_ctrl = (1 << (DEFAULT_Q as u32 + DMA_RING_BUF_EN_SHIFT)) | DMA_EN;
        io.write32(TDMA_REG_BASE + DMA_CTRL, dma_ctrl);
        io.write32(
            RDMA_REG_BASE + DMA_CTRL,
            io.read32(RDMA_REG_BASE + DMA_CTRL) | dma_ctrl,
        );
    }

    fn adjust_link(&self, speed_mbps: u32) -> Result<(), i32> {
        let speed = umac_speed(speed_mbps).ok_or(-100)?;
        let mut reg = self.io.read32(EXT_RGMII_OOB_CTRL);
        reg = (reg & !OOB_DISABLE) | RGMII_LINK | RGMII_MODE_EN | ID_MODE_DIS;
        // Both supported modes are RGMII; U-Boot sets ID_MODE_DIS
        // for rgmii and rgmii-rxid alike.
        let _ = self.rgmii_rxid;
        self.io.write32(EXT_RGMII_OOB_CTRL, reg);
        let cmd = self.io.read32(UMAC_CMD);
        let cmd = (cmd & !(CMD_SPEED_MASK << CMD_SPEED_SHIFT)) | (speed << CMD_SPEED_SHIFT);
        self.io.write32(UMAC_CMD, cmd);
        Ok(())
    }

    fn refresh_link(&self) -> Link {
        let link = self.mdio.link(&self.io);
        let mut cached = self.link.lock();
        if link != *cached {
            if link.up && link.speed_mbps != 0 {
                let _ = self.adjust_link(link.speed_mbps);
            }
            *cached = link;
        }
        link
    }

    fn tx_frame(&self, frame: &[u8], meta: TxMeta) -> Result<(), i32> {
        if meta.tso_mss.is_some() || meta.vlan_tag.is_some() {
            return Err(-95);
        }
        let csum_info = match meta.csum_l4 {
            Some(platform::net::L4CsumKind::Tcp) => {
                Some(tx_csum_info(frame, CsumKind::Tcp).ok_or(-95)?)
            }
            Some(platform::net::L4CsumKind::Udp) => {
                Some(tx_csum_info(frame, CsumKind::Udp).ok_or(-95)?)
            }
            Some(platform::net::L4CsumKind::Sctp) => return Err(-95),
            None => None,
        };
        let status = tx_desc_status(frame.len(), csum_info.is_some()).ok_or(-22)?;
        let mut state = self.state.lock();
        let cons = self.io.read32(TDMA_CONS_INDEX);
        if tx_free(state.tx_prod, cons) == 0 {
            return Err(-11);
        }
        let index = (state.tx_prod as usize) & (TOTAL_DESCS - 1);
        let offset = index * BUF_LENGTH;
        // SAFETY: the slot holds the status block plus the frame by
        // `tx_desc_status`'s bound, and is not hardware-owned while
        // `tx_free` reports space. The DMA mapping is coherent.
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
        let addr = self.buf_addr(&self.tx_bufs, index);
        self.desc_write(GENET_TX_OFF, index, addr, status);
        state.tx_prod = state.tx_prod.wrapping_add(1) & 0xffff;
        compiler_fence(Ordering::SeqCst);
        self.io.write32(TDMA_PROD_INDEX, state.tx_prod);
        Ok(())
    }

    /// One RX descriptor: `Some(len)` delivered (0 = dropped
    /// error/runt, still poll work), `None` when the ring is empty.
    fn rx_desc(&self, out: &mut [u8]) -> Option<usize> {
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
            copied = len.min(out.len());
            // SAFETY: the descriptor is hardware-completed and
            // `offset + len` lies inside this slot by
            // `rx_frame_len`'s bounds; the mapping is coherent.
            unsafe {
                let src = self.rx_bufs.cpu_ptr_at::<u8>(offset as u64);
                core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), copied);
            }
        }
        let addr = self.buf_addr(&self.rx_bufs, index);
        self.desc_write(GENET_RX_OFF, index, addr, rx_desc_status());
        state.rx_cons = state.rx_cons.wrapping_add(1) & 0xffff;
        compiler_fence(Ordering::SeqCst);
        self.io.write32(RDMA_CONS_INDEX, state.rx_cons);
        Some(copied)
    }

    fn shutdown(&self) {
        self.running.store(false, Ordering::Release);
        // Mask and clear every INTRL2 source, stop DMA and the MAC:
        // no descriptor may be touched after the context teardown
        // revokes the token. DMA buffers stay pinned by the
        // retain-on-teardown grant set at probe.
        intrl2_disable_all(&self.io);
        Self::disable_dma(&self.io);
        let cmd = self.io.read32(UMAC_CMD) & !(CMD_TX_EN | CMD_RX_EN);
        self.io.write32(UMAC_CMD, cmd);
    }
}

impl network::Nic for Genet {
    fn control_v1(&self) -> bool {
        // Metadata TX callback, so checksum-offload requests reach
        // `transmit_meta`; control ops themselves stay `-EOPNOTSUPP`
        // (the trait default) rather than being faked.
        true
    }
    fn transmit(&self, frame: &[u8]) -> Result<(), i32> {
        self.tx_frame(frame, TxMeta::plain())
    }
    fn transmit_meta(&self, frame: &[u8], meta: TxMeta) -> Result<(), i32> {
        self.tx_frame(frame, meta)
    }
    fn poll(&self) {
        let _ = self.poll_budget();
    }
    fn poll_budget(&self) -> bool {
        if !self.running.load(Ordering::Acquire) {
            return false;
        }
        // Link observer at ~100 ms cadence (the poller runs ~1 ms);
        // MDIO transactions are not free.
        {
            let mut polls = self.polls.lock();
            *polls = polls.wrapping_add(1);
            if *polls % 100 == 0 {
                drop(polls);
                self.refresh_link();
            }
        }
        let mut buf = [0u8; BUF_LENGTH];
        let mut processed = 0;
        while processed < 64 {
            match self.rx_desc(&mut buf) {
                Some(0) => processed += 1,
                Some(n) => {
                    processed += 1;
                    network::deliver(self.device.token, &mut buf[..n]);
                }
                None => break,
            }
        }
        processed == 64
    }
    fn link_up(&self) -> bool {
        self.link.lock().up
    }
    fn link_details(&self) -> (u32, u32) {
        let link = *self.link.lock();
        if link.up && link.speed_mbps != 0 {
            (link.speed_mbps, u32::from(link.full_duplex) + 1)
        } else {
            (0, 0)
        }
    }
    fn failed(&self) -> bool {
        !self.running.load(Ordering::Acquire) || self.io.region.failed()
    }
}

// ── Probe ─────────────────────────────────────────────────────────

fn dt_prop(device: &BusDevice, name: &str, out: &mut [u8]) -> Option<usize> {
    device.dt_property(name, out).ok()
}

fn bring_up(token: u64) -> Result<(), i32> {
    let device = BusDevice::dt(token);
    device.dt_prepare()?;
    let region = platform::dt_region(&device);
    if platform::mmio_len(&region).is_none_or(|len| len < MIN_REG_LEN) {
        return Err(-19);
    }
    // phy-mode: only the RGMII modes the Pi 4 uses (U-Boot).
    let mut mode_buf = [0u8; 32];
    let mode_len = dt_prop(&device, "phy-mode", &mut mode_buf).ok_or(-19)?;
    let mode = core::str::from_utf8(&mode_buf[..mode_len])
        .map_err(|_| -22)?
        .trim_end_matches('\0');
    let rgmii_rxid = match mode {
        "rgmii" => false,
        "rgmii-rxid" => true,
        _ => return Err(-19),
    };
    // PHY MDIO address: first `reg` cell of the `phy-handle` node.
    let mut phy_reg = [0u8; 16];
    let phy_len = device
        .dt_phandle_property("phy-handle", "reg", &mut phy_reg)
        .map_err(|_| -19)?;
    if phy_len < 4 {
        return Err(-19);
    }
    let phy_addr = u32::from_be_bytes([phy_reg[0], phy_reg[1], phy_reg[2], phy_reg[3]]);
    if phy_addr >= 32 {
        return Err(-19);
    }
    // DT MAC wins over the firmware-programmed registers.
    let mut mac_buf = [0u8; 16];
    let dt_mac = dt_prop(&device, "mac-address", &mut mac_buf)
        .or_else(|| dt_prop(&device, "local-mac-address", &mut mac_buf))
        .filter(|len| *len >= 6)
        .map(|_| {
            [
                mac_buf[0], mac_buf[1], mac_buf[2], mac_buf[3], mac_buf[4], mac_buf[5],
            ]
        })
        .filter(|mac| mac_valid(*mac));

    let io = Io { region };
    if !rev_is_v5(io.read32(SYS_REV_CTRL)) {
        return Err(-19);
    }
    // Quiesce every interrupt source first; they stay masked in
    // this build (polled datapath, see module docs).
    intrl2_disable_all(&io);
    io.write32(SYS_PORT_CTRL, PORT_MODE_EXT_GPHY);
    Genet::umac_reset(&io);
    let mac = match dt_mac {
        Some(mac) => mac,
        None => {
            let mac = mac_from_regs(io.read32(UMAC_MAC0), io.read32(UMAC_MAC1));
            if !mac_valid(mac) {
                return Err(-5);
            }
            mac
        }
    };
    let (mac0, mac1) = mac_regs(mac);
    io.write32(UMAC_MAC0, mac0);
    io.write32(UMAC_MAC1, mac1);
    Genet::disable_dma(&io);

    // Lazy allocation: rings exist only because this node bound.
    // Below 4 GiB, matching the built-in DMA mask.
    let rx_bufs =
        platform::alloc_dma_masked(&device, TOTAL_DESCS * BUF_LENGTH, 32).map_err(|()| -12)?;
    let tx_bufs =
        platform::alloc_dma_masked(&device, TOTAL_DESCS * BUF_LENGTH, 32).map_err(|()| -12)?;

    let nic = Arc::new(Genet {
        device,
        io,
        mdio: Mdio {
            phy_addr: phy_addr as u8,
        },
        mac,
        rgmii_rxid,
        rx_bufs,
        tx_bufs,
        state: Lock::new(RingState {
            tx_prod: 0,
            rx_cons: 0,
        }),
        link: Lock::new(Link::DOWN),
        polls: Lock::new(0),
        running: AtomicBool::new(true),
    });
    let rx_cons = nic.rx_ring_init();
    let tx_prod = nic.tx_ring_init();
    {
        let mut state = nic.state.lock();
        state.rx_cons = rx_cons & 0xffff;
        state.tx_prod = tx_prod & 0xffff;
    }
    Genet::enable_dma(&nic.io);
    // The PHY must answer before the MAC is enabled.
    let phy_id = nic.mdio.phy_id(&nic.io)?;
    if phy_id == 0 || phy_id == 0xffff_ffff {
        nic.shutdown();
        return Err(-5);
    }
    let link = nic.refresh_link();
    nic.io
        .write32(UMAC_CMD, nic.io.read32(UMAC_CMD) | CMD_TX_EN | CMD_RX_EN);
    if nic.io.region.failed() {
        nic.shutdown();
        return Err(-5);
    }
    DEVICES.lock().push(nic.clone());
    if let Err(error) = network::publish(device, mac, nic.clone()) {
        nic.shutdown();
        DEVICES.lock().retain(|other| !Arc::ptr_eq(other, &nic));
        return Err(error);
    }
    narf_module_rt::printkln!(
        "genet: bound MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} phy {} link {} (polled, INTRL2 masked)",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        phy_addr,
        if link.up { "up" } else { "down" }
    );
    Ok(())
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    match bring_up(token) {
        Ok(()) => 0,
        Err(error) => error,
    }
}

pub fn register() -> i32 {
    // SAFETY: static name/compatible/callback; the kernel removes
    // the match and its contexts before unmapping module text.
    unsafe {
        ffi::narf_register_dt_driver(
            NAME.as_ptr(),
            NAME.len(),
            COMPATIBLE.as_ptr(),
            COMPATIBLE.len(),
            probe as *const () as usize,
        )
    }
}

/// Called by the macro-generated `narf_module_exit`.
pub fn exit() {
    let devices = core::mem::take(&mut *DEVICES.lock());
    for nic in devices {
        nic.shutdown();
    }
}
