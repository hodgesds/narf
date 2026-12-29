// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GENET v5 loadable-module datapath over the DT device KABI
//! (tracker #3944, Lane 8).
//!
//! The same bring-up, ring and descriptor sequences as the built-in
//! driver (`genet.rs`, U-Boot `bcmgenet.c` / Linux `bcmgenet`),
//! sharing every register constant and pure encoder through
//! `defs.rs` and every register program through `engine.rs`. What differs is only how the hardware is reached:
//! the node's `reg` window is BAR handle 1 (`narf_mmio_*`), the
//! rings are `narf_dma_alloc_mapped` buffers below 4 GiB, node
//! properties come from `narf_dt_property` /
//! `narf_dt_phandle_property`, and the interface publishes through
//! the shared wired-NIC module platform.
//!
//! The main clock (`enet`) runs while the port does: a system sleep and the exit
//! of the module turn it off, after the power of an internal PHY.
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
use crate::engine::{self, RingState};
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

// ── The main clock ────────────────────────────────────────────────

unsafe extern "C" {
    fn narf_clk_prepare_enable(phandle: u32, spec: *const u32, spec_len: usize) -> i32;
    fn narf_clk_disable_unprepare(phandle: u32, spec: *const u32, spec_len: usize) -> i32;
}

/// The clock that the node calls `enet`: its provider and the cells that name it
/// there. The binding has it first. It stops with the drop.
#[derive(Debug)]
struct Clock {
    provider: u32,
    cells: [u32; Clock::MAX_CELLS],
    count: usize,
    runs: AtomicBool,
}

impl Drop for Clock {
    fn drop(&mut self) {
        self.disable();
    }
}

impl Clock {
    const MAX_CELLS: usize = 8;

    /// `devm_clk_get_optional`.
    fn of(device: &BusDevice) -> Result<Option<Self>, i32> {
        let mut names = [0u8; 64];
        let named = dt_prop(device, "clock-names", &mut names);
        let named =
            named.is_some_and(|len| names[..len].split(|&b| b == 0).next() == Some(b"enet"));
        if !named {
            return Ok(None);
        }
        let mut clocks = [0u8; 128];
        let len = dt_prop(device, "clocks", &mut clocks).ok_or(-22)?;
        let mut size = [0u8; 4];
        device.dt_phandle_property("clocks", "#clock-cells", &mut size)?;
        let count = u32::from_be_bytes(size) as usize;
        let mut list = clocks[..len]
            .chunks_exact(4)
            .map(|cell| u32::from_be_bytes([cell[0], cell[1], cell[2], cell[3]]));
        let provider = list.next().ok_or(-22)?;
        let mut cells = [0; Self::MAX_CELLS];
        for cell in cells.get_mut(..count).ok_or(-22)? {
            *cell = list.next().ok_or(-22)?;
        }
        Ok(Some(Self {
            provider,
            cells,
            count,
            runs: AtomicBool::new(false),
        }))
    }

    fn enable(&self) -> Result<(), i32> {
        // SAFETY: `cells` has `count` cells.
        match unsafe { narf_clk_prepare_enable(self.provider, self.cells.as_ptr(), self.count) } {
            0 => {
                self.runs.store(true, Ordering::Release);
                Ok(())
            }
            error => Err(error),
        }
    }

    fn disable(&self) {
        if self.runs.swap(false, Ordering::AcqRel) {
            // SAFETY: as in `enable`. The kernel refuses it only without an
            // `enable`.
            unsafe { narf_clk_disable_unprepare(self.provider, self.cells.as_ptr(), self.count) };
        }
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

    fn write(&self, io: &Io, reg: u8, value: u16) -> Result<(), i32> {
        self.transact(io, mdio_write_cmd(self.phy_addr, reg & 0x1f, value))
            .map(|_| ())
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

struct Genet {
    device: BusDevice,
    io: Io,
    mdio: Mdio,
    /// The PHY is inside the chip.
    internal_phy: bool,
    /// The main clock. It runs except while the port is `dark`.
    clk: Option<Clock>,
    /// Without its clock, and an internal PHY without power. No register
    /// answers.
    dark: AtomicBool,
    mac: [u8; 6],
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
    fn buf_addr(&self, bufs: &DmaBuffer, index: usize) -> u64 {
        bufs.dma_addr_at((index * BUF_LENGTH) as u64).raw()
    }

    fn refresh_link(&self) -> Link {
        let link = self.mdio.link(&self.io);
        let mut cached = self.link.lock();
        if link != *cached {
            if link.up && link.speed_mbps != 0 {
                engine::adjust_link(&self.io, self.internal_phy, link.speed_mbps);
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
        engine::desc_write(&self.io, GENET_TX_OFF, index, addr, status);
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
        engine::desc_write(&self.io, GENET_RX_OFF, index, addr, rx_desc_status());
        state.rx_cons = state.rx_cons.wrapping_add(1) & 0xffff;
        compiler_fence(Ordering::SeqCst);
        self.io.write32(RDMA_CONS_INDEX, state.rx_cons);
        Some(copied)
    }

    fn shutdown(&self) {
        self.running.store(false, Ordering::Release);
        if self.dark.load(Ordering::Acquire) {
            return;
        }
        // Mask and clear every INTRL2 source, stop DMA and the MAC:
        // no descriptor may be touched after the context teardown
        // revokes the token. DMA buffers stay pinned by the
        // retain-on-teardown grant set at probe.
        engine::stop(&self.io, delay_us);
        self.power_off();
    }

    /// `bcmgenet_suspend_noirq` without Wake-on-LAN: an internal PHY loses its
    /// power, then the main clock stops.
    fn power_off(&self) {
        if self.dark.swap(true, Ordering::AcqRel) {
            return;
        }
        if self.internal_phy {
            engine::internal_phy_power(&self.io, delay_us, false);
        }
        if let Some(clk) = &self.clk {
            clk.disable();
        }
    }

    /// `bcmgenet_resume_noirq`: the clock, then the PHY, before anything of the
    /// MAC.
    fn power_on(&self) -> Result<(), i32> {
        if let Some(clk) = &self.clk {
            clk.enable()?;
        }
        if self.internal_phy {
            engine::internal_phy_power(&self.io, delay_us, true);
        }
        self.dark.store(false, Ordering::Release);
        Ok(())
    }

    fn phy_power(&self, on: bool) -> Result<(), i32> {
        engine::phy_power(on, delay_us, |bmcr| self.mdio.write(&self.io, 0, bmcr))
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
    fn sleeps(&self) -> bool {
        true
    }
    /// `bcmgenet_suspend` without Wake-on-LAN, which Linux offers only with a
    /// third interrupt; the BCM2711 node has two.
    fn suspend(&self) {
        if !engine::stop(&self.io, delay_us) {
            narf_module_rt::printkln!("genet: DMA did not stop for a sleep");
        }
        if self.phy_power(false).is_err() {
            narf_module_rt::printkln!("genet: the PHY did not power down");
        }
        *self.link.lock() = Link::DOWN;
        // No interrupt of this build can come any more.
        self.power_off();
    }
    /// `bcmgenet_resume`: reset the MAC and build empty rings. The poll sets
    /// the speed when the PHY has negotiated again.
    fn resume(&self) -> Result<(), i32> {
        if let Err(error) = self.power_on() {
            self.running.store(false, Ordering::Release);
            return Err(error);
        }
        if !rev_is_v5(self.io.read32(SYS_REV_CTRL)) {
            self.running.store(false, Ordering::Release);
            return Err(-19);
        }
        engine::prepare(&self.io, delay_us, self.internal_phy, Some(self.mac));
        if self.phy_power(true).is_err() {
            narf_module_rt::printkln!("genet: the PHY did not power up");
        }
        *self.state.lock() = engine::start_rings(&self.io, |i| self.buf_addr(&self.rx_bufs, i));
        engine::enable_mac(&self.io);
        if self.io.region.failed() {
            self.shutdown();
            return Err(-5);
        }
        Ok(())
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
    // phy-mode: the RGMII modes the Pi 4 uses (U-Boot), or a PHY in the chip.
    let mut mode_buf = [0u8; 32];
    let mode_len = dt_prop(&device, "phy-mode", &mut mode_buf).ok_or(-19)?;
    let mode = core::str::from_utf8(&mode_buf[..mode_len])
        .map_err(|_| -22)?
        .trim_end_matches('\0');
    let internal_phy = mode == "internal";
    if !internal_phy && !matches!(mode, "rgmii" | "rgmii-rxid") {
        return Err(-19);
    }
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

    let clk = Clock::of(&device)?;
    if let Some(clk) = &clk {
        clk.enable()?;
    }
    let io = Io { region };
    if !rev_is_v5(io.read32(SYS_REV_CTRL)) {
        return Err(-19);
    }
    if internal_phy {
        engine::internal_phy_power(&io, delay_us, true);
    }
    // Quiesce every interrupt source first; they stay masked in
    // this build (polled datapath, see module docs).
    let mac = engine::prepare(&io, delay_us, internal_phy, dt_mac).ok_or(-5)?;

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
        internal_phy,
        clk,
        dark: AtomicBool::new(false),
        mac,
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
    let rings = engine::start_rings(&nic.io, |i| nic.buf_addr(&nic.rx_bufs, i));
    *nic.state.lock() = rings;
    // The PHY must answer before the MAC is enabled.
    let phy_id = nic.mdio.phy_id(&nic.io).unwrap_or(0);
    if phy_id == 0 || phy_id == 0xffff_ffff {
        nic.shutdown();
        return Err(-5);
    }
    let link = nic.refresh_link();
    engine::enable_mac(&nic.io);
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
