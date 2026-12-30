// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/net/ethernet/broadcom/genet/bcmgenet.h (GPL-2.0-only)
//   Register offsets and bit definitions.
// - drivers/net/ethernet/broadcom/genet/bcmgenet.c (GPL-2.0-only)
//   64-byte status-block enable (init_umac), TX checksum-info
//   encoding (bcmgenet_put_tx_csum) and feature set: NETIF_F_HW_CSUM
//   + NETIF_F_RXCSUM, no TSO.
// - drivers/net/ethernet/broadcom/genet/bcmgenet.c (GPL-2.0-only)
//   System sleep (bcmgenet_suspend, bcmgenet_resume and their noirq halves).
// - arch/arm/boot/dts/broadcom/bcm2711.dtsi, bcm2711-rpi-4-b.dts
//   (GPL-2.0) Node shapes and values mirrored in the fixture tests.
// U-Boot source for portions of this file:
// - drivers/net/bcmgenet.c (GPL-2.0+), GENETv5 on the Raspberry Pi 4,
//   itself derived from the Linux driver. Bring-up, ring-init, MDIO
//   and descriptor sequences follow it.
// Modified for NARF. Attribution updated 2026-12-13.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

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
//! A system sleep stops the MAC and its DMA and powers the PHY down; resume
//! resets the MAC and builds empty rings (`engine.rs`, shared with the
//! loadable module). Once the interrupts are off, an internal PHY loses its
//! power and the main clock (`enet`) stops. Linux offers Wake-on-LAN only with a third interrupt,
//! which the BCM2711 node does not have.
//!
//! What this slice does not do, by design:
//! - Multi-queue, RSS, TSO (no such GENET hardware feature in
//!   Linux), VLAN filtering/insertion, EEE, pause/flow-control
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

use core::sync::atomic::{AtomicBool, Ordering};

use alloc::sync::Arc;
use narf_bus::MmioRegion;
use narf_clk::{Clock, ClockError};
use narf_driver_macros::barrier::dma_wmb;
use narf_firmware_fdt as fdt;
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_power::device_pm::DevicePmError;

use crate::defs::*;
pub use crate::defs::{
    intrl2_disable_all, intrl2_handle, intrl2_status, mac_from_regs, mac_regs, mac_valid,
    mdio_read_cmd, mdio_write_cmd, rev_is_v5, rx_desc_status, rx_frame_len, tx_desc_status,
    tx_free, umac_speed, CsumKind, GenetIo, BUF_LENGTH, DEFAULT_Q, DT_COMPATIBLE, RX_BUF_OFFSET,
    STATUS_64_LEN, TOTAL_DESCS,
};
use crate::engine::{self, RingState};
use crate::phy::{phy_id_valid, Phy, PhyLink};
use crate::publish::{publish_link, publish_netdev_with_context, IfName, LinkSample};

// ── DT parsing ────────────────────────────────────────────────────

/// PHY interface mode from the DT `phy-mode` property: the
/// RGMII modes the Pi 4 uses (U-Boot: "We only
/// support RGMII (as used on the RPi4)") and the PHY inside the chip.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PhyMode {
    Rgmii,
    RgmiiRxid,
    Internal,
}

impl PhyMode {
    fn of_str(s: &str) -> Option<Self> {
        match s {
            "rgmii" => Some(Self::Rgmii),
            "rgmii-rxid" => Some(Self::RgmiiRxid),
            "internal" => Some(Self::Internal),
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
    /// `phy-supply` provider phandle (PHY power rail, #1053),
    /// when the node declares one.
    pub phy_supply: Option<u32>,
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

fn is_node(node: &fdt::Path<'_>, path: &str) -> bool {
    let mut full = alloc::string::String::new();
    for i in 0..node.depth() as usize {
        full.push('/');
        full.push_str(node.segment(i).unwrap_or(""));
    }
    full == path
}

/// The main clock of the node at `path`, `enet`, if it has one
/// (`devm_clk_get_optional`).
fn enet_clock(blob: &[u8], path: &str) -> Result<Option<Clock>, ClockError> {
    let (mut clocks, mut names) = (None, None);
    fdt::walk_with_translation(blob, |node_path, props, _, _| {
        if !is_node(node_path, path) {
            return;
        }
        for (name, value) in props {
            match name {
                "clocks" => clocks = Some(value.to_vec()),
                "clock-names" => names = Some(value.to_vec()),
                _ => {}
            }
        }
    });
    let Some(clocks) = clocks else {
        return Ok(None);
    };
    narf_clk::register_dt_fixed_clocks(blob);
    let specs = narf_clk::parse_dt_clocks(&clocks, names.as_deref(), |phandle| {
        narf_clk::dt_provider_cells(blob, phandle)
    })?;
    match narf_clk::resolve_dt_clock_by_name(&specs, "enet") {
        Err(ClockError::NotFound) => Ok(None),
        clock => clock.map(Some),
    }
}

/// Parse the GENET node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtNode, DtError> {
    let mut found: Option<Result<DtNode, DtError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() {
            return;
        }
        if !is_node(node_path, path) {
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
    let mut phy_supply = None;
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
            "phy-supply" => {
                phy_supply = narf_regulator::dt_supply_phandle([("phy-supply", value)], "phy")
            }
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
        phy_supply,
    })
}

// ── Register access ───────────────────────────────────────────────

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

/// How long a system sleep waits for the link observer, which reads a few
/// registers of the PHY.
const PHY_CLAIM_MS: u64 = 200;

fn delay_us(us: u64) {
    let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_us(us));
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GenetError {
    UnsupportedRevision,
    NoMacAddress,
    PhyNotFound,
    /// The main clock does not run.
    Clock,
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

pub struct Genet {
    io: MmioIo,
    mdio: Mdio<MmioIo>,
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
    state: IrqSafeSpinLock<RingState>,
    /// Between the suspend and the resume of a system sleep. It changes under
    /// `state`, and every user of the rings or of the interrupt mask asks for
    /// it there.
    asleep: AtomicBool,
    /// Held by the one user of the PHY: the link observer or a system sleep.
    phy_busy: AtomicBool,
    /// The link that was published last. The user of the PHY changes it.
    observed: IrqSafeSpinLock<PhyLink>,
    ifname: IfName,
}

// SAFETY: `Genet` is only `!Send` because of the raw MMIO/DMA
// pointers in `MmioRegion`/`DmaBuffer`; those regions are owned
// solely by this instance and stay valid for its lifetime.
unsafe impl Send for Genet {}
// SAFETY: the ring cursors are guarded by an `IrqSafeSpinLock`; the
// PHY and the MAC speed/link registers have one user at a time
// (`PhyClaim`: the RX pump's link observer or a system sleep), and
// `tx` never touches them. The remaining fields are atomic or written
// during bring-up and read-only afterwards, so shared `&Genet` access
// is data-race free.
unsafe impl Sync for Genet {}

impl core::fmt::Debug for Genet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Genet")
            .field("mac", &self.mac)
            .finish_non_exhaustive()
    }
}

impl Genet {
    fn buf_addr(&self, bufs: &DmaBuffer, index: usize) -> u64 {
        bufs.dma_addr_at((index * BUF_LENGTH) as u64).raw()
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
            Some(narf_net::L4CsumKind::Tcp) => {
                Some(tx_csum_info(frame, CsumKind::Tcp).ok_or(GenetError::UnsupportedOffload)?)
            }
            Some(narf_net::L4CsumKind::Udp) => {
                Some(tx_csum_info(frame, CsumKind::Udp).ok_or(GenetError::UnsupportedOffload)?)
            }
            Some(narf_net::L4CsumKind::Sctp) => return Err(GenetError::UnsupportedOffload),
            None => None,
        };
        let status =
            tx_desc_status(frame.len(), csum_info.is_some()).ok_or(GenetError::FrameTooLong)?;
        let mut state = self.state.lock();
        if self.asleep.load(Ordering::Acquire) {
            return Err(GenetError::LinkDown);
        }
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
        engine::desc_write(&self.io, GENET_TX_OFF, index, addr, status);
        state.tx_prod = state.tx_prod.wrapping_add(1) & 0xffff;
        dma_wmb();
        self.io.write32(TDMA_PROD_INDEX, state.tx_prod);
        Ok(())
    }

    /// Whether the RX ring holds an unconsumed descriptor (the
    /// producer index has advanced past the consumer index).
    pub fn rx_pending(&self) -> bool {
        let state = self.state.lock();
        !self.asleep.load(Ordering::Acquire)
            && self.io.read32(RDMA_PROD_INDEX) & 0xffff != state.rx_cons & 0xffff
    }

    /// NAPI completion (`bcmgenet_rx_poll` / `bcmgenet_tx_poll`
    /// re-enabling the ring-16 interrupts after
    /// `napi_complete_done`): unmask the DMA-done sources the ISR
    /// masked. A frame that landed while they were masked has its
    /// status bit latched, so unmasking re-asserts the level line
    /// and the next IRQ schedules the next poll — no wakeup is
    /// lost between drain and re-arm.
    pub fn napi_complete(&self) {
        let _state = self.state.lock();
        if !self.asleep.load(Ordering::Acquire) {
            self.io
                .write32(GENET_INTRL2_0_OFF + INTRL2_CPU_MASK_CLEAR, INTRL2_0_ENABLE);
        }
    }

    /// Take the PHY, or `None` while another has it.
    fn claim_phy(&self) -> Option<PhyClaim<'_>> {
        self.phy_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| PhyClaim(&self.phy_busy))
    }

    /// Follow the link of the PHY: the speed of the MAC (Linux
    /// `bcmgenet_adjust_link` on a link change) and what is published.
    fn observe_link(&self) {
        let Some(_phy) = self.claim_phy() else {
            return;
        };
        if self.asleep.load(Ordering::Acquire) {
            return;
        }
        let link = self.link();
        if link == *self.observed.lock() {
            return;
        }
        if let Some(speed) = link.speed_mbps.filter(|_| link.link_up) {
            engine::adjust_link(&self.io, self.internal_phy, speed);
        }
        publish_link(self.ifname(), link.to_link_sample());
        *self.observed.lock() = link;
    }

    /// Wait for the link observer, if it runs.
    fn wait_for_phy(&self) -> Option<PhyClaim<'_>> {
        let mut phy = None;
        let _ = narf_scheduler::responsive_spin_until(
            || {
                if phy.is_none() {
                    phy = self.claim_phy();
                }
                phy.is_some()
            },
            narf_time::Deadline::after_ms(PHY_CLAIM_MS),
        );
        phy
    }

    /// `bcmgenet_suspend` without Wake-on-LAN: stop the MAC and its DMA, mask
    /// the interrupts and power the PHY down.
    ///
    /// The BCM2711 has no Wake-on-LAN here because its device tree node has no
    /// third interrupt, without which Linux does not offer it.
    fn sleep(&self) -> Result<(), DevicePmError> {
        {
            let _state = self.state.lock();
            if self.asleep.swap(true, Ordering::AcqRel) {
                return Ok(());
            }
        }
        let Some(_phy) = self.wait_for_phy() else {
            let _state = self.state.lock();
            self.asleep.store(false, Ordering::Release);
            return Err(DevicePmError::Busy);
        };
        if !engine::stop(&self.io, delay_us) {
            log("DMA did not stop for a sleep");
        }
        if self.phy_power(false).is_err() {
            log("the PHY did not power down");
        }
        *self.observed.lock() = PhyLink::DOWN;
        publish_link(self.ifname(), LinkSample::DOWN);
        Ok(())
    }

    /// `bcmgenet_suspend_noirq` without Wake-on-LAN: an internal PHY loses its
    /// power, then the main clock stops.
    fn power_off(&self) {
        if !self.asleep.load(Ordering::Acquire) || self.dark.swap(true, Ordering::AcqRel) {
            return;
        }
        if self.internal_phy {
            engine::internal_phy_power(&self.io, delay_us, false);
        }
        if let Some(clk) = &self.clk {
            clk.disable_unprepare();
        }
    }

    /// `bcmgenet_resume_noirq`: the clock, then the PHY, before anything of the
    /// MAC.
    fn power_on(&self) -> Result<(), DevicePmError> {
        if !self.dark.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Some(clk) = &self.clk {
            clk.prepare_enable()
                .map_err(|_| DevicePmError::DriverError)?;
        }
        if self.internal_phy {
            engine::internal_phy_power(&self.io, delay_us, true);
        }
        self.dark.store(false, Ordering::Release);
        Ok(())
    }

    /// `bcmgenet_resume`: reset the MAC and build empty rings. The link
    /// observer sets the speed when the PHY has negotiated again.
    fn wake(&self) -> Result<(), DevicePmError> {
        if !self.asleep.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.dark.load(Ordering::Acquire) {
            // The clock did not come back. Everything stays off.
            return Err(DevicePmError::DriverError);
        }
        let _phy = self.wait_for_phy().ok_or(DevicePmError::Busy)?;
        if !rev_is_v5(self.io.read32(SYS_REV_CTRL)) {
            // The MAC is gone. Everything stays off.
            return Err(DevicePmError::DriverError);
        }
        engine::prepare(&self.io, delay_us, self.internal_phy, Some(self.mac));
        if self.phy_power(true).is_err() {
            log("the PHY did not power up");
        }
        let rings = engine::start_rings(&self.io, |i| self.buf_addr(&self.rx_bufs, i));
        engine::enable_mac(&self.io);
        {
            let mut state = self.state.lock();
            *state = rings;
            self.asleep.store(false, Ordering::Release);
        }
        if IRQ_LINES.lock()[0].is_some() {
            intrl2_0_enable(&self.io);
        }
        Ok(())
    }

    fn phy_power(&self, on: bool) -> Result<(), GenetError> {
        engine::phy_power(on, delay_us, |bmcr| {
            self.mdio.write_reg(crate::rtl_phy::MII_BMCR, bmcr)
        })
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
        if self.asleep.load(Ordering::Acquire) {
            return None;
        }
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
        engine::desc_write(&self.io, GENET_RX_OFF, index, addr, rx_desc_status());
        state.rx_cons = state.rx_cons.wrapping_add(1) & 0xffff;
        dma_wmb();
        self.io.write32(RDMA_CONS_INDEX, state.rx_cons);
        Some(copied)
    }

    /// Bring the controller up over the ioremapped window
    /// (U-Boot `bcmgenet_eth_probe` + `bcmgenet_gmac_eth_start`,
    /// minus its generic-PHY startup: autonegotiation is left to
    /// the PHY's power-on defaults and observed, not restarted).
    pub fn bring_up(region: MmioRegion, node: &DtNode) -> Result<Arc<Self>, GenetError> {
        Self::bring_up_for(narf_io::DmaDevice::coherent(), region, node, None)
    }

    /// Bring up with the firmware-described DMA requester and coherence, and
    /// the main clock of the node, which runs while the port does.
    pub fn bring_up_for(
        dma: narf_io::DmaDevice,
        region: MmioRegion,
        node: &DtNode,
        clk: Option<Clock>,
    ) -> Result<Arc<Self>, GenetError> {
        if let Some(clk) = &clk {
            clk.prepare_enable().map_err(|_| GenetError::Clock)?;
        }
        let result = Self::bring_up_clocked(dma, region, node, clk.clone());
        if result.is_err() {
            if let Some(clk) = &clk {
                clk.disable_unprepare();
            }
        }
        result
    }

    fn bring_up_clocked(
        dma: narf_io::DmaDevice,
        region: MmioRegion,
        node: &DtNode,
        clk: Option<Clock>,
    ) -> Result<Arc<Self>, GenetError> {
        let io = MmioIo { region };
        if !rev_is_v5(io.read32(SYS_REV_CTRL)) {
            return Err(GenetError::UnsupportedRevision);
        }
        let internal_phy = node.phy_mode == PhyMode::Internal;
        if internal_phy {
            engine::internal_phy_power(&io, delay_us, true);
        }
        // Quiesce every interrupt source before anything else can
        // assert one (Linux `bcmgenet_intr_disable` in
        // `init_umac`): firmware may have left sources unmasked
        // and latched, and the GIC lines are not bound yet. The
        // DMA-done sources are armed in `dt_probe`, after binding.
        let mac = engine::prepare(&io, delay_us, internal_phy, node.mac)
            .ok_or(GenetError::NoMacAddress)?;
        let rx_bufs = dma
            .alloc_coherent_masked(TOTAL_DESCS * BUF_LENGTH, DomainId::DRIVER_0, GENET_DMA_MASK)
            .map_err(|_| GenetError::NoMemory)?;
        let tx_bufs = dma
            .alloc_coherent_masked(TOTAL_DESCS * BUF_LENGTH, DomainId::DRIVER_0, GENET_DMA_MASK)
            .map_err(|_| GenetError::NoMemory)?;

        let dev = Arc::new(Self {
            io,
            mdio: Mdio::new(io, node.phy_addr),
            internal_phy,
            clk,
            dark: AtomicBool::new(false),
            mac,
            rx_bufs,
            tx_bufs,
            state: IrqSafeSpinLock::new(RingState {
                tx_prod: 0,
                rx_cons: 0,
            }),
            asleep: AtomicBool::new(false),
            phy_busy: AtomicBool::new(false),
            observed: IrqSafeSpinLock::new(PhyLink::DOWN),
            ifname: IfName::new(),
        });
        let rings = engine::start_rings(&io, |i| dev.buf_addr(&dev.rx_bufs, i));
        *dev.state.lock() = rings;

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
            if !engine::adjust_link(&io, internal_phy, speed) {
                return Err(GenetError::LinkDown);
            }
        }
        engine::enable_mac(&io);
        Ok(dev)
    }
}

/// The use of the PHY, until the drop.
struct PhyClaim<'a>(&'a AtomicBool);

impl Drop for PhyClaim<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Arena-backed `DevicePmOps` handle; the controller stays in the
/// plain-`Arc` registry.
struct GenetPm(Arc<Genet>);

impl narf_power::device_pm::DevicePmOps for GenetPm {
    fn suspend(&self) -> Result<(), DevicePmError> {
        narf_power::device_pm::DevicePmOps::suspend(self.0.as_ref())
    }
    fn suspend_noirq(&self) -> Result<(), DevicePmError> {
        narf_power::device_pm::DevicePmOps::suspend_noirq(self.0.as_ref())
    }
    fn resume_noirq(&self) -> Result<(), DevicePmError> {
        narf_power::device_pm::DevicePmOps::resume_noirq(self.0.as_ref())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        narf_power::device_pm::DevicePmOps::resume(self.0.as_ref())
    }
}

impl narf_power::device_pm::DevicePmOps for Genet {
    fn suspend(&self) -> Result<(), DevicePmError> {
        self.sleep()
    }
    fn suspend_noirq(&self) -> Result<(), DevicePmError> {
        self.power_off();
        Ok(())
    }
    fn resume_noirq(&self) -> Result<(), DevicePmError> {
        self.power_on()
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        self.wake()
    }
}

fn log(message: &str) {
    use core::fmt::Write as _;
    let _ = writeln!(narf_console::Writer, "  genet: {message}");
}

// ── Probe / publication ───────────────────────────────────────────

static CONTROLLER: IrqSafeSpinLock<Option<Arc<Genet>>> = IrqSafeSpinLock::new(None);

/// The declared `phy-supply` rail, held enabled for the life
/// of the controller (#1053); `None` where undeclared.
static PHY_SUPPLY: IrqSafeSpinLock<Option<narf_regulator::Regulator>> = IrqSafeSpinLock::new(None);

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
    loop {
        dev.observe_link();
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
    // Regulator framework (#1053): enable the declared PHY
    // power rail before bring-up reads the PHY ID. Undeclared
    // keeps firmware state (Pi 4); a declared rail that cannot
    // resolve or enable fails the probe rather than reading an
    // unpowered PHY.
    let clk = enet_clock(blob, path).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let phy_rail = match node.phy_supply {
        Some(phandle) => {
            narf_regulator::register_dt_fixed_regulators(blob);
            let rail =
                narf_regulator::lookup(phandle).map_err(|_| narf_bus::ProbeError::BadDevice)?;
            rail.enable().map_err(|_| narf_bus::ProbeError::BadDevice)?;
            Some(rail)
        }
        None => None,
    };
    // SAFETY: the DT node is this driver's exclusive claim (the
    // bus DT-match registry binds a node at most once) and `reg`
    // is the firmware-described register window.
    let claim = unsafe { narf_bus::claim_mmio(node.reg, node.reg_size, path) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let mmio = claim.region();
    // SAFETY: boot reserved every enabled shared-dma-pool in this DTB.
    let dma = unsafe { narf_bus::dma::platform_from_dt(blob, path, GENET_DMA_MASK) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let dev = match Genet::bring_up_for(dma, mmio, &node, clk) {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  genet: {} bring_up failed: {:?}",
                path,
                e
            );
            if let Some(rail) = &phy_rail {
                let _ = rail.disable();
            }
            return Err(narf_bus::ProbeError::BadDevice);
        }
    };
    claim.keep();
    *PHY_SUPPLY.lock() = phy_rail;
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
                narf_interrupts::IrqAction {
                    name: "genet",
                    cookie: index as u64,
                    handler: genet_irq,
                    domain: narf_lib::id::DomainId::DRIVER_0,
                },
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
    let link = dev.link();
    *dev.observed.lock() = link;
    let initial: LinkSample = link.to_link_sample();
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
    narf_power::device_pm::register_device_pm_ops(dev.ifname(), TcbArc::new(GenetPm(dev.clone())));
    // Arm the DMA-done sources only when their line is bound,
    // while the GIC still masks it; the pump's first poll drains
    // anything already in the ring, and completion re-arms.
    if vectors[0].is_some() {
        intrl2_0_enable(&dev.io);
    }
    // Unmask at the GIC now (Linux `bcmgenet_open` requesting
    // both IRQs after `init_umac` armed the sources): INTRL2_0
    // can now assert only on a DMA-done event the handler
    // quiesces, and INTRL2_1 has every source masked.
    {
        let lines = IRQ_LINES.lock();
        for line in lines.iter().flatten() {
            line.enable();
        }
    }
    // Then spawn the NAPI pump and its deferral task, once the line has
    // its CPU. A delivery before that is not lost: the pump polls the
    // ring before its first wait. The pump runs at softirq priority on
    // the CPU its line is delivered to, without one on a CPU of its
    // own. The waiter is keyed by vector, so delivery to another CPU
    // still wakes it.
    let handoff = Arc::new(narf_net::napi::SoftirqHandoff::new());
    let cpu = vectors[0]
        .and_then(narf_interrupts::affinity::irq_effective_cpu)
        .map_or_else(narf_net::napi::polled_pump_cpu, |c| c as u32);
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
    Ok(())
}

#[path = "genet_tests.rs"]
mod tests;
