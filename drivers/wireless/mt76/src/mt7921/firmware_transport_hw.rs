// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! PCI backend for x86_64 and aarch64.
//! Linux reference: ecd997b0189a mt792x_dma.c.
//!
//! Descriptor rings and frame buffers are allocated with
//! `crate::platform::dma::alloc_coherent_for` against the function's firmware DMA
//! configuration (`narf_bus::dma::configure`, Linux `dma_alloc_coherent`):
//! write-back RAM on a snooping interconnect, the device's reserved
//! non-cacheable pool on a non-coherent one, and refusal otherwise.
use super::{
    Backend, CapturedData, Error, Firmware, RadioInfo, Report, Retained, Session, State, MAX_FRAME,
};
use crate::mt7921::{packet_tx, registers, regs::*};
use crate::platform::bus::{BusDevice, DeviceCap, MmioRegion};
use crate::platform::dma::DmaBuffer;
use alloc::{collections::VecDeque, sync::Arc, vec, vec::Vec};
#[cfg(not(target_arch = "aarch64"))]
use core::sync::atomic::fence;
use core::sync::atomic::Ordering;

#[path = "ap_timing.rs"]
mod ap_timing;
#[path = "p2p_management_hw.rs"]
mod p2p_management;

#[cfg(feature = "builtin")]
#[path = "wowlan_hardware.rs"]
mod wake;
// A module takes part in no system PM transition: no wake route, and MMIO is
// always ready.
#[cfg(feature = "module")]
#[path = "wowlan_hardware_module.rs"]
mod wake;

// A CPU atomic fence is inner-shareable on ARM. Device ownership also needs
// the outer-shareable domain used by PCI DMA (Linux dma_rmb/dma_wmb).
fn dma_barrier() {
    #[cfg(target_arch = "aarch64")]
    {
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        // SAFETY: DMB only orders accesses; no register or memory operand.
        unsafe {
            core::arch::asm!("dmb osh", options(nostack, preserves_flags));
        }
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
    #[cfg(not(target_arch = "aarch64"))]
    fence(Ordering::SeqCst);
}

#[derive(Clone, Copy)]
enum TxReport {
    Sequence(u8),
    Mlme(u16),
}

const DEPTH: usize = packet_tx::RING_SLOTS;

/// Native reports dropped as unusable (`mt7921_queue_rx_skb` frees them).
static DROPPED_REPORTS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// One line for the 1st, 2nd, 4th, 8th, ... dropped report: visible like
/// Linux's WARN_ON_ONCE without flooding the console.
#[cold]
#[inline(never)]
fn dropped_report(kind: &str, rxd0: u32, error: Error) {
    use core::fmt::Write;
    let count = DROPPED_REPORTS
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    if count.is_power_of_two() {
        let _ = writeln!(
            crate::platform::Console,
            "mt76: dropped unusable {kind} report rxd0={rxd0:#010x} ({error:?}); {count} dropped"
        );
    }
}

/// `MCU_EVENT_COREDUMP` reached the host: the firmware asserted. Linux
/// (`mt76_connac_mcu_coredump_event`) collects the dump, then resets; this
/// owner has no dump collector, and the hung MCU fails the next command.
#[cold]
#[inline(never)]
fn coredump_report() {
    use core::fmt::Write;
    static FRAGMENTS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    // A dump arrives as many fragments: the 1st, 2nd, 4th, ... are reported.
    let count = FRAGMENTS.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if count.is_power_of_two() {
        let _ = writeln!(
            crate::platform::PriorityConsole::<3>,
            "mt76: firmware coredump event (firmware assert); {count} fragment(s) dropped"
        );
    }
}

#[cold]
fn register_access_error(operation: &str, addr: u32, error: registers::Error) -> Error {
    use core::fmt::Write;
    let _ = writeln!(
        crate::platform::Console,
        "mt76: register {operation} {addr:#010x} failed: {error:?}"
    );
    Error::Register
}
const GLOBAL: u32 = 0xd4208;
const BUSY: u32 = 0xa;
const ENABLE: u32 = 5;
const OMIT: u32 = (1 << 15) | (1 << 21) | (1 << 27) | (1 << 28);
const DONE: u32 = 1 << 31;
const LAST: u32 = 1 << 30;
const TX_FWDL: u32 = 0xd4300 + 16 * 16;
const TX_WM: u32 = 0xd4300 + 17 * 16;
const RX_PRE: u32 = 0xd4500;
const RX_POST: u32 = 0xd4540;
const RX_DATA: u32 = 0xd4520;
const TX_DATA: u32 = 0xd4300;
/// `MT_WFDMA_DUMMY_CR` / `MT_WFDMA_NEED_REINIT`, set by every DMA enable.
const WFDMA_DUMMY_CR: u32 = 0x54000120;
const WFDMA_NEED_REINIT: u32 = 1 << 1;

#[derive(Debug)]
struct Ring {
    descriptors: DmaBuffer,
    buffers: Vec<DmaBuffer>,
    index: usize,
    pending: bool,
    /// Segments of a multi-descriptor RX frame received so far
    /// (Linux `mt76_add_fragment`): non-empty only between a
    /// non-LAST segment and its LAST continuation.
    partial: Vec<u8>,
    base: u32,
    /// Descriptors in the ring (`q->ndesc`).
    depth: usize,
}
impl Ring {
    /// [`Self::allocate_for`] on a coherent device.
    fn allocate(base: u32, rx: bool, depth: usize) -> Result<Self, Error> {
        Self::allocate_for(
            &crate::platform::dma::DmaDevice::coherent(),
            base,
            rx,
            depth,
        )
    }
    /// Linux `mt76_dma_alloc_queue`: descriptors and per-slot frame buffers
    /// from `dma_alloc_coherent(dev, …)`. The device writes DONE bits into
    /// 16-byte descriptors that share cache lines, so a non-coherent device
    /// must get its reserved non-cacheable pool; without one this fails.
    fn allocate_for(
        dma: &crate::platform::dma::DmaDevice,
        base: u32,
        rx: bool,
        depth: usize,
    ) -> Result<Self, Error> {
        let descriptors = crate::platform::dma::alloc_coherent_for(
            dma,
            depth * 16,
            crate::platform::dma::DomainId::DRIVER_0,
            u64::from(u32::MAX),
        )
        .map_err(|_| Error::Allocation)?;
        // Hardware descriptor-base registers have no upper-address field.
        if descriptors
            .dma_addr()
            .raw()
            .checked_add((depth * 16 - 1) as u64)
            .is_none_or(|end| end > u64::from(u32::MAX))
        {
            return Err(Error::DmaAddress);
        }
        let mut buffers = Vec::with_capacity(depth);
        for _ in 0..depth {
            // MT7921/MT7922 use DMA_BIT_MASK(32) in Linux mt7921_pci_probe.
            // The generic mt76 descriptor's high-address field does not
            // establish a wider device mask. Apply the same ceiling to
            // physical addresses in Identity mode and to IOMMU IOVAs.
            let mask = u64::from(u32::MAX);
            let buffer = crate::platform::dma::alloc_coherent_for(
                dma,
                MAX_FRAME,
                crate::platform::dma::DomainId::DRIVER_0,
                mask,
            )
            .map_err(|_| Error::Allocation)?;
            if buffer
                .dma_addr()
                .raw()
                .checked_add((MAX_FRAME - 1) as u64)
                .is_none_or(|end| end > mask)
            {
                return Err(Error::DmaAddress);
            }
            buffers.push(buffer);
        }
        let ring = Self {
            descriptors,
            buffers,
            index: 0,
            pending: false,
            partial: Vec::new(),
            base,
            depth,
        };
        for index in 0..depth {
            if rx {
                ring.arm_rx(index);
            } else {
                ring.set_word(index, 1, DONE);
            }
        }
        Ok(ring)
    }
    fn word(&self, slot: usize, word: usize) -> u32 {
        // SAFETY: fixed descriptor geometry; coherent device-owned field sampled volatile.
        u32::from_le(unsafe {
            self.descriptors
                .cpu_ptr::<u32>()
                .add(slot * 4 + word)
                .read_volatile()
        })
    }
    fn set_word(&self, slot: usize, word: usize, value: u32) {
        // SAFETY: fixed geometry; caller owns this descriptor or has stopped DMA.
        unsafe {
            self.descriptors
                .cpu_mut_ptr::<u32>()
                .add(slot * 4 + word)
                .write_volatile(value.to_le())
        };
    }
    fn arm_rx(&self, slot: usize) {
        let address = self.buffers[slot].dma_addr().raw();
        self.set_word(slot, 0, address as u32);
        self.set_word(slot, 2, 0); // buf1 is a second segment, NOT address-high bits.
        self.set_word(slot, 3, (address >> 32) as u32 & 15);
        self.set_word(slot, 1, (MAX_FRAME as u32) << 16);
    }
}
/// Descriptor counts of the owner's rings, by queue type: Linux
/// `mt7921_dma_init` with the device's `mt7921_dma_layout`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DmaLayout {
    tx_wm: u32,
    /// The MCU event ring before firmware download (`MT_RXQ_MCU`).
    pub(super) rx_event: usize,
    /// The MCU WA ring after it (`MT_RXQ_MCU_WA`).
    pub(super) rx_wa: usize,
    /// The data ring (`MT_RXQ_MAIN`).
    pub(super) rx_data: usize,
}

/// `MT7921_RX_RING_SIZE`: the data ring.
const RX_DATA_RING: usize = 1536;
/// `MT7921_RX_MCU_RING_SIZE`: the MCU event ring of a function with the WA
/// ring (`mt7921_dma_layout.mcu_rxdone_ring_size`).
const RX_EVENT_RING: usize = 8;
/// `MT7921_RX_MCU_WA_RING_SIZE`.
const RX_WA_RING: usize = 512;

/// Linux mt7925_dma_init uses WM queue 15 and one 512-entry MCU RX queue.
pub(super) fn dma_layout(device: u16) -> DmaLayout {
    if is_mt7925_did(device) {
        return DmaLayout {
            tx_wm: TX_DATA + 16 * u32::from(MT7925_TXQ_MCU_WM),
            rx_event: LINUX_MT7925_RX_MCU_RING_SIZE,
            rx_wa: 0,
            rx_data: LINUX_MT7925_RX_RING_SIZE,
        };
    }
    DmaLayout {
        tx_wm: TX_WM,
        rx_event: RX_EVENT_RING,
        rx_wa: RX_WA_RING,
        rx_data: RX_DATA_RING,
    }
}

/// Every ring of the owner, sized by `layout`, from `dma` (as
/// `mt76_dma_alloc_queue` allocates each).
fn allocate_storage(
    dma: &crate::platform::dma::DmaDevice,
    layout: DmaLayout,
) -> Result<Storage, Error> {
    let mut rx = Vec::with_capacity(3);
    rx.push(Ring::allocate_for(dma, RX_PRE, true, layout.rx_event)?);
    if layout.rx_wa != 0 {
        rx.push(Ring::allocate_for(dma, RX_POST, true, layout.rx_wa)?);
    }
    rx.push(Ring::allocate_for(dma, RX_DATA, true, layout.rx_data)?);
    Ok(Storage {
        wm: Ring::allocate_for(dma, layout.tx_wm, false, DEPTH)?,
        fwdl: Ring::allocate_for(dma, TX_FWDL, false, DEPTH)?,
        data: Ring::allocate_for(dma, TX_DATA, false, DEPTH)?,
        data_dma: 0,
        tokens: packet_tx::Tokens::new(),
        tx_sequence: crate::mt7921::tx_sequence::Owner::new(),
        pending_events: VecDeque::new(),
        pending_data: VecDeque::new(),
        receive_epoch: 0,
        receive_open: false,
        p2p_capture: super::p2p_management_capture::Queue::new(),
        rx,
    })
}

#[derive(Debug)]
struct Storage {
    wm: Ring,
    fwdl: Ring,
    rx: Vec<Ring>,
    data: Ring,
    data_dma: usize,
    tokens: packet_tx::Tokens,
    tx_sequence: crate::mt7921::tx_sequence::Owner,
    pending_events: VecDeque<Vec<u8>>,
    pending_data: VecDeque<CapturedData>,
    receive_epoch: u64,
    receive_open: bool,
    p2p_capture: super::p2p_management_capture::Queue,
}
impl Storage {
    // Caller has proved device quiescence and retired every hardware ring reference.
    fn recycle(&mut self) {
        for ring in [&mut self.wm, &mut self.fwdl, &mut self.data] {
            ring.index = 0;
            ring.pending = false;
            for slot in 0..DEPTH {
                for word in 0..4 {
                    ring.set_word(slot, word, 0);
                }
                ring.set_word(slot, 1, DONE);
            }
            for buffer in &mut ring.buffers {
                buffer.as_mut_slice().fill(0);
            }
        }
        for ring in &mut self.rx {
            ring.index = 0;
            ring.pending = false;
            ring.partial.clear();
            for slot in 0..ring.depth {
                ring.arm_rx(slot);
            }
        }
        self.tokens = packet_tx::Tokens::new();
        self.tx_sequence.clear_after_quiescence();
        self.data_dma = 0;
        self.pending_events.clear();
        self.pending_data.clear();
        self.receive_epoch = 0;
        self.receive_open = false;
        self.p2p_capture.close();
        dma_barrier();
    }
}

/// Re-attach a function blocked by an earlier generation's stop/reset to
/// its retained default domain before the first allocation (Linux
/// `pci_dev_reset_iommu_done`). The caller holds the stop proof: bus
/// mastering verified off and exclusive device ownership. A no-op outside
/// `PerDomain` and for a function that is not blocked.
fn restore_function_dma(device: &BusDevice) -> Result<(), Error> {
    crate::platform::iommu::restore(device).map_err(|no_requester| {
        if no_requester {
            Error::Allocation
        } else {
            Error::Authority
        }
    })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SequenceReset {
    None,
    Asserted,
    Released,
    Ready,
}
#[derive(Debug)]
struct Hardware {
    vif_bands: [u8; 4],
    beacon_monitor: super::beacon::Monitor,
    mmio: MmioRegion,
    device: BusDevice,
    authority: DeviceCap,
    owner: Retained<Storage>,
    /// Linux `wcid->amsdu` for the station peer (TXD7 HW_AMSDU).
    hw_amsdu: bool,
    sequence_reset: SequenceReset,
    wake: wake::Wake,
    /// The function's MSI vector (`None`: the owner is polled).
    irq: Option<crate::mt7921::irq::Binding>,
    /// The parked owner wait's bound (`park`): a lost event or a hung MCU
    /// still re-polls, so the wait's own timeout runs.
    pace: super::Pace,
}
impl Drop for Hardware {
    /// An owner dropped while its rings are still published (dead firmware,
    /// a failed stop or recovery, unproven removal) never proved the device
    /// stopped. Behind a per-domain IOMMU the blocking detach is that proof
    /// (Linux: the blocked release domain, then `iommu_dma_free`), so the
    /// rings are freed with strict invalidation; otherwise
    /// `Retained` keeps them forever, exactly as before.
    fn drop(&mut self) {
        let _ = self.block_for_reclaim();
        if let Some(irq) = self.irq.take() {
            // `mt7921_pci_remove`: sources masked before the vector is freed.
            let _ = self.write(MT_WFDMA0_HOST_INT_ENA, 0);
            irq.release(&self.authority);
        }
    }
}
impl Hardware {
    /// Block the function's DMA at its IOMMU (Linux
    /// `pci_dev_reset_iommu_prepare`). Deliberately ungated by the
    /// firmware/BAR proof: a dead or revoked generation must still be
    /// blockable. Outside `PerDomain` this is `Untranslated` and touches no
    /// hardware; the device-side evidence is then the only proof.
    fn block_dma(&self) -> Result<crate::platform::iommu::DmaBlock, Error> {
        // A detach timeout means the device may still translate.
        crate::platform::iommu::block(&self.device).map_err(|no_requester| {
            if no_requester {
                Error::Authority
            } else {
                Error::Timeout
            }
        })
    }
    /// Re-attach the retained default domain before rings are published
    /// again (Linux `pci_dev_reset_iommu_done`). Only the holder of the
    /// stop/reset proof calls this: `initialize` after its idle proof.
    fn restore_dma(&self) -> Result<(), Error> {
        restore_function_dma(&self.device)
    }
    /// Unpublish after the device-side stop proof (DMA disabled and idle,
    /// bus mastering off, ring bases cleared). Under `PerDomain` the
    /// function is blocked first, so every later free of these rings
    /// follows a completed blocking detach.
    fn unpublish(&mut self) -> Result<(), Error> {
        self.block_dma()?;
        self.owner.published = false;
        Ok(())
    }
    /// Drop path for a still-published owner: true when the IOMMU block
    /// completed and the rings may be freed.
    fn block_for_reclaim(&mut self) -> bool {
        if !self.owner.published || self.owner.storage.is_none() {
            return false;
        }
        if self.block_dma() != Ok(crate::platform::iommu::DmaBlock::Blocked) {
            return false;
        }
        self.owner.published = false;
        true
    }
    fn receive_ring(&mut self, which: usize) -> Result<Option<Vec<u8>>, Error> {
        self.check()?;
        // A frame may span descriptors (Linux `mt76_add_fragment`):
        // consume segments until LAST, retaining a partial frame in
        // the ring when the continuation has not completed yet,
        // instead of failing the link on a non-LAST segment (#2937).
        loop {
            let (base, depth, index, continuation) = {
                let storage = self.owner.storage.as_ref().ok_or(Error::Busy)?;
                let ring = &storage.rx[which];
                (ring.base, ring.depth, ring.index, !ring.partial.is_empty())
            };
            let didx = self.read(base + 12)? as usize;
            if didx >= depth {
                return Err(Error::Ring);
            }
            if didx == index {
                return Ok(None);
            }
            dma_barrier();
            let (ctrl, segment) = {
                let storage = self.owner.storage.as_ref().ok_or(Error::Busy)?;
                let ring = &storage.rx[which];
                let ctrl = ring.word(index, 1);
                let len = ((ctrl >> 16) & 0x3fff) as usize;
                // The first segment carries the RXD; a continuation
                // may be arbitrarily short.
                let min_len = if continuation { 1 } else { 8 };
                if ctrl & DONE == 0 || !(min_len..=MAX_FRAME).contains(&len) {
                    (ctrl, None)
                } else {
                    dma_barrier(); // payload writes precede observed DDONE
                    let mut segment = vec![0u8; len];
                    // SAFETY: completion/length verified; copy before
                    // returning the buffer to DMA.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            ring.buffers[index].cpu_ptr::<u8>(),
                            segment.as_mut_ptr(),
                            len,
                        )
                    };
                    (ctrl, Some(segment))
                }
            };
            let Some(segment) = segment else {
                if let Some(storage) = self.owner.storage.as_mut() {
                    storage.rx[which].partial.clear();
                }
                return Err(Error::MalformedEvent);
            };
            let last = ctrl & LAST != 0;
            let frame = {
                let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
                let ring = &mut storage.rx[which];
                ring.partial.extend_from_slice(&segment);
                ring.arm_rx(index);
                ring.index = (index + 1) % depth;
                // The RXD packet length is a u16, so a longer
                // reassembly can never be a valid frame.
                if ring.partial.len() > u16::MAX as usize + MAX_FRAME {
                    ring.partial.clear();
                    return Err(Error::MalformedEvent);
                }
                if last {
                    core::mem::take(&mut ring.partial)
                } else {
                    Vec::new()
                }
            };
            dma_barrier();
            self.write(base + 8, index as u32)?;
            if !last {
                continue;
            }
            let mut frame = frame;
            let rxd = u32::from_le_bytes(frame[..4].try_into().map_err(|_| Error::MalformedEvent)?);
            let packet_len = (rxd & 0xffff) as usize;
            if !(8..=frame.len()).contains(&packet_len) {
                return Err(Error::MalformedEvent);
            }
            frame.truncate(packet_len);
            return Ok(Some(frame));
        }
    }
    fn route_rx(&mut self, event: Option<bool>) -> Result<Option<CapturedData>, Error> {
        self.check()?;
        let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
        if let Some(packet) = match event {
            Some(true) => storage
                .pending_events
                .pop_front()
                .map(|bytes| CapturedData {
                    bytes,
                    epoch: 0,
                    port_open: false,
                }),
            Some(false) => storage.pending_data.pop_front(),
            None => None,
        } {
            return Ok(Some(packet));
        }
        for which in 0..storage.rx.len() {
            let Some(packet) = self.receive_ring(which)? else {
                continue;
            };
            if let Some(packet) = self.route_packet(packet, event)? {
                return Ok(Some(packet));
            }
            // TX-status and unknown reports do not satisfy a command waiter.
        }
        Ok(None)
    }

    fn route_packet(
        &mut self,
        mut bytes: Vec<u8>,
        event: Option<bool>,
    ) -> Result<Option<CapturedData>, Error> {
        use crate::mt7921::txrx::{rx_packet, RxPacket};
        let now = self.now_ns();
        let rxd = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
        // Linux `mt7921_queue_rx_skb` (`mt7921_rx_check` on the DMA path).
        let modern = is_mt7925_did(self.device.id.device);
        let kind = if modern {
            crate::mt7921::txrx::connac3_rx_packet(rxd)
        } else {
            rx_packet(rxd)
        };
        match kind {
            // `mt7921_mac_tx_free`: the firmware's token releases. Linux
            // drops a release it cannot walk (WARN_ON_ONCE). One that may
            // concern an owned token instead fails closed ("a malformed
            // native completion closes host security/grant/producer state").
            RxPacket::TxFree => match if modern {
                packet_tx::connac3_releases(&bytes)
            } else {
                packet_tx::releases(&bytes)
            } {
                Ok(records) => storage.tokens.firmware_done(&records)?,
                Err(error) if storage.tokens.is_empty() => {
                    dropped_report("TX-free", rxd, error);
                }
                Err(error) => return Err(error),
            },
            // `mt7921_mac_add_txs`. Every routed length decodes (complete
            // records only), so `receive` refuses a report only when it
            // conflicts with a published sample's PID: that owner's
            // ambiguous receipt, which quarantines it ("Ambiguous/malformed
            // or missing receipts quarantine the owner until verified
            // reset"). Reports no owner waits for are ignored there.
            RxPacket::TxStatus => storage.tx_sequence.receive(modern, &bytes)?,
            RxPacket::Normal => {
                storage.p2p_capture.copy(&bytes, now);
                let packet = CapturedData {
                    bytes,
                    epoch: storage.receive_epoch,
                    port_open: storage.receive_open,
                };
                if event == Some(false) {
                    return Ok(Some(packet));
                }
                if storage.pending_data.len() == 32 {
                    storage.pending_data.pop_front(); // bounded RX loss under overload
                }
                storage.pending_data.push_back(packet);
            }
            RxPacket::Event => {
                // Shared MCU dispatch expects six RXD words. CONNAC3 prefixes eight.
                if is_mt7925_did(self.device.id.device) {
                    if bytes.len() < 40 {
                        return Err(Error::MalformedEvent);
                    }
                    bytes.drain(24..32);
                    let len = bytes.len() as u16;
                    bytes[..2].copy_from_slice(&len.to_le_bytes());
                }
                if bytes.len() < 32 {
                    return Err(Error::MalformedEvent);
                }
                if self.beacon_monitor.event(modern, &bytes) {
                    return Ok(None);
                }
                if event == Some(true) {
                    return Ok(Some(CapturedData {
                        bytes,
                        epoch: 0,
                        port_open: false,
                    }));
                }
                // No command waits here (packet service or a TX-status
                // pump): Linux dispatches an unsolicited event at RX time
                // and frees it (`mt7921_mcu_rx_event`). Only replies and the
                // events a later owner consumes may wait for a receiver.
                if !super::station::queued_event(&bytes) {
                    if super::station::coredump_event(&bytes) {
                        coredump_report();
                    }
                    return Ok(None);
                }
                if storage.pending_events.len() == 32 {
                    return Err(Error::EventOverflow);
                }
                storage.pending_events.push_back(bytes);
            }
            // TXRXV and the remaining types: `dev_kfree_skb`.
            RxPacket::Other => {}
        }
        Ok(None)
    }

    fn open_receive_capture(&mut self, epoch: u64) -> Result<(), Error> {
        self.check()?;
        let storage = self.owner.storage.as_ref().ok_or(Error::Busy)?;
        if epoch == 0 || epoch != storage.receive_epoch {
            return Err(Error::Busy);
        }
        if storage.receive_open {
            return Ok(());
        }
        // Snapshot the finite completed prefix on all actual RX rings. Copies
        // made while waiting for key/port receipts and this prefix keep their
        // original closed admission facts. New arrivals do not extend the cut.
        let mut cuts = [0; 3];
        for (which, ring) in storage.rx.iter().enumerate() {
            cuts[which] = self.read(ring.base + 12)? as usize;
            if cuts[which] >= ring.depth {
                return Err(Error::Ring);
            }
        }
        let count = storage.rx.len();
        for (which, cut) in cuts.into_iter().take(count).enumerate() {
            let depth = self.owner.storage.as_ref().ok_or(Error::Busy)?.rx[which].depth;
            for _ in 0..depth {
                if self.owner.storage.as_ref().ok_or(Error::Busy)?.rx[which].index == cut {
                    break;
                }
                let packet = self.receive_ring(which)?.ok_or(Error::Ring)?;
                let _ = self.route_packet(packet, None)?;
            }
            if self.owner.storage.as_ref().ok_or(Error::Busy)?.rx[which].index != cut {
                return Err(Error::Ring);
            }
        }
        self.check()?;
        self.owner.storage.as_mut().ok_or(Error::Busy)?.receive_open = true;
        Ok(())
    }

    // Private until association supplies a verified transmit-capable channel.
    fn submit_management(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        frame: &[u8],
        wcid: u16,
        rate: crate::mt7921::association::LegacyRate,
    ) -> Result<(), Error> {
        let modern = is_mt7925_did(self.device.id.device);
        let band = self.vif_bands[usize::from(vif.index())];
        let report =
            matches!(frame.first(), Some(0xb0 | 0x00 | 0x20)).then_some(TxReport::Mlme(wcid));
        self.submit_80211(frame, report, |payload, token| {
            let mut header =
                packet_tx::management_on(vif, modern, frame, payload, token, wcid, rate)?;
            if modern {
                packet_tx::connac3_set_band(&mut header, band);
            }
            Ok(header)
        })
    }
    fn submit_fragment(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
    ) -> Result<(), Error> {
        // A final real QoS fragment has the actual MSDU sequence. Every
        // predecessor already retired in the serialized fragment owner.
        let sample_tid = if frame.first() == Some(&0x88)
            && frame.get(1).is_some_and(|flags| flags & 4 == 0)
            && frame.get(22).is_some_and(|sc| sc & 15 != 0)
        {
            frame.get(24).map(|tid| tid & 7)
        } else {
            None
        };
        // The armed sample owner is the home peer's (`arm` = WCID 1).
        let sample_tid = sample_tid.filter(|_| link == crate::mt7921::vif_slots::Link::HOME);
        self.submit_80211(
            frame,
            sample_tid.map(TxReport::Sequence),
            |payload, token| {
                let mut header = packet_tx::fragment(frame, payload, token, link.peer().into())?;
                packet_tx::on_vif(&mut header, link.vif())?;
                Ok(header)
            },
        )
    }
    /// Publish one native 802.11 MPDU with the TXD `encode` builds for its
    /// DMA payload address and token.
    fn submit_80211(
        &mut self,
        frame: &[u8],
        report: Option<TxReport>,
        encode: impl FnOnce(u64, u16) -> Result<[u8; packet_tx::HEADER], Error>,
    ) -> Result<(), Error> {
        self.check()?;
        if !self.owner.published {
            return Err(Error::Busy);
        }
        let modern = is_mt7925_did(self.device.id.device);
        let now = self.now_ns();
        let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
        let token = storage.tokens.available()?;
        let ring = &storage.data;
        let slot = ring.index;
        if ring.pending || ring.word(slot, 1) & DONE == 0 {
            return Err(Error::Busy);
        }
        let address = ring.buffers[slot].dma_addr().raw();
        let payload = address
            .checked_add(packet_tx::HEADER as u64)
            .ok_or(Error::DmaAddress)?;
        let mut header = encode(payload, token)?;
        let pid = match report {
            Some(TxReport::Sequence(tid)) => storage.tx_sequence.pid(tid)?,
            Some(TxReport::Mlme(wcid)) => storage.tx_sequence.start_mlme(wcid, now)?,
            None => None,
        };
        if let Some(pid) = pid {
            crate::mt7921::tx_sequence::request(&mut header, pid)?;
            if modern {
                header[12] &= !(1 << 5); // TXD3_HW_AMSDU
            }
        }
        // SAFETY: fully validated lengths; this slot has neither DMA nor
        // firmware ownership until the publication below.
        unsafe {
            core::ptr::copy_nonoverlapping(
                header.as_ptr(),
                ring.buffers[slot].cpu_mut_ptr::<u8>(),
                header.len(),
            );
            core::ptr::copy_nonoverlapping(
                frame.as_ptr(),
                ring.buffers[slot].cpu_mut_ptr::<u8>().add(header.len()),
                frame.len(),
            );
        }
        let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
        storage.tokens.begin_at(token, slot)?;
        if let (Some(TxReport::Sequence(tid)), Some(_)) = (report, pid) {
            storage.tx_sequence.begin(tid, token)?;
        }
        let ring = &mut storage.data;
        ring.pending = true; // conservative on any later doorbell failure
        ring.index = (slot + 1) % DEPTH;
        ring.set_word(slot, 0, address as u32);
        ring.set_word(slot, 2, 0);
        ring.set_word(slot, 3, (address >> 32) as u32 & 15);
        dma_barrier();
        ring.set_word(slot, 1, ((packet_tx::HEADER as u32) << 16) | LAST);
        dma_barrier();
        self.write(TX_DATA + 8, ((slot + 1) % DEPTH) as u32)
    }
    fn submit_data(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
        qos: bool,
    ) -> Result<(), Error> {
        self.submit_data_mode(link, frame, protected, qos, false)
    }
    fn submit_data_mode(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
        qos: bool,
        pipelined: bool,
    ) -> Result<(), Error> {
        self.submit_data_profile(link, frame, protected, qos, pipelined, false)
    }
    fn submit_data_profile(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
        qos: bool,
        pipelined: bool,
        aggregated: bool,
    ) -> Result<(), Error> {
        self.submit_data_txd(link, frame, protected, qos, pipelined, aggregated, 0)
    }
    /// Linux mt76_connac2_mac_write_txwi: WCID = the link's peer, TXD1
    /// OWN_MAC = omac_idx and LMAC queue = wmm_idx * 4 + ac (`on_vif`).
    #[allow(clippy::too_many_arguments)]
    fn submit_data_txd(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
        qos: bool,
        pipelined: bool,
        aggregated: bool,
        tid: u8,
    ) -> Result<(), Error> {
        if tid >= 8 || tid != 0 && !qos {
            return Err(Error::Bounds);
        }
        if aggregated && (!qos || !pipelined) {
            return Err(Error::Bounds);
        }
        if pipelined && !qos {
            return Err(Error::Bounds);
        }
        self.check()?;
        if !self.owner.published {
            return Err(Error::Busy);
        }
        // mt7921e_tx_prepare_skb: the home station's data asks for a TX
        // status every HZ/4, the source of its TX rate (fill_txs). An
        // unused reservation is reused by the next frame.
        let rate_pid = if link == crate::mt7921::vif_slots::Link::HOME {
            let now = self.now_ns();
            self.owner
                .storage
                .as_mut()
                .ok_or(Error::Busy)?
                .tx_sequence
                .rate_pid(u16::from(link.peer()), now)
        } else {
            None
        };
        let storage = self.owner.storage.as_ref().ok_or(Error::Busy)?;
        let token = if pipelined {
            storage.tokens.available_pipelined()?
        } else {
            storage.tokens.available()?
        };
        // The armed sample owner is the home peer's (`arm` = WCID 1).
        let sample_pid = if qos && link == crate::mt7921::vif_slots::Link::HOME {
            storage.tx_sequence.pid(tid)?
        } else {
            None
        };
        if sample_pid.is_some() && !storage.tokens.is_empty() {
            return Err(Error::Busy);
        }
        let ring = &storage.data;
        let slot = ring.index;
        if storage.tokens.owns_slot(slot) || ring.word(slot, 1) & DONE == 0 {
            return Err(Error::Busy);
        }
        let address = ring.buffers[slot].dma_addr().raw();
        let payload = address
            .checked_add(packet_tx::HEADER as u64)
            .ok_or(Error::DmaAddress)?;
        let modern = is_mt7925_did(self.device.id.device);
        let mut header = if modern {
            let mut header = packet_tx::connac3_station_data(
                link,
                frame,
                payload,
                token,
                protected,
                qos.then_some(tid),
                aggregated,
                self.hw_amsdu && qos,
            )?;
            packet_tx::connac3_set_band(
                &mut header,
                self.vif_bands[usize::from(link.vif().index())],
            );
            header
        } else {
            packet_tx::station_data(
                link,
                frame,
                payload,
                token,
                protected,
                qos.then_some(tid),
                aggregated,
            )?
        };
        if !modern && qos && self.hw_amsdu {
            packet_tx::set_hw_amsdu(&mut header);
        }
        // The BA-restart sample owns the frame's status when armed.
        let rate_pid = rate_pid.filter(|_| sample_pid.is_none());
        if let Some(pid) = sample_pid.or(rate_pid) {
            crate::mt7921::tx_sequence::request(&mut header, pid)?;
            if is_mt7925_did(self.device.id.device) {
                header[12] &= !(1 << 5); // TXD3_HW_AMSDU
            }
        }
        // SAFETY: fully validated lengths; this slot has neither DMA nor
        // firmware ownership until the publication below.
        unsafe {
            core::ptr::copy_nonoverlapping(
                header.as_ptr(),
                ring.buffers[slot].cpu_mut_ptr::<u8>(),
                header.len(),
            );
            core::ptr::copy_nonoverlapping(
                frame.as_ptr(),
                ring.buffers[slot].cpu_mut_ptr::<u8>().add(header.len()),
                frame.len(),
            );
        }
        let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
        storage.tokens.begin_at(token, slot)?;
        if sample_pid.is_some() {
            storage.tx_sequence.begin(tid, token)?;
        } else if rate_pid.is_some() {
            storage.tx_sequence.begin_rate(token);
        }
        let ring = &mut storage.data;
        ring.pending = true; // conservative on any later doorbell failure
        ring.index = (slot + 1) % DEPTH;
        ring.set_word(slot, 0, address as u32);
        ring.set_word(slot, 2, 0);
        ring.set_word(slot, 3, (address >> 32) as u32 & 15);
        dma_barrier();
        ring.set_word(slot, 1, ((packet_tx::HEADER as u32) << 16) | LAST);
        dma_barrier();
        self.write(TX_DATA + 8, ((slot + 1) % DEPTH) as u32)?;
        if crate::mt7921::debug::enabled() {
            use core::fmt::Write;
            use core::sync::atomic::{AtomicU32, Ordering};
            static SAMPLES: AtomicU32 = AtomicU32::new(0);
            let n = SAMPLES.fetch_add(1, Ordering::Relaxed);
            if n < 24 || n.is_power_of_two() {
                let proto = u16::from_be_bytes([frame[12], frame[13]]);
                let _ = writeln!(crate::platform::PriorityConsole::<7>,
                    "mt76: data TX #{n} protocol={proto:#06x} bytes={} slot={slot} token={token} tid={tid} ba={aggregated}",
                    frame.len());
            }
        }
        Ok(())
    }
    fn management_complete(&mut self) -> Result<Option<packet_tx::Completion>, Error> {
        self.check()?;
        let ring = &self.owner.storage.as_ref().ok_or(Error::Busy)?.data;
        if !ring.pending {
            return Err(Error::Ring);
        }
        let read = self.owner.storage.as_ref().ok_or(Error::Busy)?.data_dma;
        let didx = self.read(TX_DATA + 12)? as usize;
        dma_barrier();
        let submitted = (ring.index + DEPTH - read) % DEPTH;
        let advanced = if didx < DEPTH {
            (didx + DEPTH - read) % DEPTH
        } else {
            DEPTH
        };
        if advanced > submitted {
            return Err(Error::Ring);
        }
        for offset in 0..advanced {
            let slot = (read + offset) % DEPTH;
            if !self.owner.storage.as_ref().unwrap().tokens.owns_slot(slot) {
                return Err(Error::Ring);
            }
            if ring.word(slot, 1) & DONE == 0 {
                return Ok(None);
            }
        }
        dma_barrier();
        let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
        for offset in 0..advanced {
            storage.tokens.dma_done_at((read + offset) % DEPTH)?;
        }
        storage.data_dma = didx;
        let mut result = storage.tokens.finish();
        if result.is_none() {
            // Poll reports without consuming queued/fresh MCU replies.
            let _ = self.route_rx(None)?;
            let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
            result = storage.tokens.finish();
        }
        if let Some(completion) = result {
            let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
            storage.tx_sequence.terminal(completion);
            storage.data.pending = !storage.tokens.is_empty();
        }
        Ok(result)
    }
    fn read(&self, addr: u32) -> Result<u32, Error> {
        if !self.wake.mmio_ready() {
            return Err(Error::Busy);
        }
        crate::platform::bus::invoke(&self.authority, || {
            // SAFETY: exclusive retained aperture/L1 latch inside current invocation.
            // The bound PCI id selects the CONNAC2/CONNAC3 fixed table.
            let value = unsafe { registers::read32(self.device.id.device, &self.mmio, addr) }
                .map_err(|error| register_access_error("read", addr, error))?;
            if value == u32::MAX {
                Err(Error::DeviceGone)
            } else {
                Ok(value)
            }
        })
        .map_err(|_| Error::Authority)?
    }
    fn write(&self, addr: u32, value: u32) -> Result<(), Error> {
        if !self.wake.mmio_ready() {
            return Err(Error::Busy);
        }
        crate::platform::bus::invoke(&self.authority, || {
            // SAFETY: bounded register plan and current retained PCI invocation.
            // The bound PCI id selects the CONNAC2/CONNAC3 fixed table.
            unsafe { registers::write32(self.device.id.device, &self.mmio, addr, value) }
                .map_err(|error| register_access_error("write", addr, error))
        })
        .map_err(|_| Error::Authority)?
    }
    fn command(&self, clear: u16, set: u16) -> Result<u16, Error> {
        if !self.wake.mmio_ready() {
            return Err(Error::Busy);
        }
        crate::platform::bus::invoke(&self.authority, || {
            let value = crate::platform::bus::command(&self.authority, &self.device, clear, set)
                .map_err(|_| Error::Authority)?;
            if value == u16::MAX {
                Err(Error::DeviceGone)
            } else {
                Ok(value)
            }
        })
        .map_err(|_| Error::Authority)?
    }
    fn update(&self, addr: u32, clear: u32, set: u32) -> Result<(), Error> {
        self.write(addr, (self.read(addr)? & !clear) | set)
    }
    /// `mt792x_dma_enable` / `mt7921e_mac_reset`: the PCIe MAC interrupt,
    /// the WFDMA TX/RX/MCU sources and the MCU's WAKE_RX_PCIE software
    /// interrupt, once a vector is bound. A polled owner leaves them masked.
    fn enable_host_interrupts(&self) -> Result<(), Error> {
        if self.irq.is_none() {
            return Ok(());
        }
        self.program_host_interrupts()
    }
    /// The register sequence of [`Self::enable_host_interrupts`].
    fn host_interrupt_mask(&self) -> u32 {
        if is_mt7925_did(self.device.id.device) {
            (7 << 25) | 0x7fff0 | 7 | crate::mt7921::irq::MT_INT_MCU_CMD
        } else {
            crate::mt7921::irq::HOST_INT_MASK
        }
    }
    fn program_host_interrupts(&self) -> Result<(), Error> {
        self.write(MT_PCIE_MAC_INT_ENABLE, 0xff)?;
        self.write(MT_WFDMA0_HOST_INT_ENA, self.host_interrupt_mask())?;
        self.update(MT_MCU2HOST_SW_INT_ENA, 0, MT_MCU_CMD_WAKE_RX_PCIE)
    }
    /// `mt792x_irq_handler` + `mt792x_irq_tasklet` for one service pass:
    /// mask the sources, then read and acknowledge the pending ones (and
    /// the MCU software interrupt). Returns the acknowledged sources.
    pub(super) fn interrupts_begin(&self) -> Result<u32, Error> {
        if self.irq.is_none() {
            return Ok(0);
        }
        self.acknowledge_interrupts()
    }
    /// The register sequence of [`Self::interrupts_begin`].
    fn acknowledge_interrupts(&self) -> Result<u32, Error> {
        use crate::mt7921::irq::MT_INT_MCU_CMD;
        self.write(MT_WFDMA0_HOST_INT_ENA, 0)?;
        let status = self.read(MT_WFDMA0_HOST_INT_STA)? & self.host_interrupt_mask();
        if status != 0 {
            self.write(MT_WFDMA0_HOST_INT_STA, status)?;
        }
        if status & MT_INT_MCU_CMD != 0 {
            let software = self.read(MT_MCU_CMD)?;
            self.write(MT_MCU_CMD, software)?;
        }
        Ok(status)
    }
    /// The NAPI-complete half (`mt76_connac_irq_enable`): unmask after the
    /// pass serviced the rings. A source set meanwhile raises a new MSI.
    pub(super) fn interrupts_end(&self) -> Result<(), Error> {
        if self.irq.is_none() {
            return Ok(());
        }
        self.write(MT_WFDMA0_HOST_INT_ENA, self.host_interrupt_mask())
    }
    /// Snapshot only a terminal boot timeout. Never reads payloads or
    /// changes device/ring ownership, and never runs in the polling loop.
    #[cold]
    #[inline(never)]
    fn boot_timeout(&self, stage: super::Stage, seq: u8, queued_events: usize) {
        use core::fmt::Write;
        // The per-chip driver-own latch (`driver_owned`): MT_CONN_ON_LPCTL
        // OWN_SYNC on MT7925 (mt792xe_mcu_drv_pmctrl), the MT7921
        // MT_TOP_LPCR_HOST_BAND0 FW_OWN bit (mt7921e_driver_own) otherwise.
        let mt7925 = is_mt7925_did(self.device.id.device);
        let (own_reg, own_bit) = if mt7925 {
            (MT_CONN_ON_LPCTL, PCIE_LPCR_HOST_OWN_SYNC)
        } else {
            (0x18060010, 1)
        };
        let own = self.read(own_reg);
        let _ = writeln!(
            crate::platform::Console,
            "mt76: boot timeout stage={stage:?} seq={seq} queued_events={queued_events} own={own:x?}"
        );
        // Only HIF ownership is safe to inspect while firmware owns the
        // device. Each subsequent read also invokes current PCI authority.
        if !matches!(own, Ok(value) if value & own_bit == 0) {
            return;
        }
        if mt7925 {
            // The WFSYS reset latch/INIT_DONE (mt792x_wfsys_reset), the
            // host and PCIe MAC interrupt enables (mt7925e_mac_reset), the
            // MCU software-interrupt enable/status (mt792x_dma_enable,
            // mt792x_irq_tasklet) and the SWDEF mode word.
            let _ = writeln!(
                crate::platform::Console,
                "mt76: boot timeout rst={:x?} int_ena={:x?} pcie_int={:x?} sw_int_ena={:x?} mcu_cmd={:x?} swdef={:x?}",
                self.read(wfsys_sw_rst_b(self.device.id.device)),
                self.read(MT_WFDMA0_HOST_INT_ENA),
                self.read(MT_PCIE_MAC_INT_ENABLE),
                self.read(MT_MCU2HOST_SW_INT_ENA),
                self.read(MT_MCU_CMD),
                self.read(0x0041f23c),
            );
        }
        let _ = writeln!(
            crate::platform::Console,
            "mt76: boot timeout pci={:x?} dma={:x?} irq={:x?} fw={:x?}",
            self.command(0, 0),
            self.read(GLOBAL),
            self.read(MT_WFDMA0_HOST_INT_STA),
            self.read(0x7c0600f0),
        );
        let Some(storage) = &self.owner.storage else {
            return;
        };
        for (name, ring, rx) in [("wm", &storage.wm, false), ("fwdl", &storage.fwdl, false)]
            .into_iter()
            .chain(storage.rx.iter().map(|ring| {
                (
                    match ring.base {
                        RX_PRE => "rx-pre",
                        RX_POST => "rx-post",
                        _ => "rx-data",
                    },
                    ring,
                    true,
                )
            }))
        {
            let slot = if rx || ring.pending {
                ring.index
            } else {
                (ring.index + ring.depth - 1) % ring.depth
            };
            dma_barrier();
            let _ = writeln!(
                crate::platform::Console,
                "mt76: boot ring {name} base={:#x} desc={:#x} cidx={:x?} didx={:x?} index={} pending={} slot={slot} ctrl={:#010x} buffer={:#x}",
                ring.base,
                ring.descriptors.dma_addr().raw(),
                self.read(ring.base + 8),
                self.read(ring.base + 12),
                ring.index,
                ring.pending,
                ring.word(slot, 1),
                ring.buffers[slot].dma_addr().raw(),
            );
        }
    }

    /// Snapshot only a terminal association timeout; never runs on the hot path.
    #[cold]
    #[inline(never)]
    fn associate_timeout(
        &self,
        stage: super::Stage,
        step: &str,
        queued_events: usize,
        pending_data: usize,
    ) {
        use core::fmt::Write;
        let _ = writeln!(
            crate::platform::Console,
            "mt76: associate timeout stage={stage:?} step={step} dma={:x?} irq={:x?} events={queued_events} data={pending_data}",
            self.read(GLOBAL),
            self.read(MT_WFDMA0_HOST_INT_STA),
        );
        let Some(storage) = &self.owner.storage else {
            return;
        };
        let _ = writeln!(
            crate::platform::Console,
            "mt76: associate tokens={:?} pending_events={} pending_data={} rx_open={}",
            storage.tokens.pending_head(),
            storage.pending_events.len(),
            storage.pending_data.len(),
            storage.receive_open,
        );
        for (name, ring, rx) in
            [("tx-data", &storage.data, false)]
                .into_iter()
                .chain(storage.rx.iter().map(|ring| {
                    (
                        match ring.base {
                            RX_PRE => "rx-pre",
                            RX_POST => "rx-post",
                            _ => "rx-data",
                        },
                        ring,
                        true,
                    )
                }))
        {
            let slot = if rx {
                ring.index
            } else {
                // The producer has already advanced. Inspect the oldest
                // owned token's slot, not the next empty descriptor.
                storage
                    .tokens
                    .pending_head()
                    .map_or((ring.index + DEPTH - 1) % DEPTH, |(_, _, slot, _, _)| slot)
            };
            dma_barrier();
            let _ = writeln!(
                crate::platform::Console,
                "mt76: associate ring {name} cidx={:x?} didx={:x?} index={} pending={} slot={slot} ctrl={:#010x}",
                self.read(ring.base + 8),
                self.read(ring.base + 12),
                ring.index,
                ring.pending,
                ring.word(slot, 1),
            );
            if !rx && storage.tokens.pending_head().is_some() {
                let mut header = [0u32; 16];
                for (word, value) in header.iter_mut().enumerate() {
                    // SAFETY: the retained token owns this coherent slot;
                    // all 64 TXD/TXP bytes are in-bounds. No payload/key bytes
                    // are read, and volatile sampling is only on timeout.
                    *value = u32::from_le(unsafe {
                        ring.buffers[slot]
                            .cpu_ptr::<u32>()
                            .add(word)
                            .read_volatile()
                    });
                }
                let _ = writeln!(
                    crate::platform::Console,
                    "mt76: associate tx-header slot={slot} txd={:08x?} txp={:08x?}",
                    &header[..8],
                    &header[8..],
                );
            }
        }
    }

    fn program(&self, ring: &Ring, rx: bool) -> Result<(), Error> {
        self.write(ring.base, ring.descriptors.dma_addr().raw() as u32)?;
        self.write(ring.base + 4, ring.depth as u32)?;
        self.write(ring.base + 8, if rx { (ring.depth - 1) as u32 } else { 0 })?;
        self.write(ring.base + 12, 0)
    }
    fn clear_rings(&self) -> Result<(), Error> {
        // Clear inherited ring bases too: enabling a global DMA engine must
        // not expose buffers belonging to the previous OS/firmware client.
        for (base, count) in [(0xd4300, 18), (0xd4500, 6)] {
            for ring in 0..count {
                for word in 0..4 {
                    self.write(base + ring * 16 + word * 4, 0)?;
                }
            }
        }
        Ok(())
    }
}
impl Backend for Hardware {
    fn vif_bands(&mut self) -> &mut [u8; 4] {
        &mut self.vif_bands
    }
    fn beacon_monitor(&mut self) -> &mut super::beacon::Monitor {
        &mut self.beacon_monitor
    }
    fn record_link_loss(&mut self, loss: Option<super::LinkLoss>) {
        super::record_boot_link_loss(loss);
    }
    fn close_p2p_capture(&mut self) {
        if let Some(storage) = self.owner.storage.as_mut() {
            storage.p2p_capture.close();
        }
    }
    fn configure_p2p_capture(
        &mut self,
        spec: Option<super::p2p_management_capture::Spec>,
    ) -> Result<(), Error> {
        Hardware::configure_p2p_capture(self, spec)
    }
    fn receive_p2p_management(
        &mut self,
    ) -> Result<Option<super::p2p_management_capture::Captured>, Error> {
        Hardware::receive_p2p_management(self)
    }
    /// Each firmware step is a debug line (Linux `dev_dbg`); only the start
    /// of a chip reset is info, so a firmware recovery stays visible. The
    /// join and leave steps log their mac80211-style info lines themselves,
    /// and failures their own errors.
    /// Sleep until the next MSI: acknowledge what is pending (an event
    /// since the last acknowledgement re-polls at once), park the waker,
    /// then unmask, so a source set meanwhile raises a fresh message. A
    /// 10 ms timer bounds the sleep.
    fn park(&mut self, cx: &mut core::task::Context<'_>) -> bool {
        use crate::mt7921::irq::LINE;
        if self.irq.is_none() {
            return super::polled_park(&mut self.pace, cx);
        }
        let seen = LINE.raised();
        let pending = self.acknowledge_interrupts();
        if pending != Ok(0) {
            let _ = self.interrupts_end();
            return false;
        }
        if !LINE.park(cx.waker(), seen) {
            let _ = self.interrupts_end();
            return false;
        }
        if self.interrupts_end().is_err() {
            return false;
        }
        self.pace.sleep(cx)
    }
    fn progress(&mut self, stage: super::Stage) {
        use core::fmt::Write;
        if stage == super::Stage::RecoveryPark {
            let _ = writeln!(
                crate::platform::Console,
                "mt76: chip reset (firmware recovery)"
            );
        }
        if crate::mt7921::debug::enabled() {
            let _ = writeln!(
                crate::platform::PriorityConsole::<7>,
                "mt76: firmware {stage:?}"
            );
        }
    }
    fn now_ns(&self) -> u64 {
        crate::platform::time::monotonic_ns()
    }
    fn check(&self) -> Result<(), Error> {
        crate::platform::bus::invoke(&self.authority, || ()).map_err(|_| Error::Authority)
    }
    fn chip_id(&self) -> Result<u16, Error> {
        let chip = (self.read(MT_HW_CHIPID)? & 0xffff) as u16;
        if is_mt7925_did(self.device.id.device) {
            return (chip == MTK_DEV_MT7925)
                .then_some(chip)
                .ok_or(Error::InvalidIdentity);
        }
        matches!(chip, MTK_DEV_MT7961 | MTK_DEV_MT7922 | MTK_DEV_MT7920)
            .then_some(chip)
            .ok_or(Error::InvalidIdentity)
    }
    fn check_tx_permission(
        &self,
        permission: crate::mt7921::association::TxPermission,
    ) -> Result<(), Error> {
        self.check()?;
        super::current_station_permission(permission, crate::platform::reg_db::snapshot())
    }
    fn tx_rate_report(&self) -> Option<crate::mt7921::tx_sequence::RateReport> {
        self.owner
            .storage
            .as_ref()
            .and_then(|storage| storage.tx_sequence.rate_report())
    }
    fn suspend_dma(&mut self) -> Result<(), Error> {
        self.update(GLOBAL, ENABLE, 0)?;
        self.write(MT_WFDMA0_HOST_INT_ENA, 0)?;
        self.write(MT_PCIE_MAC_INT_ENABLE, 0)?;
        let _ = self.read(GLOBAL)?; // push the disable before the idle poll
        Ok(())
    }
    fn request_firmware_own(&mut self) -> Result<(), Error> {
        self.write(MT_CONN_ON_LPCTL, PCIE_LPCR_HOST_SET_OWN)
    }
    fn firmware_owned(&mut self) -> Result<bool, Error> {
        Ok(self.read(MT_CONN_ON_LPCTL)? & PCIE_LPCR_HOST_OWN_SYNC != 0)
    }
    fn prepare_wake_route(
        &mut self,
        target: crate::platform::power::SystemSleepState,
    ) -> Result<(), Error> {
        Hardware::prepare_wake_route(self, target)
    }
    fn arm_wake_route(
        &mut self,
        target: crate::platform::power::SystemSleepState,
    ) -> Result<(), Error> {
        Hardware::arm_wake_route(self, target)
    }
    fn wake_power_settled(&self) -> bool {
        self.wake.settled(self.now_ns())
    }
    fn enter_wake_d3hot(&mut self) -> Result<(), Error> {
        Hardware::enter_wake_d3hot(self)
    }
    fn verify_wake_d3hot(&mut self) -> Result<(), Error> {
        Hardware::verify_wake_d3hot(self)
    }
    fn begin_wake_d0(&mut self) -> Result<bool, Error> {
        Hardware::begin_wake_d0(self)
    }
    fn verify_wake_d0(&mut self) -> Result<(), Error> {
        Hardware::verify_wake_d0(self)
    }
    fn disarm_wake_route(&mut self) -> Result<(), Error> {
        Hardware::disarm_wake_route(self)
    }
    fn restore_bus(&mut self) -> Result<(), Error> {
        use crate::platform::bus::cmd::{BUS_MASTER, INTX_DISABLE, MEM_SPACE};
        // Bus mastering returns only once retained rings are proven current.
        let command = self.command(BUS_MASTER, MEM_SPACE | INTX_DISABLE)?;
        if command & (BUS_MASTER | MEM_SPACE | INTX_DISABLE) != MEM_SPACE | INTX_DISABLE {
            return Err(Error::Authority);
        }
        Ok(())
    }
    fn dma_needs_reinit(&mut self) -> Result<bool, Error> {
        Ok(self.read(WFDMA_DUMMY_CR)? & WFDMA_NEED_REINIT == 0)
    }
    fn reinit_dma(&mut self) -> Result<(), Error> {
        if !self.idle()? || self.read(GLOBAL)? & ENABLE != 0 {
            return Err(Error::Busy);
        }
        // Same verified ownership sequence as reset recovery, minus WFSYS
        // reset: unpublish, retire every slot/token, then reprogram.
        self.release()?;
        self.recycle()?;
        self.initialize()
    }
    fn resume_dma(&mut self) -> Result<(), Error> {
        // A blocked function lost its stop proof's rings; only a verified
        // reinit/recovery (initialize) restores it.
        if !self.owner.published || crate::platform::iommu::blocked(&self.device) {
            return Err(Error::Busy);
        }
        use crate::platform::bus::cmd::{BUS_MASTER, INTX_DISABLE, MEM_SPACE};
        if self.command(0, BUS_MASTER)? & (BUS_MASTER | MEM_SPACE | INTX_DISABLE)
            != BUS_MASTER | MEM_SPACE | INTX_DISABLE
        {
            return Err(Error::Authority);
        }
        self.update(GLOBAL, 0, ENABLE)?;
        let _ = self.read(GLOBAL)?;
        self.enable_host_interrupts()
    }
    fn park_bus_master(&mut self) -> Result<(), Error> {
        if self.command(crate::platform::bus::cmd::BUS_MASTER, 0)?
            & crate::platform::bus::cmd::BUS_MASTER
            != 0
        {
            return Err(Error::Busy);
        }
        // Recovery parks before the WFSYS reset; block there too, so a
        // reset or recovery that dies leaves the function blocked and its
        // rings reclaimable (Linux `pci_dev_reset_iommu_prepare` precedes
        // a function reset). Idempotent when already blocked.
        self.block_dma().map(|_| ())
    }
    fn assert_reset(&mut self) -> Result<(), Error> {
        self.sequence_reset = SequenceReset::None;
        // Per-chip reset register: 0x18000140 on CONNAC2, 0x7c000140
        // on MT7925 (upstream `mt7921/regs.h:72` vs `mt7925/regs.h:92`).
        let rst = wfsys_sw_rst_b(self.device.id.device);
        self.update(rst, 1, 0)?;
        if self.read(rst)? & 1 != 0 {
            return Err(Error::Register);
        }
        self.sequence_reset = SequenceReset::Asserted;
        Ok(())
    }
    fn request_link_own(&mut self) -> Result<(), Error> {
        self.write(MT_CONN_ON_LPCTL, PCIE_LPCR_HOST_CLR_OWN)
    }
    fn link_owned(&mut self) -> Result<bool, Error> {
        Ok(self.read(MT_CONN_ON_LPCTL)? & PCIE_LPCR_HOST_OWN_SYNC == 0)
    }
    fn release_reset(&mut self) -> Result<(), Error> {
        let rst = wfsys_sw_rst_b(self.device.id.device);
        self.update(rst, 0, 1)?;
        if self.read(rst)? & 1 == 0 {
            return Err(Error::Register);
        }
        self.sequence_reset = if self.sequence_reset == SequenceReset::Asserted {
            SequenceReset::Released
        } else {
            SequenceReset::None
        };
        Ok(())
    }
    fn reset_done(&mut self) -> Result<bool, Error> {
        let ready = self.read(wfsys_sw_rst_b(self.device.id.device))? & (1 << 4) != 0;
        if ready && self.sequence_reset == SequenceReset::Released {
            self.sequence_reset = SequenceReset::Ready;
        }
        Ok(ready)
    }
    fn recycle(&mut self) -> Result<(), Error> {
        if self.owner.published || !self.idle()? || self.read(GLOBAL)? & ENABLE != 0 {
            return Err(Error::Busy);
        }
        if self.command(0, 0)? & crate::platform::bus::cmd::BUS_MASTER != 0 {
            return Err(Error::Busy);
        }
        let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
        storage.recycle();
        if self.sequence_reset == SequenceReset::Ready {
            storage.tx_sequence.firmware_reset();
            self.sequence_reset = SequenceReset::None;
        }
        Ok(())
    }
    fn quiesce(&mut self) -> Result<(), Error> {
        self.write(MT_PCIE_MAC_INT_ENABLE, 0)?;
        self.write(MT_WFDMA0_HOST_INT_ENA, 0)?;
        self.write(MT_MCU2HOST_SW_INT_ENA, 0)?;
        self.update(GLOBAL, ENABLE | OMIT, 0)?;
        let _ = self.read(GLOBAL)?; // push disable before waiting for idle
        Ok(())
    }
    fn idle(&mut self) -> Result<bool, Error> {
        Ok(self.read(GLOBAL)? & BUSY == 0)
    }
    fn initialize(&mut self) -> Result<(), Error> {
        if !self.idle()? {
            return Err(Error::Busy);
        }
        self.write(0x0041f23c, 0)?; // MT_SWDEF_MODE: normal firmware operation.
        self.update(0xd42b0, 1 << 6, 0)?; // disable DMASHDL
        self.update(0x7c026004, 0, 1 << 28)?; // bypass scheduler
        self.update(MT_WFDMA0_RST, 0x30, 0)?;
        self.update(MT_WFDMA0_RST, 0, 0x30)?;
        self.clear_rings()?;
        self.write(0xd420c, u32::MAX)?;
        // Idle proven and bus mastering still off: a function blocked by
        // stop/recovery gets its retained domain back before any ring
        // base is programmed.
        self.restore_dma()?;
        // Conservatively mark published BEFORE the first ring base write.
        self.owner.published = true;
        let storage = self.owner.storage.as_ref().ok_or(Error::Busy)?;
        dma_barrier();
        self.program(&storage.wm, false)?;
        self.program(&storage.fwdl, false)?;
        self.program(&storage.data, false)?;
        for ring in &storage.rx {
            self.program(ring, true)?;
        }
        // mt792x_dma_prefetch: RX/TX SRAM reservations and pointer resets.
        if is_mt7925_did(self.device.id.device) {
            for index in 0..4 {
                self.write(0xd4680 + index * 4, ((index * 0x40) << 16) | 4)?;
                self.write(0xd4600 + index * 4, (((index + 1) * 0x100) << 16) | 0x10)?;
            }
            self.write(0xd4600 + 15 * 4, (0x500 << 16) | 4)?;
            self.write(0xd4600 + 16 * 4, (0x540 << 16) | 4)?;
            self.write(0xd4280, u32::MAX)?;
        } else {
            for (index, base) in [(0, 0), (2, 0x40), (3, 0x80), (4, 0xc0), (5, 0x100)] {
                self.write(0xd4680 + index * 4, (base << 16) | 4)?;
            }
            for (index, base) in [
                (0, 0x140),
                (1, 0x180),
                (2, 0x1c0),
                (3, 0x200),
                (4, 0x240),
                (5, 0x280),
                (6, 0x2c0),
                (16, 0x340),
                (17, 0x380),
            ] {
                self.write(0xd4600 + index * 4, (base << 16) | 4)?;
            }
        }
        self.write(0xd42f0, 0)?;
        self.update(
            GLOBAL,
            ENABLE | (1 << 27),
            (3 << 4)
                | (1 << 6)
                | (1 << 11)
                | (1 << 12)
                | (1 << 13)
                | (1 << 15)
                | (1 << 21)
                | (1 << 28)
                | (1 << 30),
        )?;
        self.update(WFDMA_DUMMY_CR, 0, WFDMA_NEED_REINIT)?;
        self.update(MT_PCIE_MAC_PM, 0, MT_PCIE_MAC_PM_L0S_DIS)?;
        // All published addresses are owned and bounded before enabling DMA.
        use crate::platform::bus::cmd::{BUS_MASTER, INTX_DISABLE, MEM_SPACE};
        if self.command(0, BUS_MASTER)? & (BUS_MASTER | MEM_SPACE | INTX_DISABLE)
            != BUS_MASTER | MEM_SPACE | INTX_DISABLE
        {
            return Err(Error::Authority);
        }
        self.update(GLOBAL, 0, ENABLE)?;
        if is_mt7925_did(self.device.id.device) {
            self.update(0x7c0242b4, 0, 1 << 28)?;
            self.update(0xd4298, 0, 0x0f00)?;
            self.update(0xd429c, 0, 0x7f00)?;
        }
        let _ = self.read(GLOBAL)?;
        self.enable_host_interrupts()
    }
    fn request_driver_own(&mut self) -> Result<(), Error> {
        if is_mt7925_did(self.device.id.device) {
            return self.write(MT_CONN_ON_LPCTL, PCIE_LPCR_HOST_CLR_OWN);
        }
        self.write(0x18060010, 2)
    }
    fn driver_owned(&mut self) -> Result<bool, Error> {
        if is_mt7925_did(self.device.id.device) {
            return Ok(self.read(MT_CONN_ON_LPCTL)? & PCIE_LPCR_HOST_OWN_SYNC == 0);
        }
        Ok(self.read(0x18060010)? & 1 == 0)
    }
    fn fw_state(&mut self) -> Result<u32, Error> {
        self.read(0x7c0600f0)
    }
    fn pause_ap_timing(&mut self) -> Result<(), Error> {
        Hardware::pause_ap_timing(self)
    }
    fn finish_ap_timing(&mut self, five: bool, short_slot: bool) -> Result<(), Error> {
        Hardware::finish_ap_timing(self, five, short_slot)
    }
    fn configure_mac(&mut self) -> Result<(), Error> {
        // MDP (MAC datapath) base moved on MT7925: upstream
        // `mt7925/regs.h:9` puts MT_MDP_BASE at 0x820cc800, while
        // CONNAC2 (`mt7921/regs.h:9`) puts it at 0x820cd000. On
        // MT7925, 0x820cd000 is the tail of the PP window
        // (0x820cc000 len 0x2000), not MDP — writing the CONNAC2
        // addresses there would poke an unrelated PP register.
        // Upstream `mt7925_mac_init` (`mt7925/init.c:82-84`) programs
        // the same two fields at the new base, and sets DAMSDU_EN
        // (bit 15) only — RX_HDR_TRANS_EN (bit 19) is never set by
        // mt7925 code, so the 7925 DCR0 write drops it. The per-band
        // loop below is already upstream-shared code
        // (`mt792x_mac_init_band`, `mt792x_mac.c:290-317`): the same
        // LMAC blocks exist at the same addresses on both chips.
        let (mdp_dcr0, mdp_dcr1, mdp_dcr0_set) = if is_mt7925_did(self.device.id.device) {
            (0x820cc800, 0x820cc804, 1 << 15)
        } else {
            (0x820cd000, 0x820cd004, (1 << 15) | (1 << 19))
        };
        self.update(mdp_dcr1, 0xfff8, 1536 << 3)?;
        self.update(mdp_dcr0, 0, mdp_dcr0_set)?;
        for band in [0u32, 0x10000] {
            self.update(0x820e40f4 + band, 0x3f, 0x3f | (3 << 17))?;
            self.update(0x820e53c4 + band, 0, 1 << 30)?;
            self.update(0x820e5380 + band, 0, 1 << 30)?;
            self.update(0x820ed004 + band, 0, 3 << 8)?;
            self.update(0x820e7000 + band, 0xfff8 | (1 << 23), 1536 << 3)?;
            self.update(0x820e9008 + band, (3 << 30) | (3 << 24), 3 << 24)?;
        }
        if is_mt7925_did(self.device.id.device) {
            // mt7925_mac_init_basic_rates and mt76_rates: four CCK and eight
            // OFDM rates, starting at MT792x_BASIC_RATES_TBL.
            use crate::mt7921::association::LegacyRate;
            let rates = LegacyRate::HARDWARE;
            for (i, rate) in rates.into_iter().enumerate() {
                self.write(0x820d43b8, u32::from(rate))?;
                self.write(0x820d43bc, 1 << 6)?;
                self.write(
                    0x820d43b0,
                    (1 << 31) | (1 << 16) | (u32::from(LegacyRate::MT7925_TABLE_BASE) + i as u32),
                )?;
            }
        }
        Ok(())
    }
    fn clear_wtbl(&mut self, index: u8) -> Result<(), Error> {
        if index >= 20 {
            return Err(Error::Bounds);
        }
        if is_mt7925_did(self.device.id.device) {
            return self.update(0x820d4380, 0xfff, u32::from(index) | (1 << 14));
        }
        self.update(0x820d4230, 0x3ff, u32::from(index) | (1 << 12))
    }
    fn wtbl_idle(&mut self) -> Result<bool, Error> {
        let register = if is_mt7925_did(self.device.id.device) {
            0x820d4380
        } else {
            0x820d4230
        };
        Ok(self.read(register)? & (1 << 31) == 0)
    }
    fn submit(&mut self, scatter: bool, frame: &[u8]) -> Result<(), Error> {
        self.check()?;
        if frame.is_empty() || frame.len() > MAX_FRAME {
            return Err(Error::Bounds);
        }
        let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
        let ring = if scatter {
            &mut storage.fwdl
        } else {
            &mut storage.wm
        };
        if ring.pending {
            return Err(Error::Busy);
        }
        let slot = ring.index;
        let output = &mut ring.buffers[slot].as_mut_slice()[..frame.len()];
        output.copy_from_slice(frame);
        if !scatter && is_mt7925_did(self.device.id.device) {
            // CONNAC3 TXD1 HDR_FORMAT_CMD occupies bits 15:14.
            output
                .get_mut(4..8)
                .ok_or(Error::Bounds)?
                .copy_from_slice(&(1u32 << 14).to_le_bytes());
        }
        let address = ring.buffers[slot].dma_addr().raw();
        ring.set_word(slot, 0, address as u32);
        ring.set_word(slot, 2, 0);
        ring.set_word(slot, 3, (address >> 32) as u32 & 15);
        dma_barrier();
        ring.set_word(slot, 1, ((frame.len() as u32) << 16) | LAST);
        dma_barrier();
        ring.pending = true;
        let base = ring.base;
        let next = (slot + 1) % DEPTH;
        self.write(base + 8, next as u32)
    }
    fn tx_complete(&mut self, scatter: bool) -> Result<bool, Error> {
        self.check()?;
        let storage = self.owner.storage.as_ref().ok_or(Error::Busy)?;
        let ring = if scatter { &storage.fwdl } else { &storage.wm };
        let didx = self.read(ring.base + 12)? as usize;
        if didx >= DEPTH {
            return Err(Error::Ring);
        }
        if !ring.pending {
            return Err(Error::Ring);
        }
        let next = (ring.index + 1) % DEPTH;
        if didx != ring.index && didx != next {
            return Err(Error::Ring);
        }
        dma_barrier();
        if didx != next || ring.word(ring.index, 1) & DONE == 0 {
            return Ok(false);
        }
        let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
        let ring = if scatter {
            &mut storage.fwdl
        } else {
            &mut storage.wm
        };
        ring.index = next;
        ring.pending = false;
        Ok(true)
    }
    fn receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.route_rx(Some(true))
            .map(|packet| packet.map(|packet| packet.bytes))
    }
    fn receive_data(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.route_rx(Some(false))
            .map(|packet| packet.map(|packet| packet.bytes))
    }
    fn receive_data_captured(&mut self) -> Result<Option<CapturedData>, Error> {
        self.route_rx(Some(false))
    }
    fn close_receive_capture(&mut self, epoch: u64) {
        if let Some(storage) = &mut self.owner.storage {
            storage.receive_epoch = epoch;
            storage.receive_open = false;
        }
    }
    fn open_receive_capture(&mut self, epoch: u64) -> Result<(), Error> {
        Hardware::open_receive_capture(self, epoch)
    }
    fn release(&mut self) -> Result<(), Error> {
        if !self.idle()? || self.read(GLOBAL)? & ENABLE != 0 {
            return Err(Error::Busy);
        }
        self.park_bus_master()?;
        self.clear_rings()?;
        let _ = self.read(GLOBAL)?;
        self.unpublish()
    }
    fn submit_management(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        frame: &[u8],
        wcid: u16,
        rate: crate::mt7921::association::LegacyRate,
    ) -> Result<(), Error> {
        self.submit_management(vif, frame, wcid, rate)
    }
    fn submit_fragment(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
    ) -> Result<(), Error> {
        self.submit_fragment(link, frame)
    }
    fn submit_data(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
        qos: bool,
    ) -> Result<(), Error> {
        self.submit_data(link, frame, protected, qos)
    }
    fn submit_ap_frame(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        frame: &[u8],
        wcid: u8,
        rate: crate::mt7921::association::LegacyRate,
    ) -> Result<(), Error> {
        self.submit_80211(frame, None, |payload, token| {
            super::ap_packet::descriptor_on(vif, frame, payload, token, wcid, rate)
        })
    }
    fn arm_ap_management(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        wcid: u8,
    ) -> Result<(), Error> {
        self.check()?;
        if !self.owner.published {
            return Err(Error::Busy);
        }
        let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
        if !storage.tokens.is_empty() {
            return Err(Error::Busy);
        }
        storage.tx_sequence.arm_ap_management_on(vif, wcid)
    }
    fn submit_ap_management(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        frame: &[u8],
        wcid: u8,
        rate: crate::mt7921::association::LegacyRate,
    ) -> Result<(), Error> {
        self.submit_80211(frame, Some(TxReport::Sequence(0)), |payload, token| {
            super::ap_packet::descriptor_on(vif, frame, payload, token, wcid, rate)
        })
    }
    fn poll_ap_management_ack(&mut self) -> Result<Option<bool>, Error> {
        self.check()?;
        for _ in 0..3 {
            let _ = self.route_rx(None)?;
        }
        self.owner
            .storage
            .as_mut()
            .ok_or(Error::Busy)?
            .tx_sequence
            .take_ap_ack()
    }
    fn give_up_management_ack(&mut self) -> Result<(), Error> {
        let now = self.now_ns();
        self.owner
            .storage
            .as_mut()
            .ok_or(Error::Busy)?
            .tx_sequence
            .give_up_management_ack(now);
        Ok(())
    }
    fn arm_p2p_management(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        tid: u8,
    ) -> Result<(), Error> {
        self.check()?;
        if !self.owner.published {
            return Err(Error::Busy);
        }
        let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
        if !storage.tokens.is_empty() {
            return Err(Error::Busy);
        }
        storage.tx_sequence.arm_p2p_management(vif, tid)
    }
    fn submit_p2p_management(
        &mut self,
        frame: &[u8],
        vif: crate::mt7921::vif_slots::Vif,
        rate: crate::mt7921::association::LegacyRate,
    ) -> Result<(), Error> {
        let local = frame
            .get(10..16)
            .ok_or(Error::Bounds)?
            .try_into()
            .map_err(|_| Error::Bounds)?;
        let header = super::p2p_management_tx_wire::Header::prepare(frame, local)?;
        self.submit_80211(
            frame,
            (!header.multicast).then_some(TxReport::Sequence(header.tid)),
            |payload, token| {
                super::p2p_management_tx_wire::descriptor(
                    frame,
                    payload,
                    token,
                    vif,
                    rate,
                    header.multicast,
                )
            },
        )
    }
    fn poll_p2p_management_ack(&mut self) -> Result<Option<bool>, Error> {
        self.poll_ap_management_ack()
    }
    fn submit_data_pipelined(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
        qos: bool,
    ) -> Result<(), Error> {
        if !qos {
            return Err(Error::Bounds);
        }
        self.submit_data_mode(link, frame, protected, qos, true)
    }
    fn submit_data_aggregated(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
    ) -> Result<(), Error> {
        self.submit_data_profile(link, frame, protected, true, true, true)
    }
    fn submit_data_tid_aggregated(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
        tid: u8,
    ) -> Result<(), Error> {
        self.submit_data_txd(link, frame, protected, true, true, true, tid)
    }
    fn submit_data_tid(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
        tid: u8,
        pipelined: bool,
    ) -> Result<(), Error> {
        if tid == 0 {
            return Err(Error::Bounds);
        }
        self.submit_data_txd(link, frame, protected, true, pipelined, false, tid)
    }
    fn arm_transmit_sequence(&mut self, tid: u8) -> Result<(), Error> {
        self.check()?;
        if !self.owner.published {
            return Err(Error::Busy);
        }
        let storage = self.owner.storage.as_mut().ok_or(Error::Busy)?;
        if !storage.tokens.is_empty() {
            return Err(Error::Busy);
        }
        storage.tx_sequence.arm(tid)
    }
    fn transmit_sequence_published(&self, tid: u8) -> bool {
        self.owner
            .storage
            .as_ref()
            .is_some_and(|storage| storage.tx_sequence.published(tid))
    }
    fn poll_transmit_sequence(&mut self, tid: u8) -> Result<Option<u16>, Error> {
        self.check()?;
        // Bounded native report progress, preserving data/MCU ownership.
        for _ in 0..3 {
            let _ = self.route_rx(None)?;
        }
        self.owner
            .storage
            .as_mut()
            .ok_or(Error::Busy)?
            .tx_sequence
            .take(tid)
    }
    fn cancel_transmit_sequence(&mut self) {
        if let Some(storage) = self.owner.storage.as_mut() {
            storage.tx_sequence.cancel();
        }
    }
    fn set_hw_amsdu(&mut self, enabled: bool) {
        self.hw_amsdu = enabled;
    }
    fn receive_idle(&self) -> Result<bool, Error> {
        self.check()?;
        let storage = self.owner.storage.as_ref().ok_or(Error::Busy)?;
        dma_barrier();
        Ok(storage.pending_data.is_empty()
            && storage
                .rx
                .iter()
                .all(|ring| ring.word(ring.index, 1) & DONE == 0))
    }
    fn mlme_ack(&self) -> Option<bool> {
        self.owner.storage.as_ref()?.tx_sequence.mlme_ack()
    }
    fn finish_mlme(&mut self, retired: bool) {
        let now = self.now_ns();
        if let Some(storage) = self.owner.storage.as_mut() {
            storage.tx_sequence.finish_mlme(retired, now);
        }
    }
    fn management_complete(
        &mut self,
    ) -> Result<Option<crate::mt7921::packet_tx::Completion>, Error> {
        self.management_complete()
    }
}
/// Retained coherent MCU/FWDL transport with verified reset/recovery.
#[derive(Debug)]
pub struct Transport {
    /// Boxed: the session (13.6 KiB, mostly the retained hardware state) made
    /// a Transport moved by value — through Option, Result, Poll and KeyWork —
    /// copy itself into every frame on the way (27 KiB frames in
    /// provision_radio_inner, retire_for_removal, KeyWork::prepare).
    session: alloc::boxed::Box<Session<Hardware>>,
    /// PCI binding generation this transport was claimed under.
    generation: u64,
}

#[cfg(feature = "builtin")]
#[path = "firmware_transport_hw_tests.rs"]
mod tests;
impl Transport {
    #[cfg(feature = "builtin")]
    pub(crate) async fn transmit_p2p_management(
        &mut self,
        iface: narf_lib::tcb_arena::TcbWeak<crate::iface::p2p::P2pDeviceIface>,
        authority: Arc<crate::platform::ap_control::RadioControlAuthority>,
        cookie: u64,
        request: narf_wireless::MgmtTxRequest,
        alive: Arc<core::sync::atomic::AtomicBool>,
        expected_mac: [u8; 6],
    ) -> Result<bool, Error> {
        super::boot_p2p::management_tx::run_session(
            &mut self.session,
            iface,
            authority,
            cookie,
            request,
            alive,
            expected_mac,
        )
        .await
    }
    #[cfg(feature = "builtin")]
    pub(crate) fn register_p2p_management(
        &mut self,
        iface: narf_lib::tcb_arena::TcbWeak<crate::iface::p2p::P2pDeviceIface>,
        authority: Arc<crate::platform::ap_control::RadioControlAuthority>,
        frame_type: u16,
        prefix: &[u8],
        expected_mac: [u8; 6],
    ) -> Result<(), i32> {
        super::boot_p2p::management::register_session(
            &mut self.session,
            iface,
            authority,
            frame_type,
            prefix,
            expected_mac,
        )
    }
    pub(crate) fn p2p_profile(&self) -> Result<super::P2pProfile, Error> {
        self.session.backend.check()?;
        self.session.firmware.p2p_profile()
    }

    #[cfg(feature = "builtin")]
    pub(crate) async fn run_p2p_request(
        &mut self,
        iface: narf_lib::tcb_arena::TcbWeak<crate::iface::p2p::P2pDeviceIface>,
        authority: Arc<crate::platform::ap_control::RadioControlAuthority>,
        operation: super::boot_p2p::Request,
        alive: Arc<core::sync::atomic::AtomicBool>,
        expected_mac: [u8; 6],
    ) -> Result<(), Error> {
        super::boot_p2p::run_session(
            &mut self.session,
            iface,
            authority,
            operation,
            alive,
            expected_mac,
        )
        .await
    }
    #[cfg(feature = "builtin")]
    pub(crate) async fn maintain_p2p_device(
        &mut self,
        iface: narf_lib::tcb_arena::TcbWeak<crate::iface::p2p::P2pDeviceIface>,
        expected_mac: [u8; 6],
    ) -> Result<(), Error> {
        super::boot_p2p::maintain_session(&mut self.session, iface, expected_mac).await
    }
    #[cfg(feature = "builtin")]
    pub(crate) async fn run_p2p_delete(
        &mut self,
        iface: narf_lib::tcb_arena::TcbWeak<crate::iface::p2p::P2pDeviceIface>,
        authority: Arc<crate::platform::ap_control::RadioControlAuthority>,
        alive: Arc<core::sync::atomic::AtomicBool>,
        expected_mac: [u8; 6],
    ) -> Result<crate::platform::ap_control::RadioControlRetirement, Error> {
        super::boot_p2p::delete_session(&mut self.session, iface, authority, alive, expected_mac)
            .await
    }
    pub(crate) async fn start_p2p_device(
        &mut self,
        authority: Arc<crate::platform::ap_control::RadioControlAuthority>,
    ) -> Result<(), Error> {
        self.session.start_p2p_device(authority).await
    }
    pub(crate) fn commit_p2p_device(
        &mut self,
        authority: &crate::platform::ap_control::RadioControlAuthority,
    ) -> Result<crate::platform::ap_control::RadioInterfaceIdentity, Error> {
        self.session.commit_p2p_device(authority)
    }
    pub(crate) async fn stop_p2p_device(
        &mut self,
        authority: &crate::platform::ap_control::RadioControlAuthority,
    ) -> Result<(), Error> {
        self.session.stop_p2p_device(authority).await
    }
    pub(crate) async fn acquire_p2p_roc(
        &mut self,
        authority: Arc<crate::platform::ap_control::RadioControlAuthority>,
        cookie: u64,
        frequency_mhz: u32,
        duration_ms: u32,
    ) -> Result<u32, Error> {
        self.session
            .acquire_p2p_roc(authority, cookie, frequency_mhz, duration_ms)
            .await
    }
    pub(crate) fn commit_p2p_roc(
        &mut self,
        authority: &crate::platform::ap_control::RadioControlAuthority,
    ) -> Result<super::p2p::RocReceipt, Error> {
        self.session.commit_p2p_roc(authority)
    }
    pub(crate) fn p2p_roc_current(&self, cookie: u64, frequency_mhz: u32) -> Result<bool, Error> {
        self.session.p2p_roc_current(cookie, frequency_mhz)
    }
    pub(crate) async fn expire_p2p_roc(&mut self) -> Result<bool, Error> {
        self.session.expire_p2p_roc().await
    }
    pub(crate) async fn cancel_p2p_roc(
        &mut self,
        authority: Arc<crate::platform::ap_control::RadioControlAuthority>,
        cookie: u64,
    ) -> Result<(), Error> {
        self.session.cancel_p2p_roc(authority, cookie).await
    }
    #[cfg(feature = "builtin")]
    pub(crate) async fn run_ap_request(
        &mut self,
        iface: narf_lib::tcb_arena::TcbWeak<crate::iface::Mt76Iface>,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        request: super::boot_ap::Request,
        alive: Arc<core::sync::atomic::AtomicBool>,
        expected_mac: [u8; 6],
    ) -> Result<super::boot_ap::Reply, Error> {
        super::boot_ap::run_session(
            &mut self.session,
            iface,
            authority,
            request,
            alive,
            expected_mac,
        )
        .await
    }
    pub(crate) fn ap_owned(&self) -> bool {
        self.session.ap_owner.is_some()
    }
    pub(crate) fn ap_retired(&self) -> bool {
        self.session.ap_owner.is_none()
            && matches!(
                self.session.state,
                State::RadioReady(_) | State::ScanReady(_)
            )
    }
    pub(crate) async fn stop_ap_owned(&mut self) -> Result<(), Error> {
        self.session.stop_ap_owned().await
    }
    pub(crate) async fn cleanup_ap(&mut self, expected_mac: [u8; 6]) -> Result<(), Error> {
        if self.session.ap_owner.is_some() {
            return self.session.stop_ap_owned().await;
        }
        match self.session.state {
            State::RadioReady(_) | State::ScanReady(_) => Ok(()),
            State::Failed { .. } | State::Running(_) | State::Stopped => {
                self.session.recover(expected_mac).await.map(|_| ())
            }
            _ => Err(Error::Busy),
        }
    }
    /// Allocate all rings without device writes.
    ///
    /// # Safety
    /// Caller exclusively owns this posted CONNAC2 device, its BAR0/L1 latch,
    /// DMA/reset/power controls and permanent mappings. No other client may
    /// access them until verified shutdown. Under a per-domain IOMMU the
    /// function's default domain (from `narf_bus::dma::configure`) maps
    /// every ring and frame buffer, and the programmed addresses are those
    /// IOVAs (Linux mt76 via `dma_alloc_coherent` → iommu-dma); without
    /// one the bus addresses are physical. A non-coherent function needs
    /// a reserved `shared-dma-pool` (see `narf_bus::dma::configure`). This is not VF/reset
    /// recovery. Firmware must be prepared for this exact chip. Initially
    /// PCI bus mastering must be disabled by the caller.
    pub unsafe fn new(
        mmio: MmioRegion,
        device: BusDevice,
        authority: DeviceCap,
        firmware: Firmware,
        generation: u64,
    ) -> Result<Self, Error> {
        let mut transport = crate::platform::bus::invoke(&authority, || {
            authority.check_live().map_err(|_| Error::Authority)?;
            if !matches!(device.id.vendor, 0x14c3 | 0x0e8d)
                || !matches!(
                    device.id.device,
                    0x0616 | 0x0608 | 0x7922 | 0x7961 | 0x7920 | 0x7925 | 0x0717
                )
            {
                return Err(Error::Bounds);
            }
            if crate::platform::bus::command(&authority, &device, 0, 0)
                .map_err(|_| Error::Authority)?
                & crate::platform::bus::cmd::BUS_MASTER
                != 0
            {
                return Err(Error::Busy);
            }
            // Highest programmed register and the L1 selector must be mapped.
            // The selector is per-chip (0xfe24c CONNAC2, 0x155024 MT7925):
            // checking the 7921 selector would pass a 1 MiB BAR that does
            // not cover the 7925 selector.
            for addr in [0xd46ff, L1Remap::for_chip(device.id.device).selector] {
                if u64::from(addr) + 4 > mmio.len {
                    return Err(Error::Bounds);
                }
            }
            // A function blocked by the previous generation's stop is
            // re-attached before its first mapping (bus mastering off).
            restore_function_dma(&device)?;
            let dma = crate::platform::bus::dma_device(&device).map_err(|_| Error::Allocation)?;

            let storage = allocate_storage(&dma, dma_layout(device.id.device))?;
            Ok(Self {
                session: Session::new_boxed(
                    Hardware {
                        vif_bands: [crate::mt7921::regs::MT7925_BAND_AUTO; 4],
                        beacon_monitor: Default::default(),
                        mmio,
                        device,
                        authority,
                        owner: Retained {
                            storage: Some(storage),
                            published: false,
                        },
                        hw_amsdu: false,
                        sequence_reset: SequenceReset::None,
                        wake: wake::Wake::default(),
                        irq: None,
                        pace: super::Pace::default(),
                    },
                    firmware,
                ),
                generation,
            })
        })
        .map_err(|_| Error::Authority)??;
        // `pci_alloc_irq_vectors` + `devm_request_irq` once the function is
        // validated; without a vector the owner stays polled.
        transport.session.backend.irq = crate::mt7921::irq::Binding::bind(&device, &authority);
        Ok(transport)
    }
    /// A boot or recovery that ended on a timed-out ownership handshake or
    /// ROM patch semaphore: one register snapshot, after the last attempt.
    fn diagnose_boot_timeout(&self) {
        use super::Stage;
        if let State::Failed {
            stage: stage @ (Stage::FirmwareOwn | Stage::DriverOwn | Stage::PatchSemaphore),
            error: Error::Timeout,
        } = self.session.state
        {
            self.session
                .backend
                .boot_timeout(stage, self.session.seq, self.session.events.len());
        }
    }
    /// `mt7925_mac_reset_work`'s `dev_err(.., "chip reset failed")` once the
    /// bounded reset attempts (`recovery::RESET_ATTEMPTS`) are spent, or an
    /// attempt failed in a way no reset cures. A request refused before any reset
    /// (bad identity, a GO role) leaves the state alone and logs nothing.
    #[cold]
    fn chip_reset_failed(&self, error: Error) {
        use core::fmt::Write;
        if !matches!(self.session.state, State::Failed { error: failed, .. } if failed == error) {
            return;
        }
        let _ = writeln!(
            crate::platform::Console,
            "mt76: chip reset failed: {error:?}"
        );
        self.diagnose_boot_timeout();
    }

    #[cold]
    #[inline(never)]
    fn diagnose_associate_timeout(&self) {
        let stage = match self.session.state {
            State::Failed { stage, .. } | State::Running(stage) => stage,
            _ => super::Stage::Authenticate,
        };
        self.session.backend.associate_timeout(
            stage,
            self.session.associate_step,
            self.session.events.len(),
            self.session.data_pending.len(),
        );
    }

    /// Start once. Dropping this borrowed future requests no reset/replay.
    pub async fn run(&mut self) -> Result<Report, Error> {
        let result = self.session.run().await;
        if result.is_err() {
            self.diagnose_boot_timeout();
        }
        result
    }
    /// Query the real radio identity and select on-chip EFUSE calibration.
    /// This does not yet enable packet transmission or register an interface.
    pub async fn initialize_radio(&mut self) -> Result<RadioInfo, Error> {
        self.session.initialize_radio().await
    }
    /// Configure a native AP BSS/beacon under the actual current delegated
    /// request. Cancellation retains the transport owner until cleanup.
    /// Host peer/packet admission is a separate interface publication.
    pub async fn start_ap(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        config: narf_wireless::ApConfig,
    ) -> Result<(), Error> {
        self.session.start_ap(authority, config).await
    }
    pub(crate) async fn start_ap_with_settings(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        config: narf_wireless::ApConfig,
        settings: narf_wireless::ApStartSettings,
    ) -> Result<(), Error> {
        self.session
            .start_ap_with_settings(authority, config, settings)
            .await
    }
    /// Stop the AP and verify a fresh MAC/FW generation before returning.
    pub async fn stop_ap(
        &mut self,
        authority: &crate::platform::ap_control::ApControlAuthority,
    ) -> Result<(), Error> {
        self.session.stop_ap(authority).await
    }
    /// Concrete registered interface commits capture only after native START
    /// and its own current authority/identity check; no peer port opens here.
    pub(crate) fn commit_ap_start(
        &mut self,
        authority: &crate::platform::ap_control::ApControlAuthority,
    ) -> Result<u64, Error> {
        self.session.commit_ap_start(authority)
    }
    pub(crate) async fn add_ap_station(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        config: narf_wireless::StationConfig,
    ) -> Result<(), Error> {
        self.session.ap_add_station(authority, config).await
    }
    pub(crate) fn authorize_ap_station(
        &mut self,
        authority: &crate::platform::ap_control::ApControlAuthority,
        peer: [u8; 6],
        authorized: bool,
    ) -> Result<(), Error> {
        self.session
            .ap_authorize_station(authority, peer, authorized)
    }
    pub(crate) async fn delete_ap_station(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        peer: Option<[u8; 6]>,
    ) -> Result<(), Error> {
        self.session.ap_delete_station(authority, peer).await
    }
    /// Secret staging happens before construction of the returned future.
    /// Even a never-polled operation erases the moved temporal key.
    pub(crate) fn add_ap_key(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        key: narf_wireless::KeyParams,
    ) -> impl core::future::Future<Output = Result<(), Error>> + '_ {
        let key = super::ap_crypto::Install::prepare(key).map_err(|_| Error::Bounds);
        async move { self.session.ap_install_key(authority, key?).await }
    }
    pub(crate) fn add_owned_ap_key(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        key: narf_wireless::OwnedKey,
    ) -> impl core::future::Future<Output = Result<(), Error>> + '_ {
        let key = super::ap_crypto::Install::from_params(key.params()).map_err(|_| Error::Bounds);
        async move { self.session.ap_install_key(authority, key?).await }
    }
    pub(crate) async fn delete_ap_key(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        index: u8,
        pairwise: bool,
        peer: Option<[u8; 6]>,
    ) -> Result<(), Error> {
        self.session
            .ap_delete_key(authority, index, pairwise, peer)
            .await
    }
    pub(crate) async fn default_ap_key(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        index: u8,
    ) -> Result<(), Error> {
        self.session.ap_default_key(authority, index).await
    }
    pub(crate) fn step_ap_network(
        &mut self,
        frame: Option<&[u8]>,
    ) -> Result<super::PacketStep, Error> {
        self.session.step_ap_network(frame)
    }
    pub(crate) fn ap_receive_current(&self, epoch: u64) -> Result<bool, Error> {
        self.session.ap_receive_current(epoch)
    }
    /// `wcid->stats.tx_failed` of an AP peer.
    pub(crate) fn ap_station_tx_failed(&self, peer: [u8; 6]) -> Option<u32> {
        let owner = self.session.ap_owner.as_ref()?;
        owner.peers.get(peer).map(|peer| peer.tx.failed)
    }
    pub(crate) fn ap_station_macs(&self) -> Result<Vec<[u8; 6]>, Error> {
        if !self
            .session
            .ap_receive_current(self.session.receive_epoch)?
        {
            return Ok(Vec::new());
        }
        Ok(self
            .session
            .ap_owner
            .as_ref()
            .ok_or(Error::Busy)?
            .peers
            .addresses())
    }
    pub(crate) fn pop_ap_event(&mut self) -> Result<Option<super::ApRxEvent>, Error> {
        self.session.pop_ap_event()
    }
    pub(crate) async fn transmit_ap_management(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        frame: &[u8],
    ) -> Result<bool, Error> {
        self.session.ap_send_management(authority, frame).await
    }
    /// AP management TX from a full [`narf_wireless::MgmtTxRequest`]:
    /// the same validation `boot_ap::apply` applies to the built-in
    /// request — off-channel and timed TX are refused, and a nonzero
    /// frequency must be the AP's own — then the frame goes out on the AP
    /// channel. The cookie is a shell-side nl80211 identity and never
    /// reaches the firmware.
    pub(crate) async fn transmit_ap_management_request(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        request: narf_wireless::MgmtTxRequest,
    ) -> Result<bool, Error> {
        let frequency = self
            .session
            .ap_owner
            .as_ref()
            .ok_or(Error::Busy)?
            .plan
            .config
            .frequency_mhz;
        if request.offchannel_ok
            || request.duration != 0
            || request.frequency_mhz != 0 && request.frequency_mhz != frequency
        {
            return Err(Error::Bounds);
        }
        self.session
            .ap_send_management(authority, &request.frame)
            .await
    }
    pub(crate) async fn transmit_ap_control(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        request: narf_wireless::ControlPortTxRequest,
    ) -> Result<bool, Error> {
        self.session.ap_send_control(authority, request).await
    }
    pub(crate) async fn update_ap_station(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        config: narf_wireless::StationConfig,
    ) -> Result<(), Error> {
        self.session.ap_update_station(authority, config).await
    }
    pub(crate) async fn update_ap_beacon(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        head: Option<Vec<u8>>,
        tail: Option<Vec<u8>>,
        probe: Option<Vec<u8>>,
    ) -> Result<(), Error> {
        self.session
            .ap_update_beacon(authority, head, tail, probe)
            .await
    }
    /// Perform a bounded, receive-only scan on world 2.4 GHz channels 1..=11.
    pub async fn scan_passive(&mut self, channels: &[u8]) -> Result<super::ScanReport, Error> {
        self.session.scan_passive(channels).await
    }
    /// Directed/wildcard probes on currently policy-authorized 20 MHz channels.
    /// Nonempty SSID lists (up to four, including wildcard entries) select
    /// active scanning. A completed scan returns to a NO_IR-only idle domain.
    pub async fn scan_active(
        &mut self,
        channels: &[u8],
        ssids: &[Vec<u8>],
    ) -> Result<super::ScanReport, Error> {
        self.scan_active_with_ies(channels, ssids, &[]).await
    }
    /// Complete optional Probe Request elements in the native fixed IE field.
    pub async fn scan_active_with_ies(
        &mut self,
        channels: &[u8],
        ssids: &[Vec<u8>],
        extra_ies: &[u8],
    ) -> Result<super::ScanReport, Error> {
        if ssids.is_empty() {
            return Err(Error::Bounds);
        }
        self.scan_with_options(
            channels,
            ssids,
            super::ScanOptions {
                extra_ies,
                random_mac: None,
            },
        )
        .await
    }
    pub async fn scan_with_options(
        &mut self,
        channels: &[u8],
        ssids: &[Vec<u8>],
        options: super::ScanOptions<'_>,
    ) -> Result<super::ScanReport, Error> {
        super::validate_scan_options(options)?;
        // Bootstrap only at this explicit admission boundary. The running
        // scan must observe a cleared installation rather than reload it.
        if !ssids.is_empty() {
            crate::platform::reg_db::ensure_domain().map_err(|_| Error::Authority)?;
        }
        let result = self
            .session
            .scan_with_options_and_policy(channels, ssids, options, || {
                crate::platform::reg_db::get_domain().ok_or(Error::Authority)
            })
            .await;
        if self.session.firmware.connac3 && crate::mt7921::debug::enabled() {
            use core::fmt::Write;
            match &result {
                Ok(report) => {
                    let _ = writeln!(
                        crate::platform::Console,
                        "mt7925: scan {} channels, RX packets {}, ignored {}, BSS {}",
                        channels.len(),
                        report.received,
                        report.ignored,
                        report.bss.len()
                    );
                    // Why each band's frames did or did not become results,
                    // and which results only a Probe Response produced (an
                    // active pass with none on a band elicited no answer).
                    let by_band = super::scan::rx_diag::snapshot();
                    let mut bss = [0u32; 3];
                    let mut probed = [0u32; 3];
                    for entry in &report.bss {
                        let band = match super::super::channel::band(entry.channel) {
                            _ if entry.band.is_some() => 2,
                            Some(super::super::channel::Band::Ghz5) => 1,
                            _ => 0,
                        };
                        bss[band] += 1;
                        if entry.band.is_none()
                            && !report.beaconed.contains(&(entry.bssid, entry.channel))
                        {
                            probed[band] += 1;
                        }
                    }
                    let _ = writeln!(
                        crate::platform::Console,
                        "mt7925: scan RX by band [result, bad RXD, no channel, not beacon/probe-resp, bad address, bad elements, off-channel]: 2.4 GHz {:?} 5 GHz {:?} 6 GHz {:?} unknown {:?}; BSS 2.4/5/6 GHz {:?}, probe-response-only {:?}",
                        by_band[0], by_band[1], by_band[2], by_band[3], bss, probed
                    );
                }
                Err(error) => {
                    let _ = writeln!(
                        crate::platform::Console,
                        "mt7925: scan failed in {:?}: {error:?}",
                        self.session.state
                    );
                }
            }
        }
        result
    }
    /// Prepare the bounded native HT20 RX/A-MSDU owner from actual radio/AP
    /// capabilities. This does not enable HT MLME, peer firmware state or TX.
    /// Legacy association invalidates the preparation; no HT facade is exposed.
    pub fn prepare_ht20_receive(
        &mut self,
        bss: &super::ScanBss,
    ) -> Result<super::Ht20ReceiveInfo, Error> {
        self.session.prepare_ht20_receive(bss)
    }
    /// Associate with an Access Point using legacy rates on channels 1..=11.
    pub async fn associate_station(
        &mut self,
        bss: &super::ScanBss,
        ssid: &[u8],
        security: crate::mt7921::association::Security,
    ) -> Result<u16, Error> {
        self.associate_station_with_ies(bss, ssid, security, &[])
            .await
    }
    /// Associate while retaining checked optional SME association elements.
    pub async fn associate_station_with_ies(
        &mut self,
        bss: &super::ScanBss,
        ssid: &[u8],
        security: crate::mt7921::association::Security,
        extra_ies: &[u8],
    ) -> Result<u16, Error> {
        self.associate_station_as(
            bss,
            ssid,
            security,
            extra_ies,
            crate::mt7921::p2p_wire::Network::Infrastructure,
            false,
        )
        .await
    }
    /// Join as the BSS0 infrastructure station or P2P client. The P2P role
    /// uses the same qualified station grant, peer/key/data owners and
    /// native records; only the BSS-basic connection type differs.
    pub(crate) async fn associate_station_as(
        &mut self,
        bss: &super::ScanBss,
        ssid: &[u8],
        security: crate::mt7921::association::Security,
        extra_ies: &[u8],
        network: crate::mt7921::p2p_wire::Network,
        heard_beacon: bool,
    ) -> Result<u16, Error> {
        let domain = crate::platform::reg_db::ensure_domain().map_err(|_| Error::Authority)?;
        let info = match self.session.state {
            State::RadioReady(info) | State::ScanReady(info) => info,
            _ => return Err(Error::Busy),
        };
        super::apply_pmksa_requests(&mut self.session.pmksa);
        // `heard_beacon`: the latest scan received this BSS's Beacon, so a
        // radar/NO_IR channel it operates on may be joined (never probed).
        let permission = crate::mt7921::association::TxPermission::from_ap_heard(
            &domain,
            info,
            bss,
            heard_beacon,
        )
        .ok_or(Error::Authority)?;
        let aid = match self
            .session
            .associate_station_as(bss, ssid, security, permission, extra_ies, network)
            .await
        {
            Ok(aid) => aid,
            Err(error) => {
                if error == Error::Timeout {
                    self.diagnose_associate_timeout();
                }
                return Err(error);
            }
        };
        self.session.service_keys().await?;
        // mac80211 starts no session at the join: each TID asks for one when
        // it has traffic (`mt76_connac2_tx_check_aggr`).
        self.session.station.tx_ba_on_traffic = true;
        Ok(aid)
    }
    /// Negotiate only before this native peer's first QoS Ethernet MPDU.
    /// Metadata alone does not grant current transmit permission.
    pub async fn negotiate_transmit_ba(&mut self) -> Result<bool, Error> {
        self.session.negotiate_transmit_ba().await
    }
    /// Negotiate an independent originator agreement for an unused TID0..7.
    pub async fn negotiate_transmit_ba_tid(&mut self, tid: u8) -> Result<bool, Error> {
        self.session.negotiate_transmit_ba_tid(tid).await
    }
    pub fn transmit_ba_tid_active(&self, tid: u8) -> bool {
        matches!(self.session.state, State::Associated { .. })
            && !self.session.station.peer_lost
            && self.session.station.tx_ba.active_tid(tid)
    }
    pub fn transmit_ba_active(&self) -> bool {
        matches!(self.session.state, State::Associated { .. })
            && !self.session.station.peer_lost
            && self.session.station.tx_ba.active()
    }
    /// Send deauthentication and tear down peer station record.
    pub async fn disassociate_station(&mut self) -> Result<(), Error> {
        self.session.disassociate_station().await
    }
    /// Stop DMA, verify idle, clear bus mastering and retire ring bases.
    pub async fn shutdown(&mut self) -> Result<(), Error> {
        self.session.shutdown().await
    }
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }
    /// Synchronous removal teardown; true only when DMA retirement was
    /// proven and the ring memory may be returned.
    pub(super) fn retire_removed(&mut self) -> bool {
        self.session.retire_removed()
    }
    /// PCIe low-power handoff for system suspend; leaves any association.
    pub async fn suspend(&mut self) -> Result<(), Error> {
        self.session.suspend().await
    }
    /// Leave the low-power handoff, or reset with the same identity.
    pub async fn resume(&mut self, expected_mac: [u8; 6]) -> Result<RadioInfo, Error> {
        if let State::WowSuspended { info, .. } = self.session.state {
            self.session.resume_wowlan(expected_mac).await?;
            Ok(info)
        } else {
            self.session.resume(expected_mac).await
        }
    }
    pub async fn suspend_wowlan(
        &mut self,
        config: &narf_wireless::WowlanConfig,
        target: crate::platform::power::SystemSleepState,
    ) -> Result<(), Error> {
        self.session.suspend_wowlan(config, target).await
    }
    pub fn wake_route_available(&self) -> Result<bool, Error> {
        self.session.backend.wake_route_available()
    }
    pub(super) fn validate_rekey_data(
        &self,
        data: &narf_wireless::GtkRekeyData,
    ) -> Result<(), Error> {
        if !matches!(self.session.state, State::Associated { .. }) {
            return Err(Error::Busy);
        }
        self.session
            .station
            .security
            .as_ref()
            .ok_or(Error::Busy)?
            .validate_wow_gtk_data(data)
    }
    /// Park DMA, reset WFSYS, retire old ring ownership, and reload firmware.
    /// The caller closes carrier before awaiting. No association/key replay is
    /// attempted; a fresh scan/association is required after successful recovery.
    pub async fn recover(&mut self, expected_mac: [u8; 6]) -> Result<RadioInfo, Error> {
        let result = self.session.recover(expected_mac).await;
        if let Err(error) = result {
            self.chip_reset_failed(error);
        }
        result
    }
    pub(super) async fn recover_unregistered(&mut self) -> Result<RadioInfo, Error> {
        let result = self.session.recover_unregistered().await;
        if let Err(error) = result {
            self.chip_reset_failed(error);
        }
        result
    }
    /// Retire the old originator and queue one true-user-MPDU sequence
    /// sample, then let the ordinary service owner perform ADDBA at SN+1.
    pub async fn request_transmit_ba_restart_tid(&mut self, tid: u8) -> Result<(), Error> {
        self.session.request_transmit_ba_restart_tid(tid).await
    }

    /// Enable native passive sniffer and channel configuration with current
    /// policy checks. Monitor mode owns no station frame/key grant.
    pub async fn start_monitor(
        &mut self,
        channel: narf_wireless::monitor::Channel,
    ) -> Result<(), Error> {
        crate::platform::reg_db::ensure_domain().map_err(|_| Error::Authority)?;
        self.session
            .start_monitor_with_policy(channel, || {
                crate::platform::reg_db::get_domain().ok_or(Error::Authority)
            })
            .await
    }
    pub(super) fn step_monitor(
        &mut self,
        domain: &narf_wireless::reg::RegulatoryDomain,
    ) -> Result<super::MonitorCapture, Error> {
        self.session.step_monitor(domain)
    }
    pub async fn stop_monitor(&mut self) -> Result<(), Error> {
        self.session.stop_monitor().await
    }

    /// Host scheduled scan on the idle station (`mt7921_start_sched_scan`).
    pub async fn start_sched_scan(
        &mut self,
        config: &narf_wireless::NetDetectConfig,
    ) -> Result<(), Error> {
        self.session.start_sched_scan(config).await
    }
    pub(super) fn step_sched_scan(&mut self) -> Result<Option<super::ScanReport>, Error> {
        self.session.step_sched_scan()
    }
    pub async fn stop_sched_scan(&mut self) -> Result<(), Error> {
        self.session.stop_sched_scan().await
    }

    /// Last observed boot stage/result, also preserved after cancellation.
    pub fn state(&self) -> State {
        self.session.state
    }
    /// Drain unrelated bounded MCU notifications retained while awaiting replies.
    pub fn pop_event(&mut self) -> Option<Vec<u8>> {
        self.session.events.pop_front()
    }
    /// Transmit an 802.3 Ethernet data frame.
    pub async fn transmit_ethernet(&mut self, frame: &[u8]) -> Result<(), Error> {
        self.session.send_ethernet(frame).await.map(|_| ())
    }
    /// Receive a data frame from the data queue.
    pub async fn receive_data_frame(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.session.receive_ethernet()
    }

    /// The next join is a reassociation away from `current_ap`.
    pub(super) fn set_reassociation(&mut self, current_ap: [u8; 6]) {
        self.session.station.reassociate_from = Some(current_ap);
    }
    pub(super) fn step_network(&mut self, tx: Option<&[u8]>) -> Result<super::PacketStep, Error> {
        self.session.frag_threshold =
            super::BOOT_FRAG_THRESHOLD.load(core::sync::atomic::Ordering::Relaxed);
        self.session.station.ps_wanted =
            super::BOOT_POWER_SAVE.load(core::sync::atomic::Ordering::Relaxed);
        super::apply_pmksa_requests(&mut self.session.pmksa);
        self.session.step_network(tx)
    }
    pub(super) fn receive_current(&self, epoch: u64) -> Result<bool, Error> {
        self.session.receive_current(epoch)
    }
    /// See [`Hardware::interrupts_begin`].
    pub(super) fn interrupts_begin(&self) -> Result<u32, Error> {
        self.session.backend.interrupts_begin()
    }
    /// See [`Hardware::interrupts_end`].
    pub(super) fn interrupts_end(&self) -> Result<(), Error> {
        self.session.backend.interrupts_end()
    }
    /// The associated home station's next timed work (`None`: none).
    pub(super) fn service_deadline(&self) -> Option<u64> {
        self.session.service_deadline()
    }
    pub(super) fn link_loss(&self) -> Option<super::LinkLoss> {
        self.session
            .station
            .peer_lost
            .then_some(self.session.station.loss)
            .flatten()
    }
    pub(super) fn current_receive_epoch(&self) -> Result<Option<u64>, Error> {
        let epoch = self.session.receive_epoch;
        self.session
            .receive_current(epoch)
            .map(|current| current.then_some(epoch))
    }
    pub(super) fn publish_receive(
        &self,
        epoch: u64,
        publish: impl FnOnce(),
    ) -> Result<bool, Error> {
        self.session.publish_receive(epoch, publish)
    }

    /// Home key service, then the group link's (`service_group_keys`). A
    /// group failure is recorded in the group role (`State::Failed`) and
    /// surfaces on its own entries; it never fails the home step.
    pub(super) async fn service_keys(&mut self) -> Result<(), Error> {
        self.session.service_keys().await?;
        if let Some(link) = self.session.group_link() {
            if self.session.group_keys_pending(link) {
                let _ = self.session.service_group_keys(link).await;
            }
        }
        Ok(())
    }

    pub(super) fn keys_pending(&self) -> bool {
        self.session.keys_pending()
            || self
                .session
                .group_link()
                .is_some_and(|link| self.session.group_keys_pending(link))
    }

    /// Publish a concurrent P2P-client group vif (`start_group_link`:
    /// Linux `mt7921_add_interface` for a second STATION|P2P_CLIENT vif).
    pub(crate) async fn start_group_link(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        own: [u8; 6],
    ) -> Result<crate::mt7921::vif_slots::Link, Error> {
        self.session.start_group_link(vif, own).await
    }
    /// Retire an idle group vif (`mt792x_remove_interface`).
    pub(crate) async fn stop_group_link(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
    ) -> Result<(), Error> {
        self.session.stop_group_link(link).await
    }
    /// Join the group link as a P2P client (or a second station): the
    /// qualified grant comes from the target's regulatory power type, as
    /// for the home join, and must equal any live owner's channel context.
    /// Key, BA and key service follow exactly as `associate_station_as`.
    pub(crate) async fn associate_group(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        bss: &super::ScanBss,
        ssid: &[u8],
        security: crate::mt7921::association::Security,
        extra_ies: &[u8],
        network: crate::mt7921::p2p_wire::Network,
    ) -> Result<u16, Error> {
        let domain = crate::platform::reg_db::ensure_domain().map_err(|_| Error::Authority)?;
        let info = match self.session.group_state() {
            Some(State::RadioReady(info) | State::ScanReady(info)) => info,
            _ => return Err(Error::Busy),
        };
        let permission = crate::mt7921::association::TxPermission::from_ap(&domain, info, bss)
            .ok_or(Error::Authority)?;
        let aid = self
            .session
            .associate_group(link, bss, ssid, security, permission, extra_ies, network)
            .await?;
        let session = &mut *self.session;
        super::group_link::apart(move || session.settle_group(link)).await?;
        Ok(aid)
    }
    pub(crate) async fn disassociate_group(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
    ) -> Result<(), Error> {
        self.session.disassociate_group(link).await
    }
    pub(crate) async fn negotiate_group_transmit_ba_tid(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        tid: u8,
    ) -> Result<bool, Error> {
        self.session
            .negotiate_group_transmit_ba_tid(link, tid)
            .await
    }
    pub(crate) fn step_group_network(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        tx: Option<&[u8]>,
    ) -> Result<super::PacketStep, Error> {
        self.session.frag_threshold =
            super::BOOT_FRAG_THRESHOLD.load(core::sync::atomic::Ordering::Relaxed);
        self.session.step_group_network(link, tx)
    }
    pub(crate) fn group_receive_current(
        &self,
        link: crate::mt7921::vif_slots::Link,
        epoch: u64,
    ) -> Result<bool, Error> {
        self.session.group_receive_current(link, epoch)
    }
    pub(crate) fn group_link(&self) -> Option<crate::mt7921::vif_slots::Link> {
        self.session.group_link()
    }
    pub(crate) fn group_state(&self) -> Option<State> {
        self.session.group_state()
    }
    /// Reserve the concurrent GO vif (`go_link::open_go`).
    pub(crate) fn open_go(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        own: [u8; 6],
    ) -> Result<(), Error> {
        self.session.open_go(vif, own)
    }
    /// START the GO beside the home station; returns its receive epoch.
    pub(crate) async fn start_go(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        config: narf_wireless::ApConfig,
        settings: narf_wireless::ApStartSettings,
    ) -> Result<u64, Error> {
        self.session.start_go(authority, config, settings).await
    }
    /// STOP the GO without a reset (`go_link::stop_go`).
    pub(crate) async fn stop_go(&mut self) -> Result<(), Error> {
        self.session.stop_go().await
    }
    pub(crate) fn close_go(&mut self) -> Result<(), Error> {
        self.session.close_go()
    }
    #[cfg(feature = "builtin")]
    pub(crate) async fn go_request(
        &mut self,
        authority: Arc<crate::platform::ap_control::ApControlAuthority>,
        request: super::boot_ap::Request,
    ) -> Result<super::boot_ap::Reply, Error> {
        self.session.go_request(authority, request).await
    }
    pub(crate) fn step_go_network(
        &mut self,
        tx: Option<&[u8]>,
    ) -> Result<(super::PacketStep, Vec<super::ApRxEvent>), Error> {
        self.session.step_go_network(tx)
    }
    pub(crate) fn go_receive_current(&self, epoch: u64) -> Result<bool, Error> {
        self.session.go_receive_current(epoch)
    }
    pub(crate) fn go_state(&self) -> Option<(crate::mt7921::vif_slots::Vif, State)> {
        self.session.go_state()
    }
    pub(crate) fn go_station_tx_failed(&self, peer: [u8; 6]) -> Option<u32> {
        self.session.go_station_tx_failed(peer)
    }
    pub(crate) fn go_station_macs(&self) -> Vec<[u8; 6]> {
        self.session.go_station_macs()
    }
}
