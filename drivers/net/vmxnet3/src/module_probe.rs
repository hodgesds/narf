// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/vmxnet3/. See LICENSES.md.

//! vmxnet3 as a loadable module: one TX queue, one RX queue (ring 1 only),
//! copy-mode buffers, over the device/DMA/net KABI.
//!
//! The register layout, command codes and shared-area structures are the
//! built-in driver's pure [`crate::regs`] / [`crate::shared`] files; this file
//! owns the module datapath. The hardware sequence follows Linux
//! `vmxnet3_drv.c`:
//!
//! * probe: `vmxnet3_probe_device` (BAR0 PT / BAR1 VD, VRRS/UVRS revision
//!   selection, `vmxnet3_read_mac_addr`), then `vmxnet3_activate_dev`:
//!   `vmxnet3_rq_init` arms ring 1 with `size - 1` buffers,
//!   `vmxnet3_setup_driver_shared`, DSAL/DSAH, `ACTIVATE_DEV`, then the
//!   RXPROD / RXPROD2 doorbells carry each ring's `next2fill`, then
//!   `vmxnet3_check_link` and `vmxnet3_enable_all_intrs`.
//! * RX: `vmxnet3_rq_rx_complete` — generation-checked completion, copy out,
//!   refill that keeps one slot unarmed between `next2fill` and the device
//!   (`vmxnet3_cmd_ring_desc_avail`), RXPROD only when the device sets
//!   `updateRxProd` and `next2fill` is a multiple of 16.
//! * TX: `vmxnet3_tq_xmit` (stage the descriptor with the inverted
//!   generation, then flip it), `vmxnet3_tq_tx_complete`.
//! * events: `vmxnet3_process_events` — ack ECR, re-read the link on LINK,
//!   and on TQERR/RQERR read the queue status and reset the device the way
//!   `vmxnet3_reset_work` does (quiesce, reset, activate).
//!
//! Every device command runs under one lock (Linux `adapter->cmd_lock`), and
//! RX cleaning runs under the RX ring lock so the IRQ-woken poller and the
//! stack's synchronous drain never walk the completion ring together.
//! Received frames are handed to the stack only after that lock is released,
//! because the stack may drain this same ring synchronously.

use crate::{
    platform::{self, ffi, network, BusDevice, DmaBuffer, Lock, MmioRegion},
    regs::*,
    shared::{
        rx_desc_flags, Vmxnet3DSDevRead, Vmxnet3DriverShared, Vmxnet3GOSInfo, Vmxnet3IntrConf,
        Vmxnet3RxCompDesc, Vmxnet3RxQueueDesc, Vmxnet3TxCompDesc, Vmxnet3TxDesc,
        Vmxnet3TxQueueDesc,
    },
};
use alloc::{sync::Arc, vec::Vec};
use core::{
    mem::{offset_of, size_of},
    sync::atomic::{fence, AtomicBool, AtomicU32, Ordering},
};

/// `PCI_VENDOR_ID_VMWARE` / `PCI_DEVICE_ID_VMWARE_VMXNET3`: Linux
/// `vmxnet3_pciid_table` holds exactly this one id.
const VENDOR_VMWARE: u16 = 0x15ad;
const DEVICE_VMXNET3: u16 = 0x07b0;

/// BAR0 is the passthrough (PT) window, BAR1 the virtual device (VD) window.
const BAR_PT: u8 = 0;
const BAR_VD: u8 = 1;

/// Ring 1 holds `size - 1` armed buffers after init (`vmxnet3_rq_init`):
/// one slot always stays unarmed between `next2fill` and the device.
const RX_INITIAL_FILL: usize = RX_RING_LEN - 1;
/// At most `size - 1` TX descriptors are outstanding
/// (`vmxnet3_cmd_ring_desc_avail`).
const TX_CAPACITY: usize = TX_RING_LEN - 1;
/// Frames handled per poll callback before the poller yields.
const RX_BUDGET: usize = 64;
/// Packet buffers: two 2 KiB slots per 4 KiB DMA page.
const BUF_STRIDE: usize = 2048;
const BUF_PAGE: usize = 4096;
const BUFS_PER_PAGE: usize = BUF_PAGE / BUF_STRIDE;
/// `UPT1_IML_ADAPTIVE` (upt1_defs.h): the moderation level Linux programs
/// for every vector in `vmxnet3_setup_driver_shared`.
const UPT1_IML_ADAPTIVE: u8 = 8;

const _: () = assert!(RX_BUF_LEN <= BUF_STRIDE && TX_BUF_LEN <= BUF_STRIDE);
const _: () = assert!(MAX_FRAME_LEN <= TX_BUF_LEN);
const _: () = assert!(TX_RING_LEN.is_power_of_two() && RX_RING_LEN.is_power_of_two());
const _: () = assert!(TX_COMP_RING_LEN == TX_RING_LEN && RX_COMP_RING_LEN == RX_RING_LEN);

/// Byte offset of `devRead.intrConf.intrCtrl` in the shared area.
const INTR_CTRL_OFFSET: usize = offset_of!(Vmxnet3DriverShared, devRead)
    + offset_of!(Vmxnet3DSDevRead, intrConf)
    + offset_of!(Vmxnet3IntrConf, intrCtrl);
/// Byte offset of `ecr` in the shared area.
const ECR_OFFSET: usize = offset_of!(Vmxnet3DriverShared, ecr);
/// The RX queue descriptor follows the TX one in the queue-descriptor area.
const RXQ_OFFSET: usize = size_of::<Vmxnet3TxQueueDesc>();
const QUEUE_DESC_BYTES: usize = size_of::<Vmxnet3TxQueueDesc>() + size_of::<Vmxnet3RxQueueDesc>();
const TXQ_STATUS_OFFSET: usize = offset_of!(Vmxnet3TxQueueDesc, status);
const RXQ_STATUS_OFFSET: usize = RXQ_OFFSET + offset_of!(Vmxnet3RxQueueDesc, status);
/// `Vmxnet3_QueueStatus.error` follows `stopped` and three pad bytes.
const QUEUE_STATUS_ERROR: usize = 4;
/// `Vmxnet3_RxQueueCtrl.updateRxProd` is the first byte of the RX queue desc.
const UPDATE_RX_PROD_OFFSET: usize = RXQ_OFFSET;

/// Advance a ring cursor, flipping the generation on wrap
/// (`vmxnet3_cmd_ring_adv_next2fill` / `vmxnet3_comp_ring_adv_next2proc`).
fn advance(index: &mut usize, gen: &mut u32, len: usize) {
    *index += 1;
    if *index == len {
        *index = 0;
        *gen ^= 1;
    }
}

/// Driver-side TX ring cursors (`vmxnet3_tx_queue`).
#[derive(Clone, Copy, Debug)]
struct TxRing {
    next2fill: usize,
    gen: u32,
    next2comp: usize,
    comp_next: usize,
    comp_gen: u32,
    in_flight: usize,
    lens: [u16; TX_RING_LEN],
}

impl TxRing {
    /// `vmxnet3_tq_init`: empty ring, both generations at `VMXNET3_INIT_GEN`.
    const fn initial() -> Self {
        Self {
            next2fill: 0,
            gen: VMXNET3_INIT_GEN,
            next2comp: 0,
            comp_next: 0,
            comp_gen: VMXNET3_INIT_GEN,
            in_flight: 0,
            lens: [0; TX_RING_LEN],
        }
    }
}

/// Driver-side RX ring-1 and completion-ring cursors (`vmxnet3_rx_queue`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RxRing {
    next2fill: usize,
    fill_gen: u32,
    comp_next: usize,
    comp_gen: u32,
}

impl RxRing {
    /// The state right after [`Vmxnet3::init_rings`]: slots
    /// `0..RX_INITIAL_FILL` armed with `VMXNET3_INIT_GEN`, the last slot
    /// held back, completion ring empty.
    const fn initial() -> Self {
        Self {
            next2fill: RX_INITIAL_FILL,
            fill_gen: VMXNET3_INIT_GEN,
            comp_next: 0,
            comp_gen: VMXNET3_INIT_GEN,
        }
    }

    /// Generation stamped on ring-1 slot `slot` by the initial fill: armed
    /// slots carry `VMXNET3_INIT_GEN`; the held-back slot carries the other
    /// value so the device never takes it on its first lap, even if an
    /// earlier activation left it armed.
    const fn initial_gen(slot: usize) -> u32 {
        if slot < RX_INITIAL_FILL {
            VMXNET3_INIT_GEN
        } else {
            VMXNET3_INIT_GEN ^ 1
        }
    }

    /// The device completes ring-1 descriptors in order, starting just past
    /// the unarmed slot (the device never takes a slot that was not armed).
    fn expected_completion(&self) -> usize {
        (self.next2fill + 1) % RX_RING_LEN
    }

    /// Re-arm every slot from `next2fill` up to, not including, `stop` — the
    /// slot whose completion was just consumed — which becomes the new
    /// unarmed gap (`vmxnet3_rq_rx_complete` refill loop bounded by
    /// `vmxnet3_cmd_ring_desc_avail`).
    fn refill_until(&mut self, stop: usize, mut arm: impl FnMut(usize, u32)) {
        let mut armed = 0;
        while self.next2fill != stop && armed < RX_RING_LEN - 1 {
            arm(self.next2fill, self.fill_gen);
            advance(&mut self.next2fill, &mut self.fill_gen, RX_RING_LEN);
            armed += 1;
        }
    }
}

/// One TX completion pass, reported to the kernel queue after the TX lock
/// is released.
#[derive(Clone, Copy, Debug, Default)]
struct TxCompletion {
    packets: u32,
    bytes: u64,
}

#[derive(Debug)]
struct Vmxnet3 {
    device: BusDevice,
    pt: MmioRegion,
    vd: MmioRegion,
    shared: DmaBuffer,
    queues: DmaBuffer,
    tx_ring: DmaBuffer,
    tx_comp: DmaBuffer,
    rx_ring: DmaBuffer,
    rx_ring2: DmaBuffer,
    rx_comp: DmaBuffer,
    tx_bufs: Vec<DmaBuffer>,
    rx_bufs: Vec<DmaBuffer>,
    irq: Option<u16>,
    /// Linux `adapter->cmd_lock`: a command write and its result read are
    /// one transaction on the shared CMD register.
    cmd: Lock<()>,
    tx: Lock<TxRing>,
    /// Lock order: `rx`, then `tx`, then `cmd`.
    rx: Lock<RxRing>,
    /// Last `GET_LINK` reply: bit 0 carrier, bits 31:16 speed in Mbps.
    link: AtomicU32,
    /// A ring went out of sequence; the poller resets the device.
    reset_requested: AtomicBool,
    failed: AtomicBool,
    removed: AtomicBool,
    resets: AtomicU32,
}

/// Probed devices, for the module exit hook.
static DEVICES: Lock<Vec<Arc<Vmxnet3>>> = Lock::new(Vec::new());

impl Vmxnet3 {
    fn read_dma32(buffer: &DmaBuffer, offset: usize) -> u32 {
        // SAFETY: every caller passes an aligned offset inside the buffer
        // (cpu_ptr_at bounds-checks it); the device may write the word
        // concurrently, hence the volatile load.
        unsafe { core::ptr::read_volatile(buffer.cpu_ptr_at::<u32>(offset as u64)) }
    }

    fn write_dma32(buffer: &DmaBuffer, offset: usize, value: u32) {
        // SAFETY: aligned, bounds-checked word in a live DMA allocation.
        unsafe { core::ptr::write_volatile(buffer.cpu_mut_ptr_at::<u32>(offset as u64), value) }
    }

    fn write_dma64(buffer: &DmaBuffer, offset: usize, value: u64) {
        // SAFETY: aligned, bounds-checked quadword in a live DMA allocation.
        unsafe { core::ptr::write_volatile(buffer.cpu_mut_ptr_at::<u64>(offset as u64), value) }
    }

    /// Zero the first `len` bytes of a ring allocated with exactly `len`.
    fn zero_dma(buffer: &DmaBuffer, len: usize) {
        // SAFETY: every caller passes the length the ring was allocated
        // with, so the range is inside the allocation; the device is not
        // active while rings are rebuilt.
        unsafe { core::ptr::write_bytes(buffer.cpu_mut_ptr_at::<u8>(0), 0, len) }
    }

    /// CPU pointer and bus address of packet-buffer slot `slot`.
    fn buffer_slot(pages: &[DmaBuffer], slot: usize) -> Option<(*mut u8, u64)> {
        let page = pages.get(slot / BUFS_PER_PAGE)?;
        let offset = ((slot % BUFS_PER_PAGE) * BUF_STRIDE) as u64;
        Some((
            page.cpu_mut_ptr_at::<[u8; BUF_STRIDE]>(offset).cast::<u8>(),
            page.dma_addr_at(offset).raw(),
        ))
    }

    /// Write a set-class command (Linux takes `cmd_lock` around it).
    fn command(&self, cmd: u32) {
        let _cmd = self.cmd.lock();
        // SAFETY: CMD is the 32-bit command register of the owned VD BAR.
        unsafe { self.vd.write32(REG_CMD, cmd) };
    }

    /// Write a command and read its result back in one locked transaction.
    fn command_read(&self, cmd: u32) -> u32 {
        let _cmd = self.cmd.lock();
        // SAFETY: CMD is the 32-bit command register of the owned VD BAR;
        // the lock keeps another command from replacing the result.
        unsafe {
            self.vd.write32(REG_CMD, cmd);
            self.vd.read32(REG_CMD)
        }
    }

    /// `vmxnet3_check_link`.
    fn update_link(&self) {
        let reply = self.command_read(VMXNET3_CMD_GET_LINK);
        let previous = self.link.swap(reply, Ordering::AcqRel);
        if previous & 1 != reply & 1 {
            if reply & 1 != 0 {
                narf_module_rt::printkln!("vmxnet3: NIC link is up {} Mbps", reply >> 16);
            } else {
                narf_module_rt::printkln!("vmxnet3: NIC link is down");
            }
        }
    }

    fn mmio_failed(&self) -> bool {
        self.pt.failed() || self.vd.failed()
    }

    /// `vmxnet3_disable_all_intrs`: device-wide gate first, then the vector.
    fn disable_interrupts(&self) {
        let ctrl = Self::read_dma32(&self.shared, INTR_CTRL_OFFSET);
        Self::write_dma32(
            &self.shared,
            INTR_CTRL_OFFSET,
            ctrl | VMXNET3_IC_DISABLE_ALL.to_le(),
        );
        // SAFETY: IMR slot 0 of the owned PT BAR; 1 masks the vector.
        unsafe { self.pt.write32(REG_IMR, 1) };
    }

    /// The device-wide half of `vmxnet3_enable_all_intrs`. The vector stays
    /// masked until the poller rearms it, so no interrupt can arrive before
    /// the poller owns the device.
    fn open_interrupt_gate(&self) {
        if self.irq.is_none() {
            return;
        }
        // SAFETY: IMR slot 0 of the owned PT BAR; 1 masks the vector.
        unsafe { self.pt.write32(REG_IMR, 1) };
        let ctrl = Self::read_dma32(&self.shared, INTR_CTRL_OFFSET);
        Self::write_dma32(
            &self.shared,
            INTR_CTRL_OFFSET,
            ctrl & !VMXNET3_IC_DISABLE_ALL.to_le(),
        );
    }

    /// `vmxnet3_tq_init` / `vmxnet3_rq_init`: empty TX and completion rings,
    /// ring 1 armed with `size - 1` buffers, ring 2 empty. The device is not
    /// active: either never activated or reset.
    fn init_rings(&self, tx: &mut TxRing, rx: &mut RxRing) -> Result<(), i32> {
        Self::zero_dma(&self.tx_ring, TX_RING_BYTES);
        Self::zero_dma(&self.tx_comp, TX_COMP_RING_BYTES);
        Self::zero_dma(&self.rx_ring2, RX_RING_BYTES);
        Self::zero_dma(&self.rx_comp, RX_COMP_RING_BYTES);
        for slot in 0..RX_RING_LEN {
            let (_, bus) = Self::buffer_slot(&self.rx_bufs, slot).ok_or(-12)?;
            let desc = slot * RX_DESC_BYTES;
            Self::write_dma64(&self.rx_ring, desc, bus.to_le());
            Self::write_dma32(
                &self.rx_ring,
                desc + 8,
                rx_desc_flags(
                    RX_BUF_LEN as u32,
                    VMXNET3_RXD_BTYPE_HEAD,
                    RxRing::initial_gen(slot),
                )
                .to_le(),
            );
            Self::write_dma32(&self.rx_ring, desc + 12, 0);
        }
        *tx = TxRing::initial();
        *rx = RxRing::initial();
        Ok(())
    }

    /// `vmxnet3_setup_driver_shared`, with the interrupt gate closed.
    fn write_shared(&self) {
        let mut shared = Vmxnet3DriverShared {
            magic: VMXNET3_REV1_MAGIC.to_le(),
            size: (size_of::<Vmxnet3DriverShared>() as u32).to_le(),
            ..Default::default()
        };
        let misc = &mut shared.devRead.misc;
        misc.driverInfo.version = VMXNET3_DRIVER_VERSION_NUM.to_le();
        misc.driverInfo.gos = Vmxnet3GOSInfo::for_narf().to_raw().to_le();
        misc.driverInfo.vmxnet3RevSpt = 1u32.to_le();
        misc.driverInfo.uptVerSpt = 1u32.to_le();
        misc.uptFeatures = 0;
        misc.ddPA = self.shared.dma_addr().raw().to_le();
        misc.queueDescPA = self.queues.dma_addr().raw().to_le();
        misc.ddLen = (size_of::<Vmxnet3DriverShared>() as u32).to_le();
        misc.queueDescLen = (QUEUE_DESC_BYTES as u32).to_le();
        misc.mtu = (DEFAULT_MTU as u32).to_le();
        misc.maxNumRxSG = 1u16.to_le();
        misc.numTxQueues = 1;
        misc.numRxQueues = 1;
        let intr = &mut shared.devRead.intrConf;
        intr.autoMask = 0;
        intr.numIntrs = 1;
        intr.eventIntrIdx = 0;
        intr.modLevels[0] = UPT1_IML_ADAPTIVE;
        intr.intrCtrl = VMXNET3_IC_DISABLE_ALL.to_le();
        shared.devRead.rxFilterConf.rxMode = (VMXNET3_RXM_UCAST | VMXNET3_RXM_BCAST).to_le();

        let mut txq = Vmxnet3TxQueueDesc::default();
        txq.conf.txRingBasePA = self.tx_ring.dma_addr().raw().to_le();
        txq.conf.compRingBasePA = self.tx_comp.dma_addr().raw().to_le();
        txq.conf.txRingSize = (TX_RING_LEN as u32).to_le();
        txq.conf.compRingSize = (TX_COMP_RING_LEN as u32).to_le();
        txq.conf.intrIdx = 0;
        let mut rxq = Vmxnet3RxQueueDesc::default();
        rxq.conf.rxRingBasePA = [
            self.rx_ring.dma_addr().raw().to_le(),
            self.rx_ring2.dma_addr().raw().to_le(),
        ];
        rxq.conf.compRingBasePA = self.rx_comp.dma_addr().raw().to_le();
        rxq.conf.rxRingSize = [(RX_RING_LEN as u32).to_le(), (RX_RING_LEN as u32).to_le()];
        rxq.conf.compRingSize = (RX_COMP_RING_LEN as u32).to_le();
        rxq.conf.intrIdx = 0;

        // SAFETY: each pointer is bounds-checked by cpu_mut_ptr_at for its
        // whole structure and is suitably aligned (page-aligned allocations,
        // the RX queue descriptor at 256). The device reads these only after
        // the DSAL/DSAH/ACTIVATE MMIO writes that follow.
        unsafe {
            core::ptr::write_volatile(self.shared.cpu_mut_ptr_at::<Vmxnet3DriverShared>(0), shared);
            core::ptr::write_volatile(self.queues.cpu_mut_ptr_at::<Vmxnet3TxQueueDesc>(0), txq);
            core::ptr::write_volatile(
                self.queues
                    .cpu_mut_ptr_at::<Vmxnet3RxQueueDesc>(RXQ_OFFSET as u64),
                rxq,
            );
        }
    }

    /// The register half of `vmxnet3_activate_dev`: publish the shared area,
    /// `ACTIVATE_DEV`, then the RX producer doorbells with each ring's
    /// `next2fill` (ring 1: `size - 1`; ring 2 is never armed: 0).
    fn activate(&self, rx: &RxRing) -> bool {
        let shared = self.shared.dma_addr().raw();
        let status = {
            let _cmd = self.cmd.lock();
            // SAFETY: DSAL/DSAH/CMD are 32-bit registers of the owned VD BAR;
            // DSAL must precede DSAH, and both precede the command.
            unsafe {
                self.vd.write32(REG_DSAL, shared as u32);
                self.vd.write32(REG_DSAH, (shared >> 32) as u32);
                self.vd.write32(REG_CMD, VMXNET3_CMD_ACTIVATE_DEV);
                self.vd.read32(REG_CMD)
            }
        };
        if status != 0 || self.mmio_failed() {
            narf_module_rt::printkln!("vmxnet3: ACTIVATE_DEV failed ({status:#x})");
            // SAFETY: same registers; Linux clears the shared address on a
            // refused activation.
            unsafe {
                self.vd.write32(REG_DSAL, 0);
                self.vd.write32(REG_DSAH, 0);
            }
            return false;
        }
        // SAFETY: RXPROD/RXPROD2 (queue 0) are 32-bit doorbells of the owned
        // PT BAR.
        unsafe {
            self.pt.write32(REG_RXPROD, rx.next2fill as u32);
            self.pt.write32(REG_RXPROD2, 0);
        }
        !self.mmio_failed()
    }

    /// `vmxnet3_reset_work`: `vmxnet3_quiesce_dev`, `vmxnet3_reset_dev`,
    /// `vmxnet3_activate_dev`. Runs in the poll callback only. The kernel TX
    /// queue is quiesced first and restarted (or stopped on failure) after
    /// the ring locks are dropped; frames in flight are discarded with it.
    fn reset(&self) -> bool {
        let token = self.device.token;
        let count = self.resets.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        narf_module_rt::printkln!("vmxnet3: resetting device (reset #{count})");
        if network::tx_quiesce(token).is_err() {
            self.failed.store(true, Ordering::Release);
            return false;
        }
        let activated = self.restart();
        let restarted = network::tx_reset(token, activated).is_ok();
        if !activated || !restarted {
            narf_module_rt::printkln!("vmxnet3: reset failed; interface down, DMA retained");
            self.failed.store(true, Ordering::Release);
            return false;
        }
        true
    }

    /// Quiesce, reset and activate the device with empty rings.
    fn restart(&self) -> bool {
        {
            let mut rx = self.rx.lock();
            let mut tx = self.tx.lock();
            if self.removed.load(Ordering::Acquire) {
                return false;
            }
            self.command(VMXNET3_CMD_QUIESCE_DEV);
            self.disable_interrupts();
            self.command(VMXNET3_CMD_RESET_DEV);
            if self.init_rings(&mut tx, &mut rx).is_err() {
                return false;
            }
            self.write_shared();
            if !self.activate(&rx) {
                return false;
            }
            self.open_interrupt_gate();
        }
        self.update_link();
        true
    }

    /// `vmxnet3_process_events`.
    fn process_events(&self) {
        let events = u32::from_le(Self::read_dma32(&self.shared, ECR_OFFSET));
        if events == 0 {
            return;
        }
        // vmxnet3_ack_events: write the handled bits back to ECR.
        // SAFETY: ECR is a 32-bit register of the owned VD BAR.
        unsafe { self.vd.write32(REG_ECR, events) };
        if events & VMXNET3_ECR_LINK != 0 {
            self.update_link();
        }
        if events & (VMXNET3_ECR_TQERR | VMXNET3_ECR_RQERR) != 0 {
            self.command(VMXNET3_CMD_GET_QUEUE_STATUS);
            for (queue, offset) in [("tq", TXQ_STATUS_OFFSET), ("rq", RXQ_STATUS_OFFSET)] {
                let stopped = u32::from_le(Self::read_dma32(&self.queues, offset)) & 0xff;
                let error =
                    u32::from_le(Self::read_dma32(&self.queues, offset + QUEUE_STATUS_ERROR));
                if stopped != 0 {
                    narf_module_rt::printkln!("vmxnet3: {queue}[0] error {error:#x}");
                }
            }
            self.reset_requested.store(true, Ordering::Release);
        }
    }

    /// `vmxnet3_tq_tx_complete`. One descriptor per frame, so each
    /// completion must name the oldest outstanding descriptor.
    fn reclaim_tx(&self) -> TxCompletion {
        let mut done = TxCompletion::default();
        let mut guard = self.tx.lock();
        let tx = &mut *guard;
        while tx.in_flight != 0 {
            let base = tx.comp_next * TX_COMP_DESC_BYTES;
            let Some(tcd) = Vmxnet3TxCompDesc::sample(tx.comp_gen, |i| {
                Self::read_dma32(&self.tx_comp, base + i * 4)
            }) else {
                break;
            };
            // dma_rmb: the rest of the descriptor after its generation bit.
            fence(Ordering::Acquire);
            if tcd.txd_idx() as usize != tx.next2comp {
                narf_module_rt::printkln!(
                    "vmxnet3: TX completion for slot {} while {} is oldest",
                    tcd.txd_idx(),
                    tx.next2comp
                );
                self.reset_requested.store(true, Ordering::Release);
                break;
            }
            advance(&mut tx.comp_next, &mut tx.comp_gen, TX_COMP_RING_LEN);
            done.packets += 1;
            done.bytes += u64::from(tx.lens[tx.next2comp]);
            tx.next2comp = (tx.next2comp + 1) % TX_RING_LEN;
            tx.in_flight -= 1;
        }
        done
    }

    /// Consume one RX completion (`vmxnet3_rq_rx_complete`, one iteration).
    /// `None`: nothing completed. `Some(0)`: a completion was consumed and
    /// its frame dropped. `Some(len)`: `frame[..len]` holds a received frame.
    fn receive_one(&self, frame: &mut [u8; RX_BUF_LEN]) -> Option<usize> {
        if self.reset_requested.load(Ordering::Acquire) {
            // The rings are out of sequence until the poller resets them.
            return None;
        }
        let mut guard = self.rx.lock();
        if self.removed.load(Ordering::Acquire) {
            // `shutdown` reset the device while this caller waited for the
            // lock: leave the rings and the RXPROD doorbell alone.
            return None;
        }
        let rx = &mut *guard;
        let base = rx.comp_next * RX_COMP_DESC_BYTES;
        let rcd = Vmxnet3RxCompDesc::sample(rx.comp_gen, |i| {
            Self::read_dma32(&self.rx_comp, base + i * 4)
        })?;
        // dma_rmb: the descriptor and its buffer after the generation bit.
        fence(Ordering::Acquire);
        advance(&mut rx.comp_next, &mut rx.comp_gen, RX_COMP_RING_LEN);

        let idx = rcd.rxd_idx() as usize;
        if idx != rx.expected_completion() {
            narf_module_rt::printkln!(
                "vmxnet3: RX completion for slot {idx}, expected {}",
                rx.expected_completion()
            );
            self.reset_requested.store(true, Ordering::Release);
            return Some(0);
        }
        let len = rcd.len() as usize;
        let mut delivered = 0;
        // Single-buffer frames only: ring 2 is never armed, so a frame never
        // continues past its head buffer. Errors and runts are dropped
        // (`vmxnet3_rx_error`).
        if rcd.sop() && rcd.eop() && !rcd.err() && (14..=RX_BUF_LEN).contains(&len) {
            if let Some((cpu, _)) = Self::buffer_slot(&self.rx_bufs, idx) {
                // SAFETY: the device completed this slot, so it no longer
                // writes the buffer until it is re-armed below; `len` is at
                // most RX_BUF_LEN, inside the slot and inside `frame`.
                unsafe { core::ptr::copy_nonoverlapping(cpu, frame.as_mut_ptr(), len) };
                delivered = len;
            }
        }
        // dma_wmb: the copy-out and descriptor contents before any
        // generation bit hands a slot back to the device.
        fence(Ordering::SeqCst);
        rx.refill_until(idx, |slot, gen| {
            let flags = rx_desc_flags(RX_BUF_LEN as u32, VMXNET3_RXD_BTYPE_HEAD, gen);
            Self::write_dma32(&self.rx_ring, slot * RX_DESC_BYTES + 8, flags.to_le());
        });
        let update =
            u32::from_le(Self::read_dma32(&self.queues, UPDATE_RX_PROD_OFFSET)) & 0xff != 0;
        if update && rx.next2fill & 0xf == 0 {
            // SAFETY: RXPROD (queue 0) is a 32-bit doorbell of the owned PT BAR.
            unsafe { self.pt.write32(REG_RXPROD, rx.next2fill as u32) };
        }
        Some(delivered)
    }

    /// True when a completion or an event is waiting.
    fn work_pending(&self) -> bool {
        let rx_ready = {
            let rx = self.rx.lock();
            let base = rx.comp_next * RX_COMP_DESC_BYTES;
            Vmxnet3RxCompDesc::sample(rx.comp_gen, |i| {
                Self::read_dma32(&self.rx_comp, base + i * 4)
            })
            .is_some()
        };
        let tx_ready = {
            let tx = self.tx.lock();
            let base = tx.comp_next * TX_COMP_DESC_BYTES;
            tx.in_flight != 0
                && Vmxnet3TxCompDesc::sample(tx.comp_gen, |i| {
                    Self::read_dma32(&self.tx_comp, base + i * 4)
                })
                .is_some()
        };
        rx_ready || tx_ready || Self::read_dma32(&self.shared, ECR_OFFSET) != 0
    }

    /// Module unload: stop the device, then let the kernel free its DMA.
    fn shutdown(&self) {
        let _rx = self.rx.lock();
        let _tx = self.tx.lock();
        self.removed.store(true, Ordering::Release);
        self.command(VMXNET3_CMD_QUIESCE_DEV);
        self.disable_interrupts();
        self.command(VMXNET3_CMD_RESET_DEV);
        if !self.mmio_failed() {
            // SAFETY: the device was quiesced and reset; it no longer DMAs
            // into the rings or buffers this token owns.
            let _ = unsafe { ffi::narf_dma_retain_on_teardown(self.device.token, 0) };
        }
    }
}

impl network::Nic for Vmxnet3 {
    /// `vmxnet3_tq_xmit` for a single-descriptor frame. Never blocks: a full
    /// ring returns `-EAGAIN` for the kernel queue to retry.
    fn transmit(&self, frame: &[u8]) -> Result<(), i32> {
        if frame.len() > MAX_FRAME_LEN {
            return Err(-90);
        }
        let mut guard = self.tx.lock();
        if self.removed.load(Ordering::Acquire) {
            // `shutdown` reset the device after the caller's `failed` check.
            return Err(-5);
        }
        let tx = &mut *guard;
        if tx.in_flight >= TX_CAPACITY {
            return Err(-11);
        }
        let slot = tx.next2fill;
        let (cpu, bus) = Self::buffer_slot(&self.tx_bufs, slot).ok_or(-5)?;
        // SAFETY: the slot is not owned by the device (it is outside the
        // outstanding window) and holds TX_BUF_LEN >= frame.len() bytes.
        unsafe { core::ptr::copy_nonoverlapping(frame.as_ptr(), cpu, frame.len()) };
        // Stage the descriptor with the generation the device does not yet
        // own, then flip it once everything else is visible.
        let desc = Vmxnet3TxDesc::new(bus, frame.len() as u32, tx.gen ^ 1, true, true);
        let base = slot * TX_DESC_BYTES;
        Self::write_dma64(&self.tx_ring, base, desc.addr.to_le());
        Self::write_dma32(&self.tx_ring, base + 12, desc.dword3.to_le());
        Self::write_dma32(&self.tx_ring, base + 8, desc.dword2.to_le());
        // dma_wmb before the ownership flip.
        fence(Ordering::SeqCst);
        Self::write_dma32(&self.tx_ring, base + 8, (desc.dword2 ^ TXD_GEN_BIT).to_le());
        tx.lens[slot] = frame.len() as u16;
        advance(&mut tx.next2fill, &mut tx.gen, TX_RING_LEN);
        tx.in_flight += 1;
        // SAFETY: TXPROD (queue 0) is a 32-bit doorbell of the owned PT BAR.
        unsafe { self.pt.write32(REG_TXPROD, tx.next2fill as u32) };
        Ok(())
    }

    fn tx_ring_len(&self) -> Option<u32> {
        // The kernel queue admits ring_len - 1 frames: exactly TX_CAPACITY.
        Some(TX_RING_LEN as u32)
    }

    fn poll(&self) {
        self.poll_budget();
    }

    fn poll_budget(&self) -> bool {
        if self.failed() {
            return false;
        }
        self.process_events();
        let completion = self.reclaim_tx();
        if completion.packets != 0
            && network::tx_complete(self.device.token, completion.packets, completion.bytes)
                .is_err()
        {
            self.failed.store(true, Ordering::Release);
            return false;
        }
        if self.reset_requested.swap(false, Ordering::AcqRel) && !self.reset() {
            return false;
        }
        let mut frame = [0u8; RX_BUF_LEN];
        for _ in 0..RX_BUDGET {
            match self.receive_one(&mut frame) {
                None => return false,
                Some(0) => {}
                // Outside the RX lock: the stack may drain this ring now.
                Some(len) => network::deliver(self.device.token, &mut frame[..len]),
            }
        }
        true
    }

    fn sleeps(&self) -> bool {
        true
    }

    /// `vmxnet3_suspend` of a device without Wake-on-LAN, which the module does
    /// not offer.
    fn suspend(&self) {
        // Whoever was in the datapath is out after these.
        let _rx = self.rx.lock();
        let _tx = self.tx.lock();
        self.disable_interrupts();
    }

    /// `vmxnet3_resume`.
    fn resume(&self) -> Result<(), i32> {
        self.reset_requested.store(false, Ordering::Release);
        if self.restart() {
            return Ok(());
        }
        narf_module_rt::printkln!("vmxnet3: no restart after a sleep; interface down");
        self.failed.store(true, Ordering::Release);
        Err(-5)
    }

    fn irq_vector(&self) -> Option<u16> {
        self.irq
    }

    fn mask_irq(&self) {
        if self.irq.is_some() {
            // SAFETY: IMR slot 0 of the owned PT BAR; 1 masks the vector.
            unsafe { self.pt.write32(REG_IMR, 1) };
        }
    }

    fn rearm_irq(&self) -> bool {
        if self.irq.is_none() || self.failed() {
            return false;
        }
        // SAFETY: IMR slot 0 of the owned PT BAR; 0 unmasks the vector.
        unsafe { self.pt.write32(REG_IMR, 0) };
        // Work that landed before the unmask raised no interrupt.
        self.work_pending() || self.reset_requested.load(Ordering::Acquire)
    }

    fn drain_rx(&self) -> bool {
        if self.failed() {
            return false;
        }
        let mut frame = [0u8; RX_BUF_LEN];
        match self.receive_one(&mut frame) {
            None => false,
            Some(0) => true,
            Some(len) => {
                network::deliver(self.device.token, &mut frame[..len]);
                true
            }
        }
    }

    fn link_up(&self) -> bool {
        !self.failed() && self.link.load(Ordering::Acquire) & 1 != 0
    }

    fn link_details(&self) -> (u32, u32) {
        let link = self.link.load(Ordering::Acquire);
        if link & 1 != 0 {
            // vmxnet3 is always full duplex.
            (link >> 16, 2)
        } else {
            (0, 0)
        }
    }

    fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
            || self.removed.load(Ordering::Acquire)
            || self.mmio_failed()
    }
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    match bring_up(token) {
        Ok(()) => 0,
        Err(error) => error,
    }
}

/// Claim one MSI-X vector; `None` falls back to the budgeted poller.
fn claim_irq(device: &BusDevice) -> Option<u16> {
    let mut vector = 0;
    // SAFETY: the probe owns this device token. The vector stays masked at
    // the device (intrCtrl DISABLE_ALL, IMR 1) until the poller rearms it.
    let enabled = unsafe { ffi::narf_msix_enable(device.token) };
    let claimed = platform::result(enabled).and_then(|()| {
        // SAFETY: the probe owns this device token and `vector` is live.
        platform::result(unsafe { ffi::narf_msix_claim(device.token, &mut vector) })
    });
    match claimed {
        Ok(()) => Some(vector),
        Err(error) => {
            narf_module_rt::printkln!("vmxnet3: MSI-X unavailable ({error}); polling");
            None
        }
    }
}

fn alloc_pages(device: &BusDevice, slots: usize) -> Result<Vec<DmaBuffer>, i32> {
    let mut pages = Vec::new();
    for _ in 0..slots.div_ceil(BUFS_PER_PAGE) {
        pages.push(platform::alloc_dma(device, BUF_PAGE).map_err(|()| -12)?);
    }
    Ok(pages)
}

fn bring_up(token: u64) -> Result<(), i32> {
    let device = BusDevice::from_token(token)?;
    if device.vendor != VENDOR_VMWARE || device.device != DEVICE_VMXNET3 {
        return Err(-19);
    }
    device.prepare()?;
    // SAFETY: this probe owns the device; BARs are mapped before decode and
    // bus mastering are enabled.
    let pt = unsafe { platform::map_bar(&device, BAR_PT) }.map_err(|()| -5)?;
    // SAFETY: as above.
    let vd = unsafe { platform::map_bar(&device, BAR_VD) }.map_err(|()| -5)?;
    device.enable()?;

    // vmxnet3_probe_device: select revision 1 and UPT version 1, the only
    // layout `shared.rs` describes.
    // SAFETY: VRRS/UVRS are 32-bit registers of the owned VD BAR.
    let (vrrs, uvrs) = unsafe {
        let vrrs = vd.read32(REG_VRRS);
        let uvrs = vd.read32(REG_UVRS);
        (vrrs, uvrs)
    };
    if vrrs & 1 == 0 || uvrs & 1 == 0 || vd.failed() {
        narf_module_rt::printkln!("vmxnet3: unsupported revision (VRRS {vrrs:#x}, UVRS {uvrs:#x})");
        return Err(-19);
    }
    // SAFETY: same registers; writing the chosen bit selects that revision.
    unsafe {
        vd.write32(REG_VRRS, 1);
        vd.write32(REG_UVRS, 1);
    }

    let irq = claim_irq(&device);
    let alloc = |len| platform::alloc_dma(&device, len).map_err(|()| -12);
    let nic = Vmxnet3 {
        device,
        shared: alloc(size_of::<Vmxnet3DriverShared>())?,
        queues: alloc(QUEUE_DESC_BYTES)?,
        tx_ring: alloc(TX_RING_BYTES)?,
        tx_comp: alloc(TX_COMP_RING_BYTES)?,
        rx_ring: alloc(RX_RING_BYTES)?,
        rx_ring2: alloc(RX_RING_BYTES)?,
        rx_comp: alloc(RX_COMP_RING_BYTES)?,
        tx_bufs: alloc_pages(&device, TX_RING_LEN)?,
        rx_bufs: alloc_pages(&device, RX_RING_LEN)?,
        pt,
        vd,
        irq,
        cmd: Lock::new(()),
        tx: Lock::new(TxRing::initial()),
        rx: Lock::new(RxRing::initial()),
        link: AtomicU32::new(0),
        reset_requested: AtomicBool::new(false),
        failed: AtomicBool::new(false),
        removed: AtomicBool::new(false),
        resets: AtomicU32::new(0),
    };

    // vmxnet3_activate_dev.
    let activated = {
        let mut rx = nic.rx.lock();
        let mut tx = nic.tx.lock();
        nic.init_rings(&mut tx, &mut rx)?;
        nic.write_shared();
        nic.activate(&rx)
    };
    if !activated {
        return Err(-5);
    }
    // SAFETY: MACL/MACH are 32-bit registers of the owned VD BAR
    // (vmxnet3_read_mac_addr).
    let (macl, mach) = unsafe { (nic.vd.read32(REG_MACL), nic.vd.read32(REG_MACH)) };
    let mut mac = [0u8; 6];
    mac[..4].copy_from_slice(&macl.to_le_bytes());
    mac[4..].copy_from_slice(&mach.to_le_bytes()[..2]);
    nic.update_link();
    nic.open_interrupt_gate();
    narf_module_rt::printkln!(
        "vmxnet3: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, link {}, {}",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        if nic.link.load(Ordering::Relaxed) & 1 != 0 {
            "up"
        } else {
            "down"
        },
        if irq.is_some() { "MSI-X" } else { "polled" }
    );

    let nic = Arc::new(nic);
    if let Err(error) = network::publish(device, mac, nic.clone()) {
        // Stop DMA into buffers the kernel keeps retained.
        nic.command(VMXNET3_CMD_QUIESCE_DEV);
        nic.disable_interrupts();
        nic.command(VMXNET3_CMD_RESET_DEV);
        return Err(error);
    }
    DEVICES.lock().push(nic);
    Ok(())
}

pub fn register() -> i32 {
    let name = b"vmxnet3";
    // SAFETY: static match name and callback; the kernel owns the match.
    unsafe {
        ffi::narf_register_pci_driver(
            name.as_ptr(),
            name.len(),
            VENDOR_VMWARE,
            DEVICE_VMXNET3,
            probe as *const () as usize,
        )
    }
}

/// Module exit: quiesce and reset every probed device before the kernel's
/// teardown sweep, and release the DMA retention only once the device has
/// stopped.
pub fn exit() {
    let devices = core::mem::take(&mut *DEVICES.lock());
    for nic in devices {
        nic.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armed_after_init() -> [u32; RX_RING_LEN] {
        core::array::from_fn(RxRing::initial_gen)
    }

    #[test]
    fn initial_fill_holds_back_one_slot() {
        let gens = armed_after_init();
        assert!(gens[..RX_RING_LEN - 1]
            .iter()
            .all(|&gen| gen == VMXNET3_INIT_GEN));
        assert_eq!(gens[RX_RING_LEN - 1], VMXNET3_INIT_GEN ^ 1);
        let rx = RxRing::initial();
        assert_eq!(rx.next2fill, RX_RING_LEN - 1);
        assert_eq!(rx.expected_completion(), 0);
    }

    #[test]
    fn refill_keeps_one_unarmed_slot() {
        // Device model: it takes slot `next` when the slot's generation
        // matches its own, exactly like the hardware ring walk.
        let mut gens = armed_after_init();
        let mut rx = RxRing::initial();
        let (mut device_next, mut device_gen) = (0usize, VMXNET3_INIT_GEN);
        for round in 0..(3 * RX_RING_LEN) {
            // The device can always see exactly size - 1 armed slots.
            let mut visible = 0;
            let (mut i, mut g) = (device_next, device_gen);
            while gens[i] == g && visible < RX_RING_LEN {
                visible += 1;
                advance(&mut i, &mut g, RX_RING_LEN);
            }
            assert_eq!(visible, RX_RING_LEN - 1, "round {round}");
            let idx = device_next;
            advance(&mut device_next, &mut device_gen, RX_RING_LEN);
            assert_eq!(idx, rx.expected_completion());
            let mut armed = 0;
            rx.refill_until(idx, |slot, gen| {
                gens[slot] = gen;
                armed += 1;
            });
            assert_eq!(armed, 1);
            assert_eq!(rx.next2fill, idx, "consumed slot becomes the gap");
        }
    }

    #[test]
    fn advance_flips_generation_on_wrap() {
        let (mut index, mut gen) = (TX_RING_LEN - 1, 1);
        advance(&mut index, &mut gen, TX_RING_LEN);
        assert_eq!((index, gen), (0, 0));
        advance(&mut index, &mut gen, TX_RING_LEN);
        assert_eq!((index, gen), (1, 0));
    }

    #[test]
    fn shared_offsets_match_linux_layout() {
        // vmxnet3_defs.h: devRead at 8, intrConf after the 72-byte MiscConf,
        // intrCtrl after autoMask/numIntrs/eventIntrIdx/modLevels[25].
        assert_eq!(INTR_CTRL_OFFSET, 8 + 72 + 28);
        assert_eq!(ECR_OFFSET, 8 + size_of::<Vmxnet3DSDevRead>());
        assert_eq!(RXQ_STATUS_OFFSET, 256 + 80);
        assert_eq!(TXQ_STATUS_OFFSET, 80);
    }
}
