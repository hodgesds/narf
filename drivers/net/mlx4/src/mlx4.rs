// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Mellanox ConnectX-3 (`mlx4`) Ethernet driver core.
//!
//! Brings the HCA up through the legacy HCR command interface
//! (`cmd.rs`), the ICM context-memory model (`icm.rs`), and the
//! EQ/CQ/QP + memory-region objects (`eq.rs` / `cq.rs` / `qp.rs` /
//! `mr.rs`), then drives a single-queue Ethernet datapath (`wqe.rs` /
//! `port.rs`) wired into `narf_net` exactly like the sibling mlx5
//! driver: a DMA-backed TX queue, a polled RX drain, `publish_netdev`
//! into the kernel stack, and an `install_rx_drain` hook for
//! syscall-context busy-waits.
//!
//! The wire encodings (commands, contexts, descriptors) are
//! unit-tested in `tests.rs`; the end-to-end bring-up and datapath are
//! require validation on ConnectX-3 silicon (QEMU emulates no mlx4
//! device).

use core::sync::atomic::{fence, Ordering};

use alloc::vec::Vec;

use crate::platform::{map_bar, BusDevice, MmioRegion};
use core::mem::ManuallyDrop;

// Firmware can retain these addresses after any command, including a timeout.
// Pin both built-in and module DMA. Completed mailboxes free, and the reset of
// the function that a resume begins with frees the rest.
struct DmaBuffer(ManuallyDrop<crate::platform::DmaBuffer>);
impl core::ops::Deref for DmaBuffer {
    type Target = crate::platform::DmaBuffer;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
fn alloc_dma(device: &BusDevice, len: usize) -> Result<DmaBuffer, ()> {
    crate::platform::alloc_dma(device, len).map(|b| DmaBuffer(ManuallyDrop::new(b)))
}
impl DmaBuffer {
    fn free_completed(self) {
        let buffer = ManuallyDrop::into_inner(self.0);
        #[cfg(feature = "builtin")]
        drop(buffer);
        #[cfg(feature = "module")]
        buffer.free_completed();
    }
}
#[cfg(feature = "builtin")]
use narf_bus::BusDeviceCap;
#[cfg(feature = "builtin")]
use narf_capabilities::{Cap, Write};
#[cfg(feature = "builtin")]
use narf_ipc::{channel, Consumer, Producer};
#[cfg(feature = "builtin")]
use narf_lib::id::DomainId;
#[cfg(feature = "builtin")]
use narf_lib::sync::IrqSafeSpinLock;
#[cfg(feature = "builtin")]
use narf_net::{Frame, RX_RING_N, TX_RING_N};

#[cfg(feature = "module")]
use crate::platform::{
    console as narf_console, scheduler as narf_scheduler, time as narf_time,
    Lock as IrqSafeSpinLock,
};
#[cfg(not(feature = "builtin"))]
use alloc::sync::Arc as TcbArc;
use cmd::CmdOp;
#[cfg(feature = "builtin")]
use narf_lib::tcb_arena::TcbArc;

#[cfg(feature = "builtin")]
mod tests;

pub mod bit_field;
pub mod cmd;
pub mod cq;
pub mod eq;
pub mod fw;
pub mod icm;
pub mod mr;
pub mod port;
pub mod qp;
mod steering;
pub mod wire;
pub mod wqe;

// Try-only gates prevent nested pumps and concurrent callers from posting
// WQEs out of order or consuming the same CQE twice. Never wait on a gate.
struct Busy<'a>(&'a core::sync::atomic::AtomicBool);
impl<'a> Busy<'a> {
    fn enter(flag: &'a core::sync::atomic::AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(flag))
    }
}
impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

// ── PCI device IDs ──────────────────────────────────────────────────

/// Vendor: Mellanox (now NVIDIA Networking).
pub const MLX4_VENDOR: u16 = 0x15B3;
/// ConnectX-3 (MT27500).
pub const MLX4_DEV_CX3: u16 = 0x1003;
/// ConnectX-3 Pro (MT27520).
pub const MLX4_DEV_CX3_PRO: u16 = 0x1007;

#[cfg(feature = "builtin")]
const ALL_DEV_IDS: &[u16] = &[MLX4_DEV_CX3, MLX4_DEV_CX3_PRO];

// ── Tunables ────────────────────────────────────────────────────────

/// Startup wait for the firmware command interface (PRM §9.6).
const CMD_DEADLINE_MS: u64 = 10_000;
/// UAR page size (4 KiB).
const UAR_PAGE_SIZE: u64 = 4096;

/// log2 EQ depth (64 EQEs × 32 B = 2 KiB, one page).
const LOG_EQ_SIZE: u8 = 6;
/// Target 1024 descriptors per direction, capped by QUERY_DEV_CAP. The
/// shared CQ must hold one completion for every posted TX and RX WQE.
const TARGET_LOG_DEPTH: u8 = 10;
/// Linux mlx4_en HEADROOM: 2 KiB of hardware prefetch plus one TXBB.
const TX_HEADROOM: usize = 2048 / wqe::TXBB_SIZE + 1;
// The module KABI submits ordinary frames. Only the built-in TCP path
// needs space for an inline LSO header in each SQ slot.
#[cfg(feature = "module")]
const LOG_SQ_STRIDE: u8 = wqe::TXBB_SIZE.ilog2() as u8;
#[cfg(feature = "builtin")]
const LOG_SQ_STRIDE: u8 = wqe::MAX_WQE_LEN.ilog2() as u8;
const SQ_STRIDE: usize = 1 << LOG_SQ_STRIDE;
const LOG_RQ_STRIDE: u8 = 4;
/// Per-slot RX/TX staging-buffer length (MTU + headroom).
const RX_SLOT_LEN: usize = 2048;
const TX_SLOT_LEN: usize = 2048;
/// RX poll interval when no completions are pending.
#[cfg(feature = "builtin")]
const RX_POLL_INTERVAL_NS: u64 = 1_000_000;
/// Completion poll interval while TX WQEs are still outstanding: short, so
/// the SQ recycles and BQL-stopped senders wake promptly instead of
/// waiting a full idle tick (the measured upload cap was this reap
/// latency, with CPU otherwise idle). Idle TX backs off to
/// `RX_POLL_INTERVAL_NS`.
#[cfg(feature = "builtin")]
const TX_COMPLETION_POLL_NS: u64 = 20_000;
/// CQEs drained per RX pump pass.
#[cfg(feature = "builtin")]
const RX_DRAIN_BUDGET: usize = 64;
/// TX slot-exhaustion retry budget before dropping a frame.
#[cfg(feature = "builtin")]
const TX_RETRY_MAX: u32 = 100;
/// Frames the TX pump posts before ringing the send doorbell once
/// (xmit_more batching). Ringing per frame costs one UAR MMIO write
/// each — murder on packets-per-second — so we post a burst and ring
/// once. Capped so the HCA still sees new WQEs promptly under a long
/// sustained burst instead of waiting for the producer to drain.
#[cfg(feature = "builtin")]
const TX_DOORBELL_BATCH: u32 = 32;
/// Backoff between TX slot-exhaustion retries. Short so the pump
/// re-checks for freed slots promptly instead of stalling a full RX
/// poll interval (1 ms) and then dropping — a dropped frame becomes a
/// TCP retransmit that collapses the connection's congestion window.
#[cfg(feature = "builtin")]
const TX_BACKOFF_NS: u64 = 50_000;
#[cfg(feature = "builtin")]
const MAX_TSO_BYTES: usize = 65536;
/// Two MiB of reusable 64 KiB buffers on a port with LSO.
#[cfg(feature = "builtin")]
const TX_POOL_CAPACITY: usize = 32;
/// Default Ethernet MTU.
const DEFAULT_MTU: u32 = 1500;
/// Wire MTU programmed into SET_PORT (MTU + L2 header + VLAN + FCS).
const WIRE_MTU: u16 = 1500 + 14 + 4 + 4;

// ── Errors ──────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Mlx4Error {
    BarMapFailed,
    NoMemory,
    /// A firmware command returned a non-zero status byte.
    CmdFailed(u8),
    /// A firmware command did not clear the GO bit within the deadline.
    CmdTimeout,
    /// The datapath has not been set up yet.
    NoDatapath,
    /// TX staging slots are all in flight.
    TxSlotsExhausted,
    /// Frame larger than one TX staging slot.
    FrameTooLarge,
    /// Generic / catch-all.
    Other(&'static str),
}

// ── Cached NIC state ────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, Default)]
pub struct NicCachedState {
    pub mac: [u8; 6],
    pub mtu: u32,
    pub link_up: bool,
    pub speed_mbps: Option<u32>,
    /// Failed hardware completions since this port's probe.
    pub tx_cqe_errors: u64,
    pub rx_cqe_errors: u64,
    /// First error in each direction other than a flushed work request.
    pub tx_first_fault: Option<cq::CqeError>,
    pub rx_first_fault: Option<cq::CqeError>,
}

impl NicCachedState {
    fn count_cqe_error(&mut self, is_send: bool, error: cq::CqeError) -> (u64, bool) {
        let (errors, first_fault) = if is_send {
            (&mut self.tx_cqe_errors, &mut self.tx_first_fault)
        } else {
            (&mut self.rx_cqe_errors, &mut self.rx_first_fault)
        };
        *errors = errors.saturating_add(1);
        let first = first_fault.is_none() && error.syndrome != cq::SYNDROME_WR_FLUSH_ERR;
        if first {
            *first_fault = Some(error);
        }
        (*errors, first || errors.is_power_of_two())
    }
}

// ── TX staging-slot bookkeeping ─────────────────────────────────────

/// Maps SQ WQE indices to TX staging slots so a completion recycles
/// exactly the slot its WQE used. Pure data — unit-testable.
#[derive(Clone, Debug)]
pub struct TxSlotPool {
    // The staging buffer uses the same index as its WQE. No free-list
    // search is needed at admission. Keep the submitted length until CQE.
    bytes: Vec<Option<u32>>,
    outstanding: usize,
}

impl TxSlotPool {
    fn new(depth: usize) -> Self {
        Self {
            bytes: alloc::vec![None; depth],
            outstanding: 0,
        }
    }

    fn claim(&mut self, wqe: u32, len: u32) -> Option<usize> {
        let depth = self.bytes.len();
        let slot = wqe as usize & (depth - 1);
        if self.outstanding >= depth - TX_HEADROOM || self.bytes[slot].is_some() {
            return None;
        }
        self.bytes[slot] = Some(len);
        self.outstanding += 1;
        Some(slot)
    }

    fn release(&mut self, wqe: u16) -> Option<u32> {
        let slot = usize::from(wqe) & (self.bytes.len() - 1);
        let len = self.bytes[slot].take()?;
        self.outstanding -= 1;
        Some(len)
    }

    /// Free staging slots — the TxQueue BQL stop/wake threshold input.
    #[cfg(feature = "builtin")]
    fn free(&self) -> usize {
        self.bytes.len() - TX_HEADROOM - self.outstanding
    }
}

// ── Live datapath state ─────────────────────────────────────────────

/// Built once by `setup_datapath`; the DMA regions must stay resident
/// for the controller's life, so this is never replaced. Private —
/// only `Mlx4Eth` methods touch it (`DmaBuffer` has no `Debug`).
struct DatapathState {
    qp_number: u32,
    cq_number: u32,
    /// The one physical MR lkey covering all datapath buffers.
    data_lkey: u32,
    /// Contiguous CPU mapping of the SQ followed by the RQ.
    wq: DmaBuffer,
    /// Shared TX and RX completion ring.
    cq_buf: DmaBuffer,
    /// EQ buffer (one page) — kept resident; the HCA writes EQEs here.
    _eq: DmaBuffer,
    /// Host-memory doorbell record page (RX prod + QP/CQ db).
    db_rec: DmaBuffer,
    /// RX staging pool (one slot per RQ WQE).
    rx_pool: DmaBuffer,
    /// Staging pool for the raw transmit API and module KABI.
    tx_pool: DmaBuffer,
    tx_slots: TxSlotPool,
    /// Owned frames posted zero-copy, held by SQ WQE index until the
    /// completion retires the WQE. The HCA DMAs from the frame's pages
    /// (the physical MR covers all memory), so it must outlive the send;
    /// dropping it on completion frees the buffer and returns its byte
    /// charge. `None` for a copy-path slot.
    #[cfg(feature = "builtin")]
    tx_frames: Vec<Option<Frame>>,
    /// SQ producer index (WQE count) and RX producer index.
    sq_prod: u32,
    rx_prod: u32,
    /// CQ consumer index.
    cq_cons: u32,
}

impl DatapathState {
    fn sq_slot_cpu(&self, counter: u32) -> *mut u8 {
        let slot = counter as usize & (self.tx_slots.bytes.len() - 1);
        self.wq.cpu_mut_ptr_at((slot * SQ_STRIDE) as u64)
    }
    fn tx_slot_cpu(&self, slot: usize) -> *mut u8 {
        self.tx_pool
            .cpu_mut_ptr_at::<u8>((slot * TX_SLOT_LEN) as u64)
    }
    fn tx_slot_va(&self, slot: usize) -> u64 {
        self.tx_pool.dma_addr_at((slot * TX_SLOT_LEN) as u64).raw()
    }
}

// ── The controller ──────────────────────────────────────────────────

/// What the firmware tells while it starts.
struct Hca {
    fw_info: fw::FwInfo,
    dev_cap: fw::DevCap,
    layout: icm::IcmLayout,
    log_mc_hash_sz: u8,
    uar_index: u32,
    eq_number: u32,
}

pub struct Mlx4Eth {
    device: BusDevice,
    bringup_deadline: Option<narf_time::Deadline>,
    controller_failed: core::sync::atomic::AtomicBool,
    command_busy: core::sync::atomic::AtomicBool,
    tx_busy: core::sync::atomic::AtomicBool,
    drain_busy: core::sync::atomic::AtomicBool,
    link_busy: core::sync::atomic::AtomicBool,
    /// Set from [`Mlx4Eth::suspend`] to [`Mlx4Eth::resume`]: the firmware
    /// does not run.
    suspended: core::sync::atomic::AtomicBool,
    next_link_poll: IrqSafeSpinLock<Option<narf_time::Deadline>>,
    /// BAR0 — init registers, HCR, clear-int.
    mmio: MmioRegion,
    /// BAR2 — UAR doorbell region.
    uar: MmioRegion,
    /// HCR command toggle bit (flipped per command).
    cmd_toggle: IrqSafeSpinLock<bool>,
    /// Firmware area ICM pages (held resident).
    _fw_area: IrqSafeSpinLock<Vec<DmaBuffer>>,
    /// Auxiliary + context-table ICM pages (held resident).
    _icm: IrqSafeSpinLock<Vec<DmaBuffer>>,
    /// Next free MTT index (bump allocator).
    next_mtt: IrqSafeSpinLock<u64>,
    dev_cap: fw::DevCap,
    fw_info: fw::FwInfo,
    mtt_entry_sz: u16,
    mtt_pages: IrqSafeSpinLock<Vec<DmaBuffer>>,
    /// The buffers of a datapath that was taken down.
    retired: IrqSafeSpinLock<Vec<DmaBuffer>>,
    layout: icm::IcmLayout,
    log_mc_hash_sz: u8,
    /// BAR2 UAR page index for CQ and send doorbells, past both the
    /// firmware reservation and the first 128 EQ-only hardware pages.
    uar_index: u32,
    eq_number: u32,
    #[cfg(feature = "builtin")]
    pub addr: narf_bus::BusAddr,
    nic_state: IrqSafeSpinLock<NicCachedState>,
    datapath: IrqSafeSpinLock<Option<DatapathState>>,

    // IPC integration (mlx5's shape).
    #[cfg(feature = "builtin")]
    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    #[cfg(feature = "builtin")]
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    /// Stack-facing TX backpressure queue (BQL). Once `set_tx_backpressure`
    /// registers this controller, the stack sends through `try_xmit` and a
    /// full SQ requeues the frame instead of the tx ring silently dropping
    /// it (which capped upload with retransmits). Supersedes the
    /// `tx_ipc_ring` + pump path.
    #[cfg(feature = "builtin")]
    tx_queue: TcbArc<narf_net::txq::TxQueue>,
    #[cfg(feature = "builtin")]
    tx_dma_pool: TcbArc<narf_io::pool::DmaPool>,
    #[cfg(feature = "builtin")]
    rx_ipc_prod: IrqSafeSpinLock<Option<Producer<Frame, RX_RING_N>>>,
    #[cfg(feature = "builtin")]
    ifname: crate::publish::IfName,
}

// SAFETY: the only non-`Send` members are the MMIO/DMA handles; they
// address identity-mapped device memory valid from any CPU, so moving
// the controller across threads is sound.
unsafe impl Send for Mlx4Eth {}
// SAFETY: every interior-mutable field is behind an `IrqSafeSpinLock`,
// and the MMIO/DMA handles are only touched through `&self` methods
// that take those locks, so concurrent `&Mlx4Eth` access is
// serialized.
unsafe impl Sync for Mlx4Eth {}

impl core::fmt::Debug for Mlx4Eth {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mlx4Eth")
            .field(
                "fw",
                &(
                    self.fw_info.major,
                    self.fw_info.minor,
                    self.fw_info.subminor,
                ),
            )
            .field("num_ports", &self.dev_cap.num_ports)
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl Mlx4Eth {
    /// The published interface name, or `""` before probe published one.
    #[cfg(feature = "builtin")]
    pub fn ifname(&self) -> &'static str {
        self.ifname.get()
    }

    /// A snapshot of the cached MAC/MTU/link state.
    pub fn nic_state(&self) -> NicCachedState {
        *self.nic_state.lock()
    }

    // ── HCR command transport ───────────────────────────────────────

    /// Allocate a zeroed 4-KiB DMA command mailbox.
    fn alloc_mailbox(&self) -> Result<DmaBuffer, Mlx4Error> {
        let mb = alloc_dma(&self.device, cmd::MAILBOX_SIZE).map_err(|_| Mlx4Error::NoMemory)?;
        // SAFETY: freshly-allocated coherent DMA exclusively ours.
        unsafe {
            core::ptr::write_bytes(mb.cpu_mut_ptr_at::<u8>(0), 0, cmd::MAILBOX_SIZE);
        }
        Ok(mb)
    }

    #[inline]
    fn hcr_read_status(&self) -> u32 {
        // SAFETY: identity-mapped MMIO; BE on wire, so swap.
        unsafe { self.mmio.read32(cmd::HCR_BASE + cmd::HCR_STATUS) }.swap_bytes()
    }

    #[inline]
    fn hcr_write(&self, off: u64, host_value: u32) {
        // SAFETY: identity-mapped MMIO; BE on wire, so swap the LE store.
        unsafe {
            self.mmio
                .write32(cmd::HCR_BASE + off, host_value.swap_bytes());
        }
    }

    /// Issue one HCR command. `in_param`/`out_param` carry either an
    /// immediate value or a mailbox physical address; `out_is_imm`
    /// returns the firmware's immediate output. Commands are
    /// effectively serialized — the only caller during bring-up is the
    /// single probe task, and the steady-state datapath issues none.
    fn cmd(
        &self,
        in_param: u64,
        in_modifier: u32,
        op_modifier: u8,
        op: CmdOp,
        out_param: u64,
        out_is_imm: bool,
    ) -> Result<u64, Mlx4Error> {
        use core::fmt::Write as _;
        if self.controller_failed.load(Ordering::Acquire)
            || self.bringup_deadline.is_some_and(|d| d.expired())
        {
            return Err(Mlx4Error::CmdTimeout);
        }
        if self
            .command_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Mlx4Error::Other("command already in progress"));
        }
        struct Busy<'a>(&'a core::sync::atomic::AtomicBool);
        impl Drop for Busy<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _busy = Busy(&self.command_busy);
        #[cfg(feature = "builtin")]
        let _nested = narf_scheduler::sleep_pumps::block_nested();
        let per_command = narf_time::Deadline::after_ms(CMD_DEADLINE_MS);
        let deadline = self
            .bringup_deadline
            .map_or(per_command, |d| per_command.min(d));
        let previous_toggle = *self.cmd_toggle.lock();
        // Wait for the previous command's GO and toggle handshake.
        let clear = narf_scheduler::responsive_spin_until(
            || !cmd::is_pending(self.hcr_read_status(), previous_toggle),
            deadline,
        );
        if !clear {
            self.controller_failed.store(true, Ordering::Release);
            let _ = writeln!(
                narf_console::Writer,
                "mlx4: {:?} idle timeout, HCR={:#010x}",
                op,
                self.hcr_read_status()
            );
            return Err(Mlx4Error::CmdTimeout);
        }
        let toggle = {
            let mut t = self.cmd_toggle.lock();
            *t = !*t;
            *t
        };
        self.hcr_write(cmd::HCR_IN_PARAM_H, (in_param >> 32) as u32);
        self.hcr_write(cmd::HCR_IN_PARAM_L, in_param as u32);
        self.hcr_write(cmd::HCR_IN_MODIFIER, in_modifier);
        self.hcr_write(cmd::HCR_OUT_PARAM_H, (out_param >> 32) as u32);
        self.hcr_write(cmd::HCR_OUT_PARAM_L, out_param as u32);
        self.hcr_write(cmd::HCR_TOKEN, cmd::token_word(cmd::POLL_TOKEN));
        fence(Ordering::SeqCst);
        self.hcr_write(
            cmd::HCR_STATUS,
            cmd::go_word(op, op_modifier, toggle, false),
        );

        let done = narf_scheduler::responsive_spin_until(
            || !cmd::is_pending(self.hcr_read_status(), toggle),
            deadline,
        );
        if !done {
            self.controller_failed.store(true, Ordering::Release);
            let _ = writeln!(
                narf_console::Writer,
                "mlx4: {:?} completion timeout, HCR={:#010x}",
                op,
                self.hcr_read_status()
            );
            return Err(Mlx4Error::CmdTimeout);
        }
        let status = cmd::status_of(self.hcr_read_status());
        if status != 0 {
            let _ = writeln!(
                narf_console::Writer,
                "mlx4: {:?} failed: {:?} (status={status:#04x}, in_mod={in_modifier:#x}, op_mod={op_modifier:#x})",
                op,
                cmd::CmdStatus::from_raw(status)
            );
            return Err(Mlx4Error::CmdFailed(status));
        }
        if out_is_imm {
            // SAFETY: identity-mapped MMIO; BE on wire.
            let hi = unsafe { self.mmio.read32(cmd::HCR_BASE + cmd::HCR_OUT_PARAM_H) }.swap_bytes();
            // SAFETY: identity-mapped MMIO; BE on wire.
            let lo = unsafe { self.mmio.read32(cmd::HCR_BASE + cmd::HCR_OUT_PARAM_L) }.swap_bytes();
            Ok((u64::from(hi) << 32) | u64::from(lo))
        } else {
            Ok(0)
        }
    }

    /// A command whose output lands in `out_mb`; returns the mailbox
    /// bytes copied back out.
    fn cmd_out_mailbox(
        &self,
        op: CmdOp,
        op_modifier: u8,
        in_modifier: u32,
        out_len: usize,
    ) -> Result<Vec<u8>, Mlx4Error> {
        if out_len > cmd::MAILBOX_SIZE {
            return Err(Mlx4Error::Other("oversize output mailbox"));
        }
        let out_mb = self.alloc_mailbox()?;
        let result = self.cmd(
            0,
            in_modifier,
            op_modifier,
            op,
            out_mb.dma_addr().raw(),
            false,
        );
        if let Err(error) = result {
            if !matches!(error, Mlx4Error::CmdTimeout) {
                out_mb.free_completed();
            }
            return Err(error);
        }
        let mut buf = alloc::vec![0u8; out_len];
        // SAFETY: `out_mb` is a 4-KiB mailbox; `out_len <= MAILBOX_SIZE`.
        unsafe {
            core::ptr::copy_nonoverlapping(out_mb.cpu_ptr_at::<u8>(0), buf.as_mut_ptr(), out_len);
        }
        out_mb.free_completed();
        Ok(buf)
    }

    /// A command whose input is the bytes in `in_bytes` (copied into a
    /// mailbox).
    fn cmd_in_mailbox(
        &self,
        op: CmdOp,
        op_modifier: u8,
        in_modifier: u32,
        in_bytes: &[u8],
    ) -> Result<u64, Mlx4Error> {
        if in_bytes.len() > cmd::MAILBOX_SIZE {
            return Err(Mlx4Error::Other("oversize input mailbox"));
        }
        let mb = self.alloc_mailbox()?;
        // SAFETY: `in_bytes.len() <= MAILBOX_SIZE` by contract.
        unsafe {
            core::ptr::copy_nonoverlapping(
                in_bytes.as_ptr(),
                mb.cpu_mut_ptr_at::<u8>(0),
                in_bytes.len(),
            );
        }
        fence(Ordering::SeqCst);
        let result = self.cmd(
            mb.dma_addr().raw(),
            in_modifier,
            op_modifier,
            op,
            0,
            op == CmdOp::MgidHash,
        );
        if !matches!(result, Err(Mlx4Error::CmdTimeout)) {
            mb.free_completed();
        }
        result
    }

    // ── MTT allocation + writing ─────────────────────────────────────

    fn alloc_mtt(&self, npages: u64) -> u64 {
        let mut n = self.next_mtt.lock();
        // mlx4_mtt_init reserves an order-aligned range for each object.
        let span = npages.next_power_of_two();
        let base = n.next_multiple_of(span);
        *n = base + span;
        base
    }

    /// Byte address of MTT index `mtt_index` (context `mtt_base`).
    fn mtt_addr(&self, mtt_index: u64) -> u64 {
        mtt_index * u64::from(self.mtt_entry_sz)
    }

    /// Linux's physical-function path writes the mapped host MTT directly
    /// (`mlx4_write_mtt_chunk`), then publishes it before queue commands.
    fn write_mtt(&self, mtt_index: u64, buffer: &DmaBuffer, pages: usize) -> Result<(), Mlx4Error> {
        let table = self.mtt_pages.lock();
        let start = self.mtt_addr(mtt_index);
        for i in 0..pages {
            let p = buffer.dma_addr_at((i * 4096) as u64).raw();
            let offset = start
                .checked_add(i as u64 * u64::from(self.mtt_entry_sz))
                .ok_or(Mlx4Error::Other("MTT offset overflow"))?;
            let page = table
                .get((offset / 4096) as usize)
                .ok_or(Mlx4Error::Other("MTT outside mapped table"))?;
            if offset % 8 != 0 || p % 4096 != 0 {
                return Err(Mlx4Error::Other("unaligned MTT translation"));
            }
            // SAFETY: this table exclusively owns coherent 4-KiB pages;
            // offset is eight-byte aligned and the entry stays in its page.
            unsafe {
                page.cpu_mut_ptr_at::<u64>(offset % 4096)
                    .write_volatile(mr::mtt_entry(p).to_be());
            }
        }
        fence(Ordering::SeqCst);
        Ok(())
    }

    // ── Bring-up ─────────────────────────────────────────────────────

    /// # Safety
    /// Caller owns the device's BARs exclusively for the duration of
    /// init.
    pub unsafe fn bring_up(device: &BusDevice) -> Result<TcbArc<Self>, Mlx4Error> {
        // SAFETY: caller-authority over the device.
        let mmio = unsafe { map_bar(device, 0) }.map_err(|_| Mlx4Error::BarMapFailed)?;
        // SAFETY: caller-authority over the device; BAR2 is the UAR region.
        let uar = unsafe { map_bar(device, 2) }.map_err(|_| Mlx4Error::BarMapFailed)?;

        #[cfg(feature = "module")]
        device.enable().map_err(|_| Mlx4Error::BarMapFailed)?;
        #[cfg(feature = "builtin")]
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
        let dev = Self::new(
            device,
            mmio,
            uar,
            #[cfg(feature = "builtin")]
            tx_prod,
        );
        let dev = Self::run_bringup(TcbArc::new(dev))?;
        #[cfg(feature = "builtin")]
        spawn_pumps(dev.clone(), tx_cons);
        Ok(dev)
    }

    fn new(
        device: &BusDevice,
        mmio: MmioRegion,
        uar: MmioRegion,
        #[cfg(feature = "builtin")] tx_prod: Producer<Frame, TX_RING_N>,
    ) -> Self {
        #[cfg(feature = "builtin")]
        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        Self {
            device: *device,
            bringup_deadline: Some(narf_time::Deadline::after_ms(60_000)),
            controller_failed: core::sync::atomic::AtomicBool::new(false),
            command_busy: core::sync::atomic::AtomicBool::new(false),
            tx_busy: core::sync::atomic::AtomicBool::new(false),
            drain_busy: core::sync::atomic::AtomicBool::new(false),
            link_busy: core::sync::atomic::AtomicBool::new(false),
            suspended: core::sync::atomic::AtomicBool::new(false),
            next_link_poll: IrqSafeSpinLock::new(None),
            mmio,
            uar,
            cmd_toggle: IrqSafeSpinLock::new(false),
            _fw_area: IrqSafeSpinLock::new(Vec::new()),
            _icm: IrqSafeSpinLock::new(Vec::new()),
            next_mtt: IrqSafeSpinLock::new(0),
            dev_cap: fw::DevCap::default(),
            fw_info: fw::FwInfo::default(),
            mtt_entry_sz: 8,
            mtt_pages: IrqSafeSpinLock::new(Vec::new()),
            retired: IrqSafeSpinLock::new(Vec::new()),
            layout: icm::IcmLayout::default(),
            log_mc_hash_sz: 0,
            uar_index: 0,
            eq_number: 0,
            #[cfg(feature = "builtin")]
            addr: device.addr,
            nic_state: IrqSafeSpinLock::new(NicCachedState {
                mtu: DEFAULT_MTU,
                ..NicCachedState::default()
            }),
            datapath: IrqSafeSpinLock::new(None),
            #[cfg(feature = "builtin")]
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            #[cfg(feature = "builtin")]
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
            // The SQ consumes one fixed-stride descriptor per frame.
            // tx_free_descs excludes the HCA prefetch reservation.
            #[cfg(feature = "builtin")]
            tx_queue: narf_net::txq::TxQueue::with_bql(narf_net::txq::TxQueueGeometry {
                ring_len: 1 << TARGET_LOG_DEPTH,
                max_frame_descs: 1,
            }),
            #[cfg(feature = "builtin")]
            tx_dma_pool: TcbArc::new(narf_io::pool::DmaPool::new_for(
                narf_io::DmaDevice::coherent(),
                MAX_TSO_BYTES,
                DomainId::DRIVER_0,
                TX_POOL_CAPACITY,
            )),
            #[cfg(feature = "builtin")]
            rx_ipc_prod: IrqSafeSpinLock::new(Some(rx_prod)),
            #[cfg(feature = "builtin")]
            ifname: crate::publish::IfName::new(),
        }
    }

    /// Bring the HCA and the port up for the first time. What the firmware
    /// tells on the way goes into the new controller, which nobody else has
    /// yet: the pumps start after this.
    fn run_bringup(mut dev: TcbArc<Self>) -> Result<TcbArc<Self>, Mlx4Error> {
        use core::fmt::Write as _;
        let hca = dev.start_hca()?;
        {
            let d = TcbArc::get_mut(&mut dev)
                .ok_or(Mlx4Error::Other("mlx4 Arc aliased during init"))?;
            #[cfg(feature = "builtin")]
            {
                let dma = narf_bus::dma::configure_masked(&d.device, u64::MAX)
                    .map_err(|_| Mlx4Error::Other("DMA configuration failed"))?;
                d.tx_dma_pool = TcbArc::new(narf_io::pool::DmaPool::new_for(
                    dma,
                    if hca.dev_cap.eth_lso {
                        MAX_TSO_BYTES
                    } else {
                        TX_SLOT_LEN
                    },
                    DomainId::DRIVER_0,
                    TX_POOL_CAPACITY,
                ));
            }
            d.adopt(&hca);
        }
        dev.start_port()?;
        TcbArc::get_mut(&mut dev)
            .ok_or(Mlx4Error::Other("mlx4 Arc aliased during init"))?
            .bringup_deadline = None;
        dev.refresh_link()?;
        let _ = writeln!(
            narf_console::Writer,
            "mlx4: datapath and initial link query complete ({} steering)",
            if dev.dev_cap.b0_steering { "B0" } else { "A0" }
        );
        Ok(dev)
    }

    /// Take over what the firmware told.
    fn adopt(&mut self, hca: &Hca) {
        self.fw_info = hca.fw_info;
        self.dev_cap = hca.dev_cap;
        self.layout = hca.layout;
        self.log_mc_hash_sz = hca.log_mc_hash_sz;
        self.mtt_entry_sz = hca.dev_cap.mtt_entry_sz.max(8);
        self.uar_index = hca.uar_index;
        self.eq_number = hca.eq_number;
    }

    /// Run the firmware of a function that was just reset, give it its
    /// context memory, and initialize the HCA (`mlx4_init_fw`,
    /// `mlx4_init_hca`). The pages stay with the controller.
    fn start_hca(&self) -> Result<Hca, Mlx4Error> {
        use core::fmt::Write as _;
        let dev = self;
        let _ = writeln!(narf_console::Writer, "mlx4: firmware handshake starting");
        // 1. QUERY_FW — firmware version + ICM firmware-area size.
        let fw_mb = dev.cmd_out_mailbox(CmdOp::QueryFw, 0, 0, 0x100)?;
        let fw_info = fw::decode_query_fw(&fw_mb);
        let _ = writeln!(
            narf_console::Writer,
            "mlx4: firmware {}.{}.{} requests {} pages ({} KiB)",
            fw_info.major,
            fw_info.minor,
            fw_info.subminor,
            fw_info.fw_pages,
            u64::from(fw_info.fw_pages) * 4
        );

        // 2. MAP_FA — map the firmware area's ICM pages.
        let fw_pages = fw_info.fw_pages.max(1);
        let fw_area = dev.map_icm_pages(CmdOp::MapFa, fw_pages, &mut 0, false)?;
        dev._fw_area.lock().extend(fw_area);
        let _ = writeln!(
            narf_console::Writer,
            "mlx4: firmware pages mapped; RUN_FW starting"
        );

        // 3. RUN_FW.
        dev.cmd(0, 0, 0, CmdOp::RunFw, 0, false)?;
        let _ = writeln!(
            narf_console::Writer,
            "mlx4: firmware running; context setup starting"
        );

        // Linux mlx4_init_fw selects 4-KiB pages before QUERY_DEV_CAP.
        // Do not inherit a boot-ROM/firmware page-size configuration.
        let mut page_config = [0u8; 0x100];
        page_config[2] = 1; // log_pg_sz_m; log_pg_sz at byte 3 stays zero.
        dev.cmd_in_mailbox(CmdOp::ModStatCfg, 0, 0, &page_config)?;
        let _ = writeln!(narf_console::Writer, "mlx4: firmware page size set to 4096");

        // 4. QUERY_DEV_CAP.
        let dc_mb = dev.cmd_out_mailbox(CmdOp::QueryDevCap, 0, 0, 0x100)?;
        let dev_cap = fw::decode_query_dev_cap(&dc_mb);
        let _ = writeln!(narf_console::Writer, "mlx4: device caps {dev_cap:?}");

        // 5. Plan ICM + SET_ICM_SIZE + MAP_ICM_AUX + MAP_ICM(tables).
        // Size each context table to cover the device's reserved range
        // plus the driver's own object, so our objects (placed at the
        // first index past the reserved range) always fit.
        let mut counts = icm::IcmCounts {
            log_num_qps: (dev_cap.log2_rsvd_qps + 1).max(7),
            log_num_srqs: (dev_cap.log2_rsvd_srqs + 1).max(4),
            log_num_cqs: (dev_cap.log2_rsvd_cqs + 1).max(7),
            log_num_eqs: dev_cap.log2_max_eqs.min(7), // Linux MAX_MSIX=128.
            log_num_mpts: (dev_cap.log2_rsvd_mrws + 1).max(7),
            log_num_mtts: (dev_cap.log2_rsvd_mtts + 1).max(14),
            ..icm::IcmCounts::default()
        };
        if dev_cap.b0_steering {
            // Linux's legacy MGM entry size and low-memory profile: half
            // the table holds hash heads, the other half collision entries.
            counts.log_mc_entry_sz = 10;
            counts.log_mc_hash_sz = counts.log_mc_table_sz - 1;
        }
        let layout = icm::make_layout(&dev_cap, &counts);
        let aux_pages = dev.cmd(layout.total, 0, 0, CmdOp::SetIcmSize, 0, true)?;
        let aux_pages = u32::try_from(aux_pages)
            .map_err(|_| Mlx4Error::Other("invalid auxiliary page count"))?
            .max(1);
        let icm_aux = dev.map_icm_pages(CmdOp::MapIcmAux, aux_pages as u32, &mut 0, false)?;
        dev._icm.lock().extend(icm_aux);

        for (virt, size) in layout.regions() {
            let pages = (size / icm::ICM_PAGE_SIZE).max(1) as u32;
            let mut v = virt;
            let chunk = dev.map_icm_pages(CmdOp::MapIcm, pages, &mut v, true)?;
            let table = if virt == layout.mtt.base {
                &dev.mtt_pages
            } else {
                &dev._icm
            };
            table.lock().extend(chunk);
        }

        // 6. INIT_HCA. UAR region holds `num_uars = uar_bytes / 4 KiB`
        // pages; `uar_page_sz = PAGE_SHIFT - 12 = 0` for 4-KiB pages.
        let log_uar_sz = dev_cap.log2_uar_sz.saturating_sub(12);
        let mut init = layout.init_hca_params(&counts, log_uar_sz, 0);
        init.b0_steering = dev_cap.b0_steering;
        if dev_cap.num_sys_eqs != 0 {
            init.log_num_eqs = 0x1f;
            init.num_sys_eqs = dev_cap.num_sys_eqs;
        }
        let init_mb = icm::build_init_hca(&init);
        dev.cmd_in_mailbox(CmdOp::InitHca, 0, 0, &init_mb)?;

        // Linux QUERY_FUNC supplies this PF's EQ/UAR reservation on firmware
        // advertising SYS_EQS. Legacy firmware reserves four EQs per UAR.
        let (eq_number, reserved_uars, max_eqs) = if dev_cap.num_sys_eqs != 0 {
            let func = dev.cmd_out_mailbox(CmdOp::QueryFunc, 0, 0, 0x100)?;
            (
                u32::from(wire::get_be16(&func, 4)),
                u32::from(func[0x0b] & 0xf),
                u32::from(wire::get_be16(&func, 6)),
            )
        } else {
            (
                (1u32 << dev_cap.log2_rsvd_eqs).max(u32::from(dev_cap.reserved_uars) * 4),
                u32::from(dev_cap.reserved_uars),
                1u32 << counts.log_num_eqs,
            )
        };
        if eq_number >= max_eqs
            || eq_number > u32::from(u8::MAX)
            || u64::from(eq_number) >= 1u64 << layout.eqc.log_num
        {
            return Err(Mlx4Error::Other("no usable completion EQ"));
        }

        // 7. QUERY_ADAPTER (board id / inta pin — informational).
        dev.cmd_out_mailbox(CmdOp::QueryAdapter, 0, 0, 0x100)?;

        // MTT bump base lives past the firmware-reserved entries.
        // Linux aligns firmware-owned MTT bytes to the DMA cache line
        // before the first entry the driver can update directly.
        let mtt_entry_sz = u64::from(dev_cap.mtt_entry_sz.max(8));
        let reserved = (1u64 << dev_cap.log2_rsvd_mtts) * mtt_entry_sz;
        *dev.next_mtt.lock() = reserved.div_ceil(64) * 64 / mtt_entry_sz;

        let _ = writeln!(
            narf_console::Writer,
            "mlx4: HCA initialized; datapath setup starting"
        );
        Ok(Hca {
            fw_info,
            dev_cap,
            layout,
            log_mc_hash_sz: counts.log_mc_hash_sz,
            // Linux mlx4_get_num_reserved_uar / mlx4_set_num_reserved_uars:
            // hardware UAR pages 0..128 hold EQ doorbells, independently of
            // QUERY_DEV_CAP's firmware reservation. We always configure
            // 4-KiB UAR pages, so the first CQ/send page is at least 128.
            uar_index: reserved_uars.max(128),
            eq_number,
        })
    }

    /// The queues, the port and its receive steering (`mlx4_en_start_port`).
    fn start_port(&self) -> Result<(), Mlx4Error> {
        self.setup_datapath(&self.layout)?;
        self.cmd(0, 1, 0, CmdOp::InitPort, 0, false)?;
        if self.dev_cap.b0_steering {
            let mac = self.nic_state().mac;
            let qpn = 1u32 << self.dev_cap.log2_rsvd_qps;
            if let Err(error) = self.attach_b0_steering(mac, qpn, self.log_mc_hash_sz) {
                // The port was initialized but has only partial receive
                // steering. cmd() suppresses MMIO after an HCR timeout.
                let _ = self.cmd(0, 1, 0, CmdOp::ClosePort, 0, false);
                return Err(error);
            }
        }
        Ok(())
    }

    // ── System sleep ─────────────────────────────────────────────────

    /// `mlx4_suspend`: take the queues, the HCA and the firmware down
    /// (`mlx4_unload_one`). Fails if the datapath does not come to rest.
    pub fn suspend(&self) -> Result<(), Mlx4Error> {
        if self.suspended.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        // Whoever posts, reaps or asks for the link is out while these are
        // held, and finds no datapath afterwards.
        let gates = [&self.tx_busy, &self.drain_busy, &self.link_busy].map(|flag| {
            let mut gate = None;
            let _ = narf_scheduler::responsive_spin_until(
                || {
                    gate = Busy::enter(flag);
                    gate.is_some()
                },
                narf_time::Deadline::after_ms(CMD_DEADLINE_MS),
            );
            gate
        });
        if gates.iter().any(Option::is_none) {
            self.suspended.store(false, Ordering::SeqCst);
            return Err(Mlx4Error::Other("datapath busy"));
        }
        self.unload();
        {
            let mut nic = self.nic_state.lock();
            nic.link_up = false;
            nic.speed_mbps = None;
        }
        #[cfg(feature = "builtin")]
        {
            self.tx_queue.stop();
            crate::publish::publish_link(self.ifname(), crate::publish::LinkSample::DOWN);
        }
        Ok(())
    }

    /// Give every object back to the software and unmap the context memory,
    /// in Linux's order. A command that fails is left out, as there: the
    /// function is reset before it runs again.
    fn unload(&self) {
        let close = |op, in_param, in_modifier, op_modifier| {
            let _ = self.cmd(in_param, in_modifier, op_modifier, op, 0, false);
        };
        close(CmdOp::ClosePort, 0, 1, 0);
        let datapath = self.datapath.lock().take();
        if let Some(dp) = &datapath {
            // `MLX4_CMD_2RST_QP`, from any state.
            close(CmdOp::Err2rstQp, 0, dp.qp_number, 2);
            close(CmdOp::Hw2swCq, 0, dp.cq_number, 1);
            close(CmdOp::Hw2swEq, 0, self.eq_number, 1);
            close(CmdOp::Hw2swMpt, 0, 1 << self.dev_cap.log2_rsvd_mrws, 1);
        }
        close(CmdOp::CloseHca, 0, 0, 0);
        for (virt, size) in self.layout.regions() {
            let pages = (size / icm::ICM_PAGE_SIZE).max(1) as u32;
            close(CmdOp::UnmapIcm, virt, pages, 0);
        }
        close(CmdOp::UnmapIcmAux, 0, 0, 0);
        close(CmdOp::UnmapFa, 0, 0, 0);
        if let Some(dp) = datapath {
            #[cfg(feature = "builtin")]
            for frame in dp.tx_frames.into_iter().flatten() {
                self.recycle_tx_frame(frame);
            }
            let buffers = [dp.wq, dp.cq_buf, dp._eq, dp.db_rec, dp.rx_pool, dp.tx_pool];
            self.retired.lock().extend(buffers);
        }
    }

    /// `mlx4_resume`: load the HCA from scratch (`mlx4_load_one`) and start
    /// the port again. One that does not come up stays down.
    ///
    /// # Safety
    /// The function was reset since [`Mlx4Eth::suspend`], so that the HCA has
    /// none of the old buffers any more.
    pub unsafe fn resume(&self) -> Result<(), Mlx4Error> {
        if !self.suspended.load(Ordering::SeqCst) {
            return Ok(());
        }
        for old in [&self._fw_area, &self._icm, &self.mtt_pages, &self.retired] {
            let pages = core::mem::take(&mut *old.lock());
            pages.into_iter().for_each(DmaBuffer::free_completed);
        }
        *self.cmd_toggle.lock() = false;
        self.controller_failed.store(false, Ordering::Release);
        let result = self.reload();
        if result.is_err() {
            *self.datapath.lock() = None;
            self.controller_failed.store(true, Ordering::Release);
            return result;
        }
        self.suspended.store(false, Ordering::SeqCst);
        #[cfg(feature = "builtin")]
        {
            self.tx_queue.reset();
            let state = self.nic_state();
            let link = crate::publish::LinkSample::carrier_only(state.link_up);
            crate::publish::publish_link(self.ifname(), link);
            self.tx_queue.run_wakeups();
        }
        Ok(())
    }

    /// The function did not come out of its reset.
    pub fn abandon(&self) {
        self.controller_failed.store(true, Ordering::Release);
    }

    fn reload(&self) -> Result<(), Mlx4Error> {
        let hca = self.start_hca()?;
        if hca.dev_cap != self.dev_cap
            || (hca.eq_number, hca.uar_index) != (self.eq_number, self.uar_index)
        {
            return Err(Mlx4Error::Other("firmware changed over the sleep"));
        }
        self.start_port()?;
        self.refresh_link()
    }

    /// Allocate `npages` 4-KiB ICM pages and map them with a VPM
    /// command (`MAP_FA` / `MAP_ICM_AUX` / `MAP_ICM`). When `with_virt`
    /// is set, consecutive ICM virtual addresses starting at `*virt`
    /// are written and `*virt` is advanced; otherwise the virtual
    /// field is left zero (firmware-area / aux mappings). Returns the
    /// resident DMA pages.
    fn map_icm_pages(
        &self,
        op: CmdOp,
        npages: u32,
        virt: &mut u64,
        with_virt: bool,
    ) -> Result<Vec<DmaBuffer>, Mlx4Error> {
        let mut pages: Vec<DmaBuffer> = Vec::new();
        pages
            .try_reserve_exact(npages as usize)
            .map_err(|_| Mlx4Error::NoMemory)?;
        let mut entries: Vec<icm::VpmEntry> = Vec::new();
        entries
            .try_reserve_exact(icm::VPM_ENTRIES_PER_MAILBOX)
            .map_err(|_| Mlx4Error::NoMemory)?;
        for _ in 0..npages {
            if self.controller_failed.load(Ordering::Acquire)
                || self.bringup_deadline.is_some_and(|d| d.expired())
            {
                return Err(Mlx4Error::CmdTimeout);
            }
            let page = alloc_dma(&self.device, icm::ICM_PAGE_SIZE as usize)
                .map_err(|_| Mlx4Error::NoMemory)?;
            let phys = page.dma_addr().raw();
            entries.push(icm::VpmEntry {
                virt: if with_virt { *virt } else { 0 },
                phys,
            });
            if with_virt {
                *virt += icm::ICM_PAGE_SIZE;
            }
            pages.push(page);
            if entries.len() == icm::VPM_ENTRIES_PER_MAILBOX {
                let mb = icm::build_vpm_mailbox(&entries);
                self.cmd_in_mailbox(op, 0, entries.len() as u32, &mb)?;
                entries.clear();
            }
        }
        if !entries.is_empty() {
            let mb = icm::build_vpm_mailbox(&entries);
            self.cmd_in_mailbox(op, 0, entries.len() as u32, &mb)?;
        }
        Ok(pages)
    }

    // ── Datapath setup ──────────────────────────────────────────────

    fn dump_firmware_error(&self) {
        use core::fmt::Write as _;
        let info = self.fw_info;
        let bar = match info.error_bar {
            0 => &self.mmio,
            2 => &self.uar,
            _ => {
                let _ = writeln!(
                    narf_console::Writer,
                    "mlx4: firmware error BAR {} not mapped",
                    info.error_bar
                );
                return;
            }
        };
        let end = info
            .error_offset
            .checked_add(u64::from(info.error_words) * 4);
        if info.error_words == 0
            || info.error_offset % 4 != 0
            || end
                .zip(crate::platform::mmio_len(bar))
                .is_none_or(|(end, len)| end > len)
        {
            let _ = writeln!(
                narf_console::Writer,
                "mlx4: invalid firmware error-buffer bounds"
            );
            return;
        }
        // SAFETY: firmware-provided aligned register window is BAR-bounded.
        let first = unsafe { bar.read32(info.error_offset) }.swap_bytes();
        let _ = writeln!(
            narf_console::Writer,
            "mlx4: firmware error buffer BAR{}+{:#x}, {} words, first={first:08x}",
            info.error_bar,
            info.error_offset,
            info.error_words
        );
        if first == 0 {
            return;
        }
        // Linux catas.c reads big-endian words. Limit failure-path output.
        for index in 1..info.error_words.min(64) {
            // SAFETY: index is below the validated firmware word count.
            let word = unsafe { bar.read32(info.error_offset + u64::from(index) * 4) }.swap_bytes();
            let _ = writeln!(
                narf_console::Writer,
                "mlx4: firmware error[{index:02x}]={word:08x}"
            );
        }
    }

    /// Create the single Ethernet EQ/CQ/QP, a physical MR covering the
    /// datapath buffers, program the MAC + MTU, and post the initial
    /// receive ring. Runs in `bring_up` before the pumps spawn.
    fn setup_datapath(&self, layout: &icm::IcmLayout) -> Result<(), Mlx4Error> {
        let log_depth = self.log_queue_depth();
        let depth = 1usize << log_depth;
        if depth <= TX_HEADROOM {
            return Err(Mlx4Error::Other("insufficient firmware queue depth"));
        }
        let wq_pages = (depth * (SQ_STRIDE + (1 << LOG_RQ_STRIDE))).div_ceil(4096);
        let cq_pages = (2 * depth * cq::CQE_SIZE).div_ceil(4096);
        let allocate = |len| alloc_dma(&self.device, len).map_err(|_| Mlx4Error::NoMemory);
        let wq = allocate(wq_pages * 4096)?;
        let cq_buf = allocate(cq_pages * 4096)?;
        let db_rec = allocate(4096)?;
        let rx_pool = allocate(depth * RX_SLOT_LEN)?;
        let tx_pool = allocate(depth * TX_SLOT_LEN)?;

        // Our object numbers sit at the first index past each resource's
        // firmware-reserved range (`QUERY_DEV_CAP`); the ICM tables were
        // sized in bring-up to cover reserved + these.
        let dc = self.dev_cap;
        let uar_index = self.uar_index;
        let eq_number = self.eq_number;
        let cq_number = 1u32 << dc.log2_rsvd_cqs;
        let qp_number = 1u32 << dc.log2_rsvd_qps;

        // One physical MR covering the whole address space — the
        // mlx4_en idiom. Data segments then carry device physical
        // addresses directly with this lkey.
        let data_lkey = self.create_physical_mr()?;

        // EQ: its own single page, one MTT entry.
        let eq_buf = alloc_dma(&self.device, 4096).map_err(|_| Mlx4Error::NoMemory)?;
        // Empty completion/event entries start hardware-owned (phase 1).
        // SAFETY: fresh DMA pages, initialized before SW2HW commands.
        unsafe {
            for i in 0..2 * depth {
                cq_buf
                    .cpu_mut_ptr_at::<u8>((i * cq::CQE_SIZE + 31) as u64)
                    .write(0x80);
            }
            for i in 0..(1 << LOG_EQ_SIZE) {
                eq_buf
                    .cpu_mut_ptr_at::<u8>((i * eq::EQE_SIZE + 31) as u64)
                    .write(0x80);
            }
        }
        let eq_mtt = self.alloc_mtt(1);
        self.write_mtt(eq_mtt, &eq_buf, 1)?;
        let eq_ctx = eq::build_eq_context(&eq::EqParams {
            log_eq_size: LOG_EQ_SIZE,
            intr: 0,
            mtt_base: self.mtt_addr(eq_mtt),
            log_page_size: 0,
        });
        self.cmd_in_mailbox(CmdOp::Sw2hwEq, 0, eq_number, &eq_ctx)?;
        // Completion polling does not arm EQ interrupts. Link uses QUERY_PORT.

        // CQ.
        let cq_mtt = self.alloc_mtt(cq_pages as u64);
        self.write_mtt(cq_mtt, &cq_buf, cq_pages)?;
        let cq_ctx = cq::build_cq_context(&cq::CqParams {
            log_cq_size: log_depth + 1,
            uar_index,
            mtt_base: self.mtt_addr(cq_mtt),
            log_page_size: 0,
            comp_eqn: eq_number as u8,
            db_rec_addr: db_rec.dma_addr_at(0).raw(),
        });
        if let Err(error) = self.cmd_in_mailbox(CmdOp::Sw2hwCq, 0, cq_number, &cq_ctx) {
            // Failure path only. Preserve the exact queue and ICM inputs in
            // the installed-root log; InternalErr alone does not distinguish
            // a context-table fault from a queue-buffer translation fault.
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "mlx4: CQ setup cqn={cq_number} eqn={eq_number} uar={uar_index} mtt={:#x} ring_dma={:#x} db_dma={:#x}",
                self.mtt_addr(cq_mtt), cq_buf.dma_addr().raw(), db_rec.dma_addr().raw()
            );
            for (offset, words) in cq_ctx.chunks_exact(16).enumerate() {
                let _ = writeln!(
                    narf_console::Writer,
                    "mlx4: CQ context +{:#04x}: {:08x} {:08x} {:08x} {:08x}",
                    offset * 16,
                    wire::get_be32(words, 0),
                    wire::get_be32(words, 4),
                    wire::get_be32(words, 8),
                    wire::get_be32(words, 12)
                );
            }
            let _ = writeln!(narf_console::Writer, "mlx4: ICM layout {layout:?}");
            self.dump_firmware_error();
            return Err(error);
        }

        // A send doorbell names the QP, without a producer index. Firmware
        // stops at the first software-owned block. Zero is the initial HW
        // phase, so stamp every empty TXBB as Linux mlx4_en_start_port does.
        for offset in (0..depth * SQ_STRIDE).step_by(wqe::TXBB_SIZE) {
            // SAFETY: aligned first dword of an SQ block, before QP activation.
            unsafe {
                wq.cpu_mut_ptr_at::<u32>(offset as u64)
                    .write_volatile(u32::MAX);
            }
        }
        let qp_mtt = self.alloc_mtt(wq_pages as u64);
        self.write_mtt(qp_mtt, &wq, wq_pages)?;
        let mut qp_ctx = qp::build_qp_context(&qp::QpEthParams {
            pd: u32::from(dc.reserved_pds),
            uar_index,
            cqn_send: cq_number,
            cqn_recv: cq_number,
            mtt_base: self.mtt_addr(qp_mtt),
            log_page_size: 0,
            log_rq_size: log_depth,
            log_rq_stride: LOG_RQ_STRIDE,
            log_sq_size: log_depth,
            log_sq_stride: LOG_SQ_STRIDE,
            port: 1,
            db_rec_addr: db_rec.dma_addr_at(8).raw(),
        });
        wire::put_be32(&mut qp_ctx, 0x10, qp_number);
        self.qp_to_ready(qp_number, &qp_ctx)?;

        // Program MTU + unicast MAC on the port.
        let gen = port::build_set_port_general(WIRE_MTU);
        self.cmd_in_mailbox(
            CmdOp::SetPort,
            port::SET_PORT_ETH_OPCODE,
            (u32::from(port::SET_PORT_GENERAL) << 8) | 1,
            &gen,
        )?;
        let mac = self.query_port()?.mac;
        if mac == [0; 6] || mac[0] & 1 != 0 {
            return Err(Mlx4Error::Other("invalid port MAC"));
        }
        let mac_mb = port::build_mac_table(&[mac], 1);
        self.cmd_in_mailbox(
            CmdOp::SetPort,
            port::SET_PORT_ETH_OPCODE,
            (u32::from(port::SET_PORT_MAC_TABLE) << 8) | 1,
            &mac_mb,
        )?;
        if !dc.b0_steering {
            let steering = port::build_rqp_calc(qp_number);
            self.cmd_in_mailbox(
                CmdOp::SetPort,
                port::SET_PORT_ETH_OPCODE,
                (u32::from(port::SET_PORT_RQP_CALC) << 8) | 1,
                &steering,
            )?;
        }

        {
            let mut nic = self.nic_state.lock();
            nic.mac = mac;
            nic.mtu = DEFAULT_MTU;
            nic.link_up = false;
        }

        // Receive descriptors have fixed buffer addresses and lengths. The
        // HCA writes payloads and CQEs, and software advances the RQ producer
        // only after it has finished consuming those payloads.
        for slot in 0..depth {
            let offset = depth * SQ_STRIDE + (slot << LOG_RQ_STRIDE);
            let addr = rx_pool.dma_addr_at((slot * RX_SLOT_LEN) as u64).raw();
            let descriptor = wqe::build_rx_wqe(addr, data_lkey, RX_SLOT_LEN as u32);
            // SAFETY: each initialized RQ slot is within the mapped WQ.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    descriptor.as_ptr(),
                    wq.cpu_mut_ptr_at(offset as u64),
                    descriptor.len(),
                );
            }
        }
        fence(Ordering::Release);
        // SAFETY: the aligned RQ producer record is in the resident DB page.
        unsafe {
            db_rec
                .cpu_mut_ptr_at::<u32>(8)
                .write_volatile(wqe::rx_prod_doorbell_word(depth as u32).to_be());
        }

        *self.datapath.lock() = Some(DatapathState {
            qp_number,
            cq_number,
            data_lkey,
            wq,
            cq_buf,
            _eq: eq_buf,
            db_rec,
            rx_pool,
            tx_pool,
            tx_slots: TxSlotPool::new(depth),
            #[cfg(feature = "builtin")]
            tx_frames: (0..depth).map(|_| None).collect(),
            sq_prod: 0,
            rx_prod: depth as u32,
            cq_cons: 0,
        });

        Ok(())
    }

    /// Create one physical (no-MTT) memory region spanning the whole
    /// device address space; its lkey tags every datapath data
    /// segment (the mlx4_en idiom).
    fn create_physical_mr(&self) -> Result<u32, Mlx4Error> {
        let mpt_index = 1u32 << self.dev_cap.log2_rsvd_mrws; // first free MPT.
        let key = mr::hw_index_to_key(mpt_index);
        let mpt = mr::build_mpt(&mr::MptParams {
            pd: u32::from(self.dev_cap.reserved_pds),
            access: mr::MLX4_PERM_LOCAL_READ | mr::MLX4_PERM_LOCAL_WRITE,
            key,
            start: 0,
            length: u64::MAX,
            mtt_addr: 0,
            page_shift: 12,
            physical: true,
        });
        self.cmd_in_mailbox(CmdOp::Sw2hwMpt, 0, mpt_index, &mpt)?;
        Ok(key)
    }

    /// Run a QP through RST→INIT→RTR→RTS with the same base context.
    fn qp_to_ready(&self, qp_number: u32, ctx: &[u8; qp::QP_CONTEXT_LEN]) -> Result<(), Mlx4Error> {
        for (trans, op) in [
            (qp::QpTransition::RstToInit, CmdOp::Rst2initQp),
            (qp::QpTransition::InitToRtr, CmdOp::Init2rtrQp),
            (qp::QpTransition::RtrToRts, CmdOp::Rtr2rtsQp),
        ] {
            let mb = qp::build_modify_mailbox(ctx, trans, 0);
            self.cmd_in_mailbox(op, 0, qp_number, &mb)?;
        }
        Ok(())
    }

    /// Read the port's default MAC via QUERY_PORT.
    fn query_port(&self) -> Result<port::PortInfo, Mlx4Error> {
        let mb = self.cmd_out_mailbox(CmdOp::QueryPort, 0, 1, 0x40)?;
        Ok(port::decode_query_port(&mb))
    }
    fn refresh_link(&self) -> Result<(), Mlx4Error> {
        let info = self.query_port()?;
        let mut nic = self.nic_state.lock();
        nic.link_up = info.link_up;
        nic.speed_mbps = info.speed_mbps;
        Ok(())
    }
    /// At most one bounded link query per second; permanently stop after HCR timeout.
    pub fn poll_link(&self) {
        let Some(_busy) = Busy::enter(&self.link_busy) else {
            return;
        };
        if self.controller_failed.load(Ordering::Acquire) || self.suspended.load(Ordering::SeqCst) {
            return;
        }
        {
            let mut next = self.next_link_poll.lock();
            if next.is_some_and(|d| !d.expired()) {
                return;
            }
            *next = Some(narf_time::Deadline::after_ms(1000));
        }
        // A transient query failure supplies no carrier sample. Only a
        // terminal command timeout withdraws the last observed link here.
        if matches!(self.refresh_link(), Err(Mlx4Error::CmdTimeout)) {
            let mut nic = self.nic_state.lock();
            nic.link_up = false;
            nic.speed_mbps = None;
        }
    }

    // ── Datapath: TX ─────────────────────────────────────────────────

    /// Transmit one frame: copy into a staging slot, post a send WQE,
    /// ring the send doorbell.
    /// Post one frame to the send queue. `csum` requests hardware IP + L4
    /// checksum offload: the stack hands a pseudo-header-partial L4 checksum
    /// (CHECKSUM_PARTIAL) and the HCA completes it, matching Linux mlx4_en.
    pub fn transmit(&self, frame: &[u8], csum: bool) -> Result<(), Mlx4Error> {
        let qpn = self.post_tx(frame, csum)?;
        self.ring_tx_doorbell(qpn);
        Ok(())
    }

    /// Ring the send doorbell (BAR2 UAR), handing the HCA every WQE posted
    /// since the last ring. The doorbell is a producer-index update, so one
    /// ring flushes an entire posted burst — the batched pump calls this
    /// once per drain to amortize the MMIO over many frames (xmit_more).
    fn ring_tx_doorbell(&self, qpn: u32) {
        fence(Ordering::SeqCst);
        self.uar_write(
            self.uar_index,
            wqe::SEND_DOORBELL_UAR_OFFSET,
            wqe::tx_doorbell_word(qpn),
        );
    }

    /// Claim a send-queue slot, stage the frame and publish its WQE —
    /// *without* ringing the doorbell. Returns the QP number so the caller
    /// can `ring_tx_doorbell` once a burst is posted. Serialized by
    /// `tx_busy`; `csum` requests HW IP + L4 checksum offload.
    fn post_tx(&self, frame: &[u8], csum: bool) -> Result<u32, Mlx4Error> {
        let _busy = Busy::enter(&self.tx_busy).ok_or(Mlx4Error::TxSlotsExhausted)?;
        if frame.len() > TX_SLOT_LEN {
            return Err(Mlx4Error::FrameTooLarge);
        }
        let (slot_cpu, slot_va, data_lkey, own, qpn, dst) = {
            let mut dp = self.datapath.lock();
            let dp = dp.as_mut().ok_or(Mlx4Error::NoDatapath)?;
            let wqe_idx = dp.sq_prod;
            let slot = dp
                .tx_slots
                .claim(wqe_idx, frame.len() as u32)
                .ok_or(Mlx4Error::TxSlotsExhausted)?;
            let slot_cpu = dp.tx_slot_cpu(slot);
            let slot_va = dp.tx_slot_va(slot);
            let own = (wqe_idx & self.queue_depth() as u32) != 0;
            dp.sq_prod = dp.sq_prod.wrapping_add(1);
            (
                slot_cpu,
                slot_va,
                dp.data_lkey,
                own,
                dp.qp_number,
                dp.sq_slot_cpu(wqe_idx),
            )
        };
        // Copy the frame into its staging slot.
        // SAFETY: the slot is claimed (exclusively ours) and names
        // `TX_SLOT_LEN` coherent bytes; `frame.len() <= TX_SLOT_LEN`.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), slot_cpu, frame.len());
        }
        let wqe = wqe::build_tx_wqe(own, csum, slot_va, data_lkey, frame.len() as u32);
        #[cfg(feature = "builtin")]
        self.tx_queue
            .sent(frame.len() as u32, || self.tx_free_descs());
        // Linux mlx4_en_build_dma_wqe publishes address and key before the
        // scatter byte count. Publish the control ownership word last.
        // SAFETY: TX holds exclusive publication rights to this coherent TXBB.
        unsafe {
            core::ptr::copy_nonoverlapping(wqe.as_ptr().add(20), dst.add(20), wqe.len() - 20);
            core::sync::atomic::fence(Ordering::Release);
            core::ptr::copy_nonoverlapping(wqe.as_ptr().add(4), dst.add(4), 16);
            core::sync::atomic::fence(Ordering::Release);
            core::ptr::write_volatile(
                dst.cast::<u32>(),
                core::ptr::read_unaligned(wqe.as_ptr().cast::<u32>()),
            );
        }
        Ok(qpn)
    }

    /// Write a big-endian doorbell word into a UAR page in BAR2.
    fn uar_write(&self, uar_index: u32, byte_off: u64, host_value: u32) {
        let abs = u64::from(uar_index) * UAR_PAGE_SIZE + byte_off;
        // SAFETY: identity-mapped MMIO; BE on wire, so swap.
        unsafe {
            self.uar.write32(abs, host_value.swap_bytes());
        }
    }

    // ── Datapath: RX / completion drain ──────────────────────────────

    fn log_queue_depth(&self) -> u8 {
        TARGET_LOG_DEPTH
            .min(self.dev_cap.log2_max_qp_sz)
            .min(self.dev_cap.log2_max_cq_sz.saturating_sub(1))
    }

    fn queue_depth(&self) -> usize {
        1 << self.log_queue_depth()
    }

    #[cfg(feature = "module")]
    pub(crate) fn tx_capacity(&self) -> u32 {
        (self.queue_depth() - TX_HEADROOM) as u32
    }

    /// Drain up to `budget` CQEs. TX completions free their staging
    /// slot; RX completions deliver the frame and repost the slot.
    pub fn drain_datapath(&self, budget: usize) -> usize {
        let Some(_busy) = Busy::enter(&self.drain_busy) else {
            return 0;
        };
        let (cq_base_cpu, rx_base_cpu, cq_number, mut cons) = {
            let dp = self.datapath.lock();
            match dp.as_ref() {
                Some(dp) => (
                    dp.cq_buf.cpu_ptr::<u8>() as usize,
                    dp.rx_pool.cpu_mut_ptr_at::<u8>(0),
                    dp.cq_number,
                    dp.cq_cons,
                ),
                None => return 0,
            }
        };
        let cq_cap = 2 * self.queue_depth() as u32;
        let mut received = 0u32;
        let mut handled = 0usize;
        #[cfg(feature = "module")]
        let mut retired = (0u32, 0u64);
        // Builtin: reclaimed (packets, bytes) to report to the TxQueue so BQL
        // reopens and any stopped senders wake.
        #[cfg(feature = "builtin")]
        let mut tx_done = (0u32, 0u64);
        while handled < budget {
            let idx = (cons % cq_cap) as usize;
            let cqe_ptr = (cq_base_cpu + idx * cq::CQE_SIZE) as *const u8;
            // Read ownership first, then acquire the device-written payload.
            // SAFETY: ownership byte lies within this CQ entry.
            let owner = unsafe { core::ptr::read_volatile(cqe_ptr.add(31)) };
            if !cq::cqe_is_sw_owned(owner, cons, cq_cap) {
                break;
            }
            core::sync::atomic::fence(Ordering::Acquire);
            let mut raw = [0u8; cq::CQE_SIZE];
            // SAFETY: `cqe_ptr` is within the resident CQ buffer.
            unsafe {
                core::ptr::copy_nonoverlapping(cqe_ptr, raw.as_mut_ptr(), cq::CQE_SIZE);
            }

            let cqe = cq::decode_cqe(&raw);
            if let Some(error) = cqe.error() {
                let (mac, (count, report)) = {
                    let mut nic = self.nic_state.lock();
                    (nic.mac, nic.count_cqe_error(cqe.is_send, error))
                };
                if report {
                    use core::fmt::Write as _;
                    let dir = if cqe.is_send { "TX" } else { "RX" };
                    let _ = writeln!(narf_console::Writer,
                        "mlx4: port 1 {mac:02x?} {dir} CQ error count={count} cqn={cq_number:#x} ci={cons:#x} qpn={:#x} wqe={:#x} opcode={:#x} syndrome={:#x} vendor={:#x}",
                        cqe.qpn, cqe.wqe_index, cqe.opcode, error.syndrome, error.vendor_syndrome);
                }
            }
            if cqe.is_send {
                #[cfg(feature = "builtin")]
                let mut finished = None;
                let mut dp = self.datapath.lock();
                if let Some(dp) = dp.as_mut() {
                    if let Some(bytes) = dp.tx_slots.release(cqe.wqe_index) {
                        #[cfg(feature = "builtin")]
                        {
                            tx_done.0 += 1;
                            tx_done.1 += u64::from(bytes);
                            // Recycle the buffer and release its socket charge
                            // after dropping the datapath lock.
                            let slot = usize::from(cqe.wqe_index) & (self.queue_depth() - 1);
                            finished = dp.tx_frames[slot].take();
                        }
                        #[cfg(feature = "module")]
                        {
                            retired.0 += 1;
                            retired.1 += u64::from(bytes);
                        }
                        // mlx4_en_process_tx_cq stamps the preceding TXBB
                        // after the next WQE completes. Keep its old phase:
                        // on the next lap hardware sees a software-owned block.
                        let previous = u32::from(cqe.wqe_index.wrapping_sub(1));
                        let stamp = if previous as usize & self.queue_depth() != 0 {
                            u32::MAX
                        } else {
                            0x7fff_ffff
                        };
                        // SAFETY: the completed block precedes this CQE and
                        // cannot be republished while the datapath lock is held.
                        unsafe {
                            let dst = dp.sq_slot_cpu(previous);
                            dst.cast::<u32>().write_volatile(stamp.to_be());
                            for offset in (wqe::TXBB_SIZE..SQ_STRIDE).step_by(wqe::TXBB_SIZE) {
                                dst.add(offset).cast::<u32>().write_volatile(u32::MAX);
                            }
                        }
                    }
                }
                drop(dp);
                #[cfg(feature = "builtin")]
                if let Some(frame) = finished {
                    self.recycle_tx_frame(frame);
                }
            } else {
                // SAFETY: setup_datapath pins this pool for the controller's lifetime.
                // The acquired CQE hands us the slot; this drain alone can repost it.
                unsafe { self.rx_complete(rx_base_cpu, &cqe) };
                received += 1;
            }
            cons = cons.wrapping_add(1);
            handled += 1;
        }
        if handled != 0 {
            let mut dp = self.datapath.lock();
            if let Some(dp) = dp.as_mut() {
                dp.cq_cons = cons;
                // Return CQ space before allowing additional receives.
                fence(Ordering::Release);
                // SAFETY: aligned consumer and producer records in the pinned DB page.
                unsafe {
                    dp.db_rec
                        .cpu_mut_ptr_at::<u32>(0)
                        .write_volatile(cq::cq_set_ci_word(cons).to_be());
                    if received != 0 {
                        dp.rx_prod = dp.rx_prod.wrapping_add(received);
                        fence(Ordering::Release);
                        dp.db_rec
                            .cpu_mut_ptr_at::<u32>(8)
                            .write_volatile(wqe::rx_prod_doorbell_word(dp.rx_prod).to_be());
                    }
                }
            }
        }
        // Report the reclaimed batch to the TxQueue (BQL + the wake pass) so
        // a sender the full SQ stopped resumes. Outside the datapath lock —
        // `tx_free_descs` takes it, and a woken sender posts immediately.
        #[cfg(feature = "builtin")]
        if tx_done.0 != 0 {
            let free = self.tx_free_descs();
            self.tx_queue.completed(tx_done.0, tx_done.1, free);
            self.tx_queue.run_wakeups();
        }
        // Both success and error CQEs retire a submitted frame. Keep the CQ
        // consumer exclusive until the kernel sees the batch, outside the
        // datapath lock so a woken sender can immediately post another WQE.
        #[cfg(feature = "module")]
        if retired.0 != 0 {
            if let Err(error) =
                crate::platform::network::tx_complete(self.device.token, retired.0, retired.1)
            {
                narf_module_rt::printkln!("mlx4: TX completion accounting failed ({error})");
                self.controller_failed.store(true, Ordering::Release);
            }
        }
        handled
    }

    /// Write a 64-bit (two big-endian words) CQ doorbell into a UAR page.
    #[allow(dead_code)]
    fn uar_write64(&self, uar_index: u32, byte_off: u64, words: [u32; 2]) {
        let abs = u64::from(uar_index) * UAR_PAGE_SIZE + byte_off;
        // SAFETY: identity-mapped MMIO; BE on wire.
        unsafe {
            self.uar.write32(abs, words[0].swap_bytes());
            self.uar.write32(abs + 4, words[1].swap_bytes());
        }
    }

    /// # Safety
    /// `rx_base` must address this controller's queue_depth() pinned RX slots.
    /// The caller owns the completed slot until delivery returns.
    unsafe fn rx_complete(&self, rx_base: *mut u8, cqe: &cq::CqeView) {
        if cqe.bad_fcs() || cqe.is_error() || !(14..=RX_SLOT_LEN as u32).contains(&cqe.byte_cnt) {
            return;
        }
        let slot = usize::from(cqe.wqe_index) & (self.queue_depth() - 1);
        let len = cqe.byte_cnt as usize;
        // SAFETY: the mask selects an allocated slot, the length fits that slot,
        // and the HCA cannot reuse it before the drain publishes the RX producer.
        let bytes =
            unsafe { core::slice::from_raw_parts_mut(rx_base.add(slot * RX_SLOT_LEN), len) };
        #[cfg(feature = "builtin")]
        if let Ok(mut buf) = narf_io::alloc_staging(len, DomainId::DRIVER_0) {
            buf.as_mut_slice()[..len].copy_from_slice(bytes);
            let mut f = Frame::new(buf, len as u32);
            f.set_rx_meta(narf_net::RxMeta {
                csum_l3: cqe.ip_csum_ok(),
                csum_l4: cqe.l4_csum_ok(),
                ..Default::default()
            });
            if let Some(prod) = self.rx_ipc_prod.lock().as_mut() {
                let _ = prod.try_send(f);
            }
        }
        #[cfg(feature = "builtin")]
        crate::publish::deliver_rx(self.ifname(), bytes);
        #[cfg(feature = "module")]
        crate::module_probe::deliver(self.device.token, bytes);
    }
}

// ── narf_net integration ────────────────────────────────────────────

#[cfg(feature = "builtin")]
impl narf_net::Interface for Mlx4Eth {
    fn name(&self) -> &str {
        self.ifname()
    }
    fn mac(&self) -> [u8; 6] {
        self.nic_state().mac
    }
    fn mtu(&self) -> u32 {
        let m = self.nic_state().mtu;
        if m == 0 {
            DEFAULT_MTU
        } else {
            m
        }
    }
    fn link_up(&self) -> bool {
        self.nic_state().link_up
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx_ipc_ring
    }
}

/// L2 + L3 + L4 header length the HCA replicates for each LSO segment —
/// Ethernet (one optional VLAN tag) + IPv4/IPv6 + TCP — or `None` if the
/// frame is not a TCP/IP frame this driver inlines for TSO.
#[cfg(feature = "builtin")]
fn tcp_header_len(frame: &[u8]) -> Option<usize> {
    let mut off = 12usize;
    if frame.len() < off + 2 {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([frame[off], frame[off + 1]]);
    off += 2;
    if ethertype == 0x8100 {
        if frame.len() < off + 4 {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
        off += 4;
    }
    let (l4_off, proto) = match ethertype {
        0x0800 => {
            if frame.len() < off + 20 {
                return None;
            }
            let ihl = (frame[off] & 0x0f) as usize * 4;
            if ihl < 20 {
                return None;
            }
            (off + ihl, frame[off + 9])
        }
        0x86dd => {
            if frame.len() < off + 40 {
                return None;
            }
            (off + 40, frame[off + 6])
        }
        _ => return None,
    };
    if proto != 6 {
        return None; // TCP only
    }
    if frame.len() < l4_off + 20 {
        return None;
    }
    let data_off = ((frame[l4_off + 12] >> 4) & 0x0f) as usize * 4;
    if data_off < 20 {
        return None;
    }
    Some(l4_off + data_off)
}

#[cfg(feature = "builtin")]
impl Mlx4Eth {
    /// Free SQ staging slots — the BQL stop/wake threshold input.
    fn tx_free_descs(&self) -> u32 {
        let dp = self.datapath.lock();
        dp.as_ref().map_or(0, |dp| dp.tx_slots.free() as u32)
    }

    /// WQEs posted to the SQ but not yet completed. Non-zero means a TX
    /// completion is imminent, so the pump polls tightly instead of idling.
    fn tx_outstanding(&self) -> usize {
        let dp = self.datapath.lock();
        dp.as_ref().map_or(0, |dp| dp.tx_slots.outstanding)
    }

    /// Zero-copy post: point the WQE's data segment at the frame's own DMA
    /// pages (the physical MR covers all memory) instead of copying into a
    /// staging slot, and hold the frame by WQE index until its completion.
    /// Returns the frame on failure so the caller can requeue it.
    /// Serialized by `tx_busy`.
    // The frame is handed back by value on refusal (for `dev_requeue_skb`),
    // as the trait's `try_xmit_requeue` is; boxing it would allocate on the
    // hot path.
    #[allow(clippy::result_large_err)]
    fn post_tx_zc(
        &self,
        mut frame: Frame,
        csum: bool,
        tso_mss: Option<u16>,
    ) -> Result<u32, (Mlx4Error, Frame)> {
        let _busy = match Busy::enter(&self.tx_busy) {
            Some(b) => b,
            None => return Err((Mlx4Error::TxSlotsExhausted, frame)),
        };
        let len = frame.len();
        let depth = self.queue_depth();
        let Some(dma) = self.tx_dma_pool.device() else {
            return Err((Mlx4Error::Other("missing DMA context"), frame));
        };
        if frame.prepare_dma(dma).is_err() {
            return Err((Mlx4Error::Other("DMA mapping failed"), frame));
        }
        let data_addr = frame.buf().dma_addr_at(u64::from(frame.offset())).raw();
        let hdr = match tso_mss {
            Some(mss) if self.dev_cap.eth_lso && mss != 0 && len as usize <= MAX_TSO_BYTES => {
                match tcp_header_len(frame.payload()) {
                    Some(h) if h <= wqe::MAX_LSO_HEADER && h < len as usize => Some((mss, h)),
                    _ => return Err((Mlx4Error::FrameTooLarge, frame)),
                }
            }
            Some(_) => return Err((Mlx4Error::FrameTooLarge, frame)),
            None if len as usize <= TX_SLOT_LEN => None,
            None => return Err((Mlx4Error::FrameTooLarge, frame)),
        };
        let (qpn, dst, wqe, wqe_len) = {
            let mut dp = self.datapath.lock();
            let dp = match dp.as_mut() {
                Some(dp) => dp,
                None => return Err((Mlx4Error::NoDatapath, frame)),
            };
            let wqe_idx = dp.sq_prod;
            if dp.tx_slots.claim(wqe_idx, len).is_none() {
                // The reaper takes this lock to return credit, so the wake
                // cannot race ahead of the stop. Gate contention alone
                // leaves the queue running for an immediate retry.
                self.tx_queue.refused();
                return Err((Mlx4Error::TxSlotsExhausted, frame));
            }
            let own = (wqe_idx & depth as u32) != 0;
            let dst = dp.sq_slot_cpu(wqe_idx);
            let (wqe, wqe_len) = match hdr {
                Some((mss, hdr)) => wqe::build_lso_wqe(
                    own,
                    true,
                    mss,
                    &frame.payload()[..hdr],
                    data_addr + hdr as u64,
                    dp.data_lkey,
                    len - hdr as u32,
                ),
                None => {
                    let mut buf = [0u8; wqe::MAX_WQE_LEN];
                    let send = wqe::build_tx_wqe(own, csum, data_addr, dp.data_lkey, len);
                    buf[..send.len()].copy_from_slice(&send);
                    (buf, send.len())
                }
            };
            dp.sq_prod = dp.sq_prod.wrapping_add(1);
            dp.tx_frames[wqe_idx as usize & (depth - 1)] = Some(frame);
            (dp.qp_number, dst, wqe, wqe_len)
        };
        // Account before the HCA can see ownership and return a CQE on another CPU.
        self.tx_queue.sent(len, || self.tx_free_descs());
        // Linux mlx4_en_bounce_to_desc (en_tx.c, 9bd577abc6fc) releases
        // each 64-byte prefetch block by writing its first dword last.
        // SAFETY: tx_busy serializes publication. The claimed, aligned SQ
        // slot covers wqe_len bytes and remains resident until completion.
        unsafe {
            for offset in (0..wqe_len).step_by(4).rev() {
                if offset % wqe::TXBB_SIZE == 0 || offset == wqe_len - wqe::DATA_SEG_LEN {
                    fence(Ordering::Release);
                }
                dst.add(offset)
                    .cast::<u32>()
                    .write_volatile(wqe.as_ptr().add(offset).cast::<u32>().read_unaligned());
            }
        }
        Ok(qpn)
    }

    fn recycle_tx_frame(&self, frame: Frame) {
        let (buf, _) = frame.into_parts();
        if buf.len() >= self.tx_dma_pool.buf_len() {
            self.tx_dma_pool.release(buf);
        }
    }
}

#[cfg(feature = "builtin")]
impl narf_net::txq::TxBackpressure for Mlx4Eth {
    fn tx_uses_picked_queue(&self) -> bool {
        true
    }
    fn tx_queue_count(&self) -> u16 {
        1
    }
    fn tx_queue(&self, q: u16) -> Option<TcbArc<narf_net::txq::TxQueue>> {
        (q == 0).then(|| self.tx_queue.clone())
    }
    fn tx_select_queue(&self, _frame: &[u8]) -> u16 {
        0
    }
    fn tx_link_speed_mbps(&self) -> u32 {
        self.nic_state().speed_mbps.unwrap_or(0)
    }
    fn try_xmit(
        &self,
        q: u16,
        frame: Frame,
        meta: narf_net::TxMeta,
    ) -> Result<(), narf_net::txq::TxRefusal> {
        self.try_xmit_requeue(q, frame, meta)
            .map_err(|(reason, frame)| {
                if let Some(frame) = frame {
                    self.recycle_tx_frame(frame);
                }
                reason
            })
    }
    /// The qdisc's direct path: a busy frame is handed back so it is
    /// requeued (`dev_requeue_skb`) rather than lost. `post_tx_zc` fails at
    /// the slot claim before taking the frame, so the returned frame is
    /// intact.
    fn try_xmit_requeue(
        &self,
        _q: u16,
        frame: Frame,
        meta: narf_net::TxMeta,
    ) -> Result<(), (narf_net::txq::TxRefusal, Option<Frame>)> {
        match self.post_tx_zc(frame, meta.csum_l4.is_some(), meta.tso_mss) {
            Ok(qpn) => {
                self.ring_tx_doorbell(qpn);
                Ok(())
            }
            Err((Mlx4Error::TxSlotsExhausted, frame)) => {
                Err((narf_net::txq::TxRefusal::Busy, Some(frame)))
            }
            Err((_, frame)) => {
                self.recycle_tx_frame(frame);
                Err((narf_net::txq::TxRefusal::Dropped, None))
            }
        }
    }
    fn try_xmit_copy(
        &self,
        q: u16,
        bytes: &[u8],
        meta: narf_net::TxMeta,
        charge: Option<narf_net::txq::TxCharge>,
    ) -> Result<(), narf_net::txq::TxRefusal> {
        use narf_net::txq::TxRefusal;

        let max_len = if meta.tso_mss.is_some() && self.dev_cap.eth_lso {
            MAX_TSO_BYTES
        } else {
            TX_SLOT_LEN
        };
        if bytes.is_empty() || bytes.len() > max_len {
            return Err(TxRefusal::Dropped);
        }
        // TCP can lend a Vec when its DMA pool is empty. Carry the MSS and
        // socket charge into owned submission as in NARF's igc::try_xmit_copy
        // (github.com/hodgesds/narf, drivers/net/igc/src/igc.rs, 656d723ea).
        let mut buf = self
            .tx_dma_pool
            .try_acquire()
            .or_else(|| {
                self.tx_dma_pool
                    .device()?
                    .alloc_coherent(bytes.len(), DomainId::DRIVER_0)
                    .ok()
            })
            .ok_or(TxRefusal::Dropped)?;
        buf.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
        let mut frame = Frame::new(buf, bytes.len() as u32);
        if let Some(charge) = charge {
            frame.set_tx_charge(charge);
        }
        self.try_xmit(q, frame, meta)
    }
}

#[cfg(feature = "builtin")]
impl crate::HwNic for Mlx4Eth {
    fn name(&self) -> &'static str {
        "mlx4"
    }
    fn mac(&self) -> [u8; 6] {
        self.nic_state().mac
    }
    fn mtu(&self) -> u32 {
        let m = self.nic_state().mtu;
        if m == 0 {
            DEFAULT_MTU
        } else {
            m
        }
    }
    fn link_up(&self) -> bool {
        self.nic_state().link_up
    }
    fn model(&self) -> crate::NicModel {
        crate::NicModel::MellanoxMlx4
    }
    fn caps(&self) -> crate::NicCaps {
        if self.dev_cap.eth_lso {
            crate::NicCaps::RX_CSUM | crate::NicCaps::TSO
        } else {
            crate::NicCaps::RX_CSUM
        }
    }
    fn ring_capacity(&self) -> usize {
        self.queue_depth()
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx_ipc_ring
    }
}

// ── Probe / registration ────────────────────────────────────────────

#[cfg(feature = "builtin")]
static CONTROLLERS: IrqSafeSpinLock<Vec<TcbArc<Mlx4Eth>>> = IrqSafeSpinLock::new(Vec::new());

/// The probed controller at `index`.
#[cfg(feature = "builtin")]
pub fn controller(index: usize) -> Option<TcbArc<Mlx4Eth>> {
    CONTROLLERS.lock().get(index).cloned()
}

/// Number of probed controllers.
#[cfg(feature = "builtin")]
pub fn instance_count() -> usize {
    CONTROLLERS.lock().len()
}

/// `true` once at least one ConnectX-3 has been probed.
#[cfg(feature = "builtin")]
pub fn is_probed() -> bool {
    !CONTROLLERS.lock().is_empty()
}

/// `mlx4_pm_ops`. The reset on resume needs the function itself.
#[cfg(feature = "builtin")]
struct Sleep {
    nic: Arc<Mlx4Eth>,
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
}

#[cfg(feature = "builtin")]
impl narf_power::device_pm::DevicePmOps for Sleep {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.nic
            .suspend()
            .map_err(|_| narf_power::device_pm::DevicePmError::Busy)
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        let failed = narf_power::device_pm::DevicePmError::DriverError;
        reset_function(&self.cap, &self.device).map_err(|_| failed)?;
        // SAFETY: the function was reset just now.
        unsafe { self.nic.resume() }.map_err(|_| failed)
    }
}

/// `mlx4_reset`, then let the function answer and master the bus.
#[cfg(feature = "builtin")]
fn reset_function(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<(), narf_bus::pci::PciError> {
    narf_bus::mlx4_reset::reset_pf(cap, device)?;
    let enable = narf_bus::pci::cmd::MEM_SPACE
        | narf_bus::pci::cmd::BUS_MASTER
        | narf_bus::pci::cmd::INTX_DISABLE;
    narf_bus::pci::set_command(cap, device, enable).map(|_| ())
}

#[cfg(feature = "builtin")]
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLERS.lock().iter().any(|c| c.addr == device.addr) {
        return Ok(());
    }
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .and_then(|_| narf_bus::mlx4_reset::reset_pf(&cap, &device))
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // Attach the requester before permitting PCI DMA; constructors
    // retain this same domain for initial rings and later refills.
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
    // SAFETY: probe holds exclusive authority over `device` + its cfg
    // `cap` across `bring_up`.
    let dev = match unsafe { Mlx4Eth::bring_up(&device) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    let index = {
        let mut g = CONTROLLERS.lock();
        g.push(dev.clone());
        g.len() - 1
    };
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("mlx4"),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    let state = dev.nic_state();
    let name = crate::publish::publish_netdev_with_context(
        state.mac,
        index as u64,
        mlx4_send_frame,
        crate::publish::LinkSample::carrier_only(state.link_up),
    );
    let bus_info = match device.addr {
        narf_bus::BusAddr::Pcie(pci) => alloc::format!("{:?}", pci),
        narf_bus::BusAddr::Mmio(_) => alloc::string::String::new(),
    };
    narf_net::iface::set_driver_info(&name, "mlx4", None, bus_info);
    let _ = dev.tx_dma_pool.prefill(TX_POOL_CAPACITY);
    narf_net::iface::enable_zero_copy_tx_context(
        &name,
        index as u64,
        mlx4_send_owned,
        alloc::vec![dev.tx_dma_pool.clone()],
        0,
        false,
    );
    let _ = narf_net::iface::set_tx_backpressure(&name, dev.clone());
    narf_net::iface::set_offloads(
        &name,
        narf_net::OffloadCapabilities {
            tx_checksum: true,
            rx_checksum: true,
            max_tso_bytes: if dev.dev_cap.eth_lso {
                MAX_TSO_BYTES as u32
            } else {
                0
            },
            vlan_insert: false,
            ..narf_net::OffloadCapabilities::NONE
        },
    );
    dev.ifname.set(name.clone());
    let sleep = Sleep {
        nic: dev.clone(),
        device,
        cap,
    };
    narf_power::device_pm::register_device_pm_ops(dev.ifname(), narf_lib::sync::shared_arc(sleep));
    narf_net::iface::install_rx_drain(mlx4_rx_pump_step);
    let _ = narf_net::iface::set_software_gro(&name, true);

    let auth = narf_net::trusted_net_authority().and_then(|a| a.derive().ok());
    if let Some(auth) = auth {
        let _ = narf_net::registry().register(&auth, Mlx4NetIface { nic: dev.clone() });
    }
    Ok(())
}

/// Lightweight registry adapter — owns its instance's `Arc` so each
/// port gets its own rings (the `Rtl8125Nic` / `Mlx5NetIface` pattern).
#[derive(Debug)]
#[cfg(feature = "builtin")]
pub struct Mlx4NetIface {
    nic: TcbArc<Mlx4Eth>,
}

#[cfg(feature = "builtin")]
impl narf_net::Interface for Mlx4NetIface {
    fn name(&self) -> &str {
        self.nic.ifname()
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.nic_state().mac
    }
    fn mtu(&self) -> u32 {
        let m = self.nic.nic_state().mtu;
        if m == 0 {
            DEFAULT_MTU
        } else {
            m
        }
    }
    fn link_up(&self) -> bool {
        self.nic.nic_state().link_up
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.nic.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.nic.tx_ipc_ring
    }
}

#[cfg(feature = "builtin")]
fn spawn_pumps(device: TcbArc<Mlx4Eth>, tx_cons: Consumer<Frame, TX_RING_N>) {
    // The CQ is polled, without an interrupt that would name a CPU. The TX
    // pump reaps the same CQ when the send queue is full, received frames
    // included, so it stays on the CPU of the RX pump.
    let spec = narf_net::napi::polled_pump_spec();
    let d1 = device.clone();
    narf_scheduler::spawn_with_spec(
        async move {
            mlx4_rx_pump(d1).await;
        },
        spec,
    );
    narf_scheduler::spawn_with_spec(
        async move {
            mlx4_tx_pump(device, tx_cons).await;
        },
        spec,
    );
}

#[cfg(feature = "builtin")]
async fn mlx4_rx_pump(device: TcbArc<Mlx4Eth>) {
    let idle_cycles = narf_time::ns_to_cycles(RX_POLL_INTERVAL_NS);
    let busy_cycles = narf_time::ns_to_cycles(TX_COMPLETION_POLL_NS);
    loop {
        if device.drain_datapath(RX_DRAIN_BUDGET) != 0 {
            // More completions (RX or TX) were ready; reap again at once.
            continue;
        }
        // The pass is over (`napi_complete_done` flushes GRO): a segment held
        // for its flow's next one must not wait for a sender that waits for
        // the acknowledgment.
        narf_net::tcp_stack::gro_flush();
        if device.tx_outstanding() != 0 {
            // TX WQEs are still in flight; their completions are imminent.
            // Poll at a short interval so the SQ recycles and BQL-stopped
            // senders wake promptly, instead of idling a full tick. Link
            // housekeeping waits for a quiet moment.
            narf_time::sleep_cycles(busy_cycles).await;
            continue;
        }
        // Fully idle: refresh link state (poll_link is rate-limited to 1 s
        // internally) and back off to the idle tick.
        device.poll_link();
        let st = device.nic_state();
        let _ = narf_net::iface::set_link_metadata(
            device.ifname(),
            st.link_up,
            st.speed_mbps,
            st.speed_mbps.map(|_| narf_net::iface::LinkDuplex::Full),
        );
        narf_time::sleep_cycles(idle_cycles).await;
    }
}

#[cfg(feature = "builtin")]
async fn mlx4_tx_pump(device: TcbArc<Mlx4Eth>, mut tx_cons: Consumer<Frame, TX_RING_N>) {
    while let Ok(first) = tx_cons.recv().await {
        // Service a burst per wakeup: the frame we just blocked for plus
        // everything already queued behind it. Post each WQE without a
        // doorbell and ring once at the end. This amortizes two per-frame
        // costs that otherwise cap TX far below line rate — the UAR MMIO
        // doorbell and the async recv wakeup — so one pump pass drives many
        // packets instead of one.
        let mut qpn: Option<u32> = None;
        let mut posted = 0u32;
        let mut pending = Some(first);
        while let Some(mut frame) = pending.take().or_else(|| tx_cons.try_recv().ok().flatten()) {
            let meta = frame.tx_meta();
            let mut tries = 0u32;
            loop {
                match device.post_tx_zc(frame, meta.csum_l4.is_some(), meta.tso_mss) {
                    Ok(q) => {
                        qpn = Some(q);
                        posted += 1;
                        break;
                    }
                    Err((Mlx4Error::TxSlotsExhausted, retry)) => {
                        frame = retry;
                        // The send queue is full. Flush whatever we have
                        // already posted so the HCA starts draining it, then
                        // reap completions here to recycle our own TX slots
                        // instead of waiting on the RX pump. Back-pressure
                        // rather than drop: a dropped frame becomes a TCP
                        // retransmit that collapses the window. Give up only
                        // when the CQ makes no progress for the whole budget.
                        tries += 1;
                        if tries >= TX_RETRY_MAX {
                            device.recycle_tx_frame(frame);
                            break;
                        }
                        if let Some(q) = qpn.take() {
                            device.ring_tx_doorbell(q);
                            posted = 0;
                        }
                        if device.drain_datapath(RX_DRAIN_BUDGET) != 0 {
                            tries = 0;
                            continue;
                        }
                        narf_time::sleep_cycles(narf_time::ns_to_cycles(TX_BACKOFF_NS)).await;
                    }
                    Err((_, rejected)) => {
                        device.recycle_tx_frame(rejected);
                        break;
                    }
                }
            }
            // Keep the HCA fed on a long sustained burst instead of letting
            // posted WQEs sit until the queue drains.
            if posted >= TX_DOORBELL_BATCH {
                if let Some(q) = qpn.take() {
                    device.ring_tx_doorbell(q);
                }
                posted = 0;
            }
        }
        if let Some(q) = qpn {
            device.ring_tx_doorbell(q);
        }
    }
}

/// Synchronous CQ drain over every probed controller — for
/// syscall-context busy-waits (ARP / TCP handshake).
#[cfg(feature = "builtin")]
pub fn mlx4_rx_pump_step() -> bool {
    let controllers = CONTROLLERS.lock().clone();
    let mut any = false;
    for c in controllers {
        any |= c.drain_datapath(RX_DRAIN_BUDGET) != 0;
    }
    any
}

/// Stack `SendCtxFn`: transmit through the cookie's controller.
#[cfg(feature = "builtin")]
fn mlx4_send_frame(cookie: u64, frame: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let ctrl = controller(usize::try_from(cookie).map_err(|_| ())?).ok_or(())?;
    narf_net::txq::TxBackpressure::try_xmit_copy(ctrl.as_ref(), 0, frame, meta, None)
        .map_err(|_| ())
}

#[cfg(feature = "builtin")]
fn mlx4_send_owned(cookie: u64, frame: Frame, meta: narf_net::TxMeta) -> Result<(), ()> {
    let ctrl = controller(usize::try_from(cookie).map_err(|_| ())?).ok_or(())?;
    narf_net::txq::TxBackpressure::try_xmit(ctrl.as_ref(), 0, frame, meta).map_err(|_| ())
}

/// Register the driver against the ConnectX-3 device ids.
#[cfg(feature = "builtin")]
pub fn register_pci_driver() {
    for &did in ALL_DEV_IDS {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(did),
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: MLX4_VENDOR,
                device: did,
            },
            probe,
        });
    }
}

#[cfg(feature = "builtin")]
fn name_for(did: u16) -> &'static str {
    match did {
        MLX4_DEV_CX3 => "mlx4-connectx3",
        MLX4_DEV_CX3_PRO => "mlx4-connectx3-pro",
        _ => "mlx4",
    }
}

#[cfg(feature = "module")]
impl Mlx4Eth {
    pub(crate) fn module_access_failed(&self) -> bool {
        self.mmio.failed() || self.uar.failed() || self.controller_failed.load(Ordering::Acquire)
    }
}
