// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// The control IRQ's affinity follows Linux
// drivers/net/ethernet/mellanox/mlx5/core/pci_irq.c (mlx5_ctrl_irq_request,
// mlx5_irq_alloc), at ~/git/linux ecd997b0189a.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! mlx5 — Mellanox / NVIDIA ConnectX-4/5/6/7 HCA driver.
//!
//! Spec: `drivers/net/specification/mlx5.md` (Stage 1).
//!
//! Clean-room: register + command-interface layouts come from the
//! public Mellanox PRM. No GPL Linux `mlx5_core` source consulted for
//! them.
//!
//! ## Stage 1 scope
//!
//! - PCI match for the documented ConnectX-4..6 vendor/device pairs.
//! - `InitSegment` decoder over the 4 KiB BAR0 init-segment region.
//! - `is_initializing` helper that returns bit 31 of the `0x0FFC`
//!   "initializing" register.
//! - `Mlx5Hca::bring_up` that maps BAR0, decodes the segment, polls
//!   the initializing bit with a documented timeout, and records the
//!   bound driver.
//!
//! Everything past bring-up (firmware commands, EQ/CQ/QP) lands in
//! later stages — this file stays small and the smokes that prove it
//! works live next door at `mlx5/tests.rs`.

use alloc::sync::Arc;
use core::fmt;
use narf_bus::{map_bar, BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, Write};
use narf_driver_macros::barrier::{dma_rmb, dma_wmb};
use narf_io::DmaBuffer;
use narf_ipc::{channel, Consumer, Producer};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_net::{Frame, RX_RING_N, TX_RING_N};

use alloc::vec::Vec;

use cmd::{
    build_cqe_inline, build_cqe_with_mailboxes, decode_response, is_complete, CmdError, CmdOp,
    CmdResponse, CQE_LEN, CQE_OFF_STATUS_OWN, MAILBOX_BLOCK_LEN, STATUS_OWN_BIT,
};

// Smokes live in the driver directory, not the shared tests.rs.
mod tests;

pub mod bit_field;
pub mod caps;
pub mod cmd;
pub mod cq;
pub mod cqe;
pub mod dek;
pub mod eq;
pub mod eqe;
pub mod ipsec;
mod ipsec_model;
mod ipsec_tests;
pub mod ktls;
mod ktls_model;
mod ktls_tests;
pub mod mailbox;
pub mod mkey;
pub mod qp;
pub mod ring;
pub mod steering;
pub mod vport;
pub mod wqe;

// ── PCI device IDs (ConnectX-4 .. ConnectX-6 Dx) ───────────────────

/// Vendor: Mellanox (now NVIDIA Networking).
pub const MLX5_VENDOR: u16 = 0x15B3;

/// ConnectX-4.
pub const MLX5_DEV_CX4: u16 = 0x1011;
/// ConnectX-4 Lx.
pub const MLX5_DEV_CX4_LX: u16 = 0x1013;
/// ConnectX-4 Lx Virtual Function.
pub const MLX5_DEV_CX4_LX_VF: u16 = 0x1015;
/// ConnectX-5.
pub const MLX5_DEV_CX5: u16 = 0x1017;
/// ConnectX-5 Ex.
pub const MLX5_DEV_CX5_EX: u16 = 0x1019;
/// ConnectX-6.
pub const MLX5_DEV_CX6: u16 = 0x101B;
/// ConnectX-6 Dx.
pub const MLX5_DEV_CX6_DX: u16 = 0x101D;

const ALL_DEV_IDS: &[u16] = &[
    MLX5_DEV_CX4,
    MLX5_DEV_CX4_LX,
    MLX5_DEV_CX4_LX_VF,
    MLX5_DEV_CX5,
    MLX5_DEV_CX5_EX,
    MLX5_DEV_CX6,
    MLX5_DEV_CX6_DX,
];

// ── Init-segment register offsets (BAR0) ───────────────────────────
//
// All multi-byte fields are big-endian per PRM §1.4. The decoder
// byte-swaps on read.

const ISEG_FW_REV_MAJOR: usize = 0x0000;
const ISEG_FW_REV_MINOR: usize = 0x0002;
const ISEG_FW_REV_SUB: usize = 0x0004;
const ISEG_CMD_IFACE_REV: usize = 0x0006;
const ISEG_CMDQ_ADDR_HIGH: usize = 0x0010;
const ISEG_CMDQ_ADDR_LO_SZ: usize = 0x0014;
const ISEG_CMD_DBELL: usize = 0x0018;
const ISEG_HEALTH_BUF: usize = 0x001C;
const ISEG_HEALTH_BUF_LEN: usize = 64;
const ISEG_INITIALIZING: usize = 0x0FFC;

/// Total length of the init segment we decode against.
pub const INIT_SEGMENT_LEN: usize = 0x1000;

/// `initializing` register bit set by FW while it is starting; driver
/// must poll it clear before issuing any command.
const INITIALIZING_BIT: u32 = 1 << 31;

/// PRM-documented worst-case startup wait (~2 s per §1.6) before the
/// driver should declare the HCA dead. Wall-clock budget — replaces
/// the prior CPU-clock-dependent 20M-iter spin estimate.
const INIT_DEADLINE_MS: u64 = 2_000;

/// Stage 3: cmdq sizing.
///
/// `log_size = 0` → 1 outstanding command (smallest legal value, plenty
/// for synchronous bring-up). One CQE = 64 B; we still allocate a 4-KiB
/// page for natural alignment.
const STAGE3_CMDQ_LOG_SIZE: u8 = 0;
const STAGE3_CMDQ_PAGE_LEN: usize = 4096;

/// Per-CQE polling deadline. mlx5 NOP / QUERY_HCA_CAP latency is
/// well under a microsecond; 5 s wall-clock gives plenty of headroom
/// for a busy host before declaring the firmware hung.
const CMD_DEADLINE_MS: u64 = 5_000;

/// Capability groups for `QUERY_HCA_CAP` (PRM §15.2). Encoded into
/// the op_mod field; combined with a "current vs max" bit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum HcaCapGroup {
    GeneralDevice = 0x0,
    EthernetOffload = 0x1,
    Atomic = 0x3,
    Roce = 0x4,
    IpoibOffloads = 0x5,
}

// ── Decoded init-segment ───────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InitSegment {
    pub fw_rev_major: u16,
    pub fw_rev_minor: u16,
    pub fw_rev_subminor: u16,
    pub cmd_interface_rev: u16,
    pub cmdq_addr: u64,
    pub cmdq_log_size: u8,
    pub cmd_dbell_vector: u32,
    /// Raw 64-byte health buffer; parsed in a later stage.
    pub health_buffer: [u8; ISEG_HEALTH_BUF_LEN],
    pub initializing: bool,
}

#[inline]
fn be16(raw: &[u8; INIT_SEGMENT_LEN], off: usize) -> u16 {
    u16::from_be_bytes([raw[off], raw[off + 1]])
}

#[inline]
fn be32(raw: &[u8; INIT_SEGMENT_LEN], off: usize) -> u32 {
    u32::from_be_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
}

/// Decode a 4-KiB snapshot of BAR0 into the structured init segment.
/// All field accesses are byte-indexed so this is callable from a
/// smoke harness without any MMIO mapping.
pub fn decode_init_segment(raw: &[u8; INIT_SEGMENT_LEN]) -> InitSegment {
    let cmdq_high = be32(raw, ISEG_CMDQ_ADDR_HIGH) as u64;
    let cmdq_low_sz = be32(raw, ISEG_CMDQ_ADDR_LO_SZ);
    // Low 4 bits = log2(#commands); upper 28 bits = address bits
    // [31:4] of the cmd queue base. The full 64-bit phys is
    // (high << 32) | (low_sz & ~0xF).
    let cmdq_addr = (cmdq_high << 32) | (cmdq_low_sz as u64 & !0xFu64);
    let cmdq_log_size = (cmdq_low_sz & 0xF) as u8;
    let cmd_dbell_vec = be32(raw, ISEG_CMD_DBELL);
    let initializing = (be32(raw, ISEG_INITIALIZING) & INITIALIZING_BIT) != 0;
    let mut health = [0u8; ISEG_HEALTH_BUF_LEN];
    health.copy_from_slice(&raw[ISEG_HEALTH_BUF..ISEG_HEALTH_BUF + ISEG_HEALTH_BUF_LEN]);
    InitSegment {
        fw_rev_major: be16(raw, ISEG_FW_REV_MAJOR),
        fw_rev_minor: be16(raw, ISEG_FW_REV_MINOR),
        fw_rev_subminor: be16(raw, ISEG_FW_REV_SUB),
        cmd_interface_rev: be16(raw, ISEG_CMD_IFACE_REV),
        cmdq_addr,
        cmdq_log_size,
        cmd_dbell_vector: cmd_dbell_vec,
        health_buffer: health,
        initializing,
    }
}

/// Cheap variant that reads only the `0x0FFC` initializing register
/// — useful in the bring-up poll loop where we don't want to re-decode
/// 4 KiB of BAR0 each spin.
pub fn is_initializing(raw: &[u8; INIT_SEGMENT_LEN]) -> bool {
    (be32(raw, ISEG_INITIALIZING) & INITIALIZING_BIT) != 0
}

// ── Driver state ───────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mlx5Error {
    BarMapFailed,
    InitTimeout,
    UnsupportedDevice,
    /// Stage 3: failed to allocate the cmdq DMA backing.
    CmdqAlloc,
    /// Stage 3: CQE polling exceeded the per-command budget.
    CmdTimeout,
    /// Stage 3: command builder rejected the call (inline overflow,
    /// etc.).
    CmdBuild(CmdError),
    /// Stage 3: firmware completed the CQE with a non-OK status.
    CmdFailed(CmdError),
    /// Memory allocation failed.
    NoMemory,
    /// Catch-all.
    Other(&'static str),
    /// Stage 7: caller-supplied EQ parameters were invalid.
    EqBuild(eq::EqError),
    /// Stage 8: caller-supplied CQ parameters were invalid.
    CqBuild(cq::CqError),
    /// Stage 9: caller-supplied QP parameters were invalid.
    QpBuild(qp::QpError),
    /// Stage 11: caller-supplied IoVec list was malformed.
    RingBuild(ring::RingError),
    /// Stage 11: post_send/post_recv referenced a qp_number that
    /// isn't in the driver's QP registry.
    UnknownQp,
    /// Stage 11: poll_cq referenced a cq_number not in the registry.
    UnknownCq,
    /// Stage 17: the TX staging pool is exhausted — every slot is
    /// posted and awaiting its send completion. Retryable: the RX
    /// pump frees slots as TX CQEs land.
    TxSlotsExhausted,
    /// Stage 17: the frame is larger than one TX staging slot
    /// (`MLX5_TX_SLOT_LEN`). Not retryable — the frame is dropped.
    FrameTooLarge,
    /// Stage 12: vport-context decoder rejected the response.
    VportDecode,
    /// Stage 13: caller-supplied mkey parameters were invalid.
    MkeyBuild(mkey::MkeyError),
    /// Stage 14: caller-supplied RQT parameters were invalid.
    RqtBuild(steering::RqtError),
}

impl narf_net::Interface for Mlx5Hca {
    fn name(&self) -> &str {
        self.ifname()
    }
    fn mac(&self) -> [u8; 6] {
        self.nic_state().mac
    }
    fn mtu(&self) -> u32 {
        let m = self.nic_state().mtu;
        if m == 0 {
            1500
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

/// Stage 7 + 15: live-EQ bookkeeping. Holds the FW-assigned
/// `eq_number`, DMA pages backing the EQ buffer, and the polling
/// cursor used by Stage-15 `poll_eq`.
pub struct LiveEq {
    pub eq_number: u32,
    pages: Vec<DmaBuffer>,
    pub params: eq::EqParams,
    /// Next-to-read EQE index (Stage 15).
    pub consumer: u32,
}

/// Stage 8 + 11: live-CQ bookkeeping. Same shape as `LiveEq` but
/// tracks the bound EQ via params.c_eqn and the polling cursor
/// used by Stage-11 `poll_cq`.
pub struct LiveCq {
    pub cq_number: u32,
    pages: Vec<DmaBuffer>,
    pub params: cq::CqParams,
    /// Next-to-read CQE index (mod cq_capacity).
    pub consumer: u32,
}

/// Stage 9 + 11: live-QP bookkeeping. Holds the FW-assigned
/// `qp_number`, the DMA pages backing the SQ + RQ buffers, the
/// state mirror (Stage 9), and the SQ/RQ tail counters used by
/// `post_send` / `post_recv` (Stage 11).
pub struct LiveQp {
    pub qp_number: u32,
    pages: Vec<DmaBuffer>,
    pub params: qp::QpParams,
    pub state: qp::QpState,
    /// Next-to-write SQ index (mod sq_capacity).
    pub sq_tail: u32,
    /// Next-to-write RQ index (mod rq_capacity).
    pub rq_tail: u32,
}

impl fmt::Debug for LiveQp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveQp")
            .field("qp_number", &self.qp_number)
            .field("state", &self.state)
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for LiveCq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveCq")
            .field("cq_number", &self.cq_number)
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for LiveEq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveEq")
            .field("eq_number", &self.eq_number)
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

pub struct Mlx5Hca {
    dma_device: narf_io::DmaDevice,
    mmio: MmioRegion,
    segment: InitSegment,
    /// Stage 3: 4-KiB DMA-coherent backing for the command queue.
    /// One slot used (log_size = 0); kept resident for the life of
    /// the device.
    cmdq: DmaBuffer,
    /// Per-command polling cursor — token rotates so each issued CQE
    /// gets a unique tag, useful for diagnostics.
    next_token: IrqSafeSpinLock<u8>,
    /// Stage 4: result of the bring-up self-test NOP. `Some(Ok(()))`
    /// means the cmdq transport works end-to-end with this device;
    /// `Some(Err(_))` means probe ran but the NOP self-test failed
    /// (driver still bound — operator can investigate). Behind a
    /// lock so probe can run the self-test through the shared `Arc`
    /// (the pump tasks spawned by `bring_up` hold clones).
    nop_selftest: IrqSafeSpinLock<Option<Result<(), Mlx5Error>>>,
    /// Stage 7: registry of live EQs (eq_number + backing DMA).
    eqs: IrqSafeSpinLock<Vec<LiveEq>>,
    /// Stage 8: registry of live CQs.
    cqs: IrqSafeSpinLock<Vec<LiveCq>>,
    /// Stage 8: FW-assigned UAR page indices owned by this driver.
    uars: IrqSafeSpinLock<Vec<u32>>,
    /// Stage 8: FW-assigned PD numbers owned by this driver.
    pds: IrqSafeSpinLock<Vec<u32>>,
    /// Stage 9: registry of live QPs.
    qps: IrqSafeSpinLock<Vec<LiveQp>>,
    /// Stage 7: BAR0 byte-offset where UAR pages start. PRM-documented
    /// for ConnectX-4..6 at 0x100000 (1 MiB into BAR0). Driver-level
    /// override is kept on the struct so a future stage can refine
    /// after a proper QUERY_HCA_CAP read.
    uar_base: u64,
    /// PCI address of the function this instance drives. Probe
    /// refuses a second bind of the same address (issue #1631): two
    /// `Mlx5Hca`s for one chip would drive one set of queues.
    pub addr: narf_bus::BusAddr,
    /// Stage 12: cached MAC + MTU from the last `QUERY_NIC_VPORT_CONTEXT`.
    nic_state: IrqSafeSpinLock<NicCachedState>,

    // IPC integration
    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    /// Stage 17: live datapath (queues + buffer pools), built once
    /// by `setup_datapath` in `bring_up`. `None` only before setup
    /// runs; the pumps idle until it is `Some`.
    datapath: IrqSafeSpinLock<Option<DatapathState>>,
    /// Stage 17: RX producer the pumps push received frames into.
    /// Behind a lock (rather than moved into the pump task) so the
    /// synchronous `mlx5_rx_pump_step` drain — installed for
    /// syscall-context busy-wait paths — can deliver through the
    /// same path as the async pump (vmxnet3's `rx_ipc_prod` shape).
    rx_ipc_prod: IrqSafeSpinLock<Option<Producer<Frame, RX_RING_N>>>,
    /// Stage 17: published `eth%d` name, set once by probe
    /// (`crate::publish::IfName`); empty before publication.
    ifname: crate::publish::IfName,
    /// Keeps the drain out while a system sleep takes the queues away.
    drain_gate: narf_net::napi::PollGate,
}

// SAFETY: the only non-`Send` members are the `MmioRegion`/`DmaBuffer` raw
// device-memory handles; they address identity-mapped MMIO/DMA that is valid
// from any CPU, so moving the `Mlx5Hca` across threads is sound.
unsafe impl Send for Mlx5Hca {}
// SAFETY: every interior-mutable field (`next_token`, `eqs`, `cqs`, `uars`,
// `pds`, `qps`, `nic_state`, the IPC rings) is wrapped in `IrqSafeSpinLock`,
// and the MMIO/DMA handles are only touched through `&self` methods that take
// those locks, so concurrent `&Mlx5Hca` access from multiple CPUs is
// serialized and race-free.
unsafe impl Sync for Mlx5Hca {}

#[derive(Copy, Clone, Debug, Default)]
pub struct NicCachedState {
    pub mac: [u8; 6],
    pub mtu: u32,
    pub link_up: bool,
}

/// Default BAR0 offset where UAR pages live on ConnectX-4..6.
const UAR_BASE_DEFAULT: u64 = 0x100000;

// ── Stage 17: Ethernet datapath ─────────────────────────────────────
//
// The pumps (`mlx5_rx_pump` / `mlx5_tx_pump`) run on the Stage-11
// primitives. Sizing is dictated by a Stage-11 constraint the
// primitives carry: `post_send` / `post_recv` / `poll_cq` index
// `pages[0]` of the QP/CQ/EQ buffer by byte offset, so each ring
// must fit in a single 4-KiB page —
//   EQ:  log 6 → 64 EQEs × 64 B = 4 KiB
//   CQ:  log 6 → 64 CQEs × 64 B = 4 KiB
//   SQ:  log 4 → 16 WQEs × 64 B = 1 KiB
//   RQ:  log 5 → 32 WQEs × 64 B = 2 KiB  (SQ + RQ = 3 KiB ≤ 4 KiB)
// Max simultaneous completions (16 TX + 32 RX = 48) stay under the
// 64-entry CQ, so a full drain budget can never overrun it.

/// log2 SQ depth (16 send WQEs).
const MLX5_LOG_SQ_SIZE: u8 = 4;
/// SQ depth in WQEs.
const MLX5_SQ_N: usize = 1 << MLX5_LOG_SQ_SIZE;
/// log2 RQ depth (32 receive WQEs).
const MLX5_LOG_RQ_SIZE: u8 = 5;
/// RQ depth in WQEs — also the RX pool slot count.
const MLX5_RQ_N: usize = 1 << MLX5_LOG_RQ_SIZE;
/// log2 CQ depth (64 CQEs).
const MLX5_LOG_CQ_SIZE: u8 = 6;
/// log2 EQ depth (64 EQEs).
const MLX5_LOG_EQ_SIZE: u8 = 6;
/// log2 buffer-page size for every datapath object (4-KiB pages).
const MLX5_LOG_PAGE_SIZE: u8 = 12;

/// One RX slot: MTU-sized (1518 B wire frame + headroom).
const MLX5_RX_SLOT_LEN: usize = 2048;
/// One TX staging slot: same MTU-sized bound; larger frames are
/// dropped by `transmit` (`Mlx5Error::FrameTooLarge`).
const MLX5_TX_SLOT_LEN: usize = 2048;
/// TX staging slots in the pool. 8 ≤ SQ depth 16, so a full pool
/// can always be posted without wrapping the SQ.
const MLX5_TX_STAGE_N: usize = 8;

/// RX drain budget per pump pass. Mirrors e1000/vmxnet3's
/// `RX_DRAIN_BUDGET` (64): one pass can clear the whole CQ.
const MLX5_RX_DRAIN_BUDGET: usize = 64;
/// RX poll interval while the CQ is empty — 1 ms, the vmxnet3
/// no-MSI-X fallback shape (no vector is bound yet, so there is
/// no IRQ waiter).
const MLX5_RX_POLL_INTERVAL_NS: u64 = 1_000_000;
/// TX pump retries on `TxSlotsExhausted` before dropping the
/// frame (~100 ms of 1 ms sleeps; the RX pump frees slots as TX
/// CQEs land, so a healthy NIC never reaches the cap).
const MLX5_TX_RETRY_MAX: u32 = 100;

/// Which side of the datapath a successful CQE belongs to.
/// Decided purely from the decoded `CqeView`, so the fixture can
/// drive it without hardware.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CqeClass {
    /// A send completion: `wqe_counter` is the SQ index whose TX
    /// staging slot may now be recycled.
    TxComplete { wqe_counter: u16 },
    /// A receive completion: `wqe_counter` is the RQ index holding
    /// `byte_count` fresh bytes.
    RxComplete { wqe_counter: u16, byte_count: u32 },
    /// A failed send completion: the WQE retired with an error, so
    /// its TX staging slot is ours again — free it, deliver nothing.
    TxError { wqe_counter: u16 },
    /// A failed receive completion: the WQE retired with an error,
    /// so its RQ slot is ours again — repost it, deliver nothing.
    RxError { wqe_counter: u16 },
    /// Anything else (unexpected opcode): drop, do not act on it.
    Ignored,
}

/// Classify a decoded CQE for the datapath drain. A `Requester`
/// CQE frees the TX slot posted at `wqe_counter`; a
/// `ResponderSend` CQE delivers the RQ slot at `wqe_counter`.
/// Error completions still retire their WQE — the slot returns to
/// the driver (freed for TX, reposted for RX) — so a bad frame
/// cannot wedge the ring by leaking its slot.
pub fn classify_cqe(cqe: &cqe::CqeView) -> CqeClass {
    match cqe.opcode {
        cqe::CqeOpcode::Requester => {
            if cqe.status == cqe::CqeStatus::Success {
                CqeClass::TxComplete {
                    wqe_counter: cqe.wqe_counter,
                }
            } else {
                CqeClass::TxError {
                    wqe_counter: cqe.wqe_counter,
                }
            }
        }
        cqe::CqeOpcode::ResponderSend => {
            if cqe.status == cqe::CqeStatus::Success {
                CqeClass::RxComplete {
                    wqe_counter: cqe.wqe_counter,
                    byte_count: cqe.byte_count,
                }
            } else {
                CqeClass::RxError {
                    wqe_counter: cqe.wqe_counter,
                }
            }
        }
        _ => CqeClass::Ignored,
    }
}

/// TX staging-slot bookkeeping — pure data, no DMA, so the fixture
/// drives it directly. `by_wqe[w]` records the staging slot posted
/// at SQ index `w`; a TX CQE names `w` and releases exactly that
/// slot. Recording the mapping at post time (rather than deriving
/// a slot from `wqe_counter % N`) is what keeps the release exact
/// when the SQ wraps.
#[derive(Clone, Debug)]
pub struct TxSlotPool {
    free: [bool; MLX5_TX_STAGE_N],
    by_wqe: [Option<usize>; MLX5_SQ_N],
}

impl TxSlotPool {
    pub fn new() -> Self {
        Self {
            free: [true; MLX5_TX_STAGE_N],
            by_wqe: [None; MLX5_SQ_N],
        }
    }

    /// Claim a free staging slot. Returns `None` when the pool is
    /// empty (`TxSlotsExhausted` at the `transmit` layer).
    pub fn claim(&mut self) -> Option<usize> {
        let slot = self.free.iter().position(|&f| f)?;
        self.free[slot] = false;
        Some(slot)
    }

    /// Record that the WQE posted at SQ index `wqe_idx` carries
    /// `slot`. Called by `transmit` while still holding the
    /// datapath lock, immediately after `post_send` returns — the
    /// completion cannot be reaped before this record lands,
    /// because reaping takes the same lock.
    pub fn record(&mut self, wqe_idx: u32, slot: usize) {
        self.by_wqe[(wqe_idx as usize) % MLX5_SQ_N] = Some(slot);
    }

    /// Release the staging slot posted at SQ index `wqe_counter`.
    /// Returns the freed slot, or `None` if that WQE never held
    /// one (duplicate / stray completion).
    pub fn release(&mut self, wqe_counter: u16) -> Option<usize> {
        let slot = self.by_wqe[(wqe_counter as usize) % MLX5_SQ_N].take()?;
        self.free[slot] = true;
        Some(slot)
    }

    /// Free staging slots (TX backpressure headroom).
    pub fn free_count(&self) -> usize {
        self.free.iter().filter(|&&f| f).count()
    }
}

impl Default for TxSlotPool {
    fn default() -> Self {
        Self::new()
    }
}

/// Live datapath state, built by `setup_datapath` in `bring_up`, and
/// replaced only by a system sleep after its queues are destroyed: the RX/TX pools are DMA regions
/// the HCA may be writing into at any moment, so their addresses
/// must stay stable until then. Private: only
/// `Mlx5Hca` methods touch it (and `DmaBuffer` has no `Debug`,
/// so a derived impl is impossible).
struct DatapathState {
    pub qp_number: u32,
    pub cq_number: u32,
    pub tisn: u32,
    pub tirn: u32,
    /// L_KEY covering the RX pool (one mkey over the whole pool).
    pub rx_lkey: u32,
    /// L_KEY covering the TX staging pool.
    pub tx_lkey: u32,
    /// RX pool: `MLX5_RQ_N` slots of `MLX5_RX_SLOT_LEN` bytes.
    /// Slot `i` backs RQ index `i`; completions arrive in RQ
    /// order, so `wqe_counter % MLX5_RQ_N` names the slot.
    pub rx_pool: DmaBuffer,
    /// TX staging pool: `MLX5_TX_STAGE_N` slots of
    /// `MLX5_TX_SLOT_LEN` bytes.
    pub tx_pool: DmaBuffer,
    pub tx_slots: TxSlotPool,
}

impl DatapathState {
    /// CPU-side VA of RX slot `i`.
    pub fn rx_slot_va(&self, slot: usize) -> u64 {
        self.rx_pool
            .cpu_ptr_at::<u8>((slot * MLX5_RX_SLOT_LEN) as u64) as u64
    }

    /// CPU-side VA of TX staging slot `i`.
    pub fn tx_slot_va(&self, slot: usize) -> u64 {
        self.tx_pool
            .cpu_ptr_at::<u8>((slot * MLX5_TX_SLOT_LEN) as u64) as u64
    }
}

impl fmt::Debug for Mlx5Hca {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mlx5Hca")
            .field(
                "fw",
                &(
                    self.segment.fw_rev_major,
                    self.segment.fw_rev_minor,
                    self.segment.fw_rev_subminor,
                ),
            )
            .field("cmd_iface", &self.segment.cmd_interface_rev)
            .field("cmdq_log_sz", &self.segment.cmdq_log_size)
            .finish_non_exhaustive()
    }
}

impl Mlx5Hca {
    /// Bring the HCA up to the point where the cmdq is alive and the
    /// init segment is cached. Stage 3 lifecycle:
    ///
    /// 1. Map BAR0.
    /// 2. Poll the initializing bit clear (PRM §1.6).
    /// 3. Snapshot the init segment.
    /// 4. Allocate the cmdq DMA backing (one 4-KiB page).
    /// 5. Program `cmdq_addr_high` / `cmdq_addr_low_sz` so firmware
    ///    sees the cmdq.
    ///
    /// Stage 4 will issue the first NOP from probe; Stage 3 only
    /// stages the transport.
    ///
    /// Stage 17 builds the Ethernet datapath (`setup_datapath`:
    /// EQ/CQ/QP + TIS/TIR steering + RX/TX buffer pools + posted
    /// recvs) and spawns the RX/TX pumps. A setup failure fails
    /// bring_up — a bound-but-trafficless NIC is worse than an
    /// unbound one, and failing here leaves no pump task behind.
    ///
    /// # Safety
    /// Caller owns the device's BARs exclusively for the duration of
    /// init.
    pub unsafe fn bring_up(
        device: &BusDevice,
        _cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Arc<Self>, Mlx5Error> {
        let dma_device =
            narf_bus::dma::configure_masked(device, u64::MAX).map_err(|_| Mlx5Error::CmdqAlloc)?;

        // SAFETY: caller-authority over the device.
        let mmio = unsafe { map_bar(device, 0) }.map_err(|_| Mlx5Error::BarMapFailed)?;

        wait_initialized(&mmio)?;

        // Snapshot the init segment region. We do byte-by-byte reads
        // so the BE byte order is preserved exactly as the PRM lays
        // it out.
        let mut raw = [0u8; INIT_SEGMENT_LEN];
        for (i, b) in raw.iter_mut().enumerate() {
            // SAFETY: identity-mapped MMIO; offset `i` is bounded by
            // `INIT_SEGMENT_LEN`, the documented init-segment window in BAR0.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            *b = unsafe { mmio.read8(i as u64) };
        }
        let segment = decode_init_segment(&raw);

        // Stage 3: cmdq allocation + register programming.
        let cmdq = dma_device
            .alloc_coherent(STAGE3_CMDQ_PAGE_LEN, DomainId::DRIVER_0)
            .map_err(|_| Mlx5Error::CmdqAlloc)?;
        let cmdq_phys = cmdq.dma_addr().raw();
        program_cmdq_registers(&mmio, cmdq_phys, STAGE3_CMDQ_LOG_SIZE);

        let (hca, tx_cons) = Self::assemble(dma_device, mmio, segment, cmdq, device.addr);
        let hca = Arc::new(hca);

        // Stage 17: build the datapath (EQ/CQ/QP + steering + buffer
        // pools + posted recvs) BEFORE spawning the pumps, so a
        // pump never runs against a half-built datapath and a setup
        // failure leaves no spinning pump behind — bring_up fails
        // and probe reports BadDevice with nothing retained.
        hca.setup_datapath()?;

        // Spawn pumps
        spawn_pumps(hca.clone(), tx_cons);

        // Return the `Arc` directly: unwrapping it back to `Self`
        // (the old `Arc::try_unwrap` tail) always failed — the pump
        // tasks above hold clones, so the refcount is above 1 and
        // probe could never bind even the first HCA. e1000's
        // bring_up documents the same trap (e1000.rs, bring_up
        // step 9 comment).
        Ok(hca)
    }

    /// A controller without a datapath, and the ring its TX pump reads.
    fn assemble(
        dma_device: narf_io::DmaDevice,
        mmio: MmioRegion,
        segment: InitSegment,
        cmdq: DmaBuffer,
        addr: narf_bus::BusAddr,
    ) -> (Self, Consumer<Frame, TX_RING_N>) {
        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
        let hca = Self {
            dma_device,
            mmio,
            segment,
            cmdq,
            next_token: IrqSafeSpinLock::new(1),
            nop_selftest: IrqSafeSpinLock::new(None),
            eqs: IrqSafeSpinLock::new(Vec::new()),
            cqs: IrqSafeSpinLock::new(Vec::new()),
            uars: IrqSafeSpinLock::new(Vec::new()),
            pds: IrqSafeSpinLock::new(Vec::new()),
            qps: IrqSafeSpinLock::new(Vec::new()),
            uar_base: UAR_BASE_DEFAULT,
            addr,
            nic_state: IrqSafeSpinLock::new(NicCachedState::default()),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
            datapath: IrqSafeSpinLock::new(None),
            rx_ipc_prod: IrqSafeSpinLock::new(Some(rx_prod)),
            ifname: crate::publish::IfName::new(),
            drain_gate: narf_net::napi::PollGate::new(),
        };
        (hca, tx_cons)
    }

    /// `mlx5_suspend`: give every firmware object back, so that the HCA
    /// reads and writes no memory while the system sleeps. When a command
    /// fails the buffers stay allocated and [`Self::resume`] does not start
    /// the device again.
    pub fn suspend(&self) -> Result<(), Mlx5Error> {
        let _stopped = self.drain_gate.stop();
        crate::publish::publish_link(
            self.ifname(),
            crate::publish::LinkSample::carrier_only(false),
        );
        let Some(dp) = self.datapath.lock().take() else {
            return Ok(());
        };
        // The endpoints go before the queue pair that they name.
        let steering = self
            .issue_command_inline(CmdOp::DestroyTir, dp.tirn, &[])
            .and_then(|_| self.issue_command_inline(CmdOp::DestroyTis, dp.tisn, &[]))
            .map(|_| ());
        let queues = self.teardown_all_queues();
        let regions = self
            .destroy_mkey(dp.rx_lkey)
            .and_then(|()| self.destroy_mkey(dp.tx_lkey));
        let owners = self.teardown_all();
        let result = steering.and(queues).and(regions).and(owners);
        if result.is_err() {
            // The device may still write to the pools.
            core::mem::forget(dp);
        }
        result
    }

    /// `mlx5_resume`: hand the command queue over again and build a new
    /// datapath.
    pub fn resume(&self) -> Result<(), Mlx5Error> {
        let _stopped = self.drain_gate.stop();
        if self.datapath_ready() {
            return Ok(());
        }
        if self.qp_count() + self.cq_count() + self.eq_count() != 0 {
            return Err(Mlx5Error::Other("mlx5 queues outlived the suspend"));
        }
        wait_initialized(&self.mmio)?;
        program_cmdq_registers(&self.mmio, self.cmdq.dma_addr().raw(), STAGE3_CMDQ_LOG_SIZE);
        self.setup_datapath()?;
        crate::publish::publish_link(
            self.ifname(),
            crate::publish::LinkSample::carrier_only(self.nic_state().link_up),
        );
        Ok(())
    }

    /// Stage 12: refresh the cached MAC + MTU off the live HCA.
    pub fn refresh_nic_state(&self) -> Result<NicCachedState, Mlx5Error> {
        let ctx = self.query_nic_vport_context()?;
        let state = NicCachedState {
            mac: ctx.permanent_mac(),
            mtu: ctx.mtu(),
            link_up: true,
        };
        *self.nic_state.lock() = state;
        Ok(state)
    }

    /// Stage 12: snapshot of the cached NIC state.
    pub fn nic_state(&self) -> NicCachedState {
        *self.nic_state.lock()
    }

    /// Stage 4 self-check: post a single NOP through the live cmdq
    /// transport. Records the result on the driver so callers can
    /// query it later via `nop_selftest()`. Idempotent — each call
    /// re-runs the NOP and overwrites the stored result. Takes
    /// `&self` (the result lives behind a lock) so probe can run it
    /// through the shared `Arc` after `bring_up` spawns the pumps.
    pub fn run_nop_selftest(&self) -> Result<(), Mlx5Error> {
        let r = self.issue_command_inline(CmdOp::Nop, 0, &[]).map(|_| ());
        *self.nop_selftest.lock() = Some(r.clone());
        r
    }

    /// Latest stored NOP self-test outcome, or `None` if it was
    /// never run.
    pub fn nop_selftest(&self) -> Option<Result<(), Mlx5Error>> {
        self.nop_selftest.lock().clone()
    }

    /// Issue an inline-mode command (≤8 B input, ≤8 B output) to slot
    /// 0 of the cmdq, ring the doorbell, poll for completion, and
    /// decode the inline response. Used by Stage 3 to bring up NOP
    /// and any other small synchronous command.
    pub fn issue_command_inline(
        &self,
        op: CmdOp,
        input_modifier: u32,
        inline_input: &[u8],
    ) -> Result<CmdResponse, Mlx5Error> {
        let token = {
            let mut tok = self.next_token.lock();
            let v = *tok;
            *tok = tok.wrapping_add(1);
            v
        };
        let cqe = build_cqe_inline(op, input_modifier, inline_input, token)
            .map_err(Mlx5Error::CmdBuild)?;

        // Write the CQE bytes into slot 0 of the cmdq DMA buffer.
        let slot_phys = self.cmdq.dma_addr().raw();
        // SAFETY: identity-mapped DMA; cmdq is exclusively owned by
        // this driver.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            for (i, &b) in cqe.iter().enumerate() {
                core::ptr::write_volatile(self.cmdq.cpu_mut_ptr_at::<u8>(i as u64), b);
            }
        }
        dma_wmb();

        // Ring the cmd_dbell doorbell with bit 0 set (slot 0).
        self.ring_cmd_doorbell(1);

        // Poll the slot's status_own byte until the ownership bit
        // clears. responsive_spin_until ticks sleep_pumps.
        let own_phys = slot_phys + CQE_OFF_STATUS_OWN as u64;
        let done = narf_scheduler::responsive_spin_until(
            // SAFETY: identity-mapped DMA.
            || unsafe { core::ptr::read_volatile((self.cmdq).cpu_ptr_at::<u8>((own_phys) - (self.cmdq).dma_addr().raw())) } & STATUS_OWN_BIT == 0,
            narf_time::Deadline::after_ms(CMD_DEADLINE_MS),
        );
        if !done {
            return Err(Mlx5Error::CmdTimeout);
        }
        // Read the response only after the ownership bit that completes it.
        dma_rmb();

        // Read the completed CQE back out.
        let mut completed = [0u8; CQE_LEN];
        for (i, b) in completed.iter_mut().enumerate() {
            // SAFETY: `slot_phys` is the identity-mapped DMA-coherent CQE slot
            // allocated for this command; `i < CQE_LEN` keeps the byte read
            // within the slot.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            *b = unsafe { core::ptr::read_volatile(self.cmdq.cpu_ptr_at::<u8>(i as u64)) };
        }
        // Sanity check + decode.
        debug_assert!(is_complete(&completed));
        decode_response(&completed).map_err(Mlx5Error::CmdFailed)
    }

    /// Ring the BAR0+0x18 cmd_dbell register with `slot_mask` — bit
    /// `i` set launches CQE in slot `i`. Field is BE on wire.
    pub fn ring_cmd_doorbell(&self, slot_mask: u32) {
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio
                .write32(ISEG_CMD_DBELL as u64, slot_mask.swap_bytes());
        }
    }

    /// Phys address of the cmdq DMA backing (Stage 3+).
    pub fn cmdq_phys(&self) -> u64 {
        self.cmdq.dma_addr().raw()
    }

    /// Stage 4: issue a command with DMA-mailbox input and output.
    /// Allocates an N-block input chain + an M-block output chain,
    /// posts the CQE pointing at the head of each, polls for
    /// completion, and returns the raw output bytes.
    ///
    /// `output_len` is the firmware-declared byte count to read back;
    /// we trust caller-provided bounds (the FW writes exactly that
    /// many bytes — extra block storage is left zero).
    pub fn issue_command_with_mailboxes(
        &self,
        op: CmdOp,
        input_modifier: u32,
        input: &[u8],
        output_len: usize,
    ) -> Result<Vec<u8>, Mlx5Error> {
        let token = {
            let mut tok = self.next_token.lock();
            let v = *tok;
            *tok = tok.wrapping_add(1);
            v
        };
        let n_in = mailbox::block_count_for(input.len());
        let n_out = mailbox::block_count_for(output_len);

        // Allocate per-block DMA pages (one block per page is
        // wasteful but simplifies alignment + safety; mailbox blocks
        // must be 512-B aligned and a fresh page is page-aligned).
        let mut in_blocks: Vec<DmaBuffer> = Vec::with_capacity(n_in);
        let mut out_blocks: Vec<DmaBuffer> = Vec::with_capacity(n_out);
        for _ in 0..n_in {
            in_blocks.push(
                self.dma_device
                    .alloc_coherent(4096, DomainId::DRIVER_0)
                    .map_err(|_| Mlx5Error::CmdqAlloc)?,
            );
        }
        for _ in 0..n_out {
            out_blocks.push(
                self.dma_device
                    .alloc_coherent(4096, DomainId::DRIVER_0)
                    .map_err(|_| Mlx5Error::CmdqAlloc)?,
            );
        }
        let in_phys: Vec<u64> = in_blocks.iter().map(|b| b.dma_addr().raw()).collect();
        let out_phys: Vec<u64> = out_blocks.iter().map(|b| b.dma_addr().raw()).collect();

        // Populate input mailbox blocks.
        let in_data = mailbox::write_input_chain(input, &in_phys, token);
        for (block, dma) in in_data.iter().zip(in_blocks.iter()) {
            // SAFETY: identity-mapped DMA; driver-owned buffer.
            unsafe {
                for (i, &b) in block.iter().enumerate() {
                    core::ptr::write_volatile(dma.cpu_mut_ptr_at::<u8>(i as u64), b);
                }
            }
        }
        // Output blocks: zero them so any "left untouched" bytes
        // read back as 0 rather than stale DMA contents.
        for dma in out_blocks.iter() {
            // SAFETY: identity-mapped DMA; driver-owned buffer.
            unsafe {
                for i in 0..MAILBOX_BLOCK_LEN {
                    core::ptr::write_volatile(dma.cpu_mut_ptr_at::<u8>(i as u64), 0);
                }
            }
        }
        // Stitch output-block chain pointers (FW reads the chain to
        // know where to deposit each segment of output).
        for i in 0..n_out {
            let next = if i + 1 < n_out { out_phys[i + 1] } else { 0 };
            // Write next-pointer at offset 0x1F0 / 0x1F4 (BE).
            let h = (next >> 32) as u32;
            let l = (next & 0xFFFF_FFFF) as u32;
            // SAFETY: identity-mapped DMA; offsets within block.
            unsafe {
                // The output mailbox has separate CPU and device views.
                for (j, &b) in h.to_be_bytes().iter().enumerate() {
                    core::ptr::write_volatile(
                        out_blocks[i].cpu_mut_ptr_at::<u8>(0x1F0 + j as u64),
                        b,
                    );
                }
                for (j, &b) in l.to_be_bytes().iter().enumerate() {
                    core::ptr::write_volatile(
                        out_blocks[i].cpu_mut_ptr_at::<u8>(0x1F4 + j as u64),
                        b,
                    );
                }
            }
        }

        // Build + post the CQE.
        let cqe = build_cqe_with_mailboxes(
            op,
            input_modifier,
            in_phys[0],
            input.len() as u32,
            out_phys[0],
            output_len as u32,
            token,
        );
        let slot_phys = self.cmdq.dma_addr().raw();
        // SAFETY: identity-mapped DMA cmdq, exclusively owned.
        unsafe {
            for (i, &b) in cqe.iter().enumerate() {
                core::ptr::write_volatile(self.cmdq.cpu_mut_ptr_at::<u8>(i as u64), b);
            }
        }
        dma_wmb();
        self.ring_cmd_doorbell(1);

        // Poll for completion.
        // Poll until ownership clears. responsive_spin_until ticks
        // sleep_pumps.
        let own_phys = slot_phys + CQE_OFF_STATUS_OWN as u64;
        let done = narf_scheduler::responsive_spin_until(
            // SAFETY: identity-mapped DMA.
            || unsafe { core::ptr::read_volatile((self.cmdq).cpu_ptr_at::<u8>((own_phys) - (self.cmdq).dma_addr().raw())) } & STATUS_OWN_BIT == 0,
            narf_time::Deadline::after_ms(CMD_DEADLINE_MS),
        );
        if !done {
            return Err(Mlx5Error::CmdTimeout);
        }
        // Read the response only after the ownership bit that completes it.
        dma_rmb();

        // Decode CQE status; even on failure we want to surface
        // exactly what FW reported.
        let mut completed = [0u8; CQE_LEN];
        for (i, b) in completed.iter_mut().enumerate() {
            // SAFETY: `slot_phys` is the identity-mapped DMA-coherent CQE slot
            // for this command; `i < CQE_LEN` bounds the read to the slot.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            *b = unsafe { core::ptr::read_volatile(self.cmdq.cpu_ptr_at::<u8>(i as u64)) };
        }
        debug_assert!(is_complete(&completed));
        let _resp = decode_response(&completed).map_err(Mlx5Error::CmdFailed)?;

        // Read output blocks back into a contiguous Vec.
        let mut blocks: Vec<[u8; MAILBOX_BLOCK_LEN]> = Vec::with_capacity(n_out);
        for dma in out_blocks.iter() {
            let mut block = [0u8; MAILBOX_BLOCK_LEN];
            for (i, b) in block.iter_mut().enumerate() {
                // SAFETY: `phys` is the identity-mapped DMA mailbox-block buffer
                // from `out_blocks`; `i < MAILBOX_BLOCK_LEN` bounds the read to
                // that block.
                // SAFETY: Valid MMIO bounds or trusted driver environment
                *b = unsafe { core::ptr::read_volatile(dma.cpu_ptr_at::<u8>(i as u64)) };
            }
            blocks.push(block);
        }
        Ok(mailbox::read_output_chain(&blocks, output_len))
    }

    /// Stage 7: issue a command whose input rides through a DMA
    /// mailbox chain but whose output fits in the CQE's 8-byte
    /// inline window — much cheaper than `issue_command_with_mailboxes`
    /// when the response is just status + a small ID (CREATE_EQ /
    /// CREATE_CQ / ALLOC_PD return wire IDs in the
    /// `output_modifier` field of the inline response).
    pub fn issue_command_with_input_mailbox(
        &self,
        op: CmdOp,
        input_modifier: u32,
        input: &[u8],
    ) -> Result<CmdResponse, Mlx5Error> {
        let token = {
            let mut tok = self.next_token.lock();
            let v = *tok;
            *tok = tok.wrapping_add(1);
            v
        };
        let n_in = mailbox::block_count_for(input.len());
        let mut in_blocks: Vec<DmaBuffer> = Vec::with_capacity(n_in);
        for _ in 0..n_in {
            in_blocks.push(
                self.dma_device
                    .alloc_coherent(4096, DomainId::DRIVER_0)
                    .map_err(|_| Mlx5Error::CmdqAlloc)?,
            );
        }
        let in_phys: Vec<u64> = in_blocks.iter().map(|b| b.dma_addr().raw()).collect();
        let in_data = mailbox::write_input_chain(input, &in_phys, token);
        for (block, dma) in in_data.iter().zip(in_blocks.iter()) {
            // SAFETY: identity-mapped DMA; driver-owned buffer.
            unsafe {
                for (i, &b) in block.iter().enumerate() {
                    core::ptr::write_volatile(dma.cpu_mut_ptr_at::<u8>(i as u64), b);
                }
            }
        }
        // Build the CQE: input mailbox set, output mailbox = 0, len = 0.
        let cqe = build_cqe_with_mailboxes(
            op,
            input_modifier,
            in_phys[0],
            input.len() as u32,
            /* output_mb_phys */ 0,
            /* output_len */ 0,
            token,
        );
        let slot_phys = self.cmdq.dma_addr().raw();
        // SAFETY: identity-mapped cmdq DMA.
        unsafe {
            for (i, &b) in cqe.iter().enumerate() {
                core::ptr::write_volatile(self.cmdq.cpu_mut_ptr_at::<u8>(i as u64), b);
            }
        }
        dma_wmb();
        self.ring_cmd_doorbell(1);

        let own_phys = slot_phys + CQE_OFF_STATUS_OWN as u64;
        let done = narf_scheduler::responsive_spin_until(
            // SAFETY: identity-mapped DMA.
            || unsafe { core::ptr::read_volatile((self.cmdq).cpu_ptr_at::<u8>((own_phys) - (self.cmdq).dma_addr().raw())) } & STATUS_OWN_BIT == 0,
            narf_time::Deadline::after_ms(CMD_DEADLINE_MS),
        );
        if !done {
            return Err(Mlx5Error::CmdTimeout);
        }
        // Read the response only after the ownership bit that completes it.
        dma_rmb();

        let mut completed = [0u8; CQE_LEN];
        for (i, b) in completed.iter_mut().enumerate() {
            // SAFETY: `slot_phys` is the identity-mapped DMA-coherent CQE slot
            // for this command; `i < CQE_LEN` bounds the read to the slot.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            *b = unsafe { core::ptr::read_volatile(self.cmdq.cpu_ptr_at::<u8>(i as u64)) };
        }
        debug_assert!(is_complete(&completed));
        decode_response(&completed).map_err(Mlx5Error::CmdFailed)
    }

    /// Stage 7: live `CREATE_EQ`. Allocates `page_count` 4-KiB DMA
    /// pages for the EQ buffer, hands them to `build_create_eq_input`,
    /// posts the command via the input-mailbox transport, and returns
    /// the firmware-assigned `eq_number` from the inline response.
    /// The backing pages + recorded eq_number live on the driver's
    /// `eqs` registry so they're not dropped while the EQ is live.
    pub fn create_eq(&self, params: eq::EqParams, page_count: usize) -> Result<u32, Mlx5Error> {
        let mut pages: Vec<DmaBuffer> = Vec::with_capacity(page_count);
        for _ in 0..page_count {
            pages.push(
                self.dma_device
                    .alloc_coherent(4096, DomainId::DRIVER_0)
                    .map_err(|_| Mlx5Error::CmdqAlloc)?,
            );
        }
        let phys: Vec<u64> = pages.iter().map(|p| p.dma_addr().raw()).collect();
        let payload = eq::build_create_eq_input(params, &phys).map_err(Mlx5Error::EqBuild)?;
        let resp = self.issue_command_with_input_mailbox(CmdOp::CreateEq, 0, &payload)?;
        // PRM: eq_number rides in the low 24 bits of output_modifier.
        let eq_number = resp.output_modifier & 0x00FF_FFFF;
        self.eqs.lock().push(LiveEq {
            eq_number,
            pages,
            params,
            consumer: 0,
        });
        Ok(eq_number)
    }

    /// Stage 15: pop one async event off `eq_number`. Returns
    /// `Ok(None)` if HW still owns the next slot.
    pub fn poll_eq(&self, eq_number: u32) -> Result<Option<eqe::EqeView>, Mlx5Error> {
        let mut eqs = self.eqs.lock();
        let e = eqs
            .iter_mut()
            .find(|e| e.eq_number == eq_number)
            .ok_or(Mlx5Error::UnknownQp)?;
        let cap = 1u32 << e.params.log_eq_size;
        let off = ((e.consumer % cap) as usize) * eqe::EQE_LEN;
        // Owner byte first, the rest only once software owns the entry.
        let Some(bytes) = eqe::sample(|i| {
            // SAFETY: `pages[0]` is the coherent DMA EQ buffer; `off` is the
            // in-range entry offset and `i < eqe::EQE_LEN`, so the read stays
            // within the EQE.
            unsafe { core::ptr::read_volatile(e.pages[0].cpu_ptr_at::<u8>(off as u64 + i as u64)) }
        }) else {
            return Ok(None);
        };
        let view = eqe::decode_eqe(&bytes);
        e.consumer = e.consumer.wrapping_add(1);
        Ok(Some(view))
    }

    /// Stage 15: arm an EQ — write the EQ doorbell at UAR offset
    /// 0x40 to acknowledge consumed events and (re-)enable
    /// interrupts. PRM-documented value packs eq_number in the
    /// high byte and the consumer index low 24 bits.
    pub fn arm_eq(&self, uar_page: u32, eq_number: u32, consumer: u32) {
        let val = ((eq_number & 0xFF) << 24) | (consumer & 0x00FF_FFFF);
        self.uar_write32(uar_page, 0x40, val);
    }

    /// Stage 7: write a 4-byte BE doorbell into a UAR page. `uar_page`
    /// is the index assigned by `ALLOC_UAR` (Stage 8); `byte_offset`
    /// is the offset within the 4-KiB UAR page. Used by EQ arming
    /// + WQ tail bumps.
    pub fn uar_write32(&self, uar_page: u32, byte_offset: u32, value: u32) {
        let abs = self.uar_base + (uar_page as u64) * 4096 + byte_offset as u64;
        // SAFETY: identity-mapped MMIO; caller asserts uar_page is
        // owned.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            self.mmio.write32(abs, value.swap_bytes());
        }
    }

    /// Number of currently-allocated EQs.
    pub fn eq_count(&self) -> usize {
        self.eqs.lock().len()
    }

    /// Stage 8: live `ALLOC_UAR`. No input data; FW returns the
    /// assigned UAR-page index in `output_modifier` low 24 bits.
    /// Tracked on the driver registry — every alloc'd UAR stays
    /// owned by the driver until a (future) free is added.
    pub fn alloc_uar(&self) -> Result<u32, Mlx5Error> {
        let resp = self.issue_command_inline(CmdOp::AllocUar, 0, &[])?;
        let uar = resp.output_modifier & 0x00FF_FFFF;
        self.uars.lock().push(uar);
        Ok(uar)
    }

    /// Stage 8: live `ALLOC_PD`. No input data; FW returns the
    /// assigned PD number in `output_modifier` low 24 bits.
    pub fn alloc_pd(&self) -> Result<u32, Mlx5Error> {
        let resp = self.issue_command_inline(CmdOp::AllocPd, 0, &[])?;
        let pd = resp.output_modifier & 0x00FF_FFFF;
        self.pds.lock().push(pd);
        Ok(pd)
    }

    /// Stage 8: live `CREATE_CQ`. Allocates `page_count` 4-KiB
    /// DMA-coherent pages for the CQ buffer, builds the CREATE_CQ
    /// payload via `cq::build_create_cq_input`, posts via the
    /// input-mailbox transport, and returns the FW-assigned
    /// `cq_number` (low 24 bits of `output_modifier`). The CQ is
    /// bound to `params.c_eqn` for async events.
    pub fn create_cq(&self, params: cq::CqParams, page_count: usize) -> Result<u32, Mlx5Error> {
        let mut pages: Vec<DmaBuffer> = Vec::with_capacity(page_count);
        for _ in 0..page_count {
            pages.push(
                self.dma_device
                    .alloc_coherent(4096, DomainId::DRIVER_0)
                    .map_err(|_| Mlx5Error::CmdqAlloc)?,
            );
        }
        let phys: Vec<u64> = pages.iter().map(|p| p.dma_addr().raw()).collect();
        let payload = cq::build_create_cq_input(params, &phys).map_err(Mlx5Error::CqBuild)?;
        let resp = self.issue_command_with_input_mailbox(CmdOp::CreateCq, 0, &payload)?;
        let cq_number = resp.output_modifier & 0x00FF_FFFF;
        self.cqs.lock().push(LiveCq {
            cq_number,
            pages,
            params,
            consumer: 0,
        });
        Ok(cq_number)
    }

    /// Number of currently-allocated CQs.
    pub fn cq_count(&self) -> usize {
        self.cqs.lock().len()
    }
    /// Number of currently-allocated UARs.
    pub fn uar_count(&self) -> usize {
        self.uars.lock().len()
    }
    /// Number of currently-allocated PDs.
    pub fn pd_count(&self) -> usize {
        self.pds.lock().len()
    }
    /// Number of currently-allocated QPs.
    pub fn qp_count(&self) -> usize {
        self.qps.lock().len()
    }

    /// Stage 9: live `CREATE_QP`. Allocates `page_count` 4-KiB DMA
    /// pages for the QP buffers (SQ + RQ + doorbell), builds the
    /// CREATE_QP payload via `qp::build_create_qp_input`, posts via
    /// the input-mailbox transport, and returns the FW-assigned
    /// `qp_number` (low 24 bits of `output_modifier`). The newly
    /// created QP starts in the RST state.
    pub fn create_qp(&self, params: qp::QpParams, page_count: usize) -> Result<u32, Mlx5Error> {
        let mut pages: Vec<DmaBuffer> = Vec::with_capacity(page_count);
        for _ in 0..page_count {
            pages.push(
                self.dma_device
                    .alloc_coherent(4096, DomainId::DRIVER_0)
                    .map_err(|_| Mlx5Error::CmdqAlloc)?,
            );
        }
        let phys: Vec<u64> = pages.iter().map(|p| p.dma_addr().raw()).collect();
        let payload = qp::build_create_qp_input(params, &phys).map_err(Mlx5Error::QpBuild)?;
        let resp = self.issue_command_with_input_mailbox(CmdOp::CreateQp, 0, &payload)?;
        let qp_number = resp.output_modifier & 0x00FF_FFFF;
        self.qps.lock().push(LiveQp {
            qp_number,
            pages,
            params,
            state: qp::QpState::Rst,
            sq_tail: 0,
            rq_tail: 0,
        });
        Ok(qp_number)
    }

    /// Stage 9: live `MODIFY_QP` — drive a QP through the documented
    /// state-machine transitions. Each transition maps to a distinct
    /// PRM-documented opcode; `qp_number` rides in `input_modifier`.
    /// On success, the driver's `LiveQp.state` is updated.
    pub fn modify_qp(&self, qp_number: u32, transition: qp::QpTransition) -> Result<(), Mlx5Error> {
        let opcode = match transition {
            qp::QpTransition::ToRst => CmdOp::ToRstQp,
            qp::QpTransition::RstToInit => CmdOp::Rst2InitQp,
            qp::QpTransition::InitToRtr => CmdOp::Init2RtrQp,
            qp::QpTransition::RtrToRts => CmdOp::Rtr2RtsQp,
        };
        // Stage-9 minimal MODIFY_QP: zero-input. Real callers will
        // need to populate the qpc-update mailbox in Stage 10 to
        // hand FW path/MTU/PSN fields; for the state-machine plumbing
        // a zero-input modify is enough to validate the transport.
        let _resp = self.issue_command_inline(opcode, qp_number & 0x00FF_FFFF, &[])?;
        // Update the driver-side state mirror.
        let new_state = match transition {
            qp::QpTransition::ToRst => qp::QpState::Rst,
            qp::QpTransition::RstToInit => qp::QpState::Init,
            qp::QpTransition::InitToRtr => qp::QpState::Rtr,
            qp::QpTransition::RtrToRts => qp::QpState::Rts,
        };
        let mut qps = self.qps.lock();
        if let Some(q) = qps.iter_mut().find(|q| q.qp_number == qp_number) {
            q.state = new_state;
        }
        Ok(())
    }

    /// Look up the driver-side state mirror for a QP. Returns `None`
    /// if the qp_number doesn't match any tracked QP.
    pub fn qp_state(&self, qp_number: u32) -> Option<qp::QpState> {
        self.qps
            .lock()
            .iter()
            .find(|q| q.qp_number == qp_number)
            .map(|q| q.state)
    }

    /// Stage 11: post a SEND through the QP's SQ. Builds the WQE
    /// from `iovecs`, copies it into the SQ slot at the QP's
    /// current `sq_tail`, advances the tail, and rings the SQ
    /// doorbell. Returns the wqe_idx of the posted WQE — callers
    /// use it to correlate with completions in the CQ.
    pub fn post_send(
        &self,
        qp_number: u32,
        opcode: wqe::SendOpcode,
        cqe_req: wqe::CqeRequest,
        iovecs: &[ring::IoVec],
    ) -> Result<u32, Mlx5Error> {
        let mut qps = self.qps.lock();
        let q = qps
            .iter_mut()
            .find(|q| q.qp_number == qp_number)
            .ok_or(Mlx5Error::UnknownQp)?;
        let sq_capacity = 1u32 << q.params.log_sq_size;
        let wqe_idx = q.sq_tail % sq_capacity;
        let wqe_bytes = ring::build_send_wqe(qp_number, wqe_idx as u16, opcode, cqe_req, iovecs)
            .map_err(Mlx5Error::RingBuild)?;
        // SQ starts at offset 0 of the QP buffer.
        let sq_phys = q.pages[0].dma_addr().raw();
        let dst = sq_phys + ring::sq_offset_of(wqe_idx) as u64;
        // SAFETY: identity-mapped DMA, exclusively owned by this QP.
        unsafe {
            for (i, &b) in wqe_bytes.iter().enumerate() {
                core::ptr::write_volatile(
                    (q.pages[0])
                        .cpu_mut_ptr_at::<u8>((dst + i as u64) - (q.pages[0]).dma_addr().raw()),
                    b,
                );
            }
        }
        dma_wmb();
        let uar_page = q.params.uar_page;
        q.sq_tail = q.sq_tail.wrapping_add(1);
        let next_idx = (q.sq_tail % sq_capacity) as u16;
        drop(qps);
        self.ring_sq_doorbell(uar_page, qp_number, next_idx);
        Ok(wqe_idx)
    }

    /// Stage 11: post a RECV onto the QP's RQ. Builds the recv-WQE
    /// from `iovecs`, copies it into the RQ slot, advances the tail,
    /// and bumps the RQ doorbell record. Returns the wqe_idx posted.
    pub fn post_recv(&self, qp_number: u32, iovecs: &[ring::IoVec]) -> Result<u32, Mlx5Error> {
        let mut qps = self.qps.lock();
        let q = qps
            .iter_mut()
            .find(|q| q.qp_number == qp_number)
            .ok_or(Mlx5Error::UnknownQp)?;
        let rq_capacity = 1u32 << q.params.log_rq_size;
        let wqe_idx = q.rq_tail % rq_capacity;
        let wqe_bytes = ring::build_recv_wqe(iovecs).map_err(Mlx5Error::RingBuild)?;
        // RQ region starts after the SQ.
        let qp_phys = q.pages[0].dma_addr().raw();
        let rq_base = qp_phys + ring::sq_size_bytes(q.params.log_sq_size) as u64;
        let dst = rq_base + ring::rq_offset_of(wqe_idx) as u64;
        // SAFETY: identity-mapped DMA, owned by this QP.
        unsafe {
            for (i, &b) in wqe_bytes.iter().enumerate() {
                core::ptr::write_volatile(
                    (q.pages[0])
                        .cpu_mut_ptr_at::<u8>((dst + i as u64) - (q.pages[0]).dma_addr().raw()),
                    b,
                );
            }
        }
        dma_wmb();
        q.rq_tail = q.rq_tail.wrapping_add(1);
        Ok(wqe_idx)
    }

    /// Stage 11: pop one completion off `cq_number`'s ring, if any.
    /// Walks the CQ buffer at the consumer cursor, returns the
    /// decoded `CqeView` if HW has handed it back, and advances the
    /// cursor on the live LiveCq record.
    pub fn poll_cq(&self, cq_number: u32) -> Result<Option<cqe::CqeView>, Mlx5Error> {
        let mut cqs = self.cqs.lock();
        let c = cqs
            .iter_mut()
            .find(|c| c.cq_number == cq_number)
            .ok_or(Mlx5Error::UnknownCq)?;
        let cq_capacity = 1u32 << c.params.log_cq_size;
        let off = ring::cq_offset_of(c.consumer, cq_capacity);
        // Owner byte first, the rest only once software owns the entry.
        let Some(bytes) = cqe::sample(|i| {
            // SAFETY: `pages[0]` is the coherent DMA CQ buffer; `off` is the
            // in-range entry offset and `i < cqe::CQE_LEN`, so the read stays
            // within the CQE.
            unsafe { core::ptr::read_volatile(c.pages[0].cpu_ptr_at::<u8>(off as u64 + i as u64)) }
        }) else {
            return Ok(None);
        };
        let view = cqe::decode_cqe(&bytes);
        c.consumer = c.consumer.wrapping_add(1);
        Ok(Some(view))
    }

    /// Stage 16: destroy a QP. Sends DESTROY_QP and removes the
    /// LiveQp record from the registry — the DMA backing drops
    /// when the LiveQp is freed.
    pub fn destroy_qp(&self, qp_number: u32) -> Result<(), Mlx5Error> {
        let _resp = self.issue_command_inline(CmdOp::DestroyQp, qp_number & 0x00FF_FFFF, &[])?;
        self.qps.lock().retain(|q| q.qp_number != qp_number);
        Ok(())
    }

    /// Stage 16: destroy a CQ.
    pub fn destroy_cq(&self, cq_number: u32) -> Result<(), Mlx5Error> {
        let _resp = self.issue_command_inline(CmdOp::DestroyCq, cq_number & 0x00FF_FFFF, &[])?;
        self.cqs.lock().retain(|c| c.cq_number != cq_number);
        Ok(())
    }

    /// Stage 16: destroy an EQ.
    pub fn destroy_eq(&self, eq_number: u32) -> Result<(), Mlx5Error> {
        let _resp = self.issue_command_inline(CmdOp::DestroyEq, eq_number & 0x00FF_FFFF, &[])?;
        self.eqs.lock().retain(|e| e.eq_number != eq_number);
        Ok(())
    }

    /// Stage 16: release a UAR page back to firmware.
    pub fn dealloc_uar(&self, uar_page: u32) -> Result<(), Mlx5Error> {
        let _resp = self.issue_command_inline(CmdOp::DeallocUar, uar_page & 0x00FF_FFFF, &[])?;
        self.uars.lock().retain(|&u| u != uar_page);
        Ok(())
    }

    /// Stage 16: release a PD back to firmware.
    pub fn dealloc_pd(&self, pd: u32) -> Result<(), Mlx5Error> {
        let _resp = self.issue_command_inline(CmdOp::DeallocPd, pd & 0x00FF_FFFF, &[])?;
        self.pds.lock().retain(|&p| p != pd);
        Ok(())
    }

    /// Stage 15: EQ interrupt handler — drain the EQ ring, dispatch
    /// each EQE, and re-arm the EQ doorbell when done.
    ///
    /// Called from the MSI-X handler registered during `bring_up`.
    /// For each SW-owned EQE at `eq_number`:
    ///
    /// - `CompletionEvent` (type 0x00): the EQE carries a CQ number;
    ///   call the caller-supplied `on_cq_completion` to wake the CQ
    ///   consumer. Linux: `mlx5_eq_comp_int` in `eq.c:106`.
    /// - `PortStateChange` (type 0x09): wake the link-state path.
    ///   Linux: `mlx5_eq_async_int` in `eq.c:191`.
    /// - `CommandInterfaceCompletion` (type 0x0A): wake the command
    ///   channel. Same async handler.
    /// - All other types: record but don't act (async events land in
    ///   a later stage).
    ///
    /// After draining, writes the EQ doorbell at UAR+0x40 to re-arm.
    /// Linux: `eq_update_ci` called at `eq.c:143`/229; doorbell offset
    /// `MLX5_EQ_DOORBELL_OFFSET = 0x40` at `eq.c:35`.
    ///
    /// Returns the number of EQEs consumed.
    pub fn handle_eq_irq(&self, eq_number: u32, on_cq_completion: impl Fn(u32)) -> u32 {
        // Budget cap mirrors Linux's MLX5_EQ_POLLING_BUDGET = 128
        // (eq.c:41) — prevents a livelock if the EQ fills faster than
        // we drain.
        const BUDGET: u32 = 128;
        let mut consumed = 0u32;

        loop {
            if consumed >= BUDGET {
                break;
            }
            match self.poll_eq(eq_number) {
                Ok(Some(view)) => {
                    // Dispatch by event type. Only completion events are
                    // handled in this stage; port-state / cmd-completion /
                    // async are a no-op for now — a follow-up can register a
                    // notifier chain per Linux's `atomic_notifier_call_chain`
                    // at eq.c:217.
                    if let eqe::EventType::CompletionEvent = view.event_type {
                        // CQN decoded from EQE byte 0x38 (BE u32,
                        // low 24 bits). Linux eq.c:125:
                        //   `be32_to_cpu(eqe->data.comp.cqn) & 0xffffff`
                        on_cq_completion(view.cqn);
                    }
                    consumed = consumed.wrapping_add(1);
                }
                // No more SW-owned EQEs; stop.
                Ok(None) => break,
                // EQ not found — nothing to do.
                Err(_) => break,
            }
        }

        // Re-arm: write the EQ consumer-index doorbell at UAR+0x40.
        // PRM-documented value: bits[31:24] = eq_number low byte,
        // bits[23:0] = consumer index. Linux: `eq_update_ci` called
        // after each poll loop at eq.c:143 and eq.c:226.
        // We read the updated consumer index from the live LiveEq
        // record; the lock is already dropped since poll_eq advanced it.
        if consumed > 0 {
            let consumer = {
                let eqs = self.eqs.lock();
                eqs.iter()
                    .find(|e| e.eq_number == eq_number)
                    .map(|e| e.consumer)
                    .unwrap_or(0)
            };
            let uar_page = {
                let eqs = self.eqs.lock();
                eqs.iter()
                    .find(|e| e.eq_number == eq_number)
                    .map(|e| e.params.uar_page)
                    .unwrap_or(0)
            };
            self.arm_eq(uar_page, eq_number, consumer);
        }

        consumed
    }

    /// Stage 15: allocate one MSI-X vector for `eq_number` and wire
    /// it into the mlx5 EQ. The EQ's `intr_vector` field must already
    /// be set to `irq_vector` when `create_eq` was called.
    ///
    /// NARF MSI-X path mirrors Linux's `mlx5_irq_alloc` +
    /// `request_irq` sequence: `enable_msix` → `alloc_vector` →
    /// `activate_vector` → `enable`, then the control IRQ's
    /// `irq_set_affinity_and_hint`. Linux ref: `pci_irq.c`'s
    /// `mlx5_ctrl_irq_request` / `mlx5_irq_alloc` and `create_map_eq`
    /// at `eq.c:286`, `eq.c:321`: `eq->irqn = pci_irq_vector(dev->pdev,
    /// vecidx)`.
    ///
    /// Pattern follows igc's `try_enable_msix`: call
    /// `narf_interrupts::vector::alloc()` for the IRQ vector number,
    /// `alloc_vector()` for the MSI-X table slot, then
    /// `activate_vector(slot, irq_vec, None)` → `enable()`.
    ///
    /// Returns `Ok(irq_vector)` on success, `Err` if the MSI-X table
    /// can't be set up (e.g. device is in legacy-IRQ mode).
    pub fn alloc_eq_msix_vector(
        cap: &narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
        device: &narf_bus::BusDevice,
    ) -> Result<u8, Mlx5Error> {
        use narf_bus::enable_msix;
        // Allocate a system-wide IRQ vector number from the NARF
        // interrupt vector allocator.
        let irq_vec =
            narf_interrupts::vector::alloc().map_err(|_| Mlx5Error::Other("vector alloc"))?;
        let mut table = enable_msix(cap, device).map_err(|_| Mlx5Error::Other("msix setup"))?;
        // Reserve a slot in the MSI-X table (monotonic per-table alloc).
        let _slot = table
            .alloc_vector()
            .ok_or(Mlx5Error::Other("msix alloc_vector"))?;
        // Table slot 0 is Linux's control IRQ (completion vectors start at
        // `MLX5_IRQ_VEC_COMP_BASE` = 1), allocated by
        // `pci_alloc_irq_vectors(.., PCI_IRQ_MSIX)` with no affinity: the
        // interrupt core places it at `request_irq`.
        // SAFETY: `table` is the MSI-X table mapped from this device's MSI-X
        // BAR by `enable_msix`; slot 0 was just reserved via `alloc_vector`,
        // so activating/enabling it writes only registers this driver owns.
        unsafe {
            table
                .activate_vector(0, irq_vec, None)
                .map_err(|_| Mlx5Error::Other("msix activate_vector"))?;
            table
                .enable()
                .map_err(|_| Mlx5Error::Other("msix enable"))?;
        }
        // `mlx5_ctrl_irq_request`: the control IRQ's mask is every online
        // CPU, or the first online one when the PF pool holds that vector
        // alone (`!pool->xa_num_irqs.max`: one MSI-X vector), which
        // `mlx5_irq_alloc` applies after `request_irq` with
        // `irq_set_affinity_and_hint`.
        let online = narf_lib::smp::online_bitmap();
        let mask = match online.first() {
            Some(first) if table.size() <= 1 => narf_lib::cpumask::CpuMask::single(first),
            _ => online,
        };
        let _ = narf_interrupts::affinity::irq_set_affinity_and_hint(irq_vec, Some(&mask));
        Ok(irq_vec)
    }

    /// Stage 16: orderly tear-down — destroy every tracked QP/CQ/EQ
    /// and free every PD/UAR. Used by driver-shutdown paths and for
    /// re-bring-up scenarios. Errors are surfaced via the return,
    /// but the driver still tries to free everything.
    pub fn teardown_all(&self) -> Result<(), Mlx5Error> {
        let mut last_err = self.teardown_all_queues();
        let pds: Vec<u32> = self.pds.lock().clone();
        for pd in pds {
            if let Err(e) = self.dealloc_pd(pd) {
                last_err = Err(e);
            }
        }
        let uars: Vec<u32> = self.uars.lock().clone();
        for u in uars {
            if let Err(e) = self.dealloc_uar(u) {
                last_err = Err(e);
            }
        }
        last_err
    }

    /// The queue pairs, then the queues that they complete to.
    fn teardown_all_queues(&self) -> Result<(), Mlx5Error> {
        let mut last_err: Result<(), Mlx5Error> = Ok(());
        let qpns: Vec<u32> = self.qps.lock().iter().map(|q| q.qp_number).collect();
        for qpn in qpns {
            if let Err(e) = self.destroy_qp(qpn) {
                last_err = Err(e);
            }
        }
        let cqns: Vec<u32> = self.cqs.lock().iter().map(|c| c.cq_number).collect();
        for cqn in cqns {
            if let Err(e) = self.destroy_cq(cqn) {
                last_err = Err(e);
            }
        }
        let eqns: Vec<u32> = self.eqs.lock().iter().map(|e| e.eq_number).collect();
        for eqn in eqns {
            if let Err(e) = self.destroy_eq(eqn) {
                last_err = Err(e);
            }
        }
        last_err
    }

    /// Stage 14: create a TIR (RX endpoint). Returns the
    /// FW-assigned `tirn`.
    pub fn create_tir(&self, params: steering::TirParams) -> Result<u32, Mlx5Error> {
        let payload = steering::build_create_tir_input(params);
        let resp = self.issue_command_with_input_mailbox(CmdOp::CreateTir, 0, &payload)?;
        Ok(resp.output_modifier & 0x00FF_FFFF)
    }

    /// Stage 14: create a TIS (TX endpoint). Returns the
    /// FW-assigned `tisn`.
    pub fn create_tis(&self, params: steering::TisParams) -> Result<u32, Mlx5Error> {
        let payload = steering::build_create_tis_input(params);
        let resp = self.issue_command_with_input_mailbox(CmdOp::CreateTis, 0, &payload)?;
        Ok(resp.output_modifier & 0x00FF_FFFF)
    }

    /// Stage 14: create an RQT (RX queue table for RSS). Returns
    /// the FW-assigned `rqtn`.
    pub fn create_rqt(&self, params: steering::RqtParams, rqs: &[u32]) -> Result<u32, Mlx5Error> {
        let payload = steering::build_create_rqt_input(params, rqs).map_err(Mlx5Error::RqtBuild)?;
        let resp = self.issue_command_with_input_mailbox(CmdOp::CreateRqt, 0, &payload)?;
        Ok(resp.output_modifier & 0x00FF_FFFF)
    }

    /// Stage 13: register a memory region. Returns the L_KEY for
    /// use in WQE pointer-data segments. The DMA pages remain
    /// owned by the caller.
    pub fn create_mkey(&self, params: mkey::MkeyParams, pages: &[u64]) -> Result<u32, Mlx5Error> {
        let payload = mkey::build_create_mkey_input(params, pages).map_err(Mlx5Error::MkeyBuild)?;
        let resp = self.issue_command_with_input_mailbox(CmdOp::CreateMkey, 0, &payload)?;
        let mkey_index = resp.output_modifier & 0x00FF_FFFF;
        Ok(mkey::lkey_for(mkey_index))
    }

    /// Stage 13: release a memory region by L_KEY. Stage 13 sends
    /// the destroy command but doesn't track keys on the driver
    /// (Stage 16 wires the registry alongside the other destroy
    /// paths).
    pub fn destroy_mkey(&self, l_key: u32) -> Result<(), Mlx5Error> {
        let mkey_index = l_key >> 8;
        let _resp = self.issue_command_inline(CmdOp::DestroyMkey, mkey_index & 0x00FF_FFFF, &[])?;
        Ok(())
    }

    /// Stage 12: read the per-vport NIC context — MAC + MTU.
    pub fn query_nic_vport_context(&self) -> Result<vport::NicVportContext, Mlx5Error> {
        let bytes = self.issue_command_with_mailboxes(
            CmdOp::QueryNicVportContext,
            0,
            &[],
            vport::VPORT_CTX_LEN,
        )?;
        vport::NicVportContext::from_bytes(bytes).map_err(|_| Mlx5Error::VportDecode)
    }

    /// Stage 12: write the vport's MTU.
    pub fn set_mtu(&self, mtu: u32) -> Result<(), Mlx5Error> {
        let payload = vport::build_set_mtu_payload(mtu);
        // op_mod 1 rides in the low half of input_modifier.
        let _resp = self.issue_command_with_input_mailbox(
            CmdOp::ModifyNicVportContext,
            /* op_mod */ 1,
            &payload,
        )?;
        Ok(())
    }

    /// Stage 10: ring the SQ doorbell for `qp_number`. UAR offset
    /// 0x800 is the documented PRM SQ-doorbell offset within a UAR
    /// page; the value carries the wqe_idx of the next-to-post WQE
    /// + the qp_num. PRM §11.4.4.
    pub fn ring_sq_doorbell(&self, uar_page: u32, qp_number: u32, wqe_idx: u16) {
        // Doorbell value: bits[31:8] = qp_num, bits[7:0] = wqe_idx
        // low byte. Some HCAs use a 16-bit wqe_idx — Stage 10 stays
        // with the documented 8-bit form for SEND.
        let val = ((qp_number & 0x00FF_FFFF) << 8) | (wqe_idx as u32 & 0xFF);
        self.uar_write32(uar_page, 0x800, val);
    }

    /// Stage 5: typed wrapper around QUERY_HCA_CAP(GeneralDevice).
    /// Returns the decoded view; callers needing fields beyond the
    /// Stage-5 subset go through `caps::HcaGeneralCaps::raw()`.
    pub fn query_general_caps(&self, current: bool) -> Result<caps::HcaGeneralCaps, Mlx5Error> {
        let bytes = self.query_hca_cap(HcaCapGroup::GeneralDevice, current)?;
        caps::HcaGeneralCaps::from_bytes(bytes)
            .map_err(|_| Mlx5Error::CmdFailed(CmdError::NotComplete))
    }

    /// Stage 5: typed wrapper around QUERY_HCA_CAP(EthernetOffload).
    pub fn query_ethernet_offload_caps(
        &self,
        current: bool,
    ) -> Result<caps::EthernetOffloadCaps, Mlx5Error> {
        let bytes = self.query_hca_cap(HcaCapGroup::EthernetOffload, current)?;
        caps::EthernetOffloadCaps::from_bytes(bytes)
            .map_err(|_| Mlx5Error::CmdFailed(CmdError::NotComplete))
    }

    /// Stage 4: issue `QUERY_HCA_CAP` for a chosen capability group
    /// and return the raw response bytes. Decoding the structured
    /// fields lands in Stage 5.
    pub fn query_hca_cap(&self, group: HcaCapGroup, current: bool) -> Result<Vec<u8>, Mlx5Error> {
        // Op modifier per PRM §15.2.1: bits [15:1] = cap group, bit
        // [0] = 0 (max) / 1 (current).
        let op_mod = (group as u16) << 1 | if current { 1 } else { 0 };
        // op_mod is the low 16 bits of the input_modifier dword (CQE
        // +0x16, `query_hca_cap_in.op_mod`); the high 16 bits are
        // reserved and stay zero.
        let input_modifier = op_mod as u32;
        // QUERY_HCA_CAP general-cap output is documented at 0x1000
        // bytes (4 KiB → 9 mailbox blocks). Reserve that and let
        // Stage-5 trim to what's actually meaningful.
        const HCA_CAP_OUTPUT_LEN: usize = 0x1000;
        self.issue_command_with_mailboxes(
            CmdOp::QueryHcaCap,
            input_modifier,
            &[],
            HCA_CAP_OUTPUT_LEN,
        )
    }

    pub fn fw_rev(&self) -> (u16, u16, u16) {
        (
            self.segment.fw_rev_major,
            self.segment.fw_rev_minor,
            self.segment.fw_rev_subminor,
        )
    }

    pub fn cmd_interface_rev(&self) -> u16 {
        self.segment.cmd_interface_rev
    }

    pub fn cmdq_addr(&self) -> u64 {
        self.segment.cmdq_addr
    }

    pub fn cmdq_log_size(&self) -> u8 {
        self.segment.cmdq_log_size
    }

    pub fn segment(&self) -> &InitSegment {
        &self.segment
    }

    /// Read a raw 4-byte field from BAR0 (BE on wire). Used by
    /// later-stage code; exposed here so smokes can prod the live
    /// device through the same accessor.
    pub fn read_be32(&self, off: u64) -> u32 {
        // SAFETY: identity-mapped MMIO.
        let v = unsafe { self.mmio.read32(off) };
        v.swap_bytes()
    }
}

// ── Stage 17: Ethernet datapath ─────────────────────────────────────

impl Mlx5Hca {
    /// Published `eth%d` name, or `"mlx5"` before probe publishes
    /// one (the pre-publication fallback the frame-ring registry
    /// has always seen).
    pub fn ifname(&self) -> &'static str {
        let name = self.ifname.get();
        if name.is_empty() {
            "mlx5"
        } else {
            name
        }
    }

    /// `true` once `setup_datapath` has built the queues + pools.
    pub fn datapath_ready(&self) -> bool {
        self.datapath.lock().is_some()
    }

    /// Build the Ethernet datapath, in dependency order:
    ///
    /// 1. UAR + PD.
    /// 2. EQ (polling only — `intr_vector` 0, no MSI-X bound yet)
    ///    and a CQ bound to it.
    /// 3. A Raw-Ethernet QP on that CQ, driven RST → INIT → RTR →
    ///    RTS via the Stage-9 zero-input `MODIFY_QP` form.
    /// 4. Steering endpoints: a TIS for TX and a direct TIR for RX
    ///    (inline RQN = this QP; no RQT — single-queue, no RSS).
    /// 5. RX pool (`MLX5_RQ_N` slots) + TX staging pool
    ///    (`MLX5_TX_STAGE_N` slots), each covered by one mkey.
    /// 6. Post one recv WQE per RQ slot so the RQ starts full.
    ///
    /// Runs in `bring_up`, before the pumps spawn. On any failure
    /// the caller fails bring_up; objects created so far stay
    /// registered on the driver (their DMA drops with the `Arc`),
    /// but no pump ever runs against the half-built datapath.
    ///
    /// Known remainders (see the spec changelog): RX steering on
    /// silicon also needs a flow-table root + rule — Stage 14 has
    /// no builder for either, so this wires TIR/TIS/RQT only; and
    /// `post_recv` advances the software RQ tail without writing
    /// an RQ doorbell record (no in-tree layout for it yet).
    fn setup_datapath(&self) -> Result<(), Mlx5Error> {
        let uar = self.alloc_uar()?;
        let pd = self.alloc_pd()?;
        let eq_number = self.create_eq(
            eq::EqParams {
                log_eq_size: MLX5_LOG_EQ_SIZE,
                uar_page: uar,
                intr_vector: 0,
                log_page_size: MLX5_LOG_PAGE_SIZE,
            },
            1,
        )?;
        let c_eqn =
            u8::try_from(eq_number).map_err(|_| Mlx5Error::Other("mlx5 eq number exceeds u8"))?;
        let cq_number = self.create_cq(
            cq::CqParams {
                log_cq_size: MLX5_LOG_CQ_SIZE,
                uar_page: uar,
                log_page_size: MLX5_LOG_PAGE_SIZE,
                c_eqn,
            },
            1,
        )?;
        let qp_number = self.create_qp(
            qp::QpParams {
                qp_type: qp::QpType::RawEthernet,
                pd,
                cqn_snd: cq_number,
                cqn_rcv: cq_number,
                log_sq_size: MLX5_LOG_SQ_SIZE,
                log_rq_size: MLX5_LOG_RQ_SIZE,
                log_page_size: MLX5_LOG_PAGE_SIZE,
                uar_page: uar,
            },
            1,
        )?;
        self.modify_qp(qp_number, qp::QpTransition::RstToInit)?;
        self.modify_qp(qp_number, qp::QpTransition::InitToRtr)?;
        self.modify_qp(qp_number, qp::QpTransition::RtrToRts)?;
        let tisn = self.create_tis(steering::TisParams {
            priority: 0,
            transport_domain: 0,
        })?;
        let tirn = self.create_tir(steering::TirParams {
            disp_type: steering::TIR_DISP_DIRECT,
            inline_rqn: qp_number,
            transport_domain: 0,
        })?;
        let rx_pool = self
            .dma_device
            .alloc_coherent(MLX5_RQ_N * MLX5_RX_SLOT_LEN, DomainId::DRIVER_0)
            .map_err(|_| Mlx5Error::NoMemory)?;
        let rx_lkey = self.register_pool(&rx_pool, pd)?;
        let tx_pool = self
            .dma_device
            .alloc_coherent(MLX5_TX_STAGE_N * MLX5_TX_SLOT_LEN, DomainId::DRIVER_0)
            .map_err(|_| Mlx5Error::NoMemory)?;
        let tx_lkey = self.register_pool(&tx_pool, pd)?;
        *self.datapath.lock() = Some(DatapathState {
            qp_number,
            cq_number,
            tisn,
            tirn,
            rx_lkey,
            tx_lkey,
            rx_pool,
            tx_pool,
            tx_slots: TxSlotPool::new(),
        });
        for slot in 0..MLX5_RQ_N {
            self.repost_recv(qp_number, slot)?;
        }
        Ok(())
    }

    /// Register one buffer pool under a single mkey (Stage 13
    /// physical-address form): `start_addr` is the pool's CPU VA,
    /// the PA list is the per-page device address. Returns the
    /// L_KEY WQE data segments carry.
    fn register_pool(&self, pool: &DmaBuffer, pd: u32) -> Result<u32, Mlx5Error> {
        let pages: Vec<u64> = (0..pool.len().div_ceil(4096))
            .map(|i| pool.dma_addr_at((i * 4096) as u64).raw())
            .collect();
        self.create_mkey(
            mkey::MkeyParams {
                pd,
                access: mkey::MKC_ACCESS_LOCAL_WRITE | mkey::MKC_ACCESS_LOCAL_READ,
                start_addr: pool.cpu_ptr::<u8>() as u64,
                length: pool.len() as u64,
                log_page_size: 12,
            },
            &pages,
        )
    }

    /// Post one recv WQE for RX pool slot `slot` (repost after a
    /// completion, or the initial fill from `setup_datapath`).
    /// RQ completions arrive in RQ order, so reposting one recv
    /// per completion keeps the ring full with the reposted index
    /// tracking the completed one.
    fn repost_recv(&self, qp_number: u32, slot: usize) -> Result<(), Mlx5Error> {
        let (va, lkey) = {
            let dp = self.datapath.lock();
            let dp = dp
                .as_ref()
                .ok_or(Mlx5Error::Other("mlx5 datapath not set up"))?;
            (dp.rx_slot_va(slot), dp.rx_lkey)
        };
        self.post_recv(
            qp_number,
            &[ring::IoVec {
                va,
                l_key: lkey,
                len: MLX5_RX_SLOT_LEN as u32,
            }],
        )
        .map(|_| ())
    }

    /// Transmit one frame through the datapath — the cookie send
    /// path (`mlx5_send_frame`) and the TX pump share this.
    /// Copies the payload into a free TX staging slot and posts a
    /// `Send` WQE with `AlwaysCqe` so the slot is reclaimed on its
    /// completion. The datapath lock is held across claim + copy +
    /// post + record: the TX CQE cannot be reaped before the
    /// wqe→slot record lands, because reaping takes the same lock.
    /// No offloads are advertised, so the frame goes out plain.
    pub fn transmit(&self, frame: &[u8]) -> Result<(), Mlx5Error> {
        if frame.len() > MLX5_TX_SLOT_LEN {
            return Err(Mlx5Error::FrameTooLarge);
        }
        let mut dp = self.datapath.lock();
        let dp = dp
            .as_mut()
            .ok_or(Mlx5Error::Other("mlx5 datapath not set up"))?;
        let slot = dp.tx_slots.claim().ok_or(Mlx5Error::TxSlotsExhausted)?;
        let slot_va = dp.tx_slot_va(slot);
        // SAFETY: the slot is exclusively ours (claimed above) and
        // `slot_va` names `MLX5_TX_SLOT_LEN` coherent DMA bytes;
        // `frame.len()` is bounded by the slot.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), slot_va as *mut u8, frame.len());
        }
        dma_wmb();
        let qp_number = dp.qp_number;
        let tx_lkey = dp.tx_lkey;
        // `post_send` takes the QP lock (nested under the datapath
        // lock); no path nests the reverse way, so no lock-order
        // cycle exists.
        let wqe_idx = self.post_send(
            qp_number,
            wqe::SendOpcode::Send,
            wqe::CqeRequest::AlwaysCqe,
            &[ring::IoVec {
                va: slot_va,
                l_key: tx_lkey,
                len: frame.len() as u32,
            }],
        )?;
        dp.tx_slots.record(wqe_idx, slot);
        Ok(())
    }

    /// Drain up to `budget` CQEs off the datapath CQ — the single
    /// drain path shared by the async RX pump and the synchronous
    /// `mlx5_rx_pump_step`. TX completions free their staging
    /// slot; RX completions deliver the frame (ring mirror, then
    /// stack) and repost the slot; error completions still retire
    /// their WQE (free / repost) so a bad frame cannot leak its
    /// slot. Returns the number of CQEs handled.
    pub fn drain_datapath(&self, budget: usize) -> usize {
        let Some(_pass) = self.drain_gate.enter() else {
            return 0;
        };
        let snap = {
            let dp = self.datapath.lock();
            dp.as_ref().map(|d| {
                (
                    d.qp_number,
                    d.cq_number,
                    d.rx_lkey,
                    d.rx_pool.cpu_ptr::<u8>() as usize,
                )
            })
        };
        let Some((qp_number, cq_number, rx_lkey, rx_base)) = snap else {
            return 0;
        };
        let mut handled = 0usize;
        while handled < budget {
            let cqe = match self.poll_cq(cq_number) {
                Ok(Some(c)) => c,
                _ => break,
            };
            match classify_cqe(&cqe) {
                CqeClass::TxComplete { wqe_counter } | CqeClass::TxError { wqe_counter } => {
                    let mut dp = self.datapath.lock();
                    if let Some(dp) = dp.as_mut() {
                        dp.tx_slots.release(wqe_counter);
                    }
                }
                CqeClass::RxComplete {
                    wqe_counter,
                    byte_count,
                } => {
                    self.rx_complete(qp_number, rx_base, rx_lkey, wqe_counter, byte_count);
                }
                CqeClass::RxError { wqe_counter } => {
                    let slot = (wqe_counter as usize) % MLX5_RQ_N;
                    let _ = self.repost_recv(qp_number, slot);
                }
                CqeClass::Ignored => {}
            }
            handled += 1;
        }
        handled
    }

    /// Deliver one RX completion: mirror a pristine copy to the
    /// frame ring (a full ring drops the mirror, never the packet),
    /// hand the pool bytes to the kernel stack (synchronous — the
    /// stack may rewrite them in place), then repost the slot.
    /// `byte_count` is clamped to the slot; a zero-length
    /// completion reposts without delivering.
    fn rx_complete(
        &self,
        qp_number: u32,
        rx_base: usize,
        rx_lkey: u32,
        wqe_counter: u16,
        byte_count: u32,
    ) {
        let slot = (wqe_counter as usize) % MLX5_RQ_N;
        let len = (byte_count as usize).min(MLX5_RX_SLOT_LEN);
        let slot_ptr = (rx_base + slot * MLX5_RX_SLOT_LEN) as *const u8;
        if len > 0 {
            if let Ok(buf) = narf_io::alloc_staging(len, DomainId::DRIVER_0) {
                // SAFETY: `slot_ptr` names `MLX5_RX_SLOT_LEN`
                // coherent DMA bytes the HCA just filled; `len` is
                // clamped to the slot.
                unsafe {
                    core::ptr::copy_nonoverlapping(slot_ptr, buf.cpu_mut_ptr_at::<u8>(0), len);
                }
                let frame = Frame::new(buf, len as u32);
                if let Some(prod) = self.rx_ipc_prod.lock().as_mut() {
                    let _ = prod.try_send(frame);
                }
            }
            // SAFETY: same slot bounds as above; `deliver_rx`
            // returns before the slot is reposted below.
            let slot_bytes = unsafe { core::slice::from_raw_parts_mut(slot_ptr as *mut u8, len) };
            crate::publish::deliver_rx(self.ifname(), slot_bytes);
        }
        let _ = self.post_recv(
            qp_number,
            &[ring::IoVec {
                va: slot_ptr as u64,
                l_key: rx_lkey,
                len: MLX5_RX_SLOT_LEN as u32,
            }],
        );
    }
}

/// Arena-backed `DevicePmOps` handle; the controller stays in the
/// plain-`Arc` registry.
struct Mlx5Pm(Arc<Mlx5Hca>);

impl narf_power::device_pm::DevicePmOps for Mlx5Pm {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::suspend(self.0.as_ref())
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::resume(self.0.as_ref())
    }
}

impl narf_power::device_pm::DevicePmOps for Mlx5Hca {
    /// A device that did not follow is unusable, which is no reason to keep
    /// the system awake.
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        let _ = self.suspend();
        Ok(())
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.resume()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
}

/// Poll the initializing register at 0x0FFC until bit 31 clears.
/// Two-second worst case per PRM §1.6. responsive_spin_until ticks
/// sleep_pumps so cursor / serial / audio drain stay alive across the
/// multi-second wait.
fn wait_initialized(mmio: &MmioRegion) -> Result<(), Mlx5Error> {
    let ready = narf_scheduler::responsive_spin_until(
        || {
            // SAFETY: identity-mapped MMIO.
            let v = unsafe { mmio.read32(ISEG_INITIALIZING as u64) };
            // Register is BE on the wire; read32 returns LE-host bytes, so
            // swap.
            (v.swap_bytes() & INITIALIZING_BIT) == 0
        },
        narf_time::Deadline::after_ms(INIT_DEADLINE_MS),
    );
    if ready {
        Ok(())
    } else {
        Err(Mlx5Error::InitTimeout)
    }
}

// ── cmdq register programming ──────────────────────────────────────

/// Program the init-segment's `cmdq_addr_high` (BAR0+0x10) and
/// `cmdq_addr_low_sz` (BAR0+0x14) registers to point firmware at the
/// driver-allocated cmdq backing. Both fields are BE on wire.
///
/// `cmdq_phys` MUST be ≥ 4-KiB aligned (the low 12 bits are reserved
/// in the register and discarded — page-aligned DMA satisfies that).
/// `log_size` is packed into the low 4 bits of the low register.
pub(crate) fn program_cmdq_registers(mmio: &MmioRegion, cmdq_phys: u64, log_size: u8) {
    let high = (cmdq_phys >> 32) as u32;
    let low_aligned = (cmdq_phys as u32) & 0xFFFF_F000;
    let low_sz = low_aligned | ((log_size as u32) & 0xF);
    // SAFETY: identity-mapped MMIO; offsets bounded; caller has
    // exclusive ownership of the device.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        mmio.write32(ISEG_CMDQ_ADDR_HIGH as u64, high.swap_bytes());
        mmio.write32(ISEG_CMDQ_ADDR_LO_SZ as u64, low_sz.swap_bytes());
    }
}

// ── Driver-match registration ──────────────────────────────────────

/// Every probed controller, by probe order. The i40e `CONTROLLERS`
/// pattern, so a second ConnectX on the same machine probes and
/// binds instead of being dropped by a singleton slot (issue
/// #1631). The vec never shrinks, so a live controller's index
/// stays valid for the kernel lifetime — and is the cookie the
/// kernel-side stack's send path resolves through
/// [`mlx5_send_frame`].
static CONTROLLERS: IrqSafeSpinLock<alloc::vec::Vec<Arc<Mlx5Hca>>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// Probe entry — installed via `bus::register_pci_driver`. A second
/// probe of the SAME function is a no-op success (the old idempotent
/// behaviour): the bus re-walks devices, and rebuilding a second
/// `Mlx5Hca` for the same silicon would let two instances drive one
/// chip's queues. A second FUNCTION binds as a new instance instead
/// of being dropped (issue #1631).
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLERS.lock().iter().any(|c| c.addr == device.addr) {
        return Ok(());
    }
    // Attach the requester before permitting PCI DMA; constructors
    // retain this same domain for initial rings and later refills.
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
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
    // SAFETY: caller-authority over device.
    let dev = match unsafe { Mlx5Hca::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    // Stage 4: post a NOP through the live cmdq transport to verify
    // bring-up didn't just program registers but actually has FW
    // talking. We log via the stored selftest result rather than
    // failing probe — a NOP timeout might be a slow host, not a
    // broken device.
    let _ = dev.run_nop_selftest();
    // Retain before any queue DMA address reaches the device; the
    // index is this instance's send-path cookie (see `CONTROLLERS`).
    let index = {
        let mut g = CONTROLLERS.lock();
        g.push(dev.clone());
        g.len() - 1
    };
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from(name_for(device.id.device)),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    // Stage 17: publish to the kernel-side stack (issue #800): a
    // dynamic `eth%d` name + carrier metadata via the shared
    // helper. The send hook carries this instance's `CONTROLLERS`
    // index as its cookie, so each port's outbound frames resolve
    // to its own HCA. MAC comes from a best-effort vport-context
    // refresh — without it the cached MAC is all-zero and the
    // published iface would carry a zero address.
    let state = dev.refresh_nic_state().unwrap_or_default();
    let name = crate::publish::publish_netdev_with_context(
        state.mac,
        index as u64,
        mlx5_send_frame,
        crate::publish::LinkSample::carrier_only(state.link_up),
    );
    let bus_info = match device.addr {
        narf_bus::BusAddr::Pcie(pci) => alloc::format!("{:?}", pci),
        narf_bus::BusAddr::Mmio(_) => alloc::string::String::new(),
    };
    narf_net::iface::set_driver_info(&name, "mlx5", None, bus_info);
    dev.ifname.set(name.clone());
    narf_power::device_pm::register_device_pm_ops(dev.ifname(), TcbArc::new(Mlx5Pm(dev.clone())));
    narf_net::iface::install_rx_drain(mlx5_rx_pump_step);
    // One RX queue, MTU-sized descriptors: software GRO is what
    // amortizes the shared stack work under burst, e1000's rationale.
    let _ = narf_net::iface::set_software_gro(&name, true);

    // Stage-4 registry (cap-gated)
    let auth = match narf_net::trusted_net_authority() {
        Some(a) => a.derive().ok(),
        None => None,
    };
    if let Some(auth) = auth {
        let _ = narf_net::registry().register(&auth, Mlx5NetIface { nic: dev.clone() });
    }

    Ok(())
}

fn spawn_pumps(device: Arc<Mlx5Hca>, tx_cons: Consumer<Frame, TX_RING_N>) {
    let d1 = device.clone();
    // The chip is polled, without an interrupt that would name a CPU.
    narf_scheduler::spawn_with_spec(
        async move {
            mlx5_rx_pump(d1).await;
        },
        narf_net::napi::polled_pump_spec(),
    );

    let d2 = device;
    narf_scheduler::spawn(async move {
        mlx5_tx_pump(d2, tx_cons).await;
    });
}

async fn mlx5_rx_pump(device: Arc<Mlx5Hca>) {
    // No MSI-X vector is bound yet, so there is no IRQ waiter: poll
    // the CQ every millisecond (vmxnet3's no-vector fallback
    // shape). Once awake, drain without yielding until the CQ is
    // empty — a burst clears in one pass.
    let poll_cycles = narf_time::ns_to_cycles(MLX5_RX_POLL_INTERVAL_NS);
    loop {
        if device.drain_datapath(MLX5_RX_DRAIN_BUDGET) != 0 {
            continue;
        }
        // The pass is over (`napi_complete_done` flushes GRO): a segment held
        // for its flow's next one must not wait for a sender that waits for
        // the acknowledgment.
        narf_net::tcp_stack::gro_flush();
        narf_time::sleep_cycles(poll_cycles).await;
    }
}

async fn mlx5_tx_pump(device: Arc<Mlx5Hca>, mut tx_cons: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = tx_cons.recv().await {
        // Oversize frames are dropped, never retried.
        if frame.len() as usize > MLX5_TX_SLOT_LEN {
            continue;
        }
        // Slot exhaustion is transient — the RX pump frees slots
        // as TX CQEs land — so retry briefly before dropping.
        let mut tries = 0u32;
        loop {
            match device.transmit(frame.payload()) {
                Ok(()) => break,
                Err(Mlx5Error::TxSlotsExhausted) if tries < MLX5_TX_RETRY_MAX => {
                    tries += 1;
                    narf_time::sleep_cycles(narf_time::ns_to_cycles(MLX5_RX_POLL_INTERVAL_NS))
                        .await;
                }
                Err(_) => break,
            }
        }
    }
}

/// Single synchronous CQ drain over every probed controller, for
/// kernel-side busy-wait paths (ARP / TCP handshake) that cannot
/// wait on the spawned RX pump while parked in
/// `responsive_spin_until` (e1000/vmxnet3's `rx_pump_step` shape).
/// Returns `true` when any controller handled a completion.
pub fn mlx5_rx_pump_step() -> bool {
    let controllers = CONTROLLERS.lock().clone();
    let mut any = false;
    for c in controllers {
        any |= c.drain_datapath(MLX5_RX_DRAIN_BUDGET) != 0;
    }
    any
}

/// Stack `SendCtxFn`: transmit through the cookie's controller.
/// Clone the `Arc` out rather than holding the IRQ-masking
/// `CONTROLLERS` lock across `transmit` (e1000's thundering-herd
/// note). No offloads are advertised, so `meta` is ignored and
/// every frame goes out plain.
fn mlx5_send_frame(cookie: u64, frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    let ctrl = controller(usize::try_from(cookie).map_err(|_| ())?).ok_or(())?;
    ctrl.transmit(frame).map_err(|_| ())
}

/// Register the driver against every ConnectX-4..6 device id we
/// recognise. One match per id pair so each is independently
/// maintainable.
pub fn register_pci_driver() {
    for &did in ALL_DEV_IDS {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(did),
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: MLX5_VENDOR,
                device: did,
            },
            probe,
        });
    }
}

fn name_for(did: u16) -> &'static str {
    match did {
        MLX5_DEV_CX4 => "mlx5-cx4",
        MLX5_DEV_CX4_LX => "mlx5-cx4-lx",
        MLX5_DEV_CX4_LX_VF => "mlx5-cx4-lx-vf",
        MLX5_DEV_CX5 => "mlx5-cx5",
        MLX5_DEV_CX5_EX => "mlx5-cx5-ex",
        MLX5_DEV_CX6 => "mlx5-cx6",
        MLX5_DEV_CX6_DX => "mlx5-cx6-dx",
        _ => "mlx5",
    }
}

/// Number of probed controllers (issue #1631).
pub fn instance_count() -> usize {
    CONTROLLERS.lock().len()
}

/// `true` once at least one controller has been probed.
pub fn is_probed() -> bool {
    !CONTROLLERS.lock().is_empty()
}

/// The probed controller at `index`, if it exists. The index is
/// stable for the kernel lifetime because the vec never shrinks.
pub fn controller(index: usize) -> Option<Arc<Mlx5Hca>> {
    CONTROLLERS.lock().get(index).cloned()
}

/// Test-side accessor: run `f` against the probed controller at
/// `index` (i40e shape).
pub fn with_controller<R>(index: usize, f: impl FnOnce(&Mlx5Hca) -> R) -> Option<R> {
    CONTROLLERS.lock().get(index).map(|a| f(a))
}

// ── Mlx5NetIface: lightweight adapter for the narf-net registry ────
//
// `Mlx5Hca` owns firmware objects and can't be cloned cheaply, so
// the registry holds this adapter instead — but the adapter owns
// its instance's `Arc`, following the `Rtl8139Nic` pattern, so a
// second HCA gets its own adapter and its own rings rather than
// every port sharing one module-level static.

#[derive(Debug)]
pub struct Mlx5NetIface {
    /// This port's controller; the rings are borrowed out of it.
    nic: Arc<Mlx5Hca>,
}

impl narf_net::Interface for Mlx5NetIface {
    fn name(&self) -> &str {
        self.nic.ifname()
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.nic_state().mac
    }
    fn mtu(&self) -> u32 {
        let m = self.nic.nic_state().mtu;
        if m == 0 {
            1500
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

// ── Stage 12: HwNic trait impl ─────────────────────────────────────

impl crate::HwNic for Mlx5Hca {
    fn name(&self) -> &'static str {
        self.ifname()
    }
    fn mac(&self) -> [u8; 6] {
        self.nic_state().mac
    }
    fn mtu(&self) -> u32 {
        let m = self.nic_state().mtu;
        if m == 0 {
            1500
        } else {
            m
        }
    }
    fn link_up(&self) -> bool {
        self.nic_state().link_up
    }
    fn model(&self) -> crate::NicModel {
        crate::NicModel::MellanoxMlx5
    }
    fn caps(&self) -> crate::NicCaps {
        crate::NicCaps::NONE
    }
    fn ring_capacity(&self) -> usize {
        1 << 8
    }

    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx_ipc_ring
    }
}
