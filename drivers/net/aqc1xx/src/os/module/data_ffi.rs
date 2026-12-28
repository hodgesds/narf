// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! The module netdev datapath exports (`modules/src/kabi.rs`, "Module
//! netdev datapath"; kernel side `modules/src/kabi_data*.rs`) and the codes
//! their callbacks and records use. Layouts in `modules/MODULE_AUTHORING.md`
//! and `modules/DATAPATH_ABI_DESIGN.md`.

unsafe extern "C" {
    // Owned-frame TX, the queue contract, zero-copy pools.
    pub fn narf_netif_set_tx_frame_callback(dev: u64, ifindex: u32, callback: usize) -> i32;
    pub fn narf_netif_set_tx_backpressure(
        dev: u64,
        ifindex: u32,
        query: usize,
        select: usize,
        flags: u32,
    ) -> i32;
    pub fn narf_netif_set_tx_pools(
        dev: u64,
        ifindex: u32,
        pools: *const u64,
        n: usize,
        headroom: usize,
        flow_affine: u32,
    ) -> i32;
    pub fn narf_txq_create(ring_len: u32, max_frame_descs: u32) -> u64;
    pub fn narf_txq_op(txq: u64, op: u32, a: u64, b: u64) -> i64;
    pub fn narf_txq_release(txq: u64) -> i32;
    pub fn narf_txpool_create_for(dev: u64, buf_len: usize, cap: usize) -> u64;
    pub fn narf_txpool_create(buf_len: usize, cap: usize) -> u64;
    pub fn narf_txpool_op(pool: u64, op: u32, arg: u64) -> i64;
    pub fn narf_txpool_release(pool: u64) -> i32;
    pub fn narf_txf_free(dev: u64, frame: u64) -> i32;
    pub fn narf_txf_recycle(dev: u64, frame: u64, pool: u64) -> i32;
    pub fn narf_tx_tstamp_op(dev: u64, tstamp: u64, op: u32, out: *mut u64) -> i32;
    pub fn narf_netif_tx_tstamp_complete(
        dev: u64,
        ifindex: u32,
        cookie: u64,
        ns: u64,
        error: u32,
    ) -> i32;

    // The registry adapter and its rings.
    pub fn narf_netif_publish_rings(dev: u64, ifindex: u32) -> i32;
    pub fn narf_netif_set_queue_info(dev: u64, ifindex: u32, nrx: u32, ntx: u32) -> i32;
    pub fn narf_netif_set_rss(
        dev: u64,
        ifindex: u32,
        key: *const u8,
        key_len: usize,
        table: *const u8,
        table_len: usize,
    ) -> i32;
    pub fn narf_netif_set_queue_affinity(
        dev: u64,
        ifindex: u32,
        q: u32,
        core: u32,
        irq: u32,
    ) -> i32;
    pub fn narf_netif_ring_attach_state(
        dev: u64,
        ifindex: u32,
        out_all: *mut u32,
        out_queues: *mut u64,
    ) -> i32;
    #[allow(clippy::too_many_arguments)]
    pub fn narf_netif_ring_rx_dma(
        dev: u64,
        ifindex: u32,
        ring: u32,
        dma_dev: u64,
        dma: u64,
        offset: u32,
        len: u32,
        queue: u32,
        vlan: u32,
        csum: u32,
        hash: u32,
        hash_type: u32,
        timestamp_ns: u64,
    ) -> i32;
    pub fn narf_netif_ring_rx(
        dev: u64,
        ifindex: u32,
        ring: u32,
        frame: *const u8,
        len: usize,
        queue: u32,
        vlan: u32,
        csum: u32,
        hash: u32,
        hash_type: u32,
        timestamp_ns: u64,
    ) -> i32;

    // Native XDP.
    pub fn narf_netif_set_xdp(dev: u64, ifindex: u32, callback: usize, features: u64) -> i32;
    pub fn narf_xdp_prog_release(prog: u64) -> i32;
    pub fn narf_xdp_run(
        prog: u64,
        hard: *mut u8,
        hard_len: usize,
        rec: *mut u64,
        rec_len: usize,
    ) -> i64;
    pub fn narf_xdp_take_broadcast(out: *mut u32, cap: usize, out_exclude: *mut u32) -> i32;
    pub fn narf_xdp_redirect(ifindex: u32, len: usize, has_frags: u32, out_target: *mut u64)
        -> i32;
    pub fn narf_xdp_flush(target: u64, rec: *const u64, rec_len: usize) -> i32;
    pub fn narf_xdp_target_release(target: u64) -> i32;
}

/// The owned-frame callback's modes and results (`kabi_data::XMIT_*`).
pub const XMIT_TRY: u32 = 0;
pub const XMIT_REQUEUE: u32 = 1;
pub const XMIT_OWNED: u32 = 2;
pub const XMIT_COPY: u32 = 3;
/// `narf_netif_ring_rx_dma`'s `-ENOBUFS`: the kernel took the buffer and
/// dropped the frame.
pub const RING_RX_FULL: i32 = -105;
pub const XMIT_OK: i32 = 0;
pub const XMIT_BUSY: i32 = 1;
pub const XMIT_DROPPED: i32 = 2;
pub const XMIT_RETURNED: i32 = 4;

/// The query callback's operations (`kabi_data::QUERY_*`).
pub const QUERY_QUEUE_COUNT: u32 = 0;
pub const QUERY_QUEUE: u32 = 1;
pub const QUERY_LINK_SPEED: u32 = 2;
/// The select callback's modes.
pub const SELECT_FRAME: u32 = 0;
pub const SELECT_SKB: u32 = 1;
/// `narf_netif_set_tx_backpressure` flags.
pub const BP_USES_PICKED_QUEUE: u32 = 1 << 0;
pub const BP_XMIT_COPY: u32 = 1 << 1;

/// The TX frame record (`kabi_data::TXF_*`).
pub const TXF_REC_LEN: usize = 64;
pub const TXF_HAS_COOKIE: u16 = 1 << 0;
pub const TXF_HAS_LAUNCH: u16 = 1 << 1;
pub const TXF_HAS_PRIORITY: u16 = 1 << 2;

/// `narf_txq_op` operations.
pub const TXQ_IS_STOPPED: u32 = 0;
pub const TXQ_STOP: u32 = 1;
pub const TXQ_WAKE: u32 = 2;
pub const TXQ_REFUSED: u32 = 3;
pub const TXQ_RESET: u32 = 4;
pub const TXQ_RUN_WAKEUPS: u32 = 5;
pub const TXQ_ACTIVATE: u32 = 6;
pub const TXQ_DEACTIVATE: u32 = 7;
pub const TXQ_IS_ACTIVE: u32 = 8;
pub const TXQ_RESTARTS: u32 = 9;
pub const TXQ_BUSY: u32 = 10;
pub const TXQ_SENT: u32 = 11;
pub const TXQ_COMPLETED: u32 = 12;

/// `narf_txpool_op` operations.
pub const POOL_PREFILL: u32 = 0;
pub const POOL_AVAILABLE: u32 = 1;

/// `narf_tx_tstamp_op` operations.
pub const TS_COOKIE: u32 = 0;
pub const TS_SET_IN_PROGRESS: u32 = 1;
pub const TS_KEEP: u32 = 2;
pub const TS_SKB_TX_TIMESTAMP: u32 = 3;
pub const TS_RELEASE: u32 = 4;

/// `narf_netif_ring_rx`'s aggregate ring.
pub const RING_ALL: u32 = u32::MAX;

/// The XDP callback's operations and the run verdicts
/// (`kabi_data_xdp::XDP_OP_*` / `ACT_*`).
pub const XDP_OP_SETUP: u32 = 1;
pub const XDP_OP_XMIT: u32 = 2;
pub const ACT_PASS: i64 = 0;
pub const ACT_DROP: i64 = 1;
pub const ACT_ABORTED: i64 = 2;
pub const ACT_TX: i64 = 3;
pub const ACT_REDIRECT: i64 = 4;
pub const ACT_REDIRECT_CPU: i64 = 5;
pub const ACT_BROADCAST: i64 = 6;
pub const ACT_REDIRECT_XSK: i64 = 7;
pub const ACT_REDIRECT_CPU_DONE: i64 = 8;
/// `data`, `data_end`, queue, flags, `nr_frags`, `data_meta`.
pub const RUN_HDR_WORDS: usize = 6;
pub const RUN_FRAG_WORDS: usize = 3;
