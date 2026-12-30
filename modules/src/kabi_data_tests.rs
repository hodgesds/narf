// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Modified 2026-12-05: independent charge retirement fixture follows Linux
// net/mac80211/status.c::ieee80211_free_txskb and net/ipv4/tcp_output.c::tcp_wfree,
// reference b90c984d615e8ce2af96f5b1411a962d83fed2ad. Exercises existing NARF
// modules/src/kabi_data.rs frame/charge ABI, https://github.com/hodgesds/narf,
// revision 8e16087caf54b97590fd0bb1ed7710d6ce8f2b80.

//! In-kernel smokes for the module netdev datapath (`kabi_data*.rs`), group
//! `modules/kabi`.
//!
//! The fixture device belongs to the kernel's own id
//! (`symbols::KERNEL_MODULE_ID`), whose callbacks the module call gate runs
//! directly, so the callbacks below stand in for module text.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering::SeqCst};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_net::txq::{TxRefusal, TxSkbInfo};

use crate::kabi_data::*;
use narf_lib::tcb_arena::TcbArc;

/// The kernel's id: the call gate calls its callbacks straight through.
const OWNER: u64 = 0;

fn fail_at(tag: &str, results: &[bool]) -> Option<usize> {
    let i = results.iter().position(|ok| !ok)?;
    narf_console::write_str(&alloc::format!("kabi-data {tag}: check {i} failed\n"));
    Some(i)
}

fn test_frame(len: usize, first: u8, cookie: Option<u64>) -> Option<narf_net::Frame> {
    let buf = narf_io::alloc_coherent(len, DomainId::DRIVER_0).ok()?;
    let mut f = narf_net::Frame::new(buf, len as u32);
    f.payload_mut()[0] = first;
    f.set_tx_timing(narf_net::TxTiming {
        timestamp_cookie: cookie,
        launch_time_ns: None,
        queue: Some(6),
    });
    Some(f)
}

// ── TX queues and pools ─────────────────────────────────────────────

/// Queue and pool handles act only for their owner, run the kernel
/// `TxQueue` / `DmaPool`, and go with the owner.
fn smoke_kabi_data_txq_and_pool_handles_follow_the_owner() -> TestResult {
    const O: u64 = 0xffff_5151;
    let h = txq_create(O, 256, 33);
    let p = pool_create(O, 2048, 2, DomainId::DRIVER_0);
    let results = [
        h != 0,
        txq_create(O, 0, 1) == 0,
        txq_op(O, h, TXQ_IS_STOPPED, 0, 0) == 0,
        txq_op(O, h, TXQ_STOP, 0, 0) == 0,
        txq_op(O, h, TXQ_IS_STOPPED, 0, 0) == 1,
        txq_op(O, h, TXQ_WAKE, 0, 0) == 1,
        txq_op(O, h, TXQ_WAKE, 0, 0) == 0,
        txq_op(O, h, TXQ_RESTARTS, 0, 0) == 1,
        txq_op(O, h, TXQ_DEACTIVATE, 0, 0) == 0,
        txq_op(O, h, TXQ_IS_ACTIVE, 0, 0) == 0,
        txq_op(O, h, TXQ_ACTIVATE, 0, 0) == 0,
        txq_op(O, h, TXQ_IS_ACTIVE, 0, 0) == 1,
        txq_op(O, h, 99, 0, 0) == i64::from(EINVAL),
        txq_op(O + 1, h, TXQ_IS_STOPPED, 0, 0) == i64::from(EINVAL),
        !owner_release(O + 1, h),
        p != 0,
        pool_create(O, 0, 2, DomainId::DRIVER_0) == 0,
        pool_create(O, POOL_MAX_BUF + 1, 2, DomainId::DRIVER_0) == 0,
        pool_create(O, 2048, POOL_MAX_CAP + 1, DomainId::DRIVER_0) == 0,
        pool_op(O, p, POOL_BUF_LEN, 0) == 2048,
        // At most `cap` buffers.
        (0..=2).contains(&pool_op(O, p, POOL_PREFILL, 4)),
        pool_op(O, p, POOL_AVAILABLE, 0) <= 2,
        pool_op(O + 1, p, POOL_AVAILABLE, 0) == i64::from(EINVAL),
    ];
    retire_owner(O);
    let gone = [
        txq_op(O, h, TXQ_IS_STOPPED, 0, 0) == i64::from(EINVAL),
        pool_op(O, p, POOL_AVAILABLE, 0) == i64::from(EINVAL),
    ];
    if fail_at("handles", &results).is_some() || fail_at("retire", &gone).is_some() {
        return TestResult::Fail("module TX queue / pool handle did not follow its owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_data_txq_and_pool_handles_follow_the_owner
);

/// The TX frame record's documented layout.
fn smoke_kabi_data_frame_record_layout() -> TestResult {
    let Ok(buf) = narf_io::alloc_coherent(256, DomainId::DRIVER_0) else {
        return TestResult::Fail("no coherent buffer");
    };
    let (cpu, bus, len) = (buf.cpu_ptr::<u8>() as u64, buf.dma_addr().raw(), buf.len());
    let mut f = narf_net::Frame::with_offset_on_queue(buf, 16, 100, 3);
    f.set_tx_timing(narf_net::TxTiming {
        timestamp_cookie: Some(0xabc),
        launch_time_ns: None,
        queue: Some(6),
    });
    let r = frame_record(&f, 0x77);
    let u64_at = |o: usize| u64::from_le_bytes(r[o..o + 8].try_into().unwrap_or([0; 8]));
    let u32_at = |o: usize| u32::from_le_bytes(r[o..o + 4].try_into().unwrap_or([0; 4]));
    let u16_at = |o: usize| u16::from_le_bytes([r[o], r[o + 1]]);
    let results = [
        u64_at(0) == cpu,
        u64_at(8) == bus,
        u32_at(16) as usize == len,
        u32_at(20) == 16,
        u32_at(24) == 100,
        u16_at(28) == 3,
        u16_at(30) == TXF_HAS_COOKIE | TXF_HAS_PRIORITY,
        u64_at(32) == 0xabc,
        u64_at(40) == 0,
        u16_at(48) == 6,
        r[50..56].iter().all(|&b| b == 0),
        u64_at(56) == 0x77,
    ];
    if fail_at("record", &results).is_some() {
        return TestResult::Fail("TX frame record layout drifted");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_data_frame_record_layout);

// ── owned frames through the queue contract ─────────────────────────

static XMIT_RC: AtomicI32 = AtomicI32::new(0);
static LAST_FRAME: AtomicU64 = AtomicU64::new(0);
static LAST_MODE: AtomicU32 = AtomicU32::new(u32::MAX);
static LAST_FIRST: AtomicU32 = AtomicU32::new(0);
static LAST_COOKIE: AtomicU64 = AtomicU64::new(0);
static LAST_META: AtomicU64 = AtomicU64::new(0);
static TXQ_H: AtomicU64 = AtomicU64::new(0);
static SELECTED: AtomicU64 = AtomicU64::new(0);

extern "C" fn xmit(
    _dev: u64,
    _q: u32,
    mode: u32,
    frame: u64,
    rec: *const u8,
    rec_len: usize,
    meta: u64,
) -> i32 {
    LAST_FRAME.store(frame, SeqCst);
    LAST_MODE.store(mode, SeqCst);
    LAST_META.store(meta, SeqCst);
    if !rec.is_null() && rec_len >= TXF_REC_LEN {
        // SAFETY: the kernel lends the record for the call.
        let r = unsafe { core::slice::from_raw_parts(rec, rec_len) };
        let u64_at = |o: usize| u64::from_le_bytes(r[o..o + 8].try_into().unwrap_or([0; 8]));
        let off = u32::from_le_bytes([r[20], r[21], r[22], r[23]]) as u64;
        // SAFETY: the record names the frame's live buffer.
        let first = unsafe { *((u64_at(0) + off) as *const u8) };
        LAST_FIRST.store(u32::from(first), SeqCst);
        LAST_COOKIE.store(u64_at(32), SeqCst);
    }
    XMIT_RC.load(SeqCst)
}

extern "C" fn query(_dev: u64, op: u32, q: u32) -> u64 {
    match op {
        QUERY_QUEUE_COUNT => 1,
        QUERY_QUEUE if q == 0 => TXQ_H.load(SeqCst),
        QUERY_LINK_SPEED => 10_000,
        _ => 0,
    }
}

extern "C" fn select(
    _dev: u64,
    _frame: *const u8,
    len: usize,
    priority: u32,
    rx_queue: u32,
    mode: u32,
) -> u32 {
    SELECTED.store(
        (u64::from(mode) << 56)
            | ((len as u64 & 0xff) << 48)
            | (u64::from(priority) << 32)
            | u64::from(rx_queue),
        SeqCst,
    );
    0
}

/// Owned frames cross with their record and come back on a busy refusal;
/// a lent frame is copied into the queue's pool before the module sees it;
/// a stopped queue refuses before any copy; retirement reclaims what the
/// module held.
fn smoke_kabi_data_owned_frames_cross_and_come_back() -> TestResult {
    const TOKEN: u64 = 0xffff_ff31;
    let dom = DomainId::DRIVER_0;
    let Some((name, ifindex)) = narf_bus::driver_match::__install_module_pci_netif_for_test(
        OWNER,
        TOKEN,
        [2, 0, 0, 0, 0x31, 1],
    ) else {
        return TestResult::Fail("netif fixture unavailable");
    };
    let txq = txq_create(OWNER, 256, 33);
    TXQ_H.store(txq, SeqCst);
    let setup = [
        set_tx_backpressure(OWNER, TOKEN, ifindex, query, select, 0) == EOPNOTSUPP,
        set_tx_frame_callback(OWNER, TOKEN, ifindex + 1, xmit, dom) == EINVAL,
        set_tx_frame_callback(OWNER + 7, TOKEN, ifindex, xmit, dom) == ENODEV,
        set_tx_frame_callback(OWNER, TOKEN, ifindex, xmit, dom) == 0,
        set_tx_frame_callback(OWNER, TOKEN, ifindex, xmit, dom) == EBUSY,
        set_tx_backpressure(OWNER, TOKEN, ifindex, query, select, 1 << 2) == EINVAL,
        set_tx_backpressure(OWNER, TOKEN, ifindex, query, select, BP_USES_PICKED_QUEUE) == 0,
    ];
    let bp = narf_net::iface::lookup(&name).and_then(|s| s.tx_backpressure().cloned());
    let Some(bp) = bp else {
        narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
        return TestResult::Fail("queue contract not installed on the interface");
    };
    let mut results: Vec<bool> = setup.to_vec();
    results.extend([
        bp.tx_queue_count() == 1,
        bp.tx_link_speed_mbps() == 10_000,
        bp.tx_uses_picked_queue(),
        bp.tx_queue(0)
            .zip(owner_txq(OWNER, txq))
            .is_some_and(|(a, b)| TcbArc::ptr_eq(&a, &b)),
        bp.tx_queue(1).is_none(),
        bp.tx_select_queue_skb(
            &[1, 2, 3],
            TxSkbInfo {
                priority: 6,
                rx_queue: Some(3),
                edt_ns: 0,
                ..Default::default()
            },
        ) == 0,
        SELECTED.load(SeqCst) == (u64::from(SELECT_SKB) << 56) | (3u64 << 48) | (6u64 << 32) | 3,
        bp.tx_select_queue(&[1, 2]) == 0,
        SELECTED.load(SeqCst)
            == (u64::from(SELECT_FRAME) << 56) | (2u64 << 48) | u64::from(u32::MAX),
    ]);

    // NETDEV_TX_BUSY with the skb handed back: the qdisc gets it again.
    XMIT_RC.store(XMIT_BUSY | XMIT_RETURNED, SeqCst);
    let meta = narf_net::TxMeta {
        csum_l4: Some(narf_net::L4CsumKind::Tcp),
        ..narf_net::TxMeta::plain()
    };
    let back = test_frame(64, 0x5a, Some(0x1234))
        .map(|f| bp.try_xmit_requeue(0, f, meta))
        .is_some_and(
            |r| matches!(r, Err((TxRefusal::Busy, Some(ref f))) if f.payload()[0] == 0x5a),
        );
    results.extend([
        back,
        held_count(OWNER, TOKEN) == 0,
        LAST_MODE.load(SeqCst) == XMIT_REQUEUE,
        LAST_FIRST.load(SeqCst) == 0x5a,
        LAST_COOKIE.load(SeqCst) == 0x1234,
        LAST_META.load(SeqCst) == narf_bus::driver_match::pack_module_tx_meta(&meta),
    ]);

    // Sent: the module holds the frame until its clean frees it.
    XMIT_RC.store(XMIT_OK, SeqCst);
    let sent = test_frame(64, 0x11, None).is_some_and(|f| bp.try_xmit(0, f, meta).is_ok());
    let h = LAST_FRAME.load(SeqCst);
    results.extend([
        sent,
        LAST_MODE.load(SeqCst) == XMIT_TRY,
        held_count(OWNER, TOKEN) == 1,
        tstamp_op(OWNER, TOKEN, h, TS_KEEP, &mut 0) == EINVAL,
        frame_free(OWNER + 1, TOKEN, h) == EINVAL,
        frame_free(OWNER, TOKEN, h) == 0,
        held_count(OWNER, TOKEN) == 0,
        frame_free(OWNER, TOKEN, h) == EINVAL,
    ]);

    // A lent frame is copied into queue 0's pool; the clean recycles it.
    let pool = pool_create(OWNER, 2048, 4, dom);
    let filled = pool_op(OWNER, pool, POOL_PREFILL, 2);
    let mut lent = vec![0u8; 100];
    lent[0] = 0x33;
    results.extend([
        filled == 2,
        set_tx_pools(OWNER, TOKEN, ifindex, &[pool + 1000], 0, false) == EINVAL,
        set_tx_pools(OWNER, TOKEN, ifindex, &[pool], 4096, false) == EINVAL,
        set_tx_pools(OWNER, TOKEN, ifindex, &[pool], 0, false) == 0,
        bp.try_xmit_copy(0, &lent, meta, None).is_ok(),
        LAST_FIRST.load(SeqCst) == 0x33,
        pool_op(OWNER, pool, POOL_AVAILABLE, 0) == 1,
        frame_recycle(OWNER, TOKEN, LAST_FRAME.load(SeqCst), pool) == 0,
        pool_op(OWNER, pool, POOL_AVAILABLE, 0) == 2,
        bp.try_xmit_copy(0, &[], meta, None) == Err(TxRefusal::Dropped),
        bp.try_xmit_copy(1, &lent, meta, None) == Err(TxRefusal::Dropped),
    ]);

    // A stopped queue refuses before the copy; the module is not called.
    let before = LAST_FRAME.load(SeqCst);
    let _ = txq_op(OWNER, txq, TXQ_STOP, 0, 0);
    results.extend([
        bp.try_xmit_copy(0, &lent, meta, None) == Err(TxRefusal::Busy),
        LAST_FRAME.load(SeqCst) == before,
        pool_op(OWNER, pool, POOL_AVAILABLE, 0) == 2,
    ]);
    let _ = txq_op(OWNER, txq, TXQ_WAKE, 0, 0);

    // A held frame at retirement is reclaimed with the device.
    let held = test_frame(64, 0x22, None).is_some_and(|f| bp.try_xmit(0, f, meta).is_ok());
    let h = LAST_FRAME.load(SeqCst);
    results.extend([held, held_count(OWNER, TOKEN) == 1]);
    retire_token(OWNER, TOKEN);
    results.extend([
        held_count(OWNER, TOKEN) == 0,
        frame_free(OWNER, TOKEN, h) == EINVAL,
        // The retired device refuses offers (dropped, module not called).
        test_frame(64, 0x44, None).is_some_and(|f| bp.try_xmit(0, f, meta).is_err()),
    ]);
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    let _ = owner_release(OWNER, txq);
    let _ = owner_release(OWNER, pool);
    if fail_at("owned", &results).is_some() {
        return TestResult::Fail("owned-frame handoff broke its contract");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_data_owned_frames_cross_and_come_back
);

// ── the registry adapter ────────────────────────────────────────────

/// The adapter publishes the module's queue info and per-queue rings; a
/// ring a consumer took receives that queue's frames with their skb
/// fields; retirement removes the adapter.
fn smoke_kabi_data_registry_adapter_publishes_queue_rings() -> TestResult {
    use crate::kabi_data_rx::*;
    const TOKEN: u64 = 0xffff_ff32;
    let dom = DomainId::DRIVER_0;
    let Some((name, ifindex)) = narf_bus::driver_match::__install_module_pci_netif_for_test(
        OWNER,
        TOKEN,
        [2, 0, 0, 0, 0x32, 1],
    ) else {
        return TestResult::Fail("netif fixture unavailable");
    };
    let mut results = vec![
        publish_rings(OWNER, TOKEN, ifindex, dom) == EOPNOTSUPP,
        set_tx_frame_callback(OWNER, TOKEN, ifindex, xmit, dom) == 0,
        publish_rings(OWNER, TOKEN, ifindex + 1, dom) == EINVAL,
    ];
    match publish_rings(OWNER, TOKEN, ifindex, dom) {
        0 => {}
        EOPNOTSUPP => {
            narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
            return TestResult::Skip("no trusted net registry authority");
        }
        _ => results.push(false),
    }
    let reg = narf_net::registry();
    let meta = narf_net::RxMeta {
        rx_hash: 0xabc,
        rx_hash_type: narf_net::RxHashType::L4,
        ..Default::default()
    };
    let frame = [0x45u8; 60];
    results.extend([
        publish_rings(OWNER, TOKEN, ifindex, dom) == EBUSY,
        set_queue_info(OWNER, TOKEN, ifindex, 0, 1) == EINVAL,
        set_queue_info(OWNER, TOKEN, ifindex, 4, 2) == 0,
        reg.with_interface(&name, |i| {
            i.num_rx_queues() == 4
                && i.num_tx_queues() == 2
                && i.rx_queue_ring(4).is_none()
                && i.rx_queue_ring(2).is_some()
        }) == Some(true),
        attach_state(OWNER, TOKEN, ifindex) == Ok((false, 1 << 2)),
        ring_rx(OWNER, TOKEN, ifindex, 3, &frame, 3, meta) == -2,
        ring_rx(OWNER, TOKEN, ifindex, 2, &frame, 2, meta) == 0,
    ]);
    let mut q2 = reg
        .with_interface(&name, |i| i.rx_queue_ring(2).and_then(|l| l.lock().take()))
        .flatten();
    let got = q2.as_mut().and_then(|c| c.try_recv().ok().flatten());
    results.push(got.is_some_and(|f| {
        f.queue() == 2 && f.payload() == &frame[..] && f.rx_meta().rx_hash == 0xabc
    }));
    let mut all = reg
        .with_interface(&name, |i| i.rx_ring().lock().take())
        .flatten();
    results.extend([
        attach_state(OWNER, TOKEN, ifindex) == Ok((true, 1 << 2)),
        ring_rx(OWNER, TOKEN, ifindex, RING_ALL, &frame[..20], 1, meta) == 0,
        all.as_mut()
            .and_then(|c| c.try_recv().ok().flatten())
            .is_some_and(|f| f.queue() == 1 && f.len() == 20),
        ring_counts(OWNER, TOKEN) == (2, 0),
    ]);
    let key = [7u8; 40];
    let table: Vec<u8> = (0..64u8).map(|i| i % 4).collect();
    results.extend([
        set_rss(OWNER, TOKEN, ifindex, &key, &[]) == EINVAL,
        set_rss(OWNER, TOKEN, ifindex, &key, &table) == 0,
        reg.with_interface(&name, |i| {
            i.rss()
                .is_some_and(|r| r.key == key.to_vec() && r.indirection == table)
        }) == Some(true),
        set_rss(OWNER, TOKEN, ifindex, &[], &[]) == 0,
        reg.with_interface(&name, |i| i.rss().is_none()) == Some(true),
        set_queue_affinity(OWNER, TOKEN, ifindex, 1, 3, 300) == EINVAL,
        set_queue_affinity(OWNER, TOKEN, ifindex, 1, 3, 40) == 0,
        reg.with_interface(&name, |i| {
            let a = i.queue_affinity(1);
            a.core == 3 && a.irq == Some(40)
        }) == Some(true),
        set_queue_info(OWNER + 1, TOKEN, ifindex, 1, 1) == ENODEV,
    ]);
    retire_token(OWNER, TOKEN);
    results.extend([
        reg.with_interface(&name, |_| ()).is_none(),
        attach_state(OWNER, TOKEN, ifindex).is_err(),
    ]);
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    drop((q2, all));
    if fail_at("rings", &results).is_some() {
        return TestResult::Fail("registry adapter did not publish the module's rings");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_data_registry_adapter_publishes_queue_rings
);

// ── native XDP ──────────────────────────────────────────────────────

static XDP_PROG: AtomicU64 = AtomicU64::new(0);
static XDP_ARGS: AtomicU64 = AtomicU64::new(0);
static XDP_XMIT: AtomicU64 = AtomicU64::new(0);

extern "C" fn xdp_cb(_dev: u64, op: u32, a: u64, b: u64, c: u64) -> i64 {
    match op {
        crate::kabi_data_xdp::XDP_OP_SETUP => {
            XDP_PROG.store(a, SeqCst);
            XDP_ARGS.store(b, SeqCst);
            0
        }
        crate::kabi_data_xdp::XDP_OP_XMIT => {
            // SAFETY: the kernel lends the list and its frames for the call.
            let rec = unsafe { core::slice::from_raw_parts(a as *const u64, b as usize) };
            // SAFETY: as above.
            let Some(frames) = (unsafe { crate::kabi_data_xdp::decode_frames(rec) }) else {
                return -22;
            };
            let first = frames.first().and_then(|f| f.data.first()).copied();
            XDP_XMIT.store(
                (frames.len() as u64) | (u64::from(first.unwrap_or(0)) << 8) | (c << 16),
                SeqCst,
            );
            frames.len() as i64
        }
        _ => -22,
    }
}

/// Rewrites the first byte and trims four bytes off the tail: `XDP_TX`.
struct FlipProg;

impl narf_net::bypass::classifier::XdpProgram for FlipProg {
    fn name(&self) -> &str {
        "flip"
    }
    fn run(
        &self,
        _iface: &str,
        frame: &mut [u8],
    ) -> (narf_net::bypass::classifier::XdpAction, usize) {
        frame[0] ^= 0xff;
        (
            narf_net::bypass::classifier::XdpAction::Tx,
            frame.len().saturating_sub(4),
        )
    }
    fn xdp_has_frags(&self) -> bool {
        true
    }
}

/// `ndo_bpf` reaches the module with a program handle the module can run
/// on its own buffer (writes and window changes land there); `ndo_xdp_xmit`
/// lends it the frames; a foreign owner cannot run the program. The run
/// record is [`RUN_HDR_WORDS`] header words ending in `data_meta`, `data +
/// 1` for a buffer prepared without metadata room
/// (`xdp_prepare_buff(.., meta_valid = false)`, as Atlantic's
/// `__aq_ring_xdp_clean` does); a record in the five-word layout from before
/// `data_meta` is refused.
fn smoke_kabi_data_native_xdp_runs_on_module_memory() -> TestResult {
    use crate::kabi_data_xdp::*;
    use narf_net::bypass::classifier::{self, XdpFrame, XdpProgInfo};
    const TOKEN: u64 = 0xffff_ff33;
    let Some((name, ifindex)) = narf_bus::driver_match::__install_module_netif_for_test(
        OWNER,
        TOKEN,
        [2, 0, 0, 0, 0x33, 1],
    ) else {
        return TestResult::Fail("netif fixture unavailable");
    };
    let features = classifier::NETDEV_XDP_ACT_BASIC
        | classifier::NETDEV_XDP_ACT_REDIRECT
        | classifier::NETDEV_XDP_ACT_NDO_XMIT;
    let mut results = vec![
        set_xdp(OWNER, TOKEN, ifindex, Some(xdp_cb), 1 << 40) == EINVAL,
        set_xdp(OWNER + 1, TOKEN, ifindex, Some(xdp_cb), features) == ENODEV,
        set_xdp(OWNER, TOKEN, ifindex, Some(xdp_cb), features) == 0,
        set_xdp(OWNER, TOKEN, ifindex, Some(xdp_cb), features) == EBUSY,
        xdp_iface(OWNER, TOKEN).as_deref() == Some(name.as_str()),
    ];
    let Some(dev) = classifier::xdp_device(&name) else {
        narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
        return TestResult::Fail("module XdpDevice not registered");
    };
    let attached = dev
        .xdp_setup(Some(XdpProgInfo {
            prog: Arc::new(FlipProg),
            has_frags: true,
            flags: 2,
        }))
        .is_ok();
    let h = XDP_PROG.load(SeqCst);
    let mut hard = vec![0u8; 512];
    hard[256] = 0x11;
    let mut rec = [256u64, 256 + 64, 7, 0, 0, 256 + 1];
    // SAFETY: `hard` is a live, unaliased buffer; no frags.
    let act = unsafe { xdp_run(OWNER, h, &mut hard, &mut rec) };
    let mut bad = [256u64, 9999, 0, 0, 0, 256 + 1];
    let mut five_words = [256u64, 256 + 64, 7, 0, 0];
    results.extend([
        dev.xdp_features() == features,
        attached,
        h != 0,
        XDP_ARGS.load(SeqCst) == 1 | (2u64 << 32),
        act == ACT_TX,
        hard[256] == 0xee,
        rec[0] == 256 && rec[1] == 256 + 60,
        // No metadata room before or after the run.
        rec[5] == 256 + 1,
        // SAFETY: as above.
        unsafe { xdp_run(OWNER, h, &mut hard, &mut five_words) } == i64::from(EINVAL),
        hard[256] == 0xee,
        // SAFETY: as above.
        unsafe { xdp_run(OWNER + 1, h, &mut hard, &mut rec) } == i64::from(EINVAL),
        // SAFETY: as above.
        unsafe { xdp_run(OWNER, h, &mut hard, &mut bad) } == i64::from(EINVAL),
        dev.xdp_xmit(&[XdpFrame::linear(&[9, 8, 7])], classifier::XDP_XMIT_FLUSH) == Ok(1),
        XDP_XMIT.load(SeqCst) == 1 | (9 << 8) | (u64::from(classifier::XDP_XMIT_FLUSH) << 16),
        take_broadcast(&mut [0u32; 16]).0 <= 16,
    ]);
    // xdp_do_redirect into the module's own device, then the flush.
    match redirect(OWNER, ifindex, 60, false) {
        Ok(t) => {
            XDP_XMIT.store(0, SeqCst);
            let list = encode_frames(&[XdpFrame::linear(&[5, 4])]);
            results.extend([
                // SAFETY: `list` names a live two-byte frame.
                unsafe { flush(OWNER, t, &list) } == 0,
                XDP_XMIT.load(SeqCst) & 0xffff == 1 | (5 << 8),
                // SAFETY: as above.
                unsafe { flush(OWNER + 1, t, &list) } == EINVAL,
                target_release(OWNER + 1, t) == EINVAL,
                target_release(OWNER, t) == 0,
                target_release(OWNER, t) == EINVAL,
            ]);
        }
        // `xdp_ok_fwd_dev`: the fixture device is not up.
        Err(e) => results.push(e == -100 || e == -22),
    }
    results.extend([
        prog_release(OWNER + 1, h) == EINVAL,
        prog_release(OWNER, h) == 0,
        // SAFETY: as above.
        unsafe { xdp_run(OWNER, h, &mut hard, &mut rec) } == i64::from(EINVAL),
        dev.xdp_setup(None).is_ok(),
        XDP_PROG.load(SeqCst) == 0,
        set_xdp(OWNER, TOKEN, ifindex, None, 0) == 0,
        xdp_iface(OWNER, TOKEN).is_none(),
        classifier::xdp_device(&name).is_none(),
    ]);
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    if fail_at("xdp", &results).is_some() {
        return TestResult::Fail("module native XDP broke its contract");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_data_native_xdp_runs_on_module_memory
);

// ── link-time gating ────────────────────────────────────────────────

/// The datapath exports resolve only for a module that declared their cap:
/// `NetIface` for the netdev ones, `DmaBuffer` for the TX pools (which
/// allocate DMA memory).
fn smoke_kabi_data_exports_are_cap_gated() -> TestResult {
    use narf_capabilities::CapKind;
    crate::kabi::register_all();
    let manifest = |kind: Option<CapKind>| {
        let mut m = crate::manifest::Manifest::default();
        if let Some(kind) = kind {
            m.required_caps.push(crate::manifest::RequiredCap {
                kind,
                right: <narf_capabilities::Write as narf_capabilities::Rights>::BITS,
            });
        }
        m
    };
    let (denied, net, dma) = (
        manifest(None),
        manifest(Some(CapKind::NetIface)),
        manifest(Some(CapKind::DmaBuffer)),
    );
    let gated = |name: &str, kind: CapKind, allowed: &crate::manifest::Manifest| {
        matches!(
            crate::symbols::resolve(name, None, &denied),
            Err(crate::symbols::ResolveError::CapMissing(k)) if k == kind
        ) && crate::symbols::resolve(name, None, allowed).is_ok()
    };
    let netdev = [
        "narf_netif_set_tx_frame_callback",
        "narf_netif_set_tx_backpressure",
        "narf_netif_set_tx_pools",
        "narf_txq_create",
        "narf_txq_op",
        "narf_txq_release",
        "narf_txf_free",
        "narf_txf_recycle",
        "narf_tx_tstamp_op",
        "narf_netif_tx_tstamp_complete",
        "narf_netif_publish_rings",
        "narf_netif_set_queue_info",
        "narf_netif_set_rss",
        "narf_netif_set_queue_affinity",
        "narf_netif_ring_attach_state",
        "narf_netif_ring_rx",
        "narf_netif_ring_rx_dma",
        "narf_netif_set_xdp",
        "narf_xdp_prog_release",
        "narf_xdp_run",
        "narf_xdp_take_broadcast",
        "narf_xdp_redirect",
        "narf_xdp_flush",
        "narf_xdp_target_release",
    ];
    let pools = [
        "narf_txpool_create",
        "narf_txpool_op",
        "narf_txpool_release",
    ];
    let mut results: Vec<bool> = netdev
        .iter()
        .map(|n| gated(n, CapKind::NetIface, &net))
        .collect();
    results.extend(pools.iter().map(|n| gated(n, CapKind::DmaBuffer, &dma)));
    if fail_at("caps", &results).is_some() {
        return TestResult::Fail("a datapath export resolved without its cap declaration");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_data_exports_are_cap_gated);

static COPY_SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A module that runs `try_xmit_copy` itself: it records the lent frame's
/// first byte and length and keeps the charge handle (`XMIT_COPY`).
extern "C" fn xmit_copy_module(
    _dev: u64,
    _q: u32,
    mode: u32,
    charge: u64,
    bytes: *const u8,
    len: usize,
    _meta: u64,
) -> i32 {
    if mode != XMIT_COPY || bytes.is_null() || len == 0 {
        return XMIT_DROPPED;
    }
    // SAFETY: the kernel lends the frame for the call.
    let first = unsafe { *bytes };
    LAST_FRAME.store(charge, SeqCst);
    COPY_SEEN.store((u64::from(first) << 32) | len as u64, SeqCst);
    XMIT_OK
}

/// `BP_XMIT_COPY`: the lent frame crosses for the call and the sender's
/// byte charge by handle; the connection's queued bytes stay charged until
/// the module ends the handle (`narf_txf_free`, its clean), and a module
/// that cannot be entered gives the charge straight back.
fn smoke_kabi_data_try_xmit_copy_charge_crosses() -> TestResult {
    const TOKEN: u64 = 0xffff_ff36;
    let dom = DomainId::DRIVER_0;
    let Some((name, ifindex)) = narf_bus::driver_match::__install_module_pci_netif_for_test(
        OWNER,
        TOKEN,
        [2, 0, 0, 0, 0x36, 1],
    ) else {
        return TestResult::Fail("netif fixture unavailable");
    };
    let txq = txq_create(OWNER, 256, 33);
    TXQ_H.store(txq, SeqCst);
    let setup = [
        set_tx_frame_callback(OWNER, TOKEN, ifindex, xmit_copy_module, dom) == 0,
        set_tx_backpressure(OWNER, TOKEN, ifindex, query, select, BP_XMIT_COPY) == 0,
    ];
    let bp = narf_net::iface::lookup(&name).and_then(|s| s.tx_backpressure().cloned());
    let queue = owner_txq(OWNER, txq);
    let (Some(bp), Some(queue)) = (bp, queue) else {
        narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
        return TestResult::Fail("queue contract not installed on the interface");
    };
    let account = narf_net::txq::TxAccount::new(36, queue);
    let mut lent = vec![0u8; 90];
    lent[0] = 0x44;
    COPY_SEEN.store(0, SeqCst);
    let sent = bp
        .try_xmit_copy(
            0,
            &lent,
            narf_net::TxMeta::plain(),
            Some(account.charge(90)),
        )
        .is_ok();
    let h = LAST_FRAME.load(SeqCst);
    let mut results: Vec<bool> = setup.to_vec();
    results.extend([
        sent,
        COPY_SEEN.load(SeqCst) == (0x44u64 << 32) | 90,
        h != 0,
        // The module holds the charge: the bytes are still queued.
        account.queued() == 90,
        held_count(OWNER, TOKEN) == 1,
        frame_free(OWNER + 1, TOKEN, h) == EINVAL,
        frame_free(OWNER, TOKEN, h) == 0,
        account.queued() == 0,
        frame_free(OWNER, TOKEN, h) == EINVAL,
    ]);
    // Without a charge the module still gets the bytes (handle 0).
    let plain = bp
        .try_xmit_copy(0, &lent, narf_net::TxMeta::plain(), None)
        .is_ok()
        && LAST_FRAME.load(SeqCst) == 0;
    results.push(plain);
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    retire_token(OWNER, TOKEN);
    // A retired device: the charge comes straight back.
    let late = account.charge(30);
    let refused = bp.try_xmit_copy(0, &lent, narf_net::TxMeta::plain(), Some(late))
        == Err(TxRefusal::Dropped);
    results.extend([refused, account.queued() == 0]);
    let _ = owner_release(OWNER, txq);
    if fail_at("copy", &results).is_some() {
        return TestResult::Fail("try_xmit_copy's charge did not cross the KABI");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_data_try_xmit_copy_charge_crosses);

/// A later completed skb releases only its own socket charge, even while
/// another socket's older skb remains outstanding. Reuse cannot let a stale
/// completion free a newly admitted owner in the same slab slot.
fn smoke_kabi_data_copy_charges_retire_independently() -> TestResult {
    const TOKEN: u64 = 0xffff_ff38;
    let Some((name, ifindex)) = narf_bus::driver_match::__install_module_pci_netif_for_test(
        OWNER,
        TOKEN,
        [2, 0, 0, 0, 0x38, 1],
    ) else {
        return TestResult::Fail("netif fixture unavailable");
    };
    let txq = txq_create(OWNER, 512, 1);
    TXQ_H.store(txq, SeqCst);
    let mut checks = vec![
        set_tx_frame_callback(OWNER, TOKEN, ifindex, xmit_copy_module, DomainId::DRIVER_0) == 0,
        set_tx_backpressure(OWNER, TOKEN, ifindex, query, select, BP_XMIT_COPY) == 0,
    ];
    let bp = narf_net::iface::lookup(&name).and_then(|s| s.tx_backpressure().cloned());
    let queue = owner_txq(OWNER, txq);
    let (Some(bp), Some(queue)) = (bp, queue) else {
        narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
        retire_token(OWNER, TOKEN);
        let _ = owner_release(OWNER, txq);
        return TestResult::Fail("copy queue fixture unavailable");
    };
    let a = narf_net::txq::TxAccount::new(380, queue.clone());
    let b = narf_net::txq::TxAccount::new(381, queue);
    checks.push(
        bp.try_xmit_copy(
            0,
            &[0x11; 80],
            narf_net::TxMeta::plain(),
            Some(a.charge(80)),
        )
        .is_ok(),
    );
    let old = LAST_FRAME.load(SeqCst);
    checks.push(
        bp.try_xmit_copy(
            0,
            &[0x22; 90],
            narf_net::TxMeta::plain(),
            Some(b.charge(90)),
        )
        .is_ok(),
    );
    let later = LAST_FRAME.load(SeqCst);
    checks.extend([
        old != 0 && later != 0 && old != later,
        a.queued() == 80 && b.queued() == 90,
        frame_free(OWNER, TOKEN, later) == 0,
        a.queued() == 80 && b.queued() == 0,
        frame_free(OWNER, TOKEN, later) == EINVAL,
    ]);
    checks.push(
        bp.try_xmit_copy(
            0,
            &[0x33; 70],
            narf_net::TxMeta::plain(),
            Some(b.charge(70)),
        )
        .is_ok(),
    );
    let replacement = LAST_FRAME.load(SeqCst);
    checks.extend([
        replacement != 0 && replacement != later,
        frame_free(OWNER, TOKEN, later) == EINVAL,
        a.queued() == 80 && b.queued() == 70,
        frame_free(OWNER + 1, TOKEN, replacement) == EINVAL,
        frame_free(OWNER, TOKEN + 1, replacement) == EINVAL,
        frame_free(OWNER, TOKEN, old) == 0,
        a.queued() == 0 && b.queued() == 70,
        frame_free(OWNER, TOKEN, replacement) == 0,
        a.queued() == 0 && b.queued() == 0,
        held_count(OWNER, TOKEN) == 0,
    ]);
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    retire_token(OWNER, TOKEN);
    let _ = owner_release(OWNER, txq);
    if fail_at("independent-copy", &checks).is_some() {
        return TestResult::Fail("out-of-order completion corrupted per-socket ownership");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_data_copy_charges_retire_independently
);

/// The single-copy ring consumer copy (`narf_netif_ring_rx_dma`): the
/// module's coherent buffer becomes the consumer's frame in place (same CPU
/// address, the payload window kept) and leaves the module's DMA table; a
/// window past the buffer, a ring nobody took or a handle already given
/// leave the buffer where it was. "The buffer" is what
/// `narf_dma_alloc_mapped` reserved and reported (`out_len`, a power-of-two
/// page count, so a 256-byte request owns a whole page), not the request.
/// The smoke retires its own adapter rather than relying on the bus's
/// retired-context hook, so it leaves no registry entry behind for a later
/// smoke that gets the same `eth<N>` name.
fn smoke_kabi_data_ring_rx_hands_over_module_buffer() -> TestResult {
    use crate::kabi_data_rx::*;
    const TOKEN: u64 = 0xffff_ff37;
    let dom = DomainId::DRIVER_0;
    let Some((name, ifindex)) = narf_bus::driver_match::__install_module_pci_netif_for_test(
        OWNER,
        TOKEN,
        [2, 0, 0, 0, 0x37, 1],
    ) else {
        return TestResult::Fail("netif fixture unavailable");
    };
    let mut results = vec![set_tx_frame_callback(OWNER, TOKEN, ifindex, xmit, dom) == 0];
    match publish_rings(OWNER, TOKEN, ifindex, dom) {
        0 => {}
        EOPNOTSUPP => {
            retire_token(OWNER, TOKEN);
            narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
            return TestResult::Skip("no trusted net registry authority");
        }
        _ => results.push(false),
    }
    let dma = narf_bus::driver_match::module_dma_alloc_mapped(OWNER, TOKEN, 256, 64, dom);
    let other = narf_bus::driver_match::module_dma_alloc_mapped(OWNER, TOKEN, 256, 64, dom);
    let (Ok(dma), Ok(other)) = (dma, other) else {
        retire_token(OWNER, TOKEN);
        narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
        return TestResult::Skip("no DMA memory for the fixture");
    };
    // A window that starts inside the reserved buffer and runs 44 bytes
    // past its end.
    let past_end = other.len as u32 - 6;
    // SAFETY: the fixture's own fresh buffer of at least 256 bytes.
    unsafe {
        for i in 0..64usize {
            *((dma.cpu + i) as *mut u8) = i as u8;
        }
    }
    let meta = narf_net::RxMeta {
        rx_hash: 0x77,
        ..Default::default()
    };
    let reg = narf_net::registry();
    // Nobody took the aggregate ring's consumer yet: it is not attached,
    // but the ring exists, so the push lands and waits for the consumer.
    results.extend([
        ring_rx_dma(OWNER, TOKEN, ifindex, 5, TOKEN, dma.handle, 4, 50, 1, meta) == -2,
        ring_rx_dma(
            OWNER,
            TOKEN,
            ifindex,
            RING_ALL,
            TOKEN,
            other.handle,
            past_end,
            50,
            1,
            meta,
        ) == EBUSY,
        ring_rx_dma(
            OWNER, TOKEN, ifindex, RING_ALL, TOKEN, dma.handle, 4, 50, 1, meta,
        ) == 0,
        // Given away: the handle no longer names a module buffer.
        ring_rx_dma(
            OWNER, TOKEN, ifindex, RING_ALL, TOKEN, dma.handle, 4, 50, 1, meta,
        ) == EBUSY,
        narf_bus::driver_match::module_dma_free(OWNER, TOKEN, dma.handle) == -22,
        // The refused one is still the module's.
        narf_bus::driver_match::module_dma_free(OWNER, TOKEN, other.handle) == 0,
    ]);
    let mut all = reg
        .with_interface(&name, |i| i.rx_ring().lock().take())
        .flatten();
    let got = all.as_mut().and_then(|c| c.try_recv().ok().flatten());
    results.push(got.is_some_and(|f| {
        f.len() == 50
            && f.queue() == 1
            && f.payload().as_ptr() as usize == dma.cpu + 4
            && f.payload()[0] == 4
            && f.rx_meta().rx_hash == 0x77
    }));
    retire_token(OWNER, TOKEN);
    results.push(reg.with_interface(&name, |_| ()).is_none());
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    drop(all);
    if fail_at("ring-dma", &results).is_some() {
        return TestResult::Fail("the module's mirror buffer was not handed over in place");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_data_ring_rx_hands_over_module_buffer
);
