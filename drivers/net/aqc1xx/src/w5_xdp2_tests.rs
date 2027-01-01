// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Fixture tests for wave 5 lane xdp2: the owned `xdp_frame` (redirect and
//! `ndo_xdp_xmit` across DMA domains), the RX page counters of stack-bound
//! frames, `bpf_xdp_adjust_meta`, XSK redirect, cpumap and NAPI placement.
//! Expected values are worked out from the Linux 7.4-rc5 sources named next
//! to each check.

#![cfg(target_arch = "x86_64")]

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::bypass::classifier::{
    self, XdpAction, XdpDevice, XdpFrame, XdpFrameBuf, XdpFrameInfo, XdpMemType, XdpProgInfo,
};

use crate::ring::{AqTxData, AqXdpOut};
use crate::w3_xdp_tests::{
    as_prog, b0_hw, cfg, published_nic, receive_singles, refuse_send, xdp_clean, xdp_clean_on,
    xdp_rx_ring, ActProg,
};

// ── the owned xdp_frame ─────────────────────────────────────────────

/// A native target whose `ndo_xdp_xmit` keeps the frames it is handed, as a
/// driver's TX ring does until its clean.
struct HoldDev {
    held: IrqSafeSpinLock<Vec<XdpFrameBuf>>,
}

impl XdpDevice for HoldDev {
    fn xdp_setup(&self, _prog: Option<XdpProgInfo>) -> Result<(), i32> {
        Ok(())
    }
    fn xdp_xmit_frames(&self, frames: Vec<XdpFrameBuf>, _flags: u32) -> Result<u32, i32> {
        let n = frames.len() as u32;
        self.held.lock().extend(frames);
        Ok(n)
    }
    fn xdp_features(&self) -> u64 {
        classifier::NETDEV_XDP_ACT_BASIC | classifier::NETDEV_XDP_ACT_NDO_XMIT
    }
}

/// XDP_REDIRECT → `xdp_convert_buff_to_frame` + `aq_get_rxpages_xdp`: the
/// queued `xdp_frame` is the RX page window itself (`MEM_TYPE_PAGE_SHARED`,
/// `xdpf->data` at the page's own address and DMA address, `headroom =
/// AQ_XDP_HEADROOM - sizeof(struct xdp_frame)`, `frame_sz` the ring's
/// window, `dev_rx` the receiving device `xdp->rxq->dev` — not the redirect
/// target) and owns the page reference; `bq_xmit_all` hands it to the
/// target's `ndo_xdp_xmit`, which keeps it until its clean, and dropping it
/// there (`xdp_return_frame`) gives the reference back.
fn smoke_aqc_w5_xdp2_redirect_hands_over_rx_page() -> TestResult {
    let name = narf_net::iface::register("aqw5ho%d", [0x02, 0, 0, 0, 0x79, 1], refuse_send);
    narf_net::iface::set_link_state(&name, true);
    // The Atlantic interface the ring receives on (`aq_ring.c`'s
    // `xdp_rxq_info_reg(&ring->xdp_rxq, aq_nic->ndev, ..)`).
    let rx_name = narf_net::iface::register("aqw5hr%d", [0x02, 0, 0, 0, 0x79, 2], refuse_send);
    narf_net::iface::set_link_state(&rx_name, true);
    let dev = Arc::new(HoldDev {
        held: IrqSafeSpinLock::new(Vec::new()),
    });
    let _ = classifier::register_xdp_device(&name, dev.clone());
    let ifindex = narf_net::iface::ifindex_of(&name).unwrap_or(0);
    let rx_ifindex = narf_net::iface::ifindex_of(&rx_name).unwrap_or(0);
    let result = (|| {
        if ifindex == 0 || rx_ifindex == 0 || rx_ifindex == ifindex {
            return TestResult::Fail("fixture interfaces not registered");
        }
        let prog = ActProg::new(XdpAction::Redirect { ifindex }, false);
        let mut hw = b0_hw();
        let Some(mut r) = xdp_rx_ring(8, Some(as_prog(&prog))) else {
            return TestResult::Fail("ring alloc failed");
        };
        let (pg_addr, pg_dma) = {
            let rx = &r.rxdata[0];
            let p = rx.page.as_ref().expect("slot 0 has a page");
            (p.cpu_addr(rx.pg_off), p.daddr() + u64::from(rx.pg_off))
        };
        if !receive_singles(&mut r, &mut hw, 1, 100) {
            return TestResult::Fail("rx_receive did not take a frame");
        }
        let mut out = Vec::new();
        let mut xout = AqXdpOut::default();
        let _ = xdp_clean_on(&rx_name, &mut r, &mut hw, None, &mut out, &mut xout);
        if r.stats.rx.xdp_redirect != 1 || xout.redirects.len() != 1 {
            return TestResult::Fail("the redirect was not counted and queued");
        }
        {
            let f = &xout.redirects[0].frame;
            let d = f.data_seg();
            if d.cpu != pg_addr || d.dma != pg_dma || d.len != 100 {
                return TestResult::Fail("the xdp_frame is not the RX page window");
            }
            if f.mem_type != XdpMemType::PageShared
                || f.headroom != 256 - 40
                || f.frame_sz != 256 + 2048 + 320
                || f.dev_rx != rx_ifindex
            {
                return TestResult::Fail("xdp_update_frame_from_buff fields wrong");
            }
        }
        if r.rxdata[0].page_ref_count() != 2 {
            return TestResult::Fail("the queued frame did not hold its page");
        }
        for q in core::mem::take(&mut xout.redirects) {
            classifier::xdp_do_flush_frames(&q.target, alloc::vec![q.frame]);
        }
        let held = dev.held.lock().len();
        let still = r.rxdata[0].page_ref_count();
        dev.held.lock().clear();
        let back = r.rxdata[0].page_ref_count();
        if held != 1 || still != 2 {
            return TestResult::Fail("ndo_xdp_xmit did not take the frame with its page");
        }
        if back != 1 {
            return TestResult::Fail("xdp_return_frame did not give the page back");
        }
        TestResult::Pass
    })();
    classifier::unregister_xdp_device(&name);
    for n in [&name, &rx_name] {
        narf_net::iface::set_link_state(n, false);
        let _ = narf_net::iface::unregister(n);
    }
    result
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w5_xdp2_redirect_hands_over_rx_page
);

/// `aq_xdp_xmit` → `aq_nic_xmit_xdpf` → `aq_nic_map_xdp` for an `xdp_frame`
/// another device handed over. The source page is returned at handoff.
/// The EOP slot holds the destination's DMA copy until TX completion.
/// A busy ring returns the frame without posting a descriptor.
fn smoke_aqc_w5_xdp2_ndo_xdp_xmit_owns_tx_mapping() -> TestResult {
    let (nic, name) = published_nic("aqw5xm%d");
    let rings = {
        let mut g = nic.lock();
        g.hw.cfg.vecs = 1;
        g.hw.cfg.tcs = 1;
        g.hw.cfg.txds = 64;
        g.hw.cfg.rxds = 64;
        let cfg = g.hw.cfg.clone();
        let ops = g.aq_hw_ops;
        let mut v = crate::vec::AqVec::alloc(0, &cfg);
        let crate::nic::AqNicInner { aq_ring_tx, hw, .. } = &mut *g;
        let ok = v.ring_alloc(0, &cfg, aq_ring_tx, false).is_ok() && v.init(ops, hw).is_ok();
        g.aq_vec.push(v);
        ok
    };
    let result = (|| {
        if !rings {
            return TestResult::Fail("ring setup failed");
        }
        // The source: a frame on another Atlantic ring's RX page.
        let mut hw = b0_hw();
        let Some(mut src) = xdp_rx_ring(8, Some(as_prog(&ActProg::new(XdpAction::Pass, false))))
        else {
            return TestResult::Fail("source ring alloc failed");
        };
        if !receive_singles(&mut src, &mut hw, 2, 120) {
            return TestResult::Fail("source rx_receive failed");
        }
        let mut out = Vec::new();
        let mut xout = AqXdpOut::default();
        let _ = xdp_clean(&mut src, &mut hw, None, &mut out, &mut xout);
        if out.len() != 2 {
            return TestResult::Fail("source frames not passed");
        }
        let info = XdpFrameInfo {
            headroom: 256,
            metasize: 0,
            frame_sz: 256 + 2048 + 320,
            dev_rx: 7,
        };
        let mut it = out.into_iter();
        let (Some(a), Some(b)) = (it.next(), it.next()) else {
            return TestResult::Fail("two frames expected");
        };
        let (Ok(fa), Ok(fb)) = (a.into_xdp_frame(info), b.into_xdp_frame(info)) else {
            return TestResult::Fail("xdp_convert_buff_to_frame refused");
        };
        let source = fa.data_seg().cpu;
        let payload = fa.view().data.to_vec();
        let sent = nic.aq_xdp_xmit_frames(alloc::vec![fa]);
        let seen = nic.with_ring0(true, |t| {
            let held = matches!(
                t.tx_bufs.first().and_then(Option::as_ref).map(|b| &b.data),
                Some(AqTxData::XdpFrame(frame))
                    if frame.data_seg().cpu != source
                        && frame.data_seg().dma == t.buff_ring[0].pa
                        && frame.view().data == payload
                        && frame.owner().is_some()
            );
            (t.sw_tail, t.buff_ring[0], held)
        });
        let held_ref = src.rxdata[0].page_ref_count();
        // aq_ring_tx_clean once the hardware passed the EOP.
        let cleaned = nic.with_ring0(true, |t| {
            t.hw_head = t.sw_tail;
            t.tx_clean();
            t.tx_bufs.first().is_some_and(Option::is_none)
        });
        let after_clean = src.rxdata[0].page_ref_count();
        // aq_ring_update_queue_state stops the queue once no more than
        // AQ_CFG_SKB_FRAGS_MAX descriptors are free (and would wake a
        // stopped one with more free): leave 13 free.
        let _ = nic.with_ring0(true, |t| t.sw_tail = t.sw_head + 50);
        let busy_ref_before = src.rxdata[1].page_ref_count();
        let busy = nic.aq_xdp_xmit_frames(alloc::vec![fb]);
        let busy_ref_after = src.rxdata[1].page_ref_count();
        let Some((tail, d0, held)) = seen else {
            return TestResult::Fail("no TX ring");
        };
        if sent != 1 || tail != 1 || !held || d0.len != 120 || !d0.is_eop {
            return TestResult::Fail("the descriptor did not use the destination-owned frame");
        }
        if held_ref != 1 || cleaned != Some(true) || after_clean != 1 {
            return TestResult::Fail("the TX clean did not return the xdp_frame");
        }
        if busy != 0 || busy_ref_before != 2 || busy_ref_after != 1 {
            return TestResult::Fail("a busy frame was not returned");
        }
        TestResult::Pass
    })();
    narf_net::iface::set_link_state(&name, false);
    let _ = narf_net::iface::unregister(&name);
    let _ = cfg;
    result
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w5_xdp2_ndo_xdp_xmit_owns_tx_mapping
);

/// `dev_map_enqueue_multi`: n - 1 `xdpf_clone`s (a fresh order-0 page,
/// `frame_sz = PAGE_SIZE`, the data copied at the same headroom) and the
/// frame itself for the last target; a frame with frags cannot be cloned
/// (`-EOPNOTSUPP`), and its clones-so-far stay queued.
fn smoke_aqc_w5_xdp2_broadcast_clones_all_but_last() -> TestResult {
    let names: Vec<_> = (0..3u8)
        .map(|i| {
            let n = narf_net::iface::register("aqw5bc%d", [0x02, 0, 0, 0, 0x7a, i], refuse_send);
            narf_net::iface::set_link_state(&n, true);
            n
        })
        .collect();
    let devs: Vec<_> = names
        .iter()
        .map(|n| {
            let d = Arc::new(HoldDev {
                held: IrqSafeSpinLock::new(Vec::new()),
            });
            let _ = classifier::register_xdp_device(n, d.clone());
            d
        })
        .collect();
    let ports: Vec<u32> = names
        .iter()
        .filter_map(|n| narf_net::iface::ifindex_of(n))
        .collect();
    let result = (|| {
        let mut hw = b0_hw();
        let Some(mut r) = xdp_rx_ring(8, Some(as_prog(&ActProg::new(XdpAction::Pass, false))))
        else {
            return TestResult::Fail("ring alloc failed");
        };
        if !receive_singles(&mut r, &mut hw, 1, 90) {
            return TestResult::Fail("rx_receive failed");
        }
        let mut out = Vec::new();
        let mut xout = AqXdpOut::default();
        let _ = xdp_clean(&mut r, &mut hw, None, &mut out, &mut xout);
        let Some(f) = out.pop() else {
            return TestResult::Fail("no frame");
        };
        let orig = f.head.page.cpu_addr(f.head.off);
        let info = XdpFrameInfo {
            headroom: 256,
            metasize: 0,
            frame_sz: 256 + 2048 + 320,
            dev_rx: 0,
        };
        let Ok(xdpf) = f.into_xdp_frame(info) else {
            return TestResult::Fail("convert refused");
        };
        let targets = classifier::xdp_do_redirect_multi(&ports, None, 90, false);
        if targets.len() != 3 {
            return TestResult::Fail("dev_map_enqueue_multi skipped a valid port");
        }
        let (queued, res) = classifier::xdp_enqueue_multi_frames(targets, xdpf);
        if res.is_err() || queued.len() != 3 {
            return TestResult::Fail("not one frame per port");
        }
        let firsts_cloned = queued[..2].iter().all(|(_, c)| {
            c.mem_type == XdpMemType::PageOrder0
                && c.frame_sz == 4096
                && c.headroom == 216
                && c.data_seg().cpu != orig
                && c.view().data.iter().all(|&b| b == 0x40)
        });
        let last_is_orig = queued[2].1.data_seg().cpu == orig;
        for (t, fr) in queued {
            classifier::xdp_do_flush_frames(&t, alloc::vec![fr]);
        }
        let held: Vec<usize> = devs.iter().map(|d| d.held.lock().len()).collect();
        if !firsts_cloned || !last_is_orig || held != [1, 1, 1] {
            return TestResult::Fail("clones / last copy not as dev_map_enqueue_multi");
        }
        // A frame with frags: -EOPNOTSUPP at the first clone.
        let seg = |cpu: usize| classifier::XdpFrameSeg {
            cpu,
            dma: 0,
            len: 10,
        };
        let page = alloc::vec![0u8; 512].into_boxed_slice();
        let base = page.as_ptr() as usize;
        // SAFETY: both segments and the headroom lie in `page`, which the
        // frame owns.
        let sg = unsafe {
            XdpFrameBuf::from_parts(
                seg(base + 256),
                alloc::vec![seg(base + 300)],
                XdpFrameInfo {
                    headroom: 256,
                    ..XdpFrameInfo::default()
                },
                XdpMemType::PageShared,
                alloc::boxed::Box::new(page),
            )
        };
        let Ok(sg) = sg else {
            return TestResult::Fail("from_parts refused");
        };
        let targets = classifier::xdp_do_redirect_multi(&ports, None, 20, false);
        let (queued, res) = classifier::xdp_enqueue_multi_frames(targets, sg);
        if res != Err(-95) || !queued.is_empty() {
            return TestResult::Fail("a frame with frags was cloned");
        }
        TestResult::Pass
    })();
    for d in &devs {
        d.held.lock().clear();
    }
    for n in &names {
        classifier::unregister_xdp_device(n);
        narf_net::iface::set_link_state(n, false);
        let _ = narf_net::iface::unregister(n);
    }
    result
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w5_xdp2_broadcast_clones_all_but_last
);

/// `xdp_update_frame_from_buff`: a headroom smaller than
/// `sizeof(struct xdp_frame)` (40) is `-ENOSPC`.
fn smoke_aqc_w5_xdp2_convert_needs_frame_headroom() -> TestResult {
    let page = alloc::vec![0u8; 256].into_boxed_slice();
    let base = page.as_ptr() as usize;
    // SAFETY: the segment and its headroom lie in `page`.
    let r = unsafe {
        XdpFrameBuf::from_parts(
            classifier::XdpFrameSeg {
                cpu: base + 39,
                dma: 0,
                len: 60,
            },
            Vec::new(),
            XdpFrameInfo {
                headroom: 39,
                ..XdpFrameInfo::default()
            },
            XdpMemType::PageShared,
            alloc::boxed::Box::new(page),
        )
    };
    if r.err() != Some(-28) {
        return TestResult::Fail("39 bytes of headroom converted");
    }
    let _ = XdpFrame::linear(&[]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w5_xdp2_convert_needs_frame_headroom
);

// ── metadata ────────────────────────────────────────────────────────

/// A program that tries `bpf_xdp_adjust_meta(-4)` and records the answer and
/// the driver's `xdp_metadata_ops` answers it was handed.
struct MetaProbe {
    seen: IrqSafeSpinLock<Vec<(i32, narf_net::bypass::xdp_buff::XdpRxMeta)>>,
}

impl classifier::XdpProgram for MetaProbe {
    fn name(&self) -> &str {
        "w5-xdp2-meta"
    }
    fn run(&self, _iface: &str, frame: &mut [u8]) -> (XdpAction, usize) {
        (XdpAction::Drop, frame.len())
    }
    fn run_buff(&self, _iface: &str, xdp: &mut classifier::XdpBuff<'_>) -> XdpAction {
        let r = xdp.adjust_meta(-4);
        self.seen.lock().push((r, xdp.rx_meta));
        XdpAction::Drop
    }
}

/// `__aq_ring_xdp_clean` prepares its `xdp_buff` with `xdp_prepare_buff(..,
/// meta_valid = false)` and Atlantic has no `xdp_metadata_ops`: a program's
/// `bpf_xdp_adjust_meta` is `-ENOTSUPP` and every metadata kfunc
/// `-EOPNOTSUPP`; `xdp_rx_metadata_features` is 0.
fn smoke_aqc_w5_xdp2_no_metadata_room() -> TestResult {
    let probe = Arc::new(MetaProbe {
        seen: IrqSafeSpinLock::new(Vec::new()),
    });
    let prog: Arc<dyn classifier::XdpProgram> = probe.clone();
    let mut hw = b0_hw();
    let Some(mut r) = xdp_rx_ring(8, Some(prog)) else {
        return TestResult::Fail("ring alloc failed");
    };
    if !receive_singles(&mut r, &mut hw, 1, 80) {
        return TestResult::Fail("rx_receive failed");
    }
    let mut out = Vec::new();
    let mut xout = AqXdpOut::default();
    let _ = xdp_clean(&mut r, &mut hw, None, &mut out, &mut xout);
    let seen = probe.seen.lock();
    let Some(&(r_meta, meta)) = seen.first() else {
        return TestResult::Fail("the program did not run");
    };
    if r_meta != -524 {
        return TestResult::Fail("adjust_meta on Atlantic's buffer was not -ENOTSUPP");
    }
    if meta != narf_net::bypass::xdp_buff::XdpRxMeta::default() || meta.features() != 0 {
        return TestResult::Fail("Atlantic answered a metadata kfunc");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w5_xdp2_no_metadata_room);

// ── XSK map redirect ────────────────────────────────────────────────

/// XDP_REDIRECT into an XSK map on Atlantic → `__xsk_map_redirect` →
/// `xsk_rcv` (copy mode, the pages are `MEM_TYPE_PAGE_SHARED`): a socket
/// bound to the interface and the frame's queue gets the frame copied into
/// a FILL chunk and its descriptor on the RX ring (`xdp_redirect`); the RX
/// page keeps no extra reference (`xdp_return_buff`). Another queue is
/// `xsk_rcv_check`'s `-EINVAL` and an empty FILL ring `-ENOMEM` with
/// `rx_dropped` — both `xdp_aborted`.
fn smoke_aqc_w5_xdp2_xsk_redirect_copies_into_umem() -> TestResult {
    let name = narf_net::iface::register("aqw5xk%d", [0x02, 0, 0, 0, 0x7b, 1], refuse_send);
    let result = (|| {
        let Ok(umem) = narf_net::bypass::Umem::register(8192, 2048) else {
            return TestResult::Skip("Umem::register NoMemory");
        };
        let mut parts = narf_net::bypass::XdpSocket::create(umem);
        if parts.socket.bind(name.clone(), 0).is_err() {
            return TestResult::Fail("bind failed");
        }
        let _ = parts.fill_prod.try_send(
            narf_net::bypass::UmemSlot {
                frame_idx: 2,
                len: 0,
            }
            .pack(),
        );
        let id = narf_net::bypass::xsk::xsk_map_id(&parts.socket);
        let mut hw = b0_hw();
        let run = |hw: &mut crate::hw::AqHw, queue: u16| {
            let prog = ActProg::new(XdpAction::RedirectXsk { id }, false);
            let mut r = xdp_rx_ring(8, Some(as_prog(&prog)))?;
            if !receive_singles(&mut r, hw, 1, 100) {
                return None;
            }
            let mut out = Vec::new();
            let mut xout = AqXdpOut::default();
            let mut ctx = crate::ring::AqXdpCtx {
                iface: &name,
                tx: None,
                ops: crate::w3_xdp_tests::ops(),
                mirror_all: false,
                mirror_queues: 0,
                out: &mut xout,
            };
            let mut wd = 0;
            let _ = r.rx_clean_ts(
                0,
                &mut wd,
                64,
                true,
                queue,
                &mut out,
                None,
                Some(&mut ctx),
                Some(hw),
            );
            Some((
                r.stats.rx.xdp_redirect,
                r.stats.rx.xdp_aborted,
                r.rxdata[0].page_ref_count(),
            ))
        };
        let Some(ok) = run(&mut hw, 0) else {
            return TestResult::Fail("ring setup failed");
        };
        let got = parts
            .rx_cons
            .try_recv()
            .ok()
            .flatten()
            .map(narf_net::bypass::UmemSlot::unpack);
        if ok != (1, 0, 1)
            || got
                != Some(narf_net::bypass::UmemSlot {
                    frame_idx: 2,
                    len: 100,
                })
        {
            return TestResult::Fail("the frame did not land in the socket's FILL chunk");
        }
        let bytes = parts
            .socket
            .umem()
            .frame_bytes(2)
            .map(|b| b[..100].to_vec());
        if bytes.is_none_or(|b| b.iter().any(|&v| v != 0x40)) {
            return TestResult::Fail("the UMEM chunk does not hold the frame");
        }
        let _ = parts.fill_prod.try_send(
            narf_net::bypass::UmemSlot {
                frame_idx: 3,
                len: 0,
            }
            .pack(),
        );
        // Another queue: xsk_dev_queue_valid fails.
        if run(&mut hw, 1).map(|r| (r.0, r.1)) != Some((0, 1)) {
            return TestResult::Fail("a frame of another queue was received");
        }
        // The FILL chunk is still there for queue 0, then FILL is empty.
        let _ = run(&mut hw, 0);
        let dropped = parts.socket.statistics().rx_dropped;
        if run(&mut hw, 0).map(|r| (r.0, r.1)) != Some((0, 1))
            || parts.socket.statistics().rx_dropped != dropped + 1
        {
            return TestResult::Fail("an empty FILL ring was not -ENOMEM with rx_dropped");
        }
        TestResult::Pass
    })();
    let _ = narf_net::iface::unregister(&name);
    result
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w5_xdp2_xsk_redirect_copies_into_umem
);

// ── cpumap ──────────────────────────────────────────────────────────

/// XDP_REDIRECT into a cpumap on Atlantic: `xdp_convert_buff_to_frame` +
/// `cpu_map_enqueue` — the frame and its RX page reference go to the CPU's
/// queue (`xdp_redirect`), and that CPU's thread builds the skb
/// (`__xdp_build_skb_from_frame`) and returns the frame, which releases the
/// page. A CPU past the online ones is `-EINVAL` (`xdp_aborted`).
fn smoke_aqc_w5_xdp2_cpumap_enqueues_frame() -> TestResult {
    use narf_net::bypass::cpumap;
    cpumap::__set_inline_for_test(true);
    let name = narf_net::iface::register("aqw5cm%d", [0x02, 0, 0, 0, 0x7c, 1], refuse_send);
    let result = (|| {
        let mut hw = b0_hw();
        let mut run = |cpu: u32| {
            let prog = ActProg::new(XdpAction::RedirectCpu { cpu }, false);
            let mut r = xdp_rx_ring(8, Some(as_prog(&prog)))?;
            if !receive_singles(&mut r, &mut hw, 1, 64) {
                return None;
            }
            let mut out = Vec::new();
            let mut xout = AqXdpOut::default();
            let mut ctx = crate::ring::AqXdpCtx {
                iface: &name,
                tx: None,
                ops: crate::w3_xdp_tests::ops(),
                mirror_all: false,
                mirror_queues: 0,
                out: &mut xout,
            };
            let mut wd = 0;
            let _ = r.rx_clean_ts(
                0,
                &mut wd,
                64,
                true,
                0,
                &mut out,
                None,
                Some(&mut ctx),
                Some(&mut hw),
            );
            Some(r)
        };
        let before = cpumap::__queued(0);
        let Some(r) = run(0) else {
            return TestResult::Fail("ring setup failed");
        };
        let queued = cpumap::__queued(0) - before;
        let held = r.rxdata[0].page_ref_count();
        let ran = cpumap::__drain_for_test(0);
        let back = r.rxdata[0].page_ref_count();
        if r.stats.rx.xdp_redirect != 1 || queued != 1 || held != 2 {
            return TestResult::Fail("the frame did not go to CPU 0's queue with its page");
        }
        if ran < 1 || back != 1 {
            return TestResult::Fail("the cpumap thread did not return the frame");
        }
        let Some(bad) = run(4095) else {
            return TestResult::Fail("ring setup failed");
        };
        if bad.stats.rx.xdp_aborted != 1 || bad.rxdata[0].page_ref_count() != 1 {
            return TestResult::Fail("an offline CPU was not -EINVAL");
        }
        TestResult::Pass
    })();
    let _ = cpumap::__drain_for_test(0);
    cpumap::__set_inline_for_test(false);
    let _ = narf_net::iface::unregister(&name);
    result
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w5_xdp2_cpumap_enqueues_frame
);

// ── NAPI ────────────────────────────────────────────────────────────

/// `aq_vec_poll`'s order: the clean hands each skb to the stack
/// (`napi_gro_receive`) before `aq_ring_rx_fill` runs, so frames the stack
/// already let go of leave their pages to the ring — the refill reuses them
/// (`pg_reuses`) rather than flipping. [`AqVec::poll_clean`] /
/// [`AqVec::poll_refill`] split the pass there; a frame still held at the
/// refill flips its page.
fn smoke_aqc_w5_xdp2_refill_after_delivery_reuses_pages() -> TestResult {
    let mut hw = b0_hw();
    let mut results = Vec::new();
    for hold in [false, true] {
        let c = cfg(8);
        let mut v = crate::vec::AqVec::alloc(0, &c);
        let (Some(tx), Some(rx)) = (crate::w3_xdp_tests::tx_ring(8), xdp_rx_ring(8, None)) else {
            return TestResult::Fail("ring alloc failed");
        };
        v.tx.push(tx);
        v.rx.push(rx);
        if !receive_singles(&mut v.rx[0], &mut hw, 4, 100) {
            return TestResult::Fail("rx_receive did not take four frames");
        }
        let _ = v.napi.napi_enable();
        let _ = v.napi.napi_schedule();
        let mut out = Vec::new();
        let pass = v.poll_clean(
            crate::w3_xdp_tests::ops(),
            &mut hw,
            64,
            false,
            &mut out,
            None,
        );
        let held = if hold {
            core::mem::take(&mut out)
        } else {
            Vec::new()
        };
        drop(out);
        let wd = v.poll_refill(crate::w3_xdp_tests::ops(), &mut hw, 64, pass);
        let s = v.rx[0].stats.rx;
        results.push((
            wd,
            pass.refill,
            s.pg_reuses,
            s.pg_flips,
            v.napi.is_scheduled(),
        ));
        drop(held);
        v.napi.napi_disable();
    }
    if results[0] != (4, 1, 3, 0, false) {
        return TestResult::Fail("delivered frames did not leave their pages to the refill");
    }
    if results[1] != (4, 1, 0, 3, false) {
        return TestResult::Fail("frames held across the refill did not flip their pages");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w5_xdp2_refill_after_delivery_reuses_pages
);

/// `napi_disable`: once it began no new pass starts (`poll_begin` refused),
/// and its wait (`napi_disable_sync`) returns once the pass in flight
/// ended.
fn smoke_aqc_w5_xdp2_napi_disable_waits_for_pass() -> TestResult {
    let n = crate::vec::AqNapi::new();
    let _ = n.napi_enable();
    if !n.poll_begin() {
        return TestResult::Fail("an enabled instance refused a pass");
    }
    n.napi_disable();
    if n.poll_begin() {
        n.poll_end();
        return TestResult::Fail("a pass started after napi_disable");
    }
    n.poll_end();
    n.napi_disable_sync();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w5_xdp2_napi_disable_waits_for_pass
);
