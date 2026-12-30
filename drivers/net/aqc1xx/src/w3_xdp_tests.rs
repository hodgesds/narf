// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Fixture tests for wave 3 lane xdp: the XDP receive path in the clean
//! loop (`__aq_ring_xdp_clean` / `aq_xdp_run_prog`), XDP_TX on the RX page,
//! multi-buffer `xdp_buff`s, redirect counting, the ring-held program,
//! `xdp_features` and attach modes, `ndo_xdp_xmit` of a multi-buffer frame,
//! and the NAPI state machine. Expected values are worked out from the Linux
//! 7.4-rc5 sources named next to each check.

#![cfg(target_arch = "x86_64")]

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::bypass::classifier::{
    self, XdpAction, XdpBuff, XdpDevice, XdpFrame, XdpProgInfo, XdpProgram,
};

use crate::hw::{AqHw, AqNicCfg, HwOps, RegIo};
use crate::hw_atl::b0::ring as b0ring;
use crate::pci::HW_ATL_B0_CAPS_AQC107;
use crate::ring::{AqRing, AqRxFrame, AqTxData, AqXdpCtx, AqXdpOut, AtlRingType};

// ── fixtures ────────────────────────────────────────────────────────

/// A register file that reads 0 and drops writes.
pub(crate) struct NullRegs;

impl RegIo for NullRegs {
    fn read32(&self, _off: u64) -> u32 {
        0
    }
    fn write32(&self, _off: u64, _value: u32) {}
}

pub(crate) fn b0_hw() -> AqHw {
    let regs: Arc<dyn RegIo + Send + Sync> = Arc::new(NullRegs);
    AqHw::new(regs, &HW_ATL_B0_CAPS_AQC107)
}

pub(crate) fn ops() -> &'static dyn HwOps {
    &crate::hw_atl::b0::HW_ATL_OPS_B0
}

pub(crate) fn cfg(ds: u32) -> AqNicCfg {
    let mut cfg = AqNicCfg::new(&HW_ATL_B0_CAPS_AQC107);
    cfg.rxds = ds;
    cfg.txds = ds;
    cfg
}

/// An RX ring of `ds` descriptors allocated with `prog` (the XDP page
/// layout when there is one), initialised and filled.
pub(crate) fn xdp_rx_ring(ds: u32, prog: Option<Arc<dyn XdpProgram>>) -> Option<AqRing> {
    let mut r = AqRing::rx_alloc_xdp(0, &cfg(ds), prog).ok()?;
    r.init(AtlRingType::Rx);
    r.rx_fill().ok()?;
    Some(r)
}

pub(crate) fn tx_ring(ds: u32) -> Option<AqRing> {
    let mut t = AqRing::tx_alloc(0, &cfg(ds)).ok()?;
    t.init(AtlRingType::Tx);
    Some(t)
}

/// Slot `i`'s B0 writeback: status (DD 0x1, EOP 0x2) | pkt_len << 16.
pub(crate) fn wb(r: &AqRing, i: u32, status: u32, pkt_len: u32) {
    r.write_desc_dword(i, 0, 0);
    r.write_desc_dword(i, 1, 0);
    r.write_desc_dword(i, 3, 0);
    r.write_desc_dword(i, 2, status | (pkt_len << 16));
}

pub(crate) fn fill_window(r: &AqRing, i: u32, byte: u8, len: usize) {
    if let Some(p) = r.rxdata[i as usize].page.as_ref() {
        p.write(r.rxdata[i as usize].pg_off, &alloc::vec![byte; len]);
    }
}

/// `count` single-buffer frames of `len` bytes in slots 0.., the rest not
/// done; `hw_ring_rx_receive` takes them.
pub(crate) fn receive_singles(r: &mut AqRing, hw: &mut AqHw, count: u32, len: u32) -> bool {
    for i in 0..r.size {
        if i < count {
            wb(r, i, 0x3, len);
            fill_window(r, i, 0x40 + i as u8, len as usize);
        } else {
            r.write_desc_dword(i, 2, 0);
        }
    }
    b0ring::hw_atl_b0_hw_ring_rx_receive(hw, r).is_ok() && r.hw_head == count
}

/// A program that applies `bpf_xdp_adjust_head` / `_tail` deltas to the
/// `xdp_buff` and returns `act`; it records what it saw.
pub(crate) struct ActProg {
    act: XdpAction,
    frags: bool,
    head: i32,
    tail: i32,
    seen: IrqSafeSpinLock<Vec<(bool, usize, usize)>>,
}

impl ActProg {
    pub(crate) fn new(act: XdpAction, frags: bool) -> Arc<Self> {
        Self::adjusting(act, frags, 0, 0)
    }
    pub(crate) fn adjusting(act: XdpAction, frags: bool, head: i32, tail: i32) -> Arc<Self> {
        Arc::new(Self {
            act,
            frags,
            head,
            tail,
            seen: IrqSafeSpinLock::new(Vec::new()),
        })
    }
}

impl XdpProgram for ActProg {
    fn name(&self) -> &str {
        "w3-xdp-act"
    }
    fn run(&self, _iface: &str, frame: &mut [u8]) -> (XdpAction, usize) {
        (self.act, frame.len())
    }
    fn xdp_has_frags(&self) -> bool {
        self.frags
    }
    fn run_buff(&self, _iface: &str, xdp: &mut XdpBuff<'_>) -> XdpAction {
        self.seen
            .lock()
            .push((xdp.has_frags(), xdp.nr_frags(), xdp.buff_len()));
        if self.head != 0 && xdp.adjust_head(self.head) != 0 {
            return XdpAction::Aborted;
        }
        if self.tail != 0 && xdp.adjust_tail(self.tail) != 0 {
            return XdpAction::Aborted;
        }
        self.act
    }
}

pub(crate) fn as_prog(p: &Arc<ActProg>) -> Arc<dyn XdpProgram> {
    p.clone()
}

/// Run the XDP clean over the ring with an XDP context (`tx` as the
/// same-index TX ring).
pub(crate) fn xdp_clean(
    r: &mut AqRing,
    hw: &mut AqHw,
    tx: Option<&mut AqRing>,
    out: &mut Vec<AqRxFrame>,
    xout: &mut AqXdpOut,
) -> bool {
    xdp_clean_on("", r, hw, tx, out, xout)
}

/// [`xdp_clean`] for a ring that receives on interface `iface`
/// (`xdp->rxq->dev`, which `xdp_update_frame_from_buff` records as
/// `xdpf->dev_rx`).
pub(crate) fn xdp_clean_on(
    iface: &str,
    r: &mut AqRing,
    hw: &mut AqHw,
    tx: Option<&mut AqRing>,
    out: &mut Vec<AqRxFrame>,
    xout: &mut AqXdpOut,
) -> bool {
    let mut ctx = AqXdpCtx {
        iface,
        tx,
        ops: ops(),
        mirror_all: false,
        mirror_queues: 0,
        out: xout,
    };
    let mut wd = 0;
    r.rx_clean_ts(0, &mut wd, 64, true, 0, out, None, Some(&mut ctx), Some(hw))
        .is_ok()
}

// ── verdicts in the clean loop / page reuse ─────────────────────────

/// `__aq_ring_xdp_clean` → `aq_xdp_run_prog` inside the loop: four frames
/// under an XDP_DROP program are counted as packets and `xdp_drop`, keep no
/// page reference (`aq_get_rxpages_xdp` only runs for PASS / TX /
/// REDIRECT), so the refill after the clean reuses slots 0-2
/// (`aq_get_rxpages`: `page_ref_count == 1` → `pg_reuses`; slot 7 gets a
/// new page). Under XDP_PASS the skbs keep their pages and the same refill
/// flips (`pg_flips`).
fn smoke_aqc_w3_xdp_run_prog_in_clean_loop() -> TestResult {
    let mut hw = b0_hw();
    for (act, reuses, flips, pass, drop) in [
        (XdpAction::Drop, 3u64, 0u64, 0u64, 4u64),
        (XdpAction::Pass, 0, 3, 4, 0),
    ] {
        let prog = ActProg::new(act, false);
        let Some(mut r) = xdp_rx_ring(8, Some(as_prog(&prog))) else {
            return TestResult::Fail("XDP RX ring alloc failed");
        };
        // aq_ring_rx_alloc with a program: order-2 pages, AQ_XDP_HEADROOM.
        if r.page_order != 2 || r.page_offset != 256 || r.tail_size != 320 {
            return TestResult::Fail("XDP page layout wrong");
        }
        if !receive_singles(&mut r, &mut hw, 4, 100) {
            return TestResult::Fail("rx_receive did not take four frames");
        }
        let mut out = Vec::new();
        let mut xout = AqXdpOut::default();
        if !xdp_clean(&mut r, &mut hw, None, &mut out, &mut xout) {
            return TestResult::Fail("XDP clean failed");
        }
        if r.rx_fill().is_err() {
            return TestResult::Fail("refill failed");
        }
        let s = r.stats.rx;
        if s.packets != 4 || s.bytes != 400 || s.xdp_drop != drop || s.xdp_pass != pass {
            return TestResult::Fail("XDP verdict counters wrong");
        }
        if s.pg_reuses != reuses || s.pg_flips != flips {
            return TestResult::Fail("pg_reuses / pg_flips after the refill differ from Linux");
        }
        if out.len() as u64 != pass {
            return TestResult::Fail("PASS frames were not handed to the stack");
        }
        if prog.seen.lock().iter().any(|&(f, _, len)| f || len != 100) {
            return TestResult::Fail("the program did not see a 100-byte linear xdp_buff");
        }
    }
    // A ring without a program (another device's key): skb only, no XDP
    // counter (aq_xdp_build_skb).
    let Some(mut r) = xdp_rx_ring(8, None) else {
        return TestResult::Fail("RX ring alloc failed");
    };
    if !receive_singles(&mut r, &mut hw, 2, 60) {
        return TestResult::Fail("rx_receive did not take two frames");
    }
    let mut out = Vec::new();
    let mut xout = AqXdpOut::default();
    let _ = xdp_clean(&mut r, &mut hw, None, &mut out, &mut xout);
    let s = r.stats.rx;
    if out.len() != 2 || s.packets != 2 || s.xdp_pass + s.xdp_drop + s.xdp_aborted != 0 {
        return TestResult::Fail("a ring without a program counted an XDP verdict");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w3_xdp_run_prog_in_clean_loop
);

/// `aq_xdp_run_prog` on a chain: `aq_add_rx_fragment` builds a multi-buffer
/// `xdp_buff` (head 2048 + frags 2048 and 904 = 5000 bytes). A
/// single-buffer program aborts it (`xdp_buff_has_frags &&
/// !prog->aux->xdp_has_frags`); a frags-capable one sees it unlinearised and
/// `bpf_xdp_adjust_tail(-1000)` trims the frags (`bpf_xdp_frags_shrink_tail`:
/// the 904-byte frag goes, the 2048-byte one keeps 1952) before XDP_PASS
/// builds the 4000-byte skb.
fn smoke_aqc_w3_xdp_multibuffer_frags() -> TestResult {
    let mut hw = b0_hw();
    let chain = |r: &mut AqRing, hw: &mut AqHw| {
        wb(r, 0, 0x1, 5000);
        wb(r, 1, 0x1, 5000);
        wb(r, 2, 0x3, 5000);
        for i in 3..r.size {
            r.write_desc_dword(i, 2, 0);
        }
        fill_window(r, 0, 0x11, 2048);
        fill_window(r, 1, 0x22, 2048);
        fill_window(r, 2, 0x33, 904);
        b0ring::hw_atl_b0_hw_ring_rx_receive(hw, r).is_ok() && r.hw_head == 3
    };
    let single = ActProg::new(XdpAction::Pass, false);
    let Some(mut r) = xdp_rx_ring(8, Some(as_prog(&single))) else {
        return TestResult::Fail("ring alloc failed");
    };
    if !chain(&mut r, &mut hw) {
        return TestResult::Fail("rx_receive did not take the chain");
    }
    let mut out = Vec::new();
    let mut xout = AqXdpOut::default();
    let _ = xdp_clean(&mut r, &mut hw, None, &mut out, &mut xout);
    if r.stats.rx.xdp_aborted != 1 || !out.is_empty() || !single.seen.lock().is_empty() {
        return TestResult::Fail("a single-buffer program ran on a multi-buffer frame");
    }
    let frags = ActProg::adjusting(XdpAction::Pass, true, 0, -1000);
    let Some(mut r) = xdp_rx_ring(8, Some(as_prog(&frags))) else {
        return TestResult::Fail("ring alloc failed");
    };
    if !chain(&mut r, &mut hw) {
        return TestResult::Fail("rx_receive did not take the chain");
    }
    let mut out = Vec::new();
    let _ = xdp_clean(&mut r, &mut hw, None, &mut out, &mut xout);
    if *frags.seen.lock() != [(true, 2, 5000)] {
        return TestResult::Fail("the program did not see two frags and 5000 bytes");
    }
    let Some(f) = out.first() else {
        return TestResult::Fail("XDP_PASS built no skb");
    };
    let bytes = f.to_vec();
    if f.len() != 4000
        || f.frags.len() != 1
        || f.frags[0].len != 1952
        || bytes[..2048].iter().any(|&b| b != 0x11)
        || bytes[2048..].iter().any(|&b| b != 0x22)
    {
        return TestResult::Fail("bpf_xdp_frags_shrink_tail result wrong");
    }
    if r.stats.rx.packets != 1 || r.stats.rx.bytes != 5000 || r.stats.rx.xdp_pass != 1 {
        return TestResult::Fail("aq_xdp_run_prog counted the trimmed length");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w3_xdp_multibuffer_frags);

// ── XDP_TX on the RX page ───────────────────────────────────────────

/// XDP_TX → `aq_nic_xmit_xdpf(aq_nic, aq_ring_tx[rx_ring->idx], xdpf)` on
/// the page the frame arrived in: the TX descriptor's address is the RX
/// window's (after `bpf_xdp_adjust_head(+14)`, 14 bytes in), no copy; the
/// TX ring holds the page (`aq_get_rxpages_xdp`), so the refill flips the
/// slots; `aq_ring_tx_clean` counts `xdp_get_frame_len` and releases the
/// pages. With the TX queue stopped XDP_TX is ABORTED (`NETDEV_TX_BUSY`).
fn smoke_aqc_w3_xdp_tx_reuses_rx_page() -> TestResult {
    let mut hw = b0_hw();
    let prog = ActProg::adjusting(XdpAction::Tx, false, 14, 0);
    let (Some(mut r), Some(mut tx)) = (xdp_rx_ring(8, Some(as_prog(&prog))), tx_ring(64)) else {
        return TestResult::Fail("ring alloc failed");
    };
    if !receive_singles(&mut r, &mut hw, 4, 100) {
        return TestResult::Fail("rx_receive did not take four frames");
    }
    let rx_addr: Vec<u64> = (0..4)
        .map(|i| r.rxdata[i].page.as_ref().map_or(0, |p| p.daddr()) + u64::from(r.rxdata[i].pg_off))
        .collect();
    let mut out = Vec::new();
    let mut xout = AqXdpOut::default();
    let _ = xdp_clean(&mut r, &mut hw, Some(&mut tx), &mut out, &mut xout);
    if r.stats.rx.xdp_tx != 4 || r.stats.rx.xdp_aborted != 0 {
        return TestResult::Fail("XDP_TX was not counted xdp_tx");
    }
    if tx.sw_tail != 4 {
        return TestResult::Fail("XDP_TX did not take one descriptor per frame");
    }
    for (i, &addr) in rx_addr.iter().enumerate().take(4) {
        let b = &tx.buff_ring[i];
        if b.pa != addr + 14 || b.len != 86 || b.len_pkt != 86 || !b.is_sop || !b.is_eop {
            return TestResult::Fail("XDP_TX descriptor is not the RX page window");
        }
        if !matches!(
            tx.tx_bufs[i].as_ref().map(|t| &t.data),
            Some(AqTxData::XdpPage(_))
        ) {
            return TestResult::Fail("the TX ring does not hold the RX page");
        }
    }
    if r.rx_fill().is_err() || r.stats.rx.pg_flips != 3 || r.stats.rx.pg_reuses != 0 {
        return TestResult::Fail("pages in flight on TX did not flip");
    }
    tx.hw_head = 4;
    let _ = tx.tx_clean();
    if tx.stats.tx.packets != 4
        || tx.stats.tx.bytes != 4 * 86
        || tx.tx_bufs.iter().any(Option::is_some)
    {
        return TestResult::Fail("aq_ring_tx_clean did not count and release the xdpf");
    }
    // A stopped queue: NETDEV_TX_BUSY → ABORTED, the frame freed.
    let Some(mut r) = xdp_rx_ring(8, Some(as_prog(&prog))) else {
        return TestResult::Fail("ring alloc failed");
    };
    let Some(mut tx) = tx_ring(64) else {
        return TestResult::Fail("ring alloc failed");
    };
    tx.queue_stop();
    if !receive_singles(&mut r, &mut hw, 1, 100) {
        return TestResult::Fail("rx_receive did not take a frame");
    }
    let _ = xdp_clean(&mut r, &mut hw, Some(&mut tx), &mut out, &mut xout);
    // aq_ring_update_queue_state leaves it stopped (63 free: neither
    // <= AQ_CFG_SKB_FRAGS_MAX nor > AQ_CFG_RESTART_DESC_THRES).
    if r.stats.rx.xdp_aborted != 1 || r.stats.rx.xdp_tx != 0 || tx.sw_tail != 0 {
        return TestResult::Fail("XDP_TX on a stopped queue was not ABORTED");
    }
    // No TX ring at the RX ring's index: NETDEV_TX_BUSY → ABORTED.
    let Some(mut r) = xdp_rx_ring(8, Some(as_prog(&prog))) else {
        return TestResult::Fail("ring alloc failed");
    };
    if !receive_singles(&mut r, &mut hw, 1, 100) {
        return TestResult::Fail("rx_receive did not take a frame");
    }
    let _ = xdp_clean(&mut r, &mut hw, None, &mut out, &mut xout);
    if r.stats.rx.xdp_aborted != 1 || r.stats.rx.xdp_tx != 0 {
        return TestResult::Fail("XDP_TX without a TX ring was not ABORTED");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w3_xdp_tx_reuses_rx_page);

// ── XDP_REDIRECT ────────────────────────────────────────────────────

/// A native-XDP target that records `ndo_xdp_xmit` frames.
struct XmitDev {
    got: IrqSafeSpinLock<Vec<Vec<u8>>>,
}

impl XdpDevice for XmitDev {
    fn xdp_setup(&self, _prog: Option<XdpProgInfo>) -> Result<(), i32> {
        Ok(())
    }
    fn xdp_xmit(&self, frames: &[XdpFrame<'_>], _flags: u32) -> Result<u32, i32> {
        let mut g = self.got.lock();
        for f in frames {
            g.push(f.to_vec());
        }
        Ok(frames.len() as u32)
    }
    fn xdp_features(&self) -> u64 {
        classifier::NETDEV_XDP_ACT_BASIC | classifier::NETDEV_XDP_ACT_NDO_XMIT
    }
}

pub(crate) fn refuse_send(_: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
    Err(())
}

/// XDP_REDIRECT → `xdp_do_redirect`: an unknown ifindex (`-EINVAL`) and a
/// target without `NETDEV_XDP_ACT_NDO_XMIT` (`-EOPNOTSUPP`, its send hook
/// never used) are ABORTED; a native target counts `xdp_redirect` and the
/// frame waits, holding its page, for `xdp_do_flush` (here after the
/// clean), which hands it to the target's `ndo_xdp_xmit`.
fn smoke_aqc_w3_xdp_redirect_counts_and_queues() -> TestResult {
    let plain = narf_net::iface::register("aqw3rp%d", [0x02, 0, 0, 0, 0x78, 1], refuse_send);
    let native = narf_net::iface::register("aqw3rn%d", [0x02, 0, 0, 0, 0x78, 2], refuse_send);
    narf_net::iface::set_link_state(&plain, true);
    narf_net::iface::set_link_state(&native, true);
    let dev = Arc::new(XmitDev {
        got: IrqSafeSpinLock::new(Vec::new()),
    });
    let _ = classifier::register_xdp_device(&native, dev.clone());
    let (Some(pi), Some(ni)) = (
        narf_net::iface::ifindex_of(&plain),
        narf_net::iface::ifindex_of(&native),
    ) else {
        return TestResult::Fail("no ifindex");
    };
    let mut hw = b0_hw();
    let mut result = TestResult::Pass;
    for (ifindex, redirect, aborted) in [(0x7fff_fff1, 0u64, 1u64), (pi, 0, 1), (ni, 1, 0)] {
        let prog = ActProg::new(XdpAction::Redirect { ifindex }, false);
        let Some(mut r) = xdp_rx_ring(8, Some(as_prog(&prog))) else {
            result = TestResult::Fail("ring alloc failed");
            break;
        };
        if !receive_singles(&mut r, &mut hw, 1, 100) {
            result = TestResult::Fail("rx_receive did not take a frame");
            break;
        }
        let mut out = Vec::new();
        let mut xout = AqXdpOut::default();
        let _ = xdp_clean(&mut r, &mut hw, None, &mut out, &mut xout);
        let s = r.stats.rx;
        if s.xdp_redirect != redirect || s.xdp_aborted != aborted {
            result = TestResult::Fail("xdp_redirect / xdp_aborted not counted as Linux does");
            break;
        }
        if redirect == 1 {
            if xout.redirects.len() != 1
                || r.rxdata[0].page_ref_count() != 2
                || !dev.got.lock().is_empty()
            {
                result = TestResult::Fail("the redirect was not queued with its page");
                break;
            }
            for q in core::mem::take(&mut xout.redirects) {
                classifier::xdp_do_flush_frames(&q.target, alloc::vec![q.frame]);
            }
            let got = dev.got.lock();
            if got.len() != 1 || got[0].len() != 100 || got[0][0] != 0x40 {
                result = TestResult::Fail("xdp_do_flush did not reach ndo_xdp_xmit");
                break;
            }
            // The lending target copied; the xdp_frame went back
            // (xdp_return_frame), taking its page reference with it.
            if r.rxdata[0].page_ref_count() != 1 {
                result = TestResult::Fail("the flushed xdp_frame kept its page");
                break;
            }
        }
    }
    classifier::unregister_xdp_device(&native);
    for n in [&plain, &native] {
        narf_net::iface::set_link_state(n, false);
        let _ = narf_net::iface::unregister(n);
    }
    result
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w3_xdp_redirect_counts_and_queues
);

// ── the ring keeps its program ──────────────────────────────────────

pub(crate) fn published_nic(
    template: &str,
) -> (
    narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>,
    alloc::string::String,
) {
    let regs: Arc<dyn RegIo + Send + Sync> = Arc::new(NullRegs);
    let board = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x04C0, 0).expect("AQC113 board");
    let nic = narf_lib::tcb_arena::TcbArc::new(crate::nic::AqNic::new(
        board,
        AqHw::new(regs, board.caps),
        None,
        1,
    ));
    nic.disable_timer_tasks();
    let name = narf_net::iface::register(template, [0x02, 0, 0, 0, 0x78, 0x11], refuse_send);
    nic.ndev.ifname.set(name.clone());
    narf_net::iface::set_link_state(&name, true);
    (nic, name)
}

/// `aq_xdp_setup` replacing one program with another on a device whose
/// rings exist swaps `aq_nic->xdp_prog` without a restart
/// (`need_update` is false); the RX ring keeps the program it was
/// allocated with (`rx_ring->xdp_prog`) until `aq_ring_rx_alloc` runs
/// again.
fn smoke_aqc_w3_xdp_replaced_prog_stays_on_ring() -> TestResult {
    let (nic, name) = published_nic("aqw3rr%d");
    let a = as_prog(&ActProg::new(XdpAction::Drop, false));
    let b = as_prog(&ActProg::new(XdpAction::Pass, false));
    let mut ok = crate::netdev::aq_xdp_setup(&nic, Some(a.clone())).is_ok();
    let same = |x: &Option<Arc<dyn XdpProgram>>, y: &Arc<dyn XdpProgram>| {
        x.as_ref().is_some_and(|p| classifier::same_prog(p, y))
    };
    {
        let mut g = nic.lock();
        g.hw.cfg.vecs = 1;
        g.hw.cfg.tcs = 1;
        g.hw.cfg.txds = 64;
        g.hw.cfg.rxds = 64;
        let cfg = g.hw.cfg.clone();
        let prog = g.xdp_prog.clone();
        let mut v = crate::vec::AqVec::alloc(0, &cfg);
        let crate::nic::AqNicInner { aq_ring_tx, .. } = &mut *g;
        ok &= v.ring_alloc_xdp(0, &cfg, aq_ring_tx, prog).is_ok();
        g.aq_vec.push(v);
    }
    ok &= crate::netdev::aq_xdp_setup(&nic, Some(b.clone())).is_ok();
    let (dev_b, ring_a) = {
        let g = nic.lock();
        (same(&g.xdp_prog, &b), same(&g.aq_vec[0].rx[0].xdp_prog, &a))
    };
    {
        let mut g = nic.lock();
        let cfg = g.hw.cfg.clone();
        let prog = g.xdp_prog.clone();
        g.aq_nic_free_vectors();
        let mut v = crate::vec::AqVec::alloc(0, &cfg);
        let crate::nic::AqNicInner { aq_ring_tx, .. } = &mut *g;
        ok &= v.ring_alloc_xdp(0, &cfg, aq_ring_tx, prog).is_ok();
        g.aq_vec.push(v);
    }
    let ring_b = same(&nic.lock().aq_vec[0].rx[0].xdp_prog, &b);
    let _ = crate::netdev::aq_xdp_setup(&nic, None);
    narf_net::iface::set_link_state(&name, false);
    let _ = narf_net::iface::unregister(&name);
    if !ok {
        return TestResult::Fail("setup / ring alloc failed");
    }
    if !dev_b || !ring_a {
        return TestResult::Fail("the replaced program did not stay on the running ring");
    }
    if !ring_b {
        return TestResult::Fail("the reallocated ring did not take the new program");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w3_xdp_replaced_prog_stays_on_ring
);

// ── xdp_features and attach modes ───────────────────────────────────

/// `aq_nic_ndev_init` advertises `NETDEV_XDP_ACT_BASIC | REDIRECT |
/// NDO_XMIT | RX_SG | NDO_XMIT_SG` (0x67), which the netdev family's
/// `dev-get` reports; with `ndo_bpf` the default mode is native
/// (`dev_xdp_mode`), a generic program is the stack's (the driver is not
/// called) and conflicts with a native one (`-EEXIST`), and
/// `XDP_FLAGS_HW_MODE` reaches `ndo_bpf(XDP_SETUP_PROG_HW)`, which
/// `aq_xdp` refuses `-EINVAL`.
fn smoke_aqc_w3_xdp_features_and_modes() -> TestResult {
    use classifier::{
        dev_change_xdp_fd, dev_xdp_mode, xdp_features, ClassifyError, XdpMode, XDP_FLAGS_DRV_MODE,
        XDP_FLAGS_HW_MODE, XDP_FLAGS_SKB_MODE,
    };
    let (nic, name) = published_nic("aqw3xf%d");
    nic.lock().aq_nic_ndev_init();
    crate::netdev::aq_xdp_register(&nic);
    let feats = xdp_features(&name);
    let genl = narf_net::netdev_genl::dev_info(&name, 0).xdp_features;
    let mode = dev_xdp_mode(&name, 0);
    let p = as_prog(&ActProg::new(XdpAction::Pass, true));
    let skb = dev_change_xdp_fd(&name, Some(p.clone()), None, XDP_FLAGS_SKB_MODE);
    let drv_prog_after_skb = nic.lock().xdp_prog.is_some();
    let drv = dev_change_xdp_fd(&name, Some(p.clone()), None, XDP_FLAGS_DRV_MODE);
    let _ = dev_change_xdp_fd(&name, None, None, XDP_FLAGS_SKB_MODE);
    let hw = dev_change_xdp_fd(&name, Some(p.clone()), None, XDP_FLAGS_HW_MODE);
    let drv_ok = dev_change_xdp_fd(&name, Some(p), None, 0);
    let drv_prog = nic.lock().xdp_prog.is_some();
    classifier::unregister_xdp_device(&name);
    let cleared = nic.lock().xdp_prog.is_none();
    narf_net::iface::set_link_state(&name, false);
    let _ = narf_net::iface::unregister(&name);
    if feats != 0x67 || genl != 0x67 {
        return TestResult::Fail("xdp_features is not BASIC|REDIRECT|NDO_XMIT|RX_SG|NDO_XMIT_SG");
    }
    if mode != XdpMode::Drv {
        return TestResult::Fail("a device with ndo_bpf did not default to native mode");
    }
    if skb.is_err() || drv_prog_after_skb {
        return TestResult::Fail("a generic program reached ndo_bpf");
    }
    if !matches!(drv, Err(ClassifyError::Attach { errno: 17, .. })) {
        return TestResult::Fail("native over generic was not -EEXIST");
    }
    if hw != Err(ClassifyError::Device(22)) {
        return TestResult::Fail("XDP_SETUP_PROG_HW was not -EINVAL");
    }
    if drv_ok.is_err() || !drv_prog || !cleared {
        return TestResult::Fail("native attach / dev_xdp_uninstall did not reach aq_xdp_setup");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w3_xdp_features_and_modes);

// ── ndo_xdp_xmit of a multi-buffer frame ────────────────────────────

/// `aq_nic_xmit_xdpf` / `aq_nic_map_xdp` for an `xdp_frame` with frags
/// (`NETDEV_XDP_ACT_NDO_XMIT_SG`): the head descriptor carries `xdpf->len`
/// with `len_pkt` the whole frame, each frag follows in
/// `AQ_CFG_TX_FRAME_MAX` pieces, the EOP holds the frame; a stopped queue
/// is `NETDEV_TX_BUSY` (the frame counts as dropped by `aq_xdp_xmit`).
fn smoke_aqc_w3_xdp_xmit_sg() -> TestResult {
    let (nic, name) = published_nic("aqw3xs%d");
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
    let head = alloc::vec![0xAAu8; 100];
    let f0 = alloc::vec![0xBBu8; 200];
    let f1 = alloc::vec![0xCCu8; 300];
    let mut x = XdpFrame::linear(&head);
    x.frags[0] = &f0;
    x.frags[1] = &f1;
    x.nr_frags = 2;
    let r = nic.aq_nic_xmit_xdpf(0, &x);
    let descs = nic.with_ring0(true, |t| {
        (
            t.sw_tail,
            [t.buff_ring[0], t.buff_ring[1], t.buff_ring[2]],
            t.copy_from_slot(2, 600),
        )
    });
    // aq_ring_update_queue_state wakes a stopped queue that has more than
    // AQ_CFG_RESTART_DESC_THRES descriptors free and stops one with no more
    // than AQ_CFG_SKB_FRAGS_MAX: leave 13 free so the queue stops.
    let _ = nic.with_ring0(true, |t| t.sw_tail = t.sw_head + 50);
    let busy = nic.aq_xdp_xmit(core::slice::from_ref(&x));
    narf_net::iface::set_link_state(&name, false);
    let _ = narf_net::iface::unregister(&name);
    if !rings || r.is_err() {
        return TestResult::Fail("ring setup / xmit failed");
    }
    let Some((tail, b, bytes)) = descs else {
        return TestResult::Fail("no TX ring");
    };
    if tail != 3 || b[0].len != 100 || b[0].len_pkt != 600 || !b[0].is_sop {
        return TestResult::Fail("head descriptor wrong");
    }
    if b[1].len != 200 || b[2].len != 300 || !b[2].is_eop || b[0].eop_index != 2 {
        return TestResult::Fail("frag descriptors wrong");
    }
    if bytes[..100].iter().any(|&v| v != 0xAA) || bytes[100..300].iter().any(|&v| v != 0xBB) {
        return TestResult::Fail("the copied frame lost its layout");
    }
    if busy != 0 {
        return TestResult::Fail("a stopped queue took an ndo_xdp_xmit frame");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w3_xdp_xmit_sg);

// ── NAPI ────────────────────────────────────────────────────────────

/// `napi_watchdog`: the timer that a completion set schedules the instance, without an
/// interrupt and without `NAPI_STATE_MISSED`. Without a timer the pump waits.
fn smoke_aqc_napi_timer_schedules_the_instance() -> TestResult {
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll, Waker};
    let n = crate::vec::AqNapi::new();
    let gen = n.napi_enable();
    let mut cx = Context::from_waker(Waker::noop());
    let mut wait_for = |polls: u32| {
        let mut wait = core::pin::pin!(n.scheduled(gen));
        for _ in 0..polls {
            let scheduled = core::future::Future::poll(wait.as_mut(), &mut cx);
            if scheduled.is_ready() {
                return scheduled;
            }
            core::hint::spin_loop();
        }
        Poll::Pending
    };
    if wait_for(1).is_ready() || n.is_scheduled() {
        return TestResult::Fail("an instance was scheduled without a timer");
    }
    n.timer_ns.store(1, Ordering::Release);
    if wait_for(1_000_000) != Poll::Ready(true) || !n.is_scheduled() {
        return TestResult::Fail("the timer did not schedule the instance");
    }
    if !n.napi_complete_done() {
        return TestResult::Fail("the timer counted as a missed interrupt");
    }
    if wait_for(1).is_ready() {
        return TestResult::Fail("a timer that fired was still there");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_napi_timer_schedules_the_instance
);

/// `napi_schedule_prep` / `napi_complete_done`: disabled until
/// `napi_enable`; a schedule while scheduled records `NAPI_STATE_MISSED`,
/// which makes the next `napi_complete_done` keep the instance scheduled
/// (`false`); `aq_vec_poll` under budget completes it before re-enabling the
/// vector's interrupt.
fn smoke_aqc_w3_xdp_napi_state() -> TestResult {
    let n = crate::vec::AqNapi::new();
    if n.napi_schedule() {
        return TestResult::Fail("a disabled NAPI instance was scheduled");
    }
    let gen = n.napi_enable();
    if n.is_scheduled() || !n.napi_schedule() || !n.is_scheduled() {
        return TestResult::Fail("napi_schedule did not set NAPI_STATE_SCHED");
    }
    if n.napi_schedule() {
        return TestResult::Fail("a second schedule polled twice");
    }
    if n.napi_complete_done() || !n.is_scheduled() {
        return TestResult::Fail("a missed schedule did not keep the instance scheduled");
    }
    if !n.napi_complete_done() || n.is_scheduled() {
        return TestResult::Fail("napi_complete_done did not clear NAPI_STATE_SCHED");
    }
    n.napi_disable();
    if n.napi_schedule() || n.generation() == gen {
        return TestResult::Fail("napi_disable did not stop scheduling");
    }
    // aq_vec_poll with nothing to do: work_done 0 < budget → complete.
    let mut hw = b0_hw();
    let mut v = crate::vec::AqVec::alloc(0, &hw.cfg.clone());
    let _ = v.napi.napi_enable();
    let _ = v.napi.napi_schedule();
    let mut out = Vec::new();
    let w = v.poll(ops(), &mut hw, 64, false, &mut out);
    if w != 0 || v.napi.is_scheduled() {
        return TestResult::Fail("aq_vec_poll under budget did not napi_complete_done");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w3_xdp_napi_state);
