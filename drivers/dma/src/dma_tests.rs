// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DMA engine core smokes against the [`crate::model`] controller:
//! cookie and queue discipline, interrupt-style completion,
//! terminate / pause / resume, residue, request rules, the
//! completion future, devicetree `dmas` lookup and dmatest.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::sync::atomic::{AtomicU32, Ordering};
use core::task::{Context, Poll, Waker};

use narf_firmware_fdt as fdt;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, kt_assert_ne, TestResult};

use crate::dmatest::{self, Params};
use crate::model::{Mode, Model, ModelMemory, BASE};
use crate::{
    dt, register, request_by_name, request_channel, request_shared, unregister, Callback, Caps,
    Cookie, Direction, Directions, DmaDevice, DmaError, DmaStatus, ProviderInfo, Segment,
    SlaveConfig,
};

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A registered model that unregisters itself when dropped, so a
/// failing smoke never leaves a device behind for the next one.
struct Rig {
    model: Arc<Model>,
    dev: Arc<DmaDevice>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        unregister(&self.dev);
    }
}

fn rig_with(channels: u32, mode: Mode, caps: Caps, phandle: Option<u32>) -> Option<Rig> {
    let model = Model::new(channels, mode);
    let info = ProviderInfo {
        name: format!("dma-model-{}", SEQ.fetch_add(1, Ordering::Relaxed)),
        caps,
        directions: Directions::of(&[Direction::MemToDev, Direction::DevToMem]),
        channels,
        max_segment: 0x1000,
        phandle,
    };
    let dev = register(info, model.clone()).ok()?;
    Some(Rig { model, dev })
}

fn full_caps() -> Caps {
    Caps::MEMCPY | Caps::MEMSET | Caps::SLAVE | Caps::CYCLIC | Caps::PRIVATE
}

fn rig(channels: u32, mode: Mode) -> Option<Rig> {
    rig_with(channels, mode, full_caps(), None)
}

fn counter_cb(n: &Arc<AtomicU32>, errs: &Arc<AtomicU32>) -> Callback {
    let (n, errs) = (n.clone(), errs.clone());
    Arc::new(move |r| {
        if r.is_ok() {
            n.fetch_add(1, Ordering::SeqCst);
        } else {
            errs.fetch_add(1, Ordering::SeqCst);
        }
    })
}

/// Submitted work does not run before `issue_pending`; cookies
/// increase; a synchronous provider completes in order and the
/// callback runs once per transaction.
fn smoke_dma_submit_issue_complete() -> TestResult {
    let Some(r) = rig(1, Mode::Sync) else {
        return TestResult::Fail("register model");
    };
    let Ok(chan) = request_by_name(&r.dev.info().name, 0) else {
        return TestResult::Fail("request");
    };
    r.model.write(BASE, b"narf-dma");
    let (ok, err) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    let Ok(d1) = chan.prep_memcpy(BASE + 0x100, BASE, 8) else {
        return TestResult::Fail("prep 1");
    };
    let Ok(c1) = d1.with_callback(counter_cb(&ok, &err)).submit() else {
        return TestResult::Fail("submit 1");
    };
    let Ok(d2) = chan.prep_memset(BASE + 0x200, 0x7e, 4) else {
        return TestResult::Fail("prep 2");
    };
    let Ok(c2) = d2.with_callback(counter_cb(&ok, &err)).submit() else {
        return TestResult::Fail("submit 2");
    };
    kt_assert!(c2.is_after(c1));
    kt_assert_eq!(r.model.counters.starts.load(Ordering::SeqCst), 0);
    kt_assert_eq!(
        chan.tx_status(c1).map(|s| s.status),
        Ok(DmaStatus::InProgress)
    );
    kt_assert_eq!(chan.issue_pending(), Ok(()));
    kt_assert_eq!(r.model.counters.starts.load(Ordering::SeqCst), 2);
    kt_assert_eq!(ok.load(Ordering::SeqCst), 2);
    kt_assert_eq!(err.load(Ordering::SeqCst), 0);
    let Ok(s) = chan.tx_status(c2) else {
        return TestResult::Fail("status");
    };
    kt_assert_eq!(s.status, DmaStatus::Complete);
    kt_assert_eq!(s.last, c2);
    kt_assert_eq!(s.residue, 0);
    let mut out = [0u8; 8];
    r.model.read(BASE + 0x100, &mut out);
    kt_assert_eq!(&out, b"narf-dma");
    let mut fill = [0u8; 4];
    r.model.read(BASE + 0x200, &mut fill);
    kt_assert_eq!(fill, [0x7e; 4]);
    TestResult::Pass
}
kernel_test_in!("drivers/dma", smoke_dma_submit_issue_complete);

/// Interrupt-style provider: one descriptor runs at a time, the
/// next starts from the completion path, residue comes from the
/// provider while running.
fn smoke_dma_irq_completion_chains_next() -> TestResult {
    let Some(r) = rig(1, Mode::Irq) else {
        return TestResult::Fail("register model");
    };
    let Ok(chan) = request_by_name(&r.dev.info().name, 0) else {
        return TestResult::Fail("request");
    };
    let mut cookies = Vec::new();
    for i in 0..3u64 {
        let Ok(d) = chan.prep_memset(BASE + i * 0x10, i as u8 + 1, 0x10) else {
            return TestResult::Fail("prep");
        };
        let Ok(c) = d.submit() else {
            return TestResult::Fail("submit");
        };
        cookies.push(c);
    }
    kt_assert_eq!(chan.issue_pending(), Ok(()));
    kt_assert_eq!(r.model.counters.starts.load(Ordering::SeqCst), 1);
    let Ok(s0) = chan.tx_status(cookies[0]) else {
        return TestResult::Fail("status 0");
    };
    kt_assert_eq!(s0.status, DmaStatus::InProgress);
    kt_assert_eq!(s0.residue, 8);
    let Ok(s2) = chan.tx_status(cookies[2]) else {
        return TestResult::Fail("status 2");
    };
    kt_assert_eq!(s2.residue, 0x10);
    r.model.fire(&r.dev, 0);
    kt_assert_eq!(r.model.counters.starts.load(Ordering::SeqCst), 2);
    kt_assert_eq!(
        chan.tx_status(cookies[0]).map(|s| s.status),
        Ok(DmaStatus::Complete)
    );
    kt_assert_eq!(
        chan.tx_status(cookies[1]).map(|s| s.status),
        Ok(DmaStatus::InProgress)
    );
    r.model.fire(&r.dev, 0);
    r.model.fire(&r.dev, 0);
    kt_assert_eq!(
        chan.tx_status(cookies[2]).map(|s| s.status),
        Ok(DmaStatus::Complete)
    );
    kt_assert!(!r.model.busy(0));
    // A late interrupt with nothing running is ignored.
    r.dev.complete(0, Ok(()));
    let mut b = [0u8; 1];
    r.model.read(BASE + 0x20, &mut b);
    kt_assert_eq!(b[0], 3);
    TestResult::Pass
}
kernel_test_in!("drivers/dma", smoke_dma_irq_completion_chains_next);

/// terminate_all stops the hardware, drops every queued
/// descriptor without callbacks, and reports them aborted; the
/// channel keeps working afterwards.
fn smoke_dma_terminate_all_aborts() -> TestResult {
    let Some(r) = rig(1, Mode::Irq) else {
        return TestResult::Fail("register model");
    };
    let Ok(chan) = request_by_name(&r.dev.info().name, 0) else {
        return TestResult::Fail("request");
    };
    let (ok, err) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    let mut cookies = Vec::new();
    for _ in 0..2 {
        let Ok(d) = chan.prep_memcpy(BASE + 0x800, BASE, 0x40) else {
            return TestResult::Fail("prep");
        };
        let Ok(c) = d.with_callback(counter_cb(&ok, &err)).submit() else {
            return TestResult::Fail("submit");
        };
        cookies.push(c);
    }
    let _ = chan.issue_pending();
    let Ok(d) = chan.prep_memcpy(BASE + 0x800, BASE, 0x40) else {
        return TestResult::Fail("prep unissued");
    };
    let Ok(unissued) = d.submit() else {
        return TestResult::Fail("submit unissued");
    };
    cookies.push(unissued);
    kt_assert_eq!(chan.terminate_all(), Ok(()));
    kt_assert_eq!(r.model.counters.stops.load(Ordering::SeqCst), 1);
    kt_assert!(!r.model.busy(0));
    for c in &cookies {
        kt_assert_eq!(chan.tx_status(*c).map(|s| s.status), Ok(DmaStatus::Error));
        kt_assert_eq!(chan.tx_error(*c), Some(DmaError::Aborted));
    }
    kt_assert_eq!(ok.load(Ordering::SeqCst) + err.load(Ordering::SeqCst), 0);
    // A late interrupt for the aborted transfer changes nothing.
    r.dev.complete(0, Ok(()));
    kt_assert_eq!(ok.load(Ordering::SeqCst), 0);
    // Reusable.
    r.model.set_mode(Mode::Sync);
    let Ok(d) = chan.prep_memset(BASE, 1, 1) else {
        return TestResult::Fail("prep after");
    };
    let Ok(c) = d.submit() else {
        return TestResult::Fail("submit after");
    };
    let _ = chan.issue_pending();
    kt_assert_eq!(chan.tx_status(c).map(|s| s.status), Ok(DmaStatus::Complete));
    TestResult::Pass
}
kernel_test_in!("drivers/dma", smoke_dma_terminate_all_aborts);

/// A provider error fails only its descriptor: the callback gets
/// the error, the cookie reports Error, the next one still runs.
fn smoke_dma_start_error_isolated() -> TestResult {
    let Some(r) = rig(1, Mode::FailOnce) else {
        return TestResult::Fail("register model");
    };
    let Ok(chan) = request_by_name(&r.dev.info().name, 0) else {
        return TestResult::Fail("request");
    };
    let (ok, err) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    let mut cookies = Vec::new();
    for _ in 0..2 {
        let Ok(d) = chan.prep_memset(BASE, 9, 8) else {
            return TestResult::Fail("prep");
        };
        let Ok(c) = d.with_callback(counter_cb(&ok, &err)).submit() else {
            return TestResult::Fail("submit");
        };
        cookies.push(c);
    }
    let _ = chan.issue_pending();
    kt_assert_eq!(err.load(Ordering::SeqCst), 1);
    kt_assert_eq!(ok.load(Ordering::SeqCst), 1);
    kt_assert_eq!(
        chan.tx_status(cookies[0]).map(|s| s.status),
        Ok(DmaStatus::Error)
    );
    kt_assert_eq!(chan.tx_error(cookies[0]), Some(DmaError::Transfer));
    kt_assert_eq!(
        chan.tx_status(cookies[1]).map(|s| s.status),
        Ok(DmaStatus::Complete)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/dma", smoke_dma_start_error_isolated);

/// Paused channels report Paused for the running cookie and start
/// nothing new until resumed.
fn smoke_dma_pause_resume() -> TestResult {
    let Some(r) = rig(1, Mode::Irq) else {
        return TestResult::Fail("register model");
    };
    let Ok(chan) = request_by_name(&r.dev.info().name, 0) else {
        return TestResult::Fail("request");
    };
    let Ok(d) = chan.prep_memset(BASE, 2, 4) else {
        return TestResult::Fail("prep");
    };
    let Ok(c1) = d.submit() else {
        return TestResult::Fail("submit");
    };
    let _ = chan.issue_pending();
    kt_assert_eq!(chan.pause(), Ok(()));
    kt_assert_eq!(chan.tx_status(c1).map(|s| s.status), Ok(DmaStatus::Paused));
    r.model.fire(&r.dev, 0);
    let Ok(d) = chan.prep_memset(BASE, 3, 4) else {
        return TestResult::Fail("prep 2");
    };
    let Ok(c2) = d.submit() else {
        return TestResult::Fail("submit 2");
    };
    let _ = chan.issue_pending();
    kt_assert_eq!(r.model.counters.starts.load(Ordering::SeqCst), 1);
    kt_assert_eq!(chan.resume(), Ok(()));
    kt_assert_eq!(r.model.counters.starts.load(Ordering::SeqCst), 2);
    r.model.fire(&r.dev, 0);
    kt_assert_eq!(
        chan.tx_status(c2).map(|s| s.status),
        Ok(DmaStatus::Complete)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/dma", smoke_dma_pause_resume);

/// Slave scatter-gather and cyclic: configuration required, period
/// callbacks fire without completing, only terminate ends the ring.
fn smoke_dma_slave_sg_and_cyclic() -> TestResult {
    let Some(r) = rig(1, Mode::Sync) else {
        return TestResult::Fail("register model");
    };
    let Ok(chan) = request_by_name(&r.dev.info().name, 0) else {
        return TestResult::Fail("request");
    };
    let segs = [
        Segment { addr: BASE, len: 4 },
        Segment {
            addr: BASE + 0x40,
            len: 2,
        },
    ];
    kt_assert_eq!(
        chan.prep_slave_sg(&segs, Direction::MemToDev).err(),
        Some(DmaError::Invalid)
    );
    kt_assert_eq!(
        chan.config(&SlaveConfig {
            dst_addr: 0x7e20_3004,
            ..SlaveConfig::default()
        }),
        Ok(())
    );
    r.model.write(BASE, b"abcd");
    r.model.write(BASE + 0x40, b"ef");
    let Ok(d) = chan.prep_slave_sg(&segs, Direction::MemToDev) else {
        return TestResult::Fail("prep sg");
    };
    let Ok(c) = d.submit() else {
        return TestResult::Fail("submit sg");
    };
    let _ = chan.issue_pending();
    kt_assert_eq!(chan.tx_status(c).map(|s| s.status), Ok(DmaStatus::Complete));
    kt_assert_eq!(r.model.fifo_out.lock().as_slice(), b"abcdef");
    kt_assert_eq!(
        chan.prep_slave_sg(&segs, Direction::MemToMem).err(),
        Some(DmaError::Invalid)
    );

    // Cyclic.
    kt_assert_eq!(
        chan.prep_cyclic(BASE, 0x300, 0x200, Direction::MemToDev)
            .err(),
        Some(DmaError::Invalid)
    );
    r.model.set_mode(Mode::Irq);
    let periods = Arc::new(AtomicU32::new(0));
    let p2 = periods.clone();
    let Ok(d) = chan.prep_cyclic(BASE, 0x400, 0x100, Direction::MemToDev) else {
        return TestResult::Fail("prep cyclic");
    };
    let Ok(cc) = d
        .with_callback(Arc::new(move |_| {
            p2.fetch_add(1, Ordering::SeqCst);
        }))
        .submit()
    else {
        return TestResult::Fail("submit cyclic");
    };
    let _ = chan.issue_pending();
    for _ in 0..5 {
        r.model.fire(&r.dev, 0);
    }
    kt_assert_eq!(periods.load(Ordering::SeqCst), 5);
    kt_assert_eq!(
        chan.tx_status(cc).map(|s| s.status),
        Ok(DmaStatus::InProgress)
    );
    let _ = chan.terminate_all();
    kt_assert_eq!(chan.tx_status(cc).map(|s| s.status), Ok(DmaStatus::Error));
    r.model.fire(&r.dev, 0);
    kt_assert_eq!(periods.load(Ordering::SeqCst), 5);
    TestResult::Pass
}
kernel_test_in!("drivers/dma", smoke_dma_slave_sg_and_cyclic);

/// Preps are checked against capabilities and the segment limit.
fn smoke_dma_prep_validation() -> TestResult {
    let Some(r) = rig_with(1, Mode::Sync, Caps::MEMCPY, None) else {
        return TestResult::Fail("register model");
    };
    let Ok(chan) = request_by_name(&r.dev.info().name, 0) else {
        return TestResult::Fail("request");
    };
    kt_assert_eq!(
        chan.prep_memcpy(BASE, BASE, 0).err(),
        Some(DmaError::Invalid)
    );
    kt_assert_eq!(
        chan.prep_memcpy(BASE, BASE, 0x1001).err(),
        Some(DmaError::Invalid)
    );
    kt_assert_eq!(
        chan.prep_memset(BASE, 0, 1).err(),
        Some(DmaError::Unsupported)
    );
    kt_assert_eq!(
        chan.config(&SlaveConfig::default()).err(),
        Some(DmaError::Unsupported)
    );
    kt_assert_eq!(
        chan.prep_cyclic(BASE, 0x100, 0x100, Direction::DevToMem)
            .err(),
        Some(DmaError::Unsupported)
    );
    // Registration rules.
    let bad = ProviderInfo {
        name: String::from("dma-model-bad"),
        caps: Caps::SLAVE,
        directions: Directions::of(&[Direction::MemToMem]),
        channels: 1,
        max_segment: 1,
        phandle: None,
    };
    kt_assert_eq!(
        register(bad, r.model.clone()).err(),
        Some(DmaError::Invalid)
    );
    let dup = ProviderInfo {
        name: r.dev.info().name.clone(),
        caps: Caps::MEMCPY,
        directions: Directions::default(),
        channels: 1,
        max_segment: 1,
        phandle: None,
    };
    kt_assert_eq!(register(dup, r.model.clone()).err(), Some(DmaError::Busy));
    TestResult::Pass
}
kernel_test_in!("drivers/dma", smoke_dma_prep_validation);

/// Exclusive holds exclude everyone; shared holds stack on
/// non-private memcpy devices and spread across channels; the last
/// drop frees the channel.
fn smoke_dma_request_rules() -> TestResult {
    let Some(p) = rig(1, Mode::Sync) else {
        return TestResult::Fail("register private");
    };
    let Some(s) = rig_with(2, Mode::Sync, Caps::MEMCPY | Caps::MEMSET, None) else {
        return TestResult::Fail("register shared");
    };
    let pname = p.dev.info().name.clone();
    let filter = move |c: &crate::ChannelInfo<'_>| c.device == pname;
    let Ok(a) = request_channel(Caps::SLAVE, Some(&filter)) else {
        return TestResult::Fail("exclusive");
    };
    kt_assert_eq!(
        request_channel(Caps::SLAVE, Some(&filter)).err(),
        Some(DmaError::Busy)
    );
    kt_assert_eq!(
        request_channel(
            Caps::SLAVE | Caps::CYCLIC,
            Some(&|_: &crate::ChannelInfo<'_>| false)
        )
        .err(),
        Some(DmaError::NoChannel)
    );
    kt_assert_eq!(p.model.counters.allocs.load(Ordering::SeqCst), 1);
    drop(a);
    kt_assert_eq!(p.model.counters.frees.load(Ordering::SeqCst), 1);

    // Shared: only the non-private device qualifies; two holders
    // land on different channels.
    let sname = s.dev.info().name.clone();
    let Ok(x) = request_shared(Caps::MEMCPY) else {
        return TestResult::Fail("shared 1");
    };
    let Ok(y) = request_shared(Caps::MEMCPY) else {
        return TestResult::Fail("shared 2");
    };
    kt_assert!(x.is_shared() && y.is_shared());
    kt_assert_eq!(x.device().info().name, sname);
    kt_assert_ne!(x.index(), y.index());
    let Ok(z) = request_shared(Caps::MEMCPY) else {
        return TestResult::Fail("shared 3");
    };
    kt_assert_eq!(
        request_by_name(&sname, z.index()).err(),
        Some(DmaError::Busy)
    );
    kt_assert_eq!(
        z.config(&SlaveConfig::default()).err(),
        Some(DmaError::Busy)
    );
    kt_assert_eq!(z.terminate_all().err(), Some(DmaError::Busy));
    kt_assert_eq!(request_shared(Caps::SLAVE).err(), Some(DmaError::Invalid));
    let Ok(d) = z.prep_memcpy(BASE + 0x10, BASE, 4) else {
        return TestResult::Fail("shared prep");
    };
    kt_assert!(d.submit().is_ok());
    let frees_before = s.model.counters.frees.load(Ordering::SeqCst);
    drop(z);
    drop(x);
    drop(y);
    kt_assert_eq!(
        s.model.counters.frees.load(Ordering::SeqCst),
        frees_before + 2
    );
    kt_assert!(request_by_name(&sname, 0).is_ok());
    TestResult::Pass
}
kernel_test_in!("drivers/dma", smoke_dma_request_rules);

/// The completion future: pending while running, ready on the
/// interrupt, an error after terminate, Gone after unregister.
fn smoke_dma_completion_future() -> TestResult {
    let Some(r) = rig(1, Mode::Irq) else {
        return TestResult::Fail("register model");
    };
    let Ok(chan) = request_by_name(&r.dev.info().name, 0) else {
        return TestResult::Fail("request");
    };
    let mut cx = Context::from_waker(Waker::noop());
    let Ok(d) = chan.prep_memset(BASE, 5, 5) else {
        return TestResult::Fail("prep");
    };
    let Ok(c) = d.submit() else {
        return TestResult::Fail("submit");
    };
    let _ = chan.issue_pending();
    let mut fut = pin!(chan.wait(c));
    kt_assert!(fut.as_mut().poll(&mut cx).is_pending());
    r.model.fire(&r.dev, 0);
    kt_assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));

    let Ok(d) = chan.prep_memset(BASE, 6, 5) else {
        return TestResult::Fail("prep 2");
    };
    let Ok(c2) = d.submit() else {
        return TestResult::Fail("submit 2");
    };
    let _ = chan.issue_pending();
    let mut fut2 = pin!(chan.wait(c2));
    kt_assert!(fut2.as_mut().poll(&mut cx).is_pending());
    let _ = chan.terminate_all();
    kt_assert_eq!(
        fut2.as_mut().poll(&mut cx),
        Poll::Ready(Err(DmaError::Aborted))
    );

    unregister(&r.dev);
    let mut fut3 = pin!(chan.wait(c));
    kt_assert_eq!(
        fut3.as_mut().poll(&mut cx),
        Poll::Ready(Err(DmaError::Gone))
    );
    kt_assert_eq!(chan.issue_pending(), Err(DmaError::Gone));
    kt_assert_eq!(chan.prep_memset(BASE, 0, 1).err(), Some(DmaError::Gone));
    TestResult::Pass
}
kernel_test_in!("drivers/dma", smoke_dma_completion_future);

/// Cookie ordering survives wrap-around.
fn smoke_dma_cookie_wrap() -> TestResult {
    let max = Cookie(i32::MAX);
    let wrapped = max.next();
    kt_assert_eq!(wrapped, Cookie::MIN);
    kt_assert!(wrapped.is_after(max));
    kt_assert!(!max.is_after(wrapped));
    kt_assert!(Cookie(5).is_after(Cookie(4)));
    kt_assert!(!Cookie(4).is_after(Cookie(4)));
    kt_assert!(Cookie(3).is_after(Cookie(i32::MAX - 2)));
    TestResult::Pass
}
kernel_test_in!("drivers/dma", smoke_dma_cookie_wrap);

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// `dmas` / `dma-names` resolve through the provider registered
/// for the phandle; its xlate picks the channel and request line.
fn smoke_dma_dt_request_by_name() -> TestResult {
    let Some(r) = rig_with(4, Mode::Sync, full_caps(), Some(0x4d41)) else {
        return TestResult::Fail("register model");
    };
    let one = be(&[1]);
    let two = be(&[2]);
    let ph = be(&[0x4d41]);
    let dmas = be(&[0x4d41, 2, 0x11, 0x4d41, 3, 0x12]);
    let children = [
        TreeNode {
            name: "dma@7e007000",
            props: &[
                ("compatible", b"narf,dma-model\0" as &[u8]),
                ("#dma-cells", &two[..]),
                ("phandle", &ph[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "i2s@7e203000",
            props: &[("dmas", &dmas[..]), ("dma-names", b"tx\0rx\0" as &[u8])],
            children: &[],
        },
    ];
    let blob = build_rooted(
        &[("#address-cells", &one[..]), ("#size-cells", &one[..])],
        &[TreeNode {
            name: "soc",
            props: &[],
            children: &children,
        }],
    );
    type Got = Result<(u32, Option<u32>, usize), DmaError>;
    let mut result: Option<Got> = None;
    fdt::walk_nodes(&blob, |path, props| {
        if path.last_segment() != "i2s@7e203000" {
            return;
        }
        let specs = dt::parse_dmas(&blob, props);
        result = Some(dt::request_named(&blob, props, "rx").map(|c| {
            (
                c.index(),
                c.request_line(),
                specs.as_ref().map(|s| s.len()).unwrap_or(0),
            )
        }));
    });
    kt_assert_eq!(result, Some(Ok((3, Some(0x12), 2))));
    kt_assert_eq!(r.model.counters.request.load(Ordering::SeqCst), 0x12);
    // The channel was released when the closure dropped it.
    kt_assert!(request_by_name(&r.dev.info().name, 3).is_ok());

    // A truncated specifier is refused.
    let short = be(&[0x4d41, 2]);
    let blob2 = build_rooted(
        &[("#address-cells", &one[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "dma@0",
                props: &[("#dma-cells", &two[..]), ("phandle", &ph[..])],
                children: &[],
            },
            TreeNode {
                name: "uart@1",
                props: &[("dmas", &short[..])],
                children: &[],
            },
        ],
    );
    let mut bad = None;
    fdt::walk_nodes(&blob2, |path, props| {
        if path.last_segment() == "uart@1" {
            bad = Some(dt::parse_dmas(&blob2, props).err());
        }
    });
    kt_assert_eq!(bad, Some(Some(DmaError::BadSpecifier)));
    TestResult::Pass
}
kernel_test_in!("drivers/dma", smoke_dma_dt_request_by_name);

/// dmatest passes on a correct engine (memcpy and memset, sync and
/// through the interrupt-free polled path) and reports the first
/// mismatch on a corrupting one.
fn smoke_dma_dmatest_model() -> TestResult {
    let Some(r) = rig(1, Mode::Sync) else {
        return TestResult::Fail("register model");
    };
    let Ok(chan) = request_by_name(&r.dev.info().name, 0) else {
        return TestResult::Fail("request");
    };
    let mem = ModelMemory(r.model.clone());
    let params = Params {
        iterations: 24,
        buf_len: 0x1800,
        polls: 16,
        ..Params::default()
    };
    let Ok(rep) = dmatest::run(&chan, &mem, &params) else {
        return TestResult::Fail("dmatest memcpy");
    };
    kt_assert!(rep.passed());
    kt_assert_eq!(rep.runs, 24);
    let Ok(rep) = dmatest::run(
        &chan,
        &mem,
        &Params {
            memset: true,
            ..params
        },
    ) else {
        return TestResult::Fail("dmatest memset");
    };
    kt_assert!(rep.passed());

    r.model.set_mode(Mode::Corrupt);
    let Ok(rep) = dmatest::run(
        &chan,
        &mem,
        &Params {
            iterations: 4,
            ..params
        },
    ) else {
        return TestResult::Fail("dmatest corrupt");
    };
    kt_assert_eq!(rep.failures, 4);
    kt_assert!(rep.first_mismatch.is_some_and(|(it, _)| it == 0));

    // An engine that never interrupts times out instead of hanging.
    r.model.set_mode(Mode::Irq);
    let Ok(rep) = dmatest::run(
        &chan,
        &mem,
        &Params {
            iterations: 2,
            ..params
        },
    ) else {
        return TestResult::Fail("dmatest timeout");
    };
    kt_assert_eq!(rep.timeouts, 2);
    kt_assert!(!rep.passed());
    TestResult::Pass
}
kernel_test_in!("drivers/dma", smoke_dma_dmatest_model);
