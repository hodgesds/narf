// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Packet-socket transmit timestamps (`net/raw`): the request lives as long
//! as the frame or a driver's reference to it (Linux: the skb with
//! `SKBTX_HW_TSTAMP` / `SKBTX_SW_TSTAMP`), and `skb_tx_timestamp` reports a
//! software timestamp (`SOF_TIMESTAMPING_TX_SOFTWARE`). Expected behaviour
//! is `net/core/skbuff.c` `__skb_tstamp_tx` / `skb_tstamp_tx_report_so_timestamping`
//! and `include/linux/skbuff.h` `skb_tx_timestamp`.

use alloc::sync::Arc;
use narf_lib::tcb_arena::{TcbArc};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{
    errno, pending_tx_timestamps, PacketSock, TxTstamp, SOCK_RAW, SOF_TIMESTAMPING_OPT_TX_SWHW,
    SOF_TIMESTAMPING_TX_HARDWARE, SOF_TIMESTAMPING_TX_SOFTWARE,
};
use crate::iface;

/// What the fake driver does with a timestamped frame.
const DROP: u8 = 0;
/// `skb_tx_timestamp`, then free the frame (a non-PTP ring).
const SW_STAMP: u8 = 1;
/// `SKBTX_IN_PROGRESS` + `skb_get`, then `skb_tx_timestamp` (a PTP ring).
const HW_IN_PROGRESS: u8 = 2;
/// Deliver by cookie later, after freeing the frame (`TxTstamp::keep`).
const KEEP: u8 = 3;

static MODE: AtomicU8 = AtomicU8::new(DROP);
/// References the fake driver kept (`skb_get`).
static HELD: IrqSafeSpinLock<Vec<Arc<TxTstamp>>> = IrqSafeSpinLock::new(Vec::new());
/// Cookies the fake driver will complete later.
static COOKIES: IrqSafeSpinLock<Vec<u64>> = IrqSafeSpinLock::new(Vec::new());

fn tx(_cookie: u64, frame: crate::Frame, _: crate::TxMeta) -> Result<(), ()> {
    match MODE.load(Ordering::SeqCst) {
        SW_STAMP => frame.skb_tx_timestamp(),
        HW_IN_PROGRESS => {
            if let Some(t) = frame.tx_tstamp() {
                t.set_in_progress();
                HELD.lock().push(t.clone());
            }
            frame.skb_tx_timestamp();
        }
        KEEP => {
            if let Some(t) = frame.tx_tstamp() {
                t.keep();
                COOKIES.lock().push(t.cookie());
            }
        }
        _ => {}
    }
    // The frame completes and is freed here.
    drop(frame);
    Ok(())
}

fn ignore(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

struct Setup {
    name: alloc::string::String,
    socket: TcbArc<PacketSock>,
    bytes: [u8; 60],
}

impl Drop for Setup {
    fn drop(&mut self) {
        self.socket.release();
        iface::unregister(&self.name);
        HELD.lock().clear();
        COOKIES.lock().clear();
        MODE.store(DROP, Ordering::SeqCst);
    }
}

fn setup(mode: u8) -> Setup {
    MODE.store(mode, Ordering::SeqCst);
    HELD.lock().clear();
    COOKIES.lock().clear();
    let name = iface::register("tstamp%d", [2, 0, 0, 0, 0, 7], ignore);
    iface::set_link_state(&name, true);
    let ifindex = iface::lookup(&name).map_or(0, |s| s.ifindex);
    iface::enable_zero_copy_tx_context(&name, u64::from(ifindex), tx, alloc::vec![], 0, true);
    let socket = PacketSock::create(0, SOCK_RAW, 0, 212_992);
    let _ = socket.bind(None, ifindex as i32, 0x88f7u16.to_be());
    let mut bytes = [0u8; 60];
    bytes[..6].copy_from_slice(&[2, 0, 0, 0, 0, 8]);
    bytes[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 7]);
    bytes[12..14].copy_from_slice(&[0x88, 0xf7]);
    Setup {
        name,
        socket,
        bytes,
    }
}

fn hw_event(cookie: u64, ns: u64) -> crate::nic::Timestamp {
    crate::nic::Timestamp {
        cookie,
        nanoseconds: ns,
        transmit: true,
        error: None,
    }
}

/// A driver that never stamps a frame (no PTP, or the PTP datapath down)
/// frees it: Linux reports nothing and keeps nothing pending, so a socket
/// can send any number of timestamp-requesting frames. NARF refused them
/// with ENOBUFS once 1024 requests had accumulated.
fn raw_tx_tstamp_unstamped_frames_leave_nothing_pending() -> TestResult {
    let s = setup(DROP);
    let before = pending_tx_timestamps();
    let mut refused = 0;
    for _ in 0..1100 {
        if s.socket
            .sendmsg_tsflags(&s.bytes, None, SOF_TIMESTAMPING_TX_HARDWARE, None, 0)
            != Ok(60)
        {
            refused += 1;
        }
    }
    let pending = pending_tx_timestamps();
    let errq = s.socket.recv_timestamp();
    drop(s);
    kt_assert_eq!(refused, 0, "a timestamped send was refused");
    kt_assert_eq!(pending, before, "requests of freed frames stayed pending");
    kt_assert_eq!(
        errq.err(),
        Some(errno::EAGAIN),
        "an unstamped frame was reported"
    );
    TestResult::Pass
}
kernel_test_in!(
    "net/raw",
    raw_tx_tstamp_unstamped_frames_leave_nothing_pending
);

/// `skb_tx_timestamp` with `SKBTX_SW_TSTAMP`: the error queue gets the
/// frame stamped in software (`ee_errno` ENOMSG, no hardware time), and
/// the request is gone once the frame is freed.
fn raw_tx_tstamp_software_stamp_from_skb_tx_timestamp() -> TestResult {
    let s = setup(SW_STAMP);
    let before = pending_tx_timestamps();
    let sent = s
        .socket
        .sendmsg_tsflags(&s.bytes, None, SOF_TIMESTAMPING_TX_SOFTWARE, None, 0);
    let first = s.socket.recv_timestamp();
    let second = s.socket.recv_timestamp();
    let pending = pending_tx_timestamps();
    let bytes = s.bytes;
    drop(s);
    kt_assert_eq!(sent, Ok(60));
    let Ok(rec) = first else {
        return TestResult::Fail("no software timestamp on the error queue");
    };
    kt_assert_eq!(rec.hardware_ns, None);
    kt_assert_eq!(rec.timestamp_error, Some(42));
    kt_assert!(rec.data == bytes, "the error-queue entry is not the frame");
    kt_assert!(rec.tstamp_secs != 0 || rec.tstamp_nanos != 0, "not stamped");
    kt_assert!(second.is_err(), "stamped twice");
    kt_assert_eq!(pending, before);
    TestResult::Pass
}
kernel_test_in!(
    "net/raw",
    raw_tx_tstamp_software_stamp_from_skb_tx_timestamp
);

/// A driver that takes the frame for a hardware timestamp
/// (`SKBTX_IN_PROGRESS`, `skb_get`) suppresses the software one unless the
/// socket set `SOF_TIMESTAMPING_OPT_TX_SWHW`; its reference keeps the
/// request alive after the frame is freed, so the hardware timestamp still
/// reaches the socket.
fn raw_tx_tstamp_in_progress_and_opt_tx_swhw() -> TestResult {
    let both = SOF_TIMESTAMPING_TX_HARDWARE | SOF_TIMESTAMPING_TX_SOFTWARE;
    let mut results = Vec::new();
    for flags in [both, both | SOF_TIMESTAMPING_OPT_TX_SWHW] {
        let s = setup(HW_IN_PROGRESS);
        let sent = s.socket.sendmsg_tsflags(&s.bytes, None, flags, None, 0);
        let early = s.socket.recv_timestamp().ok();
        let held = HELD.lock().first().cloned();
        let delivered = held.as_ref().is_some_and(|t| {
            super::complete_tx_timestamp(&s.name, hw_event(t.cookie(), 5_000_000_007))
        });
        drop(held);
        HELD.lock().clear();
        let late = s.socket.recv_timestamp().ok();
        results.push((
            sent,
            early.map(|r| r.hardware_ns),
            delivered,
            late.map(|r| r.hardware_ns),
        ));
        drop(s);
    }
    kt_assert_eq!(
        results[0],
        (Ok(60), None, true, Some(Some(5_000_000_007))),
        "SKBTX_IN_PROGRESS did not suppress the software timestamp"
    );
    kt_assert_eq!(
        results[1],
        (Ok(60), Some(None), true, Some(Some(5_000_000_007))),
        "OPT_TX_SWHW did not report both timestamps"
    );
    TestResult::Pass
}
kernel_test_in!("net/raw", raw_tx_tstamp_in_progress_and_opt_tx_swhw);

/// A driver that completes cookies after freeing the frame
/// (`TxTstamp::keep`, igc's maintenance) still delivers them.
fn raw_tx_tstamp_kept_request_outlives_the_frame() -> TestResult {
    let s = setup(KEEP);
    let sent = s
        .socket
        .sendmsg_tsflags(&s.bytes, None, SOF_TIMESTAMPING_TX_HARDWARE, None, 0);
    let cookie = COOKIES.lock().first().copied();
    let delivered = cookie.is_some_and(|c| super::complete_tx_timestamp(&s.name, hw_event(c, 9)));
    let rec = s.socket.recv_timestamp();
    drop(s);
    kt_assert_eq!(sent, Ok(60));
    kt_assert!(delivered, "a kept request was released with its frame");
    kt_assert_eq!(rec.ok().and_then(|r| r.hardware_ns), Some(9));
    TestResult::Pass
}
kernel_test_in!("net/raw", raw_tx_tstamp_kept_request_outlives_the_frame);
