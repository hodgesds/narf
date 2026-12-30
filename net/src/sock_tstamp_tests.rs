// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `SO_TIMESTAMPING` core (`net/tstamp`): the option's rules
//! (`sock_set_timestamping`), a send's control messages
//! (`__sock_cmsg_send`), the request keys (`_sock_tx_timestamp`,
//! `__ip_append_data`, `tcp_tx_timestamp`), the reports
//! (`__skb_tstamp_tx`, `__skb_complete_tx_timestamp`), the receive control
//! messages (`__sock_recv_timestamp`, `tcp_recv_timestamp`), TCP's
//! acknowledgement timestamps (`tcp_ack_tstamp`), `ptp_classify_raw` and the
//! PHY timestamping hooks. Expected values are Linux 7.4's.

use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

/// A socket's error queue.
struct Queue(IrqSafeSpinLock<Vec<TstampSkb>>);

impl ErrQueue for Queue {
    fn queue_err_skb(&self, skb: TstampSkb) -> bool {
        self.0.lock().push(skb);
        true
    }
}

impl Queue {
    fn take(&self) -> Vec<TstampSkb> {
        core::mem::take(&mut *self.0.lock())
    }
}

fn sock(tcp: bool) -> (TcbArc<Queue>, Arc<SockTstamp>) {
    let q = TcbArc::new(Queue(IrqSafeSpinLock::new(Vec::new())));
    let sink: TcbWeak<dyn ErrQueue> = TcbArc::downgrade(&q) as TcbWeak<dyn ErrQueue>;
    (q, Arc::new(SockTstamp::new(tcp, false, sink)))
}

fn flags(f: u32) -> SoTimestamping {
    SoTimestamping {
        flags: f,
        bind_phc: 0,
    }
}

fn dev() -> DevRef {
    DevRef {
        name: alloc::string::String::from("tsdev-test"),
        ifindex: 7,
        hatype: crate::raw_sock::ARPHRD_ETHER,
    }
}

/// A 60-byte IPv4/UDP frame from 10.0.0.1 to 10.0.0.2.
fn frame() -> Vec<u8> {
    let mut f = alloc::vec![0u8; 60];
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    f[22] = 64;
    f[23] = 17;
    f[26..30].copy_from_slice(&[10, 0, 0, 1]);
    f[30..34].copy_from_slice(&[10, 0, 0, 2]);
    f
}

/// `sock_set_timestamping`: unknown bits, `OPT_ID_TCP` without `OPT_ID`
/// and `OPT_STATS` without `OPT_TSONLY` are -EINVAL — the last only after a
/// newly set `OPT_ID` reset the key, as Linux orders the checks;
/// `BIND_PHC` on an unbound socket is -EOPNOTSUPP; a TCP socket's key
/// starts at `snd_una` (`write_seq` with `OPT_ID_TCP`) and needs a
/// connection; re-setting `OPT_ID` keeps the running key.
fn tstamp_sock_set_timestamping_rules() -> TestResult {
    let (_q, sk) = sock(false);
    kt_assert_eq!(
        sk.set_timestamping(SO_TIMESTAMPING_OLD, flags(1 << 19), None, 0, 0),
        Err(22)
    );
    kt_assert_eq!(
        sk.set_timestamping(
            SO_TIMESTAMPING_OLD,
            flags(SOF_TIMESTAMPING_OPT_ID_TCP),
            None,
            0,
            0
        ),
        Err(22)
    );
    kt_assert_eq!(
        sk.set_timestamping(
            SO_TIMESTAMPING_OLD,
            flags(SOF_TIMESTAMPING_BIND_PHC),
            None,
            0,
            0
        ),
        Err(95)
    );
    let on = SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_TX_SOFTWARE;
    kt_assert_eq!(
        sk.set_timestamping(SO_TIMESTAMPING_OLD, flags(on), None, 0, 0),
        Ok(())
    );
    let _ = sk.next_tskey();
    let _ = sk.next_tskey();
    // Already set: the key runs on.
    kt_assert_eq!(
        sk.set_timestamping(SO_TIMESTAMPING_OLD, flags(on), None, 0, 0),
        Ok(())
    );
    kt_assert_eq!(sk.tskey(), 2);
    // `SO_TIMESTAMPING_NEW` is strict about which option set the flags.
    kt_assert_eq!(sk.get_timestamping(SO_TIMESTAMPING_OLD).flags, on);
    kt_assert_eq!(sk.get_timestamping(SO_TIMESTAMPING_NEW).flags, 0);
    kt_assert_eq!(
        sk.set_timestamping(SO_TIMESTAMPING_NEW, flags(0), None, 0, 0),
        Ok(())
    );
    kt_assert!(sk.tstamp_new(), "SOCK_TSTAMP_NEW not set");
    let _ = sk.next_tskey();
    // OPT_ID newly set resets the key, then OPT_STATS fails the call.
    kt_assert_eq!(
        sk.set_timestamping(
            SO_TIMESTAMPING_OLD,
            flags(SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_STATS),
            None,
            0,
            0
        ),
        Err(22)
    );
    kt_assert_eq!(sk.tskey(), 0);
    kt_assert_eq!(sk.tsflags(), 0);

    let (_q, tcp) = sock(true);
    kt_assert_eq!(
        tcp.set_timestamping(
            SO_TIMESTAMPING_OLD,
            flags(SOF_TIMESTAMPING_OPT_ID),
            None,
            0,
            0
        ),
        Err(22)
    );
    let base = TcpTskeyBase {
        closed_or_listen: false,
        snd_una: 1000,
        write_seq: 1500,
    };
    kt_assert_eq!(
        tcp.set_timestamping(
            SO_TIMESTAMPING_OLD,
            flags(SOF_TIMESTAMPING_OPT_ID),
            Some(base),
            0,
            0
        ),
        Ok(())
    );
    kt_assert_eq!(tcp.tskey(), 1000);
    kt_assert_eq!(
        tcp.set_timestamping(SO_TIMESTAMPING_OLD, flags(0), Some(base), 0, 0),
        Ok(())
    );
    kt_assert_eq!(
        tcp.set_timestamping(
            SO_TIMESTAMPING_OLD,
            flags(SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_ID_TCP),
            Some(base),
            0,
            0
        ),
        Ok(())
    );
    kt_assert_eq!(tcp.tskey(), 1500);
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_sock_set_timestamping_rules);

/// `__sock_cmsg_send`: `SO_TIMESTAMPING` takes one `u32` of record flags
/// and replaces the socket's for the send; `SCM_TS_OPT_ID` needs a
/// non-TCP socket with `OPT_ID` set.
fn tstamp_cmsg_send_rules() -> TestResult {
    let (_q, sk) = sock(false);
    sk.store_tsflags(SOF_TIMESTAMPING_TX_HARDWARE | SOF_TIMESTAMPING_SOFTWARE);
    let mut c = Sockcm::init(&sk);
    kt_assert_eq!(
        c.cmsg_timestamping(&SOF_TIMESTAMPING_TX_SCHED.to_ne_bytes()),
        Ok(())
    );
    kt_assert_eq!(
        c.tsflags,
        SOF_TIMESTAMPING_TX_SCHED | SOF_TIMESTAMPING_SOFTWARE
    );
    kt_assert_eq!(
        parse_cmsg_timestamping(&SOF_TIMESTAMPING_SOFTWARE.to_ne_bytes()),
        Err(22)
    );
    kt_assert_eq!(parse_cmsg_timestamping(&[0u8; 8]), Err(22));
    kt_assert_eq!(parse_cmsg_ts_opt_id(&sk, &5u32.to_ne_bytes()), Err(22));
    sk.store_tsflags(SOF_TIMESTAMPING_OPT_ID);
    kt_assert_eq!(parse_cmsg_ts_opt_id(&sk, &5u32.to_ne_bytes()), Ok(5));
    kt_assert_eq!(parse_cmsg_ts_opt_id(&sk, &[0u8; 2]), Err(22));
    let (_q, tcp) = sock(true);
    tcp.store_tsflags(SOF_TIMESTAMPING_OPT_ID);
    kt_assert_eq!(parse_cmsg_ts_opt_id(&tcp, &5u32.to_ne_bytes()), Err(22));
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_cmsg_send_rules);

/// The keys: `__ip_append_data` takes the next `sk_tskey` (or the
/// `SCM_TS_OPT_ID` one) for any timestamp flag with `OPT_ID`, and gives it
/// back on failure; `_sock_tx_timestamp` (packet sockets) takes one for any
/// record flag, even `TX_ACK`, which sets no `tx_flags`.
fn tstamp_request_keys() -> TestResult {
    let (_q, sk) = sock(false);
    sk.store_tsflags(SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_TX_SOFTWARE);
    let c = Sockcm::init(&sk);
    let keys: Vec<u32> = (0..3)
        .filter_map(|_| TxReq::ip_append(&sk, &c).map(|r| r.tskey()))
        .collect();
    kt_assert_eq!(keys, alloc::vec![0, 1, 2]);
    let with_id = Sockcm {
        ts_opt_id: Some(77),
        ..c
    };
    let r = TxReq::ip_append(&sk, &with_id);
    kt_assert_eq!(r.as_ref().map(TxReq::tskey), Some(77));
    kt_assert_eq!(sk.tskey(), 3);
    if let Some(r) = TxReq::ip_append(&sk, &c) {
        r.abort(&c);
    }
    kt_assert_eq!(sk.tskey(), 3);
    // No timestamp flag: no request, no key.
    let none = Sockcm {
        tsflags: SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_TX_ACK,
        ts_opt_id: None,
    };
    kt_assert!(
        TxReq::ip_append(&sk, &none).is_none(),
        "TX_ACK made an IP request"
    );
    kt_assert_eq!(sk.tskey(), 3);
    kt_assert!(
        TxReq::sock_tx_timestamp(&sk, &none).is_none(),
        "TX_ACK set tx_flags"
    );
    kt_assert_eq!(sk.tskey(), 4);
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_request_keys);

/// `__skb_tstamp_tx` → `__skb_complete_tx_timestamp`: `SCM_TSTAMP_SCHED`
/// and `SCM_TSTAMP_SND` reports carry the frame from its MAC header, the
/// device's index and the key (`OPT_ID`); `OPT_TSONLY` reports carry
/// neither bytes nor device; a TCP key counts from `sk_tskey`.
fn tstamp_report_fields() -> TestResult {
    let (q, sk) = sock(false);
    let on = SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_TX_SCHED;
    sk.store_tsflags(on);
    let c = Sockcm::init(&sk);
    let req = TxReq::ip_append(&sk, &c).unwrap();
    let f = frame();
    let (t, cookie) = req.frame_tstamp_on(&f, dev(), 0x0800, Some(14), false);
    kt_assert_eq!(cookie, None);
    t.tstamp_sched();
    t.skb_tx_timestamp();
    let r = q.take();
    kt_assert_eq!(r.len(), 2);
    kt_assert_eq!(
        (r[0].tstype, r[1].tstype),
        (SCM_TSTAMP_SCHED, SCM_TSTAMP_SND)
    );
    kt_assert!(r[1].data == f, "the report is not the frame");
    kt_assert_eq!((r[1].iif, r[1].ee_data, r[1].hwtstamp_ns), (7, 0, None));
    kt_assert!(r[1].tstamp_ns > 0, "no software timestamp");
    kt_assert_eq!(r[1].sock_extended_err()[4], SO_EE_ORIGIN_TIMESTAMPING);
    kt_assert!(r[1].ipv4_header().is_some(), "no IPv4 header in the clone");

    sk.store_tsflags(on | SOF_TIMESTAMPING_OPT_TSONLY);
    let req = TxReq::ip_append(&sk, &c).unwrap();
    let (t, _) = req.frame_tstamp_on(&f, dev(), 0x0800, Some(14), false);
    t.skb_tx_timestamp();
    let r = q.take();
    kt_assert_eq!(r.len(), 1);
    kt_assert!(
        r[0].data.is_empty() && r[0].iif == 0,
        "OPT_TSONLY carried the packet"
    );
    kt_assert_eq!(r[0].ee_data, 1);

    let (q, tcp) = sock(true);
    tcp.store_tsflags(SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_TX_SOFTWARE);
    tcp.tskey.store(1000, Ordering::Relaxed);
    let req = TxReq::tcp_tx_timestamp(&tcp, &Sockcm::init(&tcp), 1009).unwrap();
    let (t, _) = req.frame_tstamp_on(&f, dev(), 0x0800, Some(14), false);
    t.skb_tx_timestamp();
    kt_assert_eq!(q.take().first().map(|r| r.ee_data), Some(9));
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_report_fields);

/// `SKBTX_IN_PROGRESS` suppresses the software `SCM_TSTAMP_SND` unless
/// `OPT_TX_SWHW`; the device layer's hand-off stamps a frame whose driver
/// did not, never twice; a hardware completion reports once and ends the
/// request, an error completion ends it silently; an unkept request is
/// gone with its frame.
fn tstamp_snd_hardware_and_hand_off() -> TestResult {
    let (q, sk) = sock(false);
    let both = SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_TX_HARDWARE;
    sk.store_tsflags(both);
    let c = Sockcm::init(&sk);
    let f = frame();
    let req = TxReq::ip_append(&sk, &c).unwrap();
    let before = pending_tx_timestamps();

    let (t, cookie) = req.frame_tstamp_on(&f, dev(), 0x0800, Some(14), true);
    kt_assert!(cookie.is_some(), "no cookie for a hardware request");
    t.set_in_progress();
    t.skb_tx_timestamp();
    t.tx_handed_off();
    kt_assert_eq!(q.take().len(), 0);
    let ev = |cookie, error| crate::nic::Timestamp {
        cookie,
        nanoseconds: 5_000_000_007,
        transmit: true,
        error,
    };
    kt_assert!(complete_tx_timestamp("tsdev-test", ev(t.cookie(), None)));
    kt_assert!(!complete_tx_timestamp("tsdev-test", ev(t.cookie(), None)));
    let r = q.take();
    kt_assert_eq!(r.len(), 1);
    kt_assert_eq!((r[0].hwtstamp_ns, r[0].tstamp_ns), (Some(5_000_000_007), 0));
    drop(t);

    sk.store_tsflags(both | SOF_TIMESTAMPING_OPT_TX_SWHW);
    let (t, _) = req.frame_tstamp_on(&f, dev(), 0x0800, Some(14), true);
    t.set_in_progress();
    t.tx_handed_off();
    t.tx_handed_off();
    kt_assert_eq!(q.take().len(), 1);
    kt_assert!(complete_tx_timestamp(
        "tsdev-test",
        ev(t.cookie(), Some(110))
    ));
    kt_assert_eq!(q.take().len(), 0);
    drop(t);

    let (t, _) = req.frame_tstamp_on(&f, dev(), 0x0800, Some(14), true);
    kt_assert_eq!(pending_tx_timestamps(), before + 1);
    drop(t);
    kt_assert_eq!(pending_tx_timestamps(), before);
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_snd_hardware_and_hand_off);

/// `skb_may_tx_timestamp`: with `net.core.tstamp_allow_data` 0 a socket
/// whose opener lacked `CAP_NET_RAW` gets only `OPT_TSONLY` reports.
fn tstamp_allow_data() -> TestResult {
    let (q, sk) = sock(false);
    sk.store_tsflags(SOF_TIMESTAMPING_TX_SOFTWARE);
    let c = Sockcm::init(&sk);
    let f = frame();
    let allow_data = &narf_lib::sysctl::tcp::INITIAL.tstamp_allow_data;
    allow_data.set(0);
    let req = TxReq::ip_append(&sk, &c).unwrap();
    req.frame_tstamp_on(&f, dev(), 0x0800, Some(14), false)
        .0
        .skb_tx_timestamp();
    let looped = q.take().len();
    sk.store_tsflags(SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_OPT_TSONLY);
    req.frame_tstamp_on(&f, dev(), 0x0800, Some(14), false)
        .0
        .skb_tx_timestamp();
    let tsonly = q.take().len();
    allow_data.set(1);
    kt_assert_eq!((looped, tsonly), (0, 1));
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_allow_data);

fn ts_of(v: &[u8], i: usize) -> (i64, i64) {
    let at = |o: usize| i64::from_ne_bytes(v[o..o + 8].try_into().unwrap());
    (at(i * 16), at(i * 16 + 8))
}

/// `__sock_recv_timestamp`: `SO_TIMESTAMP*` for `SOCK_RCVTSTAMP`; the
/// software slot for `SOFTWARE` with `RX_SOFTWARE`, an error-queue skb or
/// no `OPT_RX_FILTER`; the hardware slot likewise for `RAW_HARDWARE`, not
/// for an error-queue skb with a software stamp; `SCM_TIMESTAMPING_PKTINFO`
/// before it and `SCM_TIMESTAMPING_OPT_STATS` after it.
fn tstamp_recv_cmsgs() -> TestResult {
    let ns = 1_500_000_000_123_456_789i64;
    let skb = RxSkbTstamp {
        tstamp_ns: ns,
        ..RxSkbTstamp::default()
    };
    let old = RcvTsMode {
        rcvtstamp: true,
        ..RcvTsMode::default()
    };
    let c = sock_recv_timestamp(old, 0, &skb, &[]);
    kt_assert_eq!(c.len(), 1);
    kt_assert_eq!((c[0].0, c[0].1), (SOL_SOCKET, SO_TIMESTAMP_OLD as i32));
    kt_assert_eq!(ts_of(&c[0].2, 0), (1_500_000_000, 123_456));
    let new_ns = RcvTsMode {
        rcvtstamp: true,
        rcvtstampns: true,
        tstamp_new: true,
    };
    let c = sock_recv_timestamp(new_ns, 0, &skb, &[]);
    kt_assert_eq!(c[0].1, SO_TIMESTAMPNS_NEW as i32);
    kt_assert_eq!(ts_of(&c[0].2, 0), (1_500_000_000, 123_456_789));

    let none = RcvTsMode::default();
    let c = sock_recv_timestamp(none, SOF_TIMESTAMPING_SOFTWARE, &skb, &[]);
    kt_assert_eq!(c.len(), 1);
    kt_assert_eq!(c[0].1, SO_TIMESTAMPING_OLD as i32);
    kt_assert_eq!(
        (ts_of(&c[0].2, 0).0, ts_of(&c[0].2, 2)),
        (1_500_000_000, (0, 0))
    );
    let filtered = sock_recv_timestamp(
        none,
        SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_OPT_RX_FILTER,
        &skb,
        &[],
    );
    kt_assert!(
        filtered.is_empty(),
        "OPT_RX_FILTER let a software stamp through"
    );

    let hw = RxSkbTstamp {
        tstamp_ns: ns,
        hwtstamp_ns: Some(7_000_000_123),
        pktinfo: Some((3, 98)),
        ..RxSkbTstamp::default()
    };
    let raw = SOF_TIMESTAMPING_RAW_HARDWARE | SOF_TIMESTAMPING_RX_HARDWARE;
    let c = sock_recv_timestamp(none, raw | SOF_TIMESTAMPING_OPT_PKTINFO, &hw, &[]);
    kt_assert_eq!(c.len(), 2);
    kt_assert_eq!(c[0].1, SCM_TIMESTAMPING_PKTINFO as i32);
    kt_assert_eq!(&c[0].2[..8], &[3, 0, 0, 0, 98, 0, 0, 0][..]);
    kt_assert_eq!(ts_of(&c[1].2, 2), (7, 123));

    // An error-queue report: a software stamp hides the hardware slot;
    // OPT_STATS follows the timestamps.
    let errq = RxSkbTstamp {
        err_queue: true,
        opt_stats: true,
        ..hw
    };
    let c = sock_recv_timestamp(none, raw | SOF_TIMESTAMPING_SOFTWARE, &errq, &[1, 2, 3, 4]);
    kt_assert_eq!(c.len(), 2);
    kt_assert_eq!(ts_of(&c[0].2, 2), (0, 0));
    kt_assert_eq!(
        (c[1].1, c[1].2.len()),
        (SCM_TIMESTAMPING_OPT_STATS as i32, 4)
    );
    let hw_report = RxSkbTstamp {
        tstamp_ns: 0,
        err_queue: true,
        ..hw
    };
    let c = sock_recv_timestamp(none, SOF_TIMESTAMPING_RAW_HARDWARE, &hw_report, &[]);
    kt_assert_eq!(c.len(), 1);
    kt_assert_eq!(ts_of(&c[0].2, 2), (7, 123));
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_recv_cmsgs);

/// `tcp_recv_timestamp`: `SO_TIMESTAMP` from the software stamp, then
/// `SCM_TIMESTAMPING` with the slots the flags let through.
fn tstamp_tcp_recv_timestamp() -> TestResult {
    let mode = RcvTsMode {
        rcvtstamp: true,
        ..RcvTsMode::default()
    };
    let c = tcp_recv_timestamp(mode, 0, 2_000_000_000, Some(9));
    kt_assert_eq!(c.len(), 1);
    kt_assert_eq!(c[0].1, SO_TIMESTAMP_OLD as i32);
    let c = tcp_recv_timestamp(
        RcvTsMode::default(),
        SOF_TIMESTAMPING_SOFTWARE
            | SOF_TIMESTAMPING_RAW_HARDWARE
            | SOF_TIMESTAMPING_OPT_RX_FILTER
            | SOF_TIMESTAMPING_RX_HARDWARE,
        2_000_000_000,
        Some(9),
    );
    kt_assert_eq!(c.len(), 1);
    kt_assert_eq!((ts_of(&c[0].2, 0), ts_of(&c[0].2, 2)), ((0, 0), (0, 9)));
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_tcp_recv_timestamp);

/// `ptp_classify_raw`: PTP event messages over Ethernet, UDP/IPv4 (no
/// fragments) and UDP/IPv6 on port 319, each with or without one 802.1Q
/// tag; general messages and other traffic are `PTP_CLASS_NONE`.
fn tstamp_ptp_classify_raw() -> TestResult {
    use ptp_class::*;
    let l2 = |vlan: bool, msg: u8| {
        let mut f = alloc::vec![0u8; 12];
        if vlan {
            f.extend_from_slice(&[0x81, 0x00, 0, 5]);
        }
        f.extend_from_slice(&[0x88, 0xf7, msg, 0x02]);
        f.resize(f.len() + 40, 0);
        f
    };
    kt_assert_eq!(ptp_classify_raw(&l2(false, 0x00)), L2 | V2);
    kt_assert_eq!(ptp_classify_raw(&l2(false, 0x08)), NONE);
    kt_assert_eq!(ptp_classify_raw(&l2(true, 0x01)), VLAN | L2 | V2);
    let udp4 = |port: u16, frag: u16| {
        let mut f = frame();
        f[20..22].copy_from_slice(&frag.to_be_bytes());
        f[36..38].copy_from_slice(&port.to_be_bytes());
        f[43] = 0x02;
        f
    };
    kt_assert_eq!(ptp_classify_raw(&udp4(319, 0)), IPV4 | V2);
    kt_assert_eq!(ptp_classify_raw(&udp4(320, 0)), NONE);
    kt_assert_eq!(ptp_classify_raw(&udp4(319, 0x2000 | 1)), NONE);
    let mut f6 = alloc::vec![0u8; 14 + 40 + 8 + 34];
    f6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    f6[14 + 6] = 17;
    f6[56..58].copy_from_slice(&319u16.to_be_bytes());
    f6[63] = 0x02;
    kt_assert_eq!(ptp_classify_raw(&f6), IPV6 | V2);
    let mut arp = frame();
    arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    kt_assert_eq!(ptp_classify_raw(&arp), NONE);
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_ptp_classify_raw);

/// `tcp_get_timestamping_opt_stats`: netlink attributes in Linux's order,
/// 12 bytes each for the `u64`s and 8 for the rest on a 64-bit kernel;
/// `TCP_NLA_TTL` only for an acknowledgement.
fn tstamp_opt_stats_layout() -> TestResult {
    let s = TcpOptStats {
        snd_cwnd: 10,
        ..TcpOptStats::default()
    };
    let v = s.encode();
    kt_assert_eq!(v.len(), 248);
    let hdr = |o: usize| {
        (
            u16::from_ne_bytes([v[o], v[o + 1]]),
            u16::from_ne_bytes([v[o + 2], v[o + 3]]),
        )
    };
    kt_assert_eq!(hdr(0), (12, 1));
    // TCP_NLA_SND_CWND after the seven 64-bit attributes.
    kt_assert_eq!(hdr(84), (8, 8));
    kt_assert_eq!(u32::from_ne_bytes(v[88..92].try_into().unwrap()), 10);
    kt_assert_eq!(hdr(v.len() - 8), (8, 27));
    let with_ttl = TcpOptStats {
        ack_ttl: Some(64),
        ..s
    }
    .encode();
    kt_assert_eq!(with_ttl.len(), 256);
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_opt_stats_layout);

/// TCP: the transmitted segment holding a request's key carries it (each
/// transmission), keys a segment holds together merge into the newest, and
/// the cumulative ACK past a key ends it with `SCM_TSTAMP_ACK` when asked,
/// the payload of its segment as the report's bytes. A read reports the
/// receive stamps of the last segment it copied from.
fn tstamp_tcp_marks_and_receive() -> TestResult {
    use crate::tcp::core::Tcb;
    use crate::tcp::tstamp as t;
    let (q, sk) = sock(true);
    sk.store_tsflags(
        SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_TX_ACK | SOF_TIMESTAMPING_OPT_ID,
    );
    let arc = TcbArc::new(IrqSafeSpinLock::new(Tcb::new_active(
        0,
        [10, 0, 0, 1],
        4000,
        [10, 0, 0, 2],
        80,
        [2, 0, 0, 0, 0, 1],
        1,
    )));
    let c = Sockcm::init(&sk);
    let mut tcb = arc.lock();
    // Three sends: bytes 100..110, 110..115, 115..130.
    t::tcp_tx_timestamp(&arc, &mut tcb, &sk, &c, 109);
    t::tcp_tx_timestamp(&arc, &mut tcb, &sk, &c, 114);
    t::tcp_tx_timestamp(&arc, &mut tcb, &sk, &c, 129);
    let first = t::segment_tstamp(&mut tcb, 100, &[1u8; 10], 0).map(|r| r.tskey());
    let merged = t::segment_tstamp(&mut tcb, 110, &[2u8; 20], 0).map(|r| r.tskey());
    let resent = t::segment_tstamp(&mut tcb, 100, &[1u8; 10], 0).map(|r| r.tskey());
    let none = t::segment_tstamp(&mut tcb, 200, &[3u8; 10], 0).map(|r| r.tskey());
    let acked_first = t::ack_tstamps(&mut tcb, 100, 110);
    let acked_rest = t::ack_tstamps(&mut tcb, 110, 130);
    t::note_rx(&mut tcb, 4000, 100);
    let unwanted = t::rx_tstamp(&mut tcb, 4099, None);
    t::set_rx_enabled(&mut tcb, true);
    t::note_rx(&mut tcb, 5000, 100);
    t::note_rx(&mut tcb, 5100, 50);
    let stamp_a = t::rx_tstamp(&mut tcb, 5099, None);
    let stamp_b = t::rx_tstamp(&mut tcb, 5149, Some(5150));
    let gone = t::rx_tstamp(&mut tcb, 5099, None);
    drop(tcb);
    kt_assert_eq!(
        (first, merged, resent, none),
        (Some(109), Some(129), Some(109), None)
    );
    kt_assert_eq!(acked_first.marks.len(), 1);
    kt_assert_eq!(acked_rest.marks.len(), 1);
    kt_assert!(acked_rest.marks[0].payload == [2u8; 20], "ACK report bytes");
    t::report_acked(acked_rest);
    let r = q.take();
    kt_assert_eq!(r.len(), 1);
    kt_assert_eq!((r[0].tstype, r[0].iif), (SCM_TSTAMP_ACK, 0));
    kt_assert!(
        stamp_a.is_some() && stamp_b.is_some(),
        "receive stamps lost"
    );
    kt_assert!(gone.is_none(), "a consumed segment kept its stamp");
    kt_assert!(
        unwanted.is_none(),
        "stamps kept for a socket that did not ask"
    );
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_tcp_marks_and_receive);

/// `tcp_get_timestamping_opt_stats(sk, orig_skb, ack_skb)`: the statistics tell when the
/// segment was to leave when it was sent last, and the report about the ACK the TTL of that.
fn tstamp_tcp_stats_tell_of_the_packets() -> TestResult {
    use crate::tcp::core::{__install_test_tcb, __with_tcb_mut, lookup_tcb, remove_tcb};
    use crate::tcp::tstamp as t;
    let (q, sk) = sock(true);
    sk.store_tsflags(
        SOF_TIMESTAMPING_TX_ACK
            | SOF_TIMESTAMPING_OPT_ID
            | SOF_TIMESTAMPING_OPT_TSONLY
            | SOF_TIMESTAMPING_OPT_STATS,
    );
    let state = crate::tcp::state_machine::TcpState::Established;
    let id = __install_test_tcb([10, 0, 138, 1], 40_441, [10, 0, 138, 2], 80, state);
    let Some(arc) = lookup_tcb(id) else {
        return TestResult::Fail("setup: no connection");
    };
    let acked = __with_tcb_mut(id, |tcb| {
        t::tcp_tx_timestamp(&arc, tcb, &sk, &Sockcm::init(&sk), 109);
        // Sent twice.
        for edt in [1_000, 7_777] {
            let _ = t::segment_tstamp(tcb, 100, &[1; 10], edt);
        }
        t::arrived(tcb, 57);
        t::ack_tstamps(tcb, 100, 110)
    });
    if let Some(acked) = acked {
        t::report_acked(acked);
    }
    remove_tcb(id);
    let reports = q.take();
    kt_assert_eq!(reports.len(), 1);
    kt_assert!(reports[0].opt_stats, "the report has no statistics");
    // The value of the attribute `kind`: 25 is TCP_NLA_EDT, 26 TCP_NLA_TTL.
    let value = |kind: u16| {
        let mut rest = &reports[0].data[..];
        while let [a, b, c, d, ..] = *rest {
            let len = usize::from(u16::from_ne_bytes([a, b]));
            if u16::from_ne_bytes([c, d]) == kind {
                return rest.get(4..len).map(<[u8]>::to_vec);
            }
            rest = rest.get(len.next_multiple_of(4)..)?;
        }
        None
    };
    kt_assert_eq!(value(25), Some(7_777u64.to_ne_bytes().to_vec()));
    kt_assert_eq!(value(26), Some(Vec::from([57])));
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_tcp_stats_tell_of_the_packets);

/// A fake PHY timestamper: it keeps every clone and every deferred frame.
struct FakePhy {
    tx: IrqSafeSpinLock<Vec<PhyTxSkb>>,
    rx: IrqSafeSpinLock<Vec<(Vec<u8>, crate::RxMeta)>>,
}

impl MiiTimestamper for FakePhy {
    fn rxtstamp(&self, frame: &[u8], meta: &crate::RxMeta, _ptp_type: u32) -> bool {
        self.rx.lock().push((frame.to_vec(), *meta));
        true
    }
    fn txtstamp(&self, clone: PhyTxSkb, _ptp_type: u32) {
        self.tx.lock().push(clone);
    }
}

fn ignore(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

/// `skb_clone_tx_timestamp` / `skb_complete_tx_timestamp` and
/// `skb_defer_rx_timestamp` / `skb_complete_rx_timestamp` with a PHY that
/// is its device's timestamp source: a PTP frame's clone goes to the PHY
/// and comes back to the sender's error queue with the PHY's stamp; a
/// received PTP frame waits for the PHY and reaches the socket with it.
fn tstamp_phy_timestamping_hooks() -> TestResult {
    let name = crate::iface::register("phyts%d", [2, 0, 0, 0, 0, 9], ignore);
    crate::iface::set_link_state(&name, true);
    let ifindex = crate::iface::lookup(&name).map_or(0, |s| s.ifindex);
    let phy = Arc::new(FakePhy {
        tx: IrqSafeSpinLock::new(Vec::new()),
        rx: IrqSafeSpinLock::new(Vec::new()),
    });
    register_mii_timestamper(&name, phy.clone(), true);
    install_rx_reinject(crate::tcp_stack::phy_rx_reinject);
    let socket = crate::raw_sock::PacketSock::create(0, crate::raw_sock::SOCK_RAW, 0, 212_992);
    let _ = socket.bind(None, ifindex as i32, 0x88f7u16.to_be());
    let mut ptp = alloc::vec![0u8; 60];
    ptp[..6].copy_from_slice(&[1, 0x1b, 0x19, 0, 0, 0]);
    ptp[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
    ptp[12..14].copy_from_slice(&[0x88, 0xf7]);
    ptp[15] = 0x02;
    let sent = socket.sendmsg_tsflags(&ptp, None, SOF_TIMESTAMPING_TX_HARDWARE, None, 0);
    let clone = phy.tx.lock().pop();
    let early = socket.recv_timestamp().is_ok();
    if let Some(clone) = clone {
        skb_complete_tx_timestamp(clone, 42);
    }
    let tx = socket.recv_timestamp();
    let mut rx_frame = ptp.clone();
    rx_frame[..6].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
    crate::tcp_stack::rx_handler(&name, &mut rx_frame.clone());
    let deferred_seen = socket.recv(false).is_ok();
    let held = phy.rx.lock().pop();
    if let Some((f, meta)) = held.clone() {
        skb_complete_rx_timestamp(&name, f, meta, 99);
    }
    let rx = socket.recv(false);
    unregister_mii_timestamper(&name);
    socket.release();
    crate::iface::unregister(&name);
    kt_assert_eq!(sent, Ok(60));
    kt_assert!(!early, "a report came before the PHY's");
    kt_assert_eq!(tx.ok().and_then(|r| r.hardware_ns), Some(42));
    kt_assert!(
        !deferred_seen && held.is_some(),
        "the PHY did not take the frame"
    );
    kt_assert_eq!(rx.ok().and_then(|r| r.hardware_ns), Some(99));
    TestResult::Pass
}
kernel_test_in!("net/tstamp", tstamp_phy_timestamping_hooks);
