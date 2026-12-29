// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The receive window: what a connection offers, and what it takes of what the peer
//! sends into, across and past it.

use narf_lib::sysctl::tcp as sysctls;

use super::*;
use crate::route::metrics::{Metric, Metrics};
use crate::tcp::core::{ConnectOptions, Tcb, TCP_WINDOW_CLAMP};
use crate::tcp::window::{configure, opened};

const LOCAL: [u8; 4] = [10, 0, 135, 1];
const PORT: u16 = 40_129;
/// RCV.NXT of a connection of [`established`].
const RCV: u32 = 0x20000;
/// Its SND.UNA.
const UNA: u32 = 0x10000;

/// Run `test` on a connection of a fresh stack, given the peer and its id.
fn on_connection(
    name: &'static str,
    test: fn([u8; 4], u32) -> Result<(), &'static str>,
) -> TestResult {
    let peer = reset(name, LOCAL);
    let id = established(LOCAL, PORT, peer, 80);
    let result = test(peer, id);
    sysctls::__reset_for_test();
    tcp_core::__reset_for_test();
    iface::unregister(name);
    let _ = drain();
    verdict(result)
}

/// The peer's data `[at, at + data.len())`, counted from the first.
fn arrive(peer: [u8; 4], at: u32, flags: u8, data: &[u8]) {
    inject(Seg {
        flags: FLAG_ACK | flags,
        ack: UNA,
        payload: data,
        ..syn(LOCAL, PORT, peer, 80, RCV.wrapping_add(at))
    });
}

/// The window fields of the segments that were sent since the last look.
fn windows() -> Vec<u16> {
    let frames = drain();
    let frames = tcp_frames(&frames);
    let field = |f: &&Vec<u8>| u16::from_be_bytes([f[TCP_OFF + 14], f[TCP_OFF + 15]]);
    frames.iter().map(field).collect()
}

fn taken(id: u32) -> Option<u32> {
    __with_tcb(id, |t| t.rcv_nxt.wrapping_sub(RCV))
}

/// The last window was `window`, all of which is left.
fn offered(t: &mut Tcb, window: u32) {
    t.rcv_wnd = window;
    t.rcv_wup = t.rcv_nxt;
    t.rcv_adv = t.rcv_nxt.wrapping_add(window);
    t.rcv_mwnd_seq = None;
}

/// `tcp_sequence`: a segment that reaches past the window is refused while there is
/// data left to read, and otherwise taken whole. The window is closed then, and the
/// next segment refused, so no more than one lies past the edge.
fn smoke_segment_across_the_window_edge() -> TestResult {
    on_connection("tcp-rob-edge", |peer, id| {
        __with_tcb_mut(id, |t| {
            t.recv_buf.limit = 4_096;
            t.rcv_space.locked = true;
            offered(t, 4_096);
        });
        let data = vec![0x33u8; 5_000];
        arrive(peer, 0, 0, &data[..1_000]);
        let _ = drain();
        let refused = counted([Mib::BeyondWindow], || {
            arrive(peer, 1_000, 0, &data[..4_000]);
        });
        check(
            refused == [1] && windows().len() == 1 && taken(id) == Some(1_000),
            "a segment past the window was not refused with an ACK",
        )?;
        let mut buf = vec![0u8; 6_000];
        check(
            recv_errno(id, &mut buf) == Ok(1_000),
            "setup: the data did not arrive",
        )?;
        let _ = drain();
        let refused = counted([Mib::BeyondWindow, Mib::ToZeroWindowAdv], || {
            arrive(peer, 1_000, 0, &data);
            send_owed_ack(id);
        });
        check(
            refused == [0, 1] && taken(id) == Some(6_000) && windows() == [0],
            "with nothing left to read, a segment was not taken whole",
        )?;
        let (left, start) =
            __with_tcb(id, |t| (receive_window(t), t.rcv_wup)).unwrap_or((u32::MAX, 0));
        check(
            left == 0 && start == RCV + 6_000,
            "the window does not start at RCV.NXT past the edge",
        )?;
        let refused = counted([Mib::BeyondWindow], || arrive(peer, 6_000, 0, b"x"));
        check(
            refused == [1] && taken(id) == Some(6_000),
            "a second segment past the window was taken",
        )?;
        check(
            recv_errno(id, &mut buf) == Ok(5_000) && buf[..5_000] == data[..],
            "what was taken past the window cannot be read",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_segment_across_the_window_edge);

/// `tcp_sequence`, `tcp_max_receive_window`: what the peer sends within the furthest
/// window that it was offered is processed, though the window became smaller since,
/// but data past the present one is not taken. That counts as past the window, from
/// its very edge on.
fn smoke_segment_within_an_earlier_window() -> TestResult {
    on_connection("tcp-rob-earlier", |peer, id| {
        for (at, data, past, answers) in [
            (1_000, &b""[..], 0, 0),
            (1_001, b"", 1, 1),
            (99, b"x", 0, 1),
            (100, b"x", 1, 1),
            (500, b"x", 1, 1),
        ] {
            let _ = drain();
            // Each ACK offers a new one.
            __with_tcb_mut(id, |t| {
                offered(t, 100);
                t.rcv_mwnd_seq = Some(t.rcv_nxt.wrapping_add(1_000));
                t.last_oow_ack_cycles = 0;
            });
            let counts = counted([Mib::BeyondWindow], || {
                arrive(peer, at, 0, data);
                send_owed_ack(id);
            });
            check(
                counts == [past] && windows().len() == answers && taken(id) == Some(0),
                "a segment near the edge of the window was judged wrongly",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("net/tcp/robust", smoke_segment_within_an_earlier_window);

/// `tcp_validate_incoming`: a reset that is not at RCV.NXT, but no older than our last
/// ACK and not past the window's edge, is answered with a challenge ACK. One further
/// off is dropped in silence. Neither ends the connection.
fn smoke_reset_near_the_window_is_challenged() -> TestResult {
    on_connection("tcp-rob-rstedge", |peer, id| {
        arrive(peer, 0, 0, b"0123456789");
        for (at, answers) in [(4, 0), (5, 1), (9, 1), (11, 1), (110, 1), (111, 0)] {
            let _ = drain();
            __with_tcb_mut(id, |t| {
                offered(t, 100);
                t.rcv_wup = RCV + 5;
                t.last_oow_ack_cycles = 0;
            });
            inject(Seg {
                flags: FLAG_RST,
                ..syn(LOCAL, PORT, peer, 80, RCV + at)
            });
            check(
                windows().len() == answers && lookup_tcb(id).is_some(),
                "a reset near the window was judged wrongly",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("net/tcp/robust", smoke_reset_near_the_window_is_challenged);

/// `tcp_data_queue` with a closed window and nothing to read: data is dropped and
/// answered at once with the window there is now, a FIN without data is taken.
fn smoke_closed_window_takes_a_fin_and_no_data() -> TestResult {
    on_connection("tcp-rob-closed", |peer, id| {
        let close = || __with_tcb_mut(id, |t| offered(t, 0));
        close();
        let grown = counted([Mib::ZeroWindowDrop, Mib::FromZeroWindowAdv], || {
            arrive(peer, 0, 0, b"early");
        });
        check(
            grown == [1, 1] && taken(id) == Some(0),
            "a closed window let data in",
        )?;
        check(
            matches!(windows()[..], [1..=u16::MAX]),
            "the answer does not say that the window is open",
        )?;
        arrive(peer, 0, 0, b"again");
        check(taken(id) == Some(5), "an open window refused data")?;
        check(
            recv_errno(id, &mut [0u8; 8]) == Ok(5),
            "setup: the data was not read",
        )?;
        close();
        let grown = counted([Mib::ZeroWindowDrop], || arrive(peer, 5, FLAG_FIN, b""));
        let state = __with_tcb(id, |t| t.state);
        check(
            grown == [0] && taken(id) == Some(6) && state == Some(TcpState::CloseWait),
            "a closed window kept the FIN out",
        )
    })
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_closed_window_takes_a_fin_and_no_data
);

/// `__tcp_select_window` and `__tcp_cleanup_rbuf`: a window that has closed opens again
/// once a sixteenth of the buffer and a segment are free, in whole segments and with an
/// ACK of its own. Less than that is not offered.
fn smoke_closed_window_opens_by_a_sixteenth() -> TestResult {
    const LEN: usize = 64_000;
    on_connection("tcp-rob-reopen", |peer, id| {
        __with_tcb_mut(id, |t| {
            t.recv_buf.limit = LEN;
            t.rcv_space.locked = true;
            offered(t, LEN as u32);
        });
        let data = vec![0x44u8; 1_460];
        let mut at = 0;
        while at < LEN {
            let len = data.len().min(LEN - at);
            arrive(peer, at as u32, 0, &data[..len]);
            at += len;
        }
        check(
            taken(id) == Some(LEN as u32) && __with_tcb(id, receive_window) == Some(0),
            "what was offered was not taken",
        )?;
        // Past the window, which the answer calls closed.
        arrive(peer, LEN as u32, 0, b"x");
        check(
            windows().last() == Some(&0),
            "a full buffer was offered as a window",
        )?;
        let mut buf = vec![0u8; 2_500];
        for (len, why) in [
            (1_000, "less than a segment was offered"),
            (2_500, "less than a sixteenth of the buffer was offered"),
        ] {
            check(
                recv_errno(id, &mut buf[..len]) == Ok(len) && windows().is_empty(),
                why,
            )?;
        }
        let grown = counted([Mib::FromZeroWindowAdv], || {
            let _ = recv_errno(id, &mut buf[..1_000]);
        });
        check(
            grown == [1] && windows() == [3 * 1_460],
            "a window worth offering was not offered at once",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_closed_window_opens_by_a_sixteenth);

/// `tcp_select_window`: what was offered is not taken back when the buffer gets smaller,
/// unless `net.ipv4.tcp_shrink_window` says so and the window has a scale.
fn smoke_offered_window_shrinks_by_sysctl_alone() -> TestResult {
    on_connection("tcp-rob-shrink", |peer, id| {
        const SCALE: u8 = 7;
        __with_tcb_mut(id, |t| {
            t.opts.wscale_active = true;
            t.opts.our_wscale = SCALE;
            t.recv_buf.limit = 8_192;
            t.rcv_space.locked = true;
            offered(t, 65_536);
        });
        // Data past a gap is acknowledged at once.
        arrive(peer, 100, 0, b"a");
        check(windows() == [512], "an offered window was taken back")?;
        sysctls::INITIAL.shrink_window.set(1);
        let _ = drain();
        arrive(peer, 200, 0, b"b");
        let window: u16 = 8_192 - (1 << SCALE);
        check(
            windows() == [window >> SCALE]
                && __with_tcb(id, receive_window) == Some(u32::from(window)),
            "tcp_shrink_window did not take the window back to what is free",
        )?;
        // Without a scale it is never taken back.
        __with_tcb_mut(id, |t| {
            t.opts.wscale_active = false;
            t.opts.our_wscale = 0;
            offered(t, 60_000);
        });
        arrive(peer, 300, 0, b"c");
        check(
            windows() == [60_000],
            "a window without a scale was taken back",
        )
    })
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_offered_window_shrinks_by_sysctl_alone
);

/// `TCP_WINDOW_CLAMP` is the most that is offered, at least 1152, and `tcp_grow_window`
/// lets the window grow with the data that arrives, not before.
fn smoke_window_grows_with_the_data_up_to_its_clamp() -> TestResult {
    on_connection("tcp-rob-clamp", |peer, id| {
        let set = |value| tcp_core::setsockopt_int(id, TCP_WINDOW_CLAMP, value);
        let get = || tcp_core::getsockopt_int(id, TCP_WINDOW_CLAMP);
        check(
            set(1) == Ok(()) && get() == Ok(1_152),
            "TCP_WINDOW_CLAMP went below its least",
        )?;
        check(
            set(20_000) == Ok(()) && get() == Ok(20_000),
            "TCP_WINDOW_CLAMP is not what was set",
        )?;
        __with_tcb_mut(id, |t| {
            t.rcv_ssthresh = 100_000;
            offered(t, 0);
        });
        // A probe, which finds the window open.
        arrive(peer, 0, 0, b"x");
        check(
            matches!(windows()[..], [18_000..=20_000]),
            "a window past TCP_WINDOW_CLAMP was offered",
        )?;
        check(set(0) == Ok(()), "TCP_WINDOW_CLAMP cannot be taken off")?;
        let allowed = || __with_tcb(id, |t| t.rcv_ssthresh);
        __with_tcb_mut(id, |t| t.rcv_ssthresh = 2_000);
        // Two segments, or twice of what came.
        arrive(peer, 0, 0, &[0; 1_000]);
        let after_one = allowed();
        arrive(peer, 1_000, 0, &[0; 100]);
        let after_little = allowed();
        arrive(peer, 1_100, 0, &[0; 2_000]);
        check(
            after_one == Some(4_920) && after_little == after_one,
            "the window did not grow by two segments",
        )?;
        check(
            allowed() == Some(8_920),
            "the window did not grow by twice a large segment",
        )
    })
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_window_grows_with_the_data_up_to_its_clamp
);

/// `tcp_init_buffer_space`: the window of a connection that opens leaves room for a segment,
/// and for a part of the buffer by `tcp_app_win`, but stays large enough for two or four.
fn smoke_first_clamp_leaves_room_for_the_application() -> TestResult {
    on_connection("tcp-rob-appwin", |peer, id| {
        // The size of the buffer, `TCP_WINDOW_CLAMP`, `tcp_app_win` and the result.
        for (space, own, app_win, clamp) in [
            (100_000, 0, 31, 98_540),
            (100_000, 0, 2, 75_000),
            (100_000, 0, 0, 100_000),
            (100_000, 200_000, 31, 98_540),
            (100_000, 20_000, 31, 20_000),
            (6_000, 0, 1, 4_540),
            (4_096, 0, 31, 2_920),
            (2_000, 0, 31, 2_000),
        ] {
            sysctls::INITIAL.app_win.set(app_win);
            let opens_with = __with_tcb_mut(id, |t| {
                t.opts.our_mss = 1_460;
                t.recv_buf.limit = space;
                t.window_clamp = own;
                t.rcv_ssthresh = u32::MAX;
                opened(t);
                (t.window_clamp, t.rcv_ssthresh)
            });
            check(
                opens_with == Some((clamp, clamp)),
                "a connection opens with another window than on Linux",
            )?;
        }
        sysctls::INITIAL.app_win.set(31);
        // The handshake brings that about.
        let listener =
            tcp_core::listen_on_in(0, [0; 4], 7_962, 4, 0).map_err(|()| "setup: listen failed")?;
        let _ = drain();
        inject(syn(LOCAL, 7_962, peer, 84, 100));
        let frames = drain();
        let synack = tcp_frames(&frames);
        let iss = frame_seq_ack(synack.first().ok_or("no SYN-ACK")?).0;
        inject(Seg {
            flags: FLAG_ACK,
            ack: iss.wrapping_add(1),
            ..syn(LOCAL, 7_962, peer, 84, 101)
        });
        let Ok(Some(child)) = tcp_core::accept(listener) else {
            return Err("the handshake did not complete");
        };
        let room = __with_tcb(child, |t| {
            t.recv_buf.limit as u32 - t.window_clamp == crate::tcp::window::advmss(t)
        });
        check(
            room == Some(true),
            "a new connection offers the whole of its buffer",
        )
    })
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_first_clamp_leaves_room_for_the_application
);

/// `tcp_select_initial_window`: a SYN and a SYN-ACK offer what `SO_RCVBUF` has room for,
/// in whole segments, and with `tcp_workaround_signed_windows` 32767 bytes at most.
fn smoke_handshake_offers_what_the_buffer_holds() -> TestResult {
    on_connection("tcp-rob-synwnd", |peer, _| {
        let listener =
            tcp_core::listen_on_in(0, [0; 4], 7_961, 4, 0).map_err(|()| "setup: listen failed")?;
        let knock = |port| {
            let _ = drain();
            inject(syn(LOCAL, 7_961, peer, port, 100));
            windows()
        };
        let connect = |options| {
            let _ = drain();
            let _ = tcp_core::connect_start_in(0, peer, 80, options);
            windows()
        };
        check(
            knock(81) == [u16::MAX] && connect(ConnectOptions::default()) == [u16::MAX],
            "a large buffer was not offered as far as the field goes",
        )?;
        let small = Some(2 * 4_096);
        __with_tcb_mut(listener, |t| configure(t, 0, small));
        let options = ConnectOptions {
            rcvbuf: small,
            ..Default::default()
        };
        check(
            knock(82) == [2 * 1_460] && connect(options) == [2 * 1_460],
            "a handshake offered more than SO_RCVBUF has room for",
        )?;
        __with_tcb_mut(listener, |t| configure(t, 0, Some(2 * 65_536)));
        sysctls::INITIAL.workaround_signed_windows.set(1);
        check(
            knock(83) == [32_767] && connect(ConnectOptions::default()) == [32_767],
            "tcp_workaround_signed_windows did not bound the first window",
        )
    })
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_handshake_offers_what_the_buffer_holds
);

/// `tcp_connect_init`, `tcp_openreq_init_rwin`: a route says how large the first window is
/// (`RTAX_INITRWND`, in segments without the timestamps that the peer puts into them), and
/// how large every window (`RTAX_WINDOW`), which the window scale goes by, unless the
/// socket says that itself.
fn smoke_route_bounds_the_window() -> TestResult {
    on_connection("tcp-rob-rtwnd", |peer, _| {
        let route_with = |metrics: &[(Metric, u32)]| {
            let mut all = Metrics::default();
            for (metric, value) in metrics {
                all.set(*metric, *value);
            }
            let route = route::Route {
                net_ns_id: 0,
                dst: route::Ipv4Net {
                    addr: crate::ipv4::Ipv4Addr(peer),
                    prefix_len: 32,
                },
                gateway: None,
                iface: "tcp-rob-rtwnd".into(),
                src_hint: None,
                metric: 0,
                scope: route::Scope::Link,
                table: route::TABLE_MAIN,
                protocol: 4,
            };
            let alias = route::FibAlias {
                metrics: all.into(),
                ..route.into()
            };
            let flags = crate::netlink_route::NLM_F_CREATE | crate::netlink_route::NLM_F_REPLACE;
            route::table_insert(alias, flags, true).map_err(|_| "setup: the route was refused")
        };
        let listener =
            tcp_core::listen_on_in(0, [0; 4], 7_963, 4, 0).map_err(|()| "setup: listen failed")?;
        // The window and the scale of the SYN-ACK or SYN that is sent.
        let offered = || {
            let frames = drain();
            let frames = tcp_frames(&frames);
            let frame = frames.first()?;
            let window = u16::from_be_bytes([frame[TCP_OFF + 14], frame[TCP_OFF + 15]]);
            let end = TCP_OFF + usize::from(frame[TCP_OFF + 12] >> 4) * 4;
            let options = frame.get(TCP_OFF + 20..end)?;
            Some((window, ParsedOptions::parse(options).wscale))
        };
        let knock = |port, options| {
            let _ = drain();
            inject(Seg {
                options,
                ..syn(LOCAL, 7_963, peer, port, 100)
            });
            offered()
        };
        let connect = |options| {
            let _ = drain();
            let id = tcp_core::connect_start_in(0, peer, 80, options).ok()?;
            let clamp = __with_tcb(id, |t| t.window_clamp)?;
            offered().map(|offered| (offered, clamp))
        };
        route_with(&[(Metric::InitRwnd, 3)])?;
        let mut with_timestamps = vec![1, 3, 3, 7];
        with_timestamps.extend(ts_option(5_000, 0));
        check(
            knock(81, Vec::new()) == Some((3 * 1_460, None))
                && knock(82, with_timestamps.clone()) == Some((3 * 1_448, Some(10)))
                && connect(ConnectOptions::default()) == Some(((3 * 1_460, Some(10)), 0)),
            "RTAX_INITRWND does not bound the first window",
        )?;
        route_with(&[(Metric::Window, 100_000)])?;
        check(
            knock(83, with_timestamps) == Some((u16::MAX, Some(1)))
                && connect(ConnectOptions::default()) == Some(((u16::MAX, Some(1)), 100_000)),
            "RTAX_WINDOW is not the largest window of a connection",
        )?;
        let own = ConnectOptions {
            window_clamp: 20_000,
            ..Default::default()
        };
        check(
            connect(own) == Some(((13 * 1_460, Some(0)), 20_000)),
            "RTAX_WINDOW counts against TCP_WINDOW_CLAMP",
        )?;
        let _ = tcp_core::close(listener);
        Ok(())
    })
}
kernel_test_in!("net/tcp/robust", smoke_route_bounds_the_window);
