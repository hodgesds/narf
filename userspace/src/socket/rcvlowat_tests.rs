// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp.c (tcp_set_rcvlowat, tcp_poll),
// include/net/tcp.h (tcp_epollin_ready) of v6.17.

//! `SO_RCVLOWAT` of a TCP socket and the receive buffer.

use narf_filesystem::POLL_IN;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_net::tcp::core::{__install_test_tcb, __with_tcb, __with_tcb_mut, remove_tcb};
use narf_net::tcp::state_machine::TcpState;

use super::sockopt::SO_RCVLOWAT;
use super::*;

/// Data of `len` bytes arrives in its turn.
fn arrive(tcb: u32, len: usize) {
    let data = alloc::vec![0x5a; len];
    let _ = __with_tcb_mut(tcb, |t| {
        let at = t.rcv_nxt;
        t.rcv_nxt = t.recv_buf.accept(at, &data, at);
    });
}

/// The receive buffer has room for what `SO_RCVLOWAT` waits for, unless `SO_RCVBUF` has set
/// its size: then the option waits for a full buffer at most. A buffer that takes no more
/// is readable, however much the option asks for.
fn smoke_rcvlowat_fits_the_receive_buffer() -> TestResult {
    let tcb = __install_test_tcb(
        [10, 0, 2, 15],
        31_131,
        [10, 0, 2, 2],
        5202,
        TcpState::Established,
    );
    let socket = SocketFile::with_protocol(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    *socket.state.lock() = SocketState::InetWired {
        tcb_id: tcb,
        peer_addr: u32::from_be_bytes([10, 0, 2, 2]),
        peer_port: 5202,
    };
    let result = (|| {
        let set = |name, value: u32| {
            let result = socket.handle_setsockopt(SOL_SOCKET, name, &value.to_ne_bytes());
            matches!(result, SocketOpResult::Ok(_))
        };
        let limit = || __with_tcb(tcb, |t| t.recv_buf.limit);
        if !set(SO_RCVLOWAT, 400_000) || limit() != Some(400_000) {
            return Err("SO_RCVLOWAT did not make room for what it waits for");
        }
        if !set(SO_RCVBUF, 4_096) || !set(SO_RCVLOWAT, 400_000) || limit() != Some(4_096) {
            return Err("SO_RCVLOWAT changed the buffer that SO_RCVBUF had set");
        }
        if socket.rcvlowat() != 4_096 {
            return Err("SO_RCVLOWAT waits for more than SO_RCVBUF has room for");
        }
        let _ = __with_tcb_mut(tcb, |t| t.rcv_adv = t.rcv_nxt.wrapping_add(100_000));
        arrive(tcb, 1_000);
        if socket.poll_readiness() & POLL_IN != 0 || !socket.stream_rcv_below_lowat(8_192) {
            return Err("a reader did not wait for SO_RCVLOWAT");
        }
        arrive(tcb, 2_700);
        if socket.poll_readiness() & POLL_IN == 0 || socket.stream_rcv_below_lowat(8_192) {
            return Err("a reader waits for more than the buffer takes");
        }
        Ok(())
    })();
    remove_tcb(tcb);
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
kernel_test_in!("userspace/socket", smoke_rcvlowat_fits_the_receive_buffer);
