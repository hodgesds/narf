// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp.c (tcp_sendmsg_locked, tcp_push, tcp_splice_eof),
// net/ipv4/udp.c (udp_splice_eof), fs/splice.c (splice_to_socket) of v7.4.

//! `MSG_MORE` of send(2), and what sendfile(2) and splice(2) say of the kind.

use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::tcp::core::{__install_test_tcb, __with_tcb_mut, release, remove_tcb};
use narf_net::tcp::state_machine::TcpState;
use narf_net::{arp_cache, iface};

use super::{
    make_sockaddr_in, SocketFile, SocketOp, SocketOpResult, SocketState, AF_INET, MSG_MORE,
    SOCK_DGRAM, SOCK_STREAM,
};
use crate::abi_test_support::{a0, a2, a3, a5, call, call_open, with_memfs, with_setup, FAKE_TASK};
use crate::syscall::Syscall;

const NIC: &str = "msgmoret0";
const LOCAL: [u8; 4] = [10, 99, 64, 1];
const PEER: [u8; 4] = [10, 99, 64, 2];
const PEER_PORT: u16 = 5204;
const MSG_DONTWAIT: u32 = 0x40;

/// How much data each TCP segment to [`PEER_PORT`] had.
static SEGMENTS: IrqSafeSpinLock<Vec<usize>> = IrqSafeSpinLock::new(Vec::new());

fn note(frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    // Ethernet, IPv4 without options, TCP.
    let ours = frame.len() >= 54
        && frame[12..14] == [0x08, 0x00]
        && frame[23] == 6
        && frame[36..38] == PEER_PORT.to_be_bytes();
    if ours {
        let packet = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
        let headers = 20 + usize::from(frame[46] >> 4) * 4;
        SEGMENTS.lock().push(packet.saturating_sub(headers));
    }
    Ok(())
}

fn segments() -> Vec<usize> {
    core::mem::take(&mut *SEGMENTS.lock())
}

/// `body` with a descriptor of `socket`.
fn with_descriptor(
    socket: TcbArc<SocketFile>,
    body: impl FnOnce(u64) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let entry = crate::fd::FdEntry {
        ops: socket,
        offset: 0,
        flags: 0,
        status_flags: crate::fd::O_RDWR,
    };
    let fd = u64::from(crate::fd::install(FAKE_TASK, entry).ok_or("no descriptor")?);
    let result = body(fd);
    let _ = call(Syscall::Close.raw(), a0(fd));
    result
}

/// `body` with the descriptor and the TCB of a new connection from `port`.
fn with_connection(
    port: u16,
    body: impl FnOnce(u64, u32) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let tcb = __install_test_tcb(LOCAL, port, PEER, PEER_PORT, TcpState::Established);
    let socket = SocketFile::new(AF_INET, SOCK_STREAM);
    *socket.state.lock() = SocketState::InetWired {
        tcb_id: tcb,
        peer_addr: u32::from_be_bytes(PEER),
        peer_port: PEER_PORT,
    };
    let _ = segments();
    let result = with_descriptor(socket, |fd| body(fd, tcb));
    remove_tcb(tcb);
    release(tcb);
    result
}

/// `body` with the device that the connections go over.
fn with_device(body: impl FnOnce() -> Result<(), &'static str>) -> Result<(), &'static str> {
    iface::register(NIC, [2, 0, 0, 0, 0x63, 0x21], note);
    iface::set_link_state(NIC, true);
    iface::set_link_metadata(NIC, true, None, None);
    iface::add_addr(NIC, LOCAL, 24);
    arp_cache::insert(NIC, PEER, [2, 0, 0, 0, 0x63, 0x22]);
    let result = body();
    iface::del_addr(NIC, LOCAL, 24);
    iface::unregister(NIC);
    let _ = segments();
    result
}

/// What was written on the connection `tcb` waits for more. The timer that sends it is far
/// off from now on, however slowly the test runs.
fn waits(tcb: u32) -> Result<(), &'static str> {
    let timer = __with_tcb_mut(tcb, |t| {
        core::mem::replace(&mut t.persist_deadline_cycles, u64::MAX / 2)
    });
    if !segments().is_empty() {
        return Err("data of which more was to come did not wait");
    }
    if timer.is_none_or(|due| due == 0) {
        return Err("no timer sends what MSG_MORE holds");
    }
    Ok(())
}

/// Two sends on a new connection, both with the flags `flags` and the first with MSG_MORE.
fn send_in_two(port: u16, flags: u32) -> Result<(), &'static str> {
    with_connection(port, |fd, tcb| {
        let send = |data: &[u8], flags: u32| {
            let args = a3(
                fd,
                data.as_ptr() as u64,
                data.len() as u64,
                u64::from(flags),
            );
            call(Syscall::SocketSend.raw(), args) == Some(data.len() as i64)
        };
        if !send(&[1; 20], flags | MSG_MORE) {
            return Err("send with MSG_MORE failed");
        }
        waits(tcb)?;
        if !send(&[2; 30], flags) {
            return Err("send failed");
        }
        if segments() != [50] {
            return Err("the next send did not take along what waited");
        }
        Ok(())
    })
}

/// `tcp_push`: what a send with MSG_MORE leaves of a segment waits for the next send, whether
/// the send may wait for room or not.
fn msg_more_of_send_joins_the_next_send() -> TestResult {
    with_setup(|| {
        with_device(|| {
            send_in_two(31_133, 0)?;
            send_in_two(31_134, MSG_DONTWAIT)
        })
    })
}
kernel_test_in!(
    "syscall_abi/tcp-msg-more",
    msg_more_of_send_joins_the_next_send
);

fn open_file() -> Result<u64, &'static str> {
    let path = b"/more/f\0";
    match call_open(path.as_ptr() as u64, u64::from(crate::fd::O_RDWR)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("open failed"),
    }
}

/// sendfile(2) of `count` bytes from the start of `file`.
fn sendfile(to: u64, file: u64, count: u64) -> Option<i64> {
    let mut offset = 0u64;
    let offset = (&raw mut offset) as u64;
    call(Syscall::Sendfile.raw(), a3(to, file, offset, count))
}

/// A pipe with room for 32 buffers, as the descriptors of its two ends.
fn pipe() -> Result<[u64; 2], &'static str> {
    const F_SETPIPE_SZ: u64 = 1031;
    let mut ends = [0i32; 2];
    if call(Syscall::Pipe.raw(), a0(ends.as_mut_ptr() as u64)) != Some(0) {
        return Err("pipe failed");
    }
    let ends = ends.map(|end| end as u64);
    let size = 32 * 4096;
    if call(Syscall::Fcntl.raw(), a2(ends[1], F_SETPIPE_SZ, size)) != Some(size as i64) {
        return Err("F_SETPIPE_SZ failed");
    }
    Ok(ends)
}

/// Fill `pipe` with `buffers` buffers of 20 bytes each from the start of `file`.
fn fill(pipe: [u64; 2], file: u64, buffers: usize) -> Result<(), &'static str> {
    for _ in 0..buffers {
        let mut offset = 0u64;
        let offset = (&raw mut offset) as u64;
        let args = a5(file, offset, pipe[1], 0, 20, 0);
        if call(Syscall::Splice.raw(), args) != Some(20) {
            return Err("splice into the pipe failed");
        }
    }
    Ok(())
}

/// `splice_to_socket`: the buffers of a pipe go together, more than the 16 of one message
/// too, and with SPLICE_F_MORE they wait for the next call.
fn splice_says_whether_more_follows() -> TestResult {
    const SPLICE_F_MORE: u64 = 4;
    with_memfs("/more", "more", &[("f", &[7; 20])], || {
        let file = open_file()?;
        let pipe = pipe()?;
        let splice = |to, len: u64, flags| {
            let args = a5(pipe[0], 0, to, 0, len, flags);
            call(Syscall::Splice.raw(), args) == Some(len as i64)
        };
        with_device(|| {
            with_connection(31_135, |fd, _| {
                fill(pipe, file, 20)?;
                if !splice(fd, 400, 0) || segments() != [400] {
                    return Err("the buffers of a pipe were not joined");
                }
                Ok(())
            })?;
            with_connection(31_136, |fd, tcb| {
                fill(pipe, file, 3)?;
                if !splice(fd, 30, SPLICE_F_MORE) {
                    return Err("splice with SPLICE_F_MORE failed");
                }
                waits(tcb)?;
                if !splice(fd, 30, 0) || segments() != [60] {
                    return Err("the next splice did not take along what waited");
                }
                Ok(())
            })
        })
    })
}
kernel_test_in!("syscall_abi/tcp-msg-more", splice_says_whether_more_follows);

/// `tcp_splice_eof`, `udp_splice_eof`: where the file is shorter than sendfile was asked for,
/// all of it goes at once.
fn sendfile_past_the_end_leaves_nothing_behind() -> TestResult {
    with_memfs("/more", "more", &[("f", &[7; 20])], || {
        let file = open_file()?;
        with_device(|| {
            with_connection(31_137, |fd, _| {
                if sendfile(fd, file, 50) != Some(20) || segments() != [20] {
                    return Err("TCP did not send the end of the file");
                }
                Ok(())
            })
        })?;
        let reader = SocketFile::new(AF_INET, SOCK_DGRAM);
        let writer = SocketFile::new(AF_INET, SOCK_DGRAM);
        let address = make_sockaddr_in(0x7f00_0001, 31_238);
        let bound = reader.dispatch_op(SocketOp::Bind {
            addr: address.clone(),
        });
        let connected = writer.dispatch_op(SocketOp::Connect { addr: address });
        let result = with_descriptor(writer, |fd| {
            let ready = [bound, connected]
                .iter()
                .all(|result| matches!(result, SocketOpResult::Ok(_)));
            if !ready {
                return Err("no UDP sockets");
            }
            if sendfile(fd, file, 50) != Some(20) {
                return Err("sendfile to a UDP socket failed");
            }
            let mut data = [0; 40];
            let received = reader.dispatch_op(SocketOp::Recv {
                buf: &mut data,
                flags: MSG_DONTWAIT,
            });
            match received {
                SocketOpResult::Received { n: 20, .. } => Ok(()),
                _ => Err("UDP did not send the end of the file"),
            }
        });
        reader.unregister();
        result
    })
}
kernel_test_in!(
    "syscall_abi/tcp-msg-more",
    sendfile_past_the_end_leaves_nothing_behind
);
