// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp.c (tcp_sendmsg_locked, tcp_push) of v7.4.

//! `MSG_MORE` of send(2) on a TCP connection to another host.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::tcp::core::{__install_test_tcb, __with_tcb_mut, release, remove_tcb};
use narf_net::tcp::state_machine::TcpState;
use narf_net::{arp_cache, iface};

use super::{SocketFile, SocketState, AF_INET, MSG_MORE, SOCK_STREAM};
use crate::abi_test_support::{a0, a3, call, with_setup, FAKE_TASK};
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

/// Two sends on a new connection, both with the flags `flags` and the first with MSG_MORE.
fn send_in_two(port: u16, flags: u32) -> Result<(), &'static str> {
    let tcb = __install_test_tcb(LOCAL, port, PEER, PEER_PORT, TcpState::Established);
    let socket = SocketFile::new(AF_INET, SOCK_STREAM);
    *socket.state.lock() = SocketState::InetWired {
        tcb_id: tcb,
        peer_addr: u32::from_be_bytes(PEER),
        peer_port: PEER_PORT,
    };
    let entry = crate::fd::FdEntry {
        ops: socket,
        offset: 0,
        flags: 0,
        status_flags: crate::fd::O_RDWR,
    };
    let fd = crate::fd::install(FAKE_TASK, entry);
    let result = (|| {
        let fd = u64::from(fd.ok_or("no descriptor")?);
        let send = |data: &[u8], flags: u32| {
            let args = a3(
                fd,
                data.as_ptr() as u64,
                data.len() as u64,
                u64::from(flags),
            );
            call(Syscall::SocketSend.raw(), args) == Some(data.len() as i64)
        };
        let _ = segments();
        if !send(&[1; 20], flags | MSG_MORE) {
            return Err("send with MSG_MORE failed");
        }
        // The timer that sends what waits is far off, however slowly the test runs.
        let timer = __with_tcb_mut(tcb, |t| {
            core::mem::replace(&mut t.persist_deadline_cycles, u64::MAX / 2)
        });
        if !segments().is_empty() {
            return Err("the data of a send with MSG_MORE did not wait");
        }
        if timer.is_none_or(|due| due == 0) {
            return Err("no timer sends what MSG_MORE holds");
        }
        if !send(&[2; 30], flags) {
            return Err("send failed");
        }
        if segments() != [50] {
            return Err("the next send did not take along what waited");
        }
        Ok(())
    })();
    if let Some(fd) = fd {
        let _ = call(Syscall::Close.raw(), a0(u64::from(fd)));
    }
    remove_tcb(tcb);
    release(tcb);
    result
}

/// `tcp_push`: what a send with MSG_MORE leaves of a segment waits for the next send, whether
/// the send may wait for room or not.
fn msg_more_of_send_joins_the_next_send() -> TestResult {
    with_setup(|| {
        iface::register(NIC, [2, 0, 0, 0, 0x63, 0x21], note);
        iface::set_link_state(NIC, true);
        iface::set_link_metadata(NIC, true, None, None);
        iface::add_addr(NIC, LOCAL, 24);
        arp_cache::insert(NIC, PEER, [2, 0, 0, 0, 0x63, 0x22]);
        let result = send_in_two(31_133, 0).and_then(|()| send_in_two(31_134, MSG_DONTWAIT));
        iface::del_addr(NIC, LOCAL, 24);
        iface::unregister(NIC);
        let _ = segments();
        result
    })
}
kernel_test_in!(
    "syscall_abi/tcp-msg-more",
    msg_more_of_send_joins_the_next_send
);
