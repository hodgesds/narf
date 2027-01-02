// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a driver's domain leaves on a socket is memory that the program's
//! system calls can read.

use super::*;
use narf_lib::id::DomainId;
use narf_memory::is_shared;
use narf_scheduler::domain_scope::NestedDomainScope;

const PORT: u16 = 40_963;

/// A UDP frame that a driver received in its own memory, up through the
/// stack to a program's socket.
fn udp_from_a_driver() -> Result<(), &'static str> {
    const NIC: &str = "xdomudp0";
    const MAC: [u8; 6] = [2, 0, 0, 0, 0x63, 0x11];
    const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0x63, 0x12];
    const IP: [u8; 4] = [10, 99, 63, 1];
    const PEER: [u8; 4] = [10, 99, 63, 2];
    const DATA: [u8; 64] = [0xa5; 64];

    narf_net::iface::register(NIC, MAC, |_, _| Ok(()));
    narf_net::iface::set_link_state(NIC, true);
    narf_net::iface::set_link_metadata(NIC, true, None, None);
    narf_net::iface::add_addr(NIC, IP, 24);
    narf_net::udp_sock::install_user_deliver_hook(deliver_wire_datagram);
    let result = (|| {
        let sock = SocketFile::with_protocol(AF_INET, SOCK_DGRAM, 0);
        if !matches!(
            sock.dispatch_op(SocketOp::Bind {
                addr: make_sockaddr_in(u32::from_be_bytes(IP), PORT),
            }),
            SocketOpResult::Ok(_)
        ) {
            return Err("bind");
        }
        let mut wire = [0u8; 14 + 20 + 8 + DATA.len()];
        let _ = narf_net::pkt::write_eth_header(&mut wire, MAC, PEER_MAC, 0x0800);
        let ip_len = (20 + 8 + DATA.len()) as u16;
        let _ = narf_net::pkt::write_ipv4_header(&mut wire[14..], ip_len, 17, PEER, IP);
        narf_net::pkt::set_ipv4_checksum(&mut wire[14..34]);
        // No UDP checksum.
        wire[34..36].copy_from_slice(&5353u16.to_be_bytes());
        wire[36..38].copy_from_slice(&PORT.to_be_bytes());
        wire[38..40].copy_from_slice(&(8 + DATA.len() as u16).to_be_bytes());
        wire[42..].copy_from_slice(&DATA);
        {
            let _driver = NestedDomainScope::enter(DomainId::DRIVER_0);
            let mut frame = wire.to_vec();
            if is_shared(frame.as_slice()) {
                return Err("the driver's frame is shared from the start");
            }
            narf_net::tcp_stack::rx_handler(NIC, &mut frame);
        }
        match &*sock.state.lock() {
            SocketState::InetDgram { inbox, .. } => match inbox.front() {
                Some(pkt) if is_shared(pkt) && is_shared(pkt.payload.as_slice()) => {}
                Some(_) => return Err("the queued datagram is the driver's own memory"),
                None => return Err("the datagram did not reach the socket"),
            },
            _ => return Err("not a datagram socket"),
        }
        let _syscall = NestedDomainScope::enter(DomainId::USERSPACE_K);
        let mut buf = [0u8; 128];
        match sock.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: 0,
        }) {
            SocketOpResult::Received { n, .. } if buf[..n] == DATA => Ok(()),
            _ => Err("the program did not read the datagram"),
        }
    })();
    narf_net::iface::del_addr(NIC, IP, 24);
    narf_net::iface::unregister(NIC);
    result
}

fn smoke_socket_datagram_from_a_driver_is_shared() -> TestResult {
    match udp_from_a_driver() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_socket_datagram_from_a_driver_is_shared
);

/// Link and radio events are sent by whichever driver sees them.
fn smoke_socket_netlink_events_from_a_driver_are_shared() -> TestResult {
    let sock = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    let group = 5u32;
    if !matches!(
        sock.handle_setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group.to_ne_bytes()),
        SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("no membership");
    }
    {
        let _driver = NestedDomainScope::enter(DomainId::DRIVER_0);
        for _ in 0..8 {
            SocketFile::broadcast_netlink_route_kernel(0, 1 << (group - 1), b"route-event");
        }
    }
    let shared = match &*sock.state.lock() {
        SocketState::NetlinkRoute { replies } => {
            replies.len() >= 8 && replies.iter().all(|message| is_shared(message.as_slice()))
        }
        _ => false,
    };
    if shared {
        TestResult::Pass
    } else {
        TestResult::Fail("a queued message is the publisher's own memory")
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_socket_netlink_events_from_a_driver_are_shared
);

/// A receive path wakes a task that has not parked yet: the note it leaves
/// is read by that task's own system call.
fn smoke_socket_wake_from_a_driver_is_shared() -> TestResult {
    const TASK: u64 = 0x00ca_fe63;
    // The kernel-test image may not have installed the syscall hooks.
    // Initialize the shards before delivering the first targeted wake.
    crate::handlers::io_waker_init();
    {
        let _driver = NestedDomainScope::enter(DomainId::DRIVER_0);
        crate::handlers::wake_io_owner(TASK);
    }
    let latch = crate::handlers::__io_wake_latch_is_shared(TASK);
    let woken = crate::handlers::register_io_waiter(TASK, core::task::Waker::noop().clone());
    crate::handlers::drop_io_waiter(TASK);
    if latch == Some(false) {
        return TestResult::Fail("the latched wake is the driver's own memory");
    }
    if latch.is_none() || !woken {
        return TestResult::Fail("the wake was lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket",
    smoke_socket_wake_from_a_driver_is_shared
);
