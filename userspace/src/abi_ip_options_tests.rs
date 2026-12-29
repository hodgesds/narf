// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ip_sockglue.c (ip_cmsg_recv_opts,
// ip_cmsg_recv_retopts, ip_ra_control), net/ipv4/ip_input.c (ip_call_ra_chain).
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — the options of IPv4 packets that a socket hears of
//! (IP_RECVOPTS, IP_RETOPTS), and packets with a Router Alert (IP_ROUTER_ALERT).

use alloc::vec::Vec;

use narf_lib::sysctl::ipv4_conf::{self, Key};
use narf_net::iface;
use narf_net::pkt::ip_checksum;

use crate::abi_test_support::*;

const AF_INET: u64 = 2;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
const IP_ROUTER_ALERT: u64 = 5;
const IP_RECVOPTS: u64 = 6;
const IP_RETOPTS: u64 = 7;

const MAC: [u8; 6] = [2, 0, 0, 0, 0x85, 1];
const PEER: [u8; 4] = [10, 85, 1, 9];
const OWN: [u8; 4] = [10, 85, 1, 1];

type Outcome = Result<(), &'static str>;

fn discard(_: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
    Ok(())
}

/// The device `name` gets a packet with `options` and `body` of `protocol` from [`PEER`] to
/// `dst`. Returns it.
fn arrives(name: &str, dst: [u8; 4], protocol: u8, options: &[u8], body: &[u8]) -> Vec<u8> {
    let header = 20 + options.len();
    let mut packet = alloc::vec![0u8; header];
    packet[0] = 0x40 | (header / 4) as u8;
    packet[3] = (header + body.len()) as u8;
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&PEER);
    packet[16..20].copy_from_slice(&dst);
    packet[20..].copy_from_slice(options);
    let sum = ip_checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(body);
    let mut frame = Vec::new();
    frame.extend_from_slice(&MAC);
    frame.extend_from_slice(&[2, 0, 0, 0, 0x85, 9]);
    frame.extend_from_slice(&[8, 0]);
    frame.extend_from_slice(&packet);
    narf_net::tcp_stack::rx_handler(name, &mut frame);
    packet
}

fn socket(kind: u64, protocol: u64) -> Result<u64, &'static str> {
    match call(Syscall::SocketOpen.raw(), a2(AF_INET, kind, protocol)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("no socket"),
    }
}

fn set(fd: u64, name: u64, v: i32) -> Option<i64> {
    let v = v.to_ne_bytes();
    let args = SyscallArgs {
        arg0: fd,
        arg1: 0,
        arg2: name,
        arg3: v.as_ptr() as u64,
        arg4: v.len() as u64,
        ..SyscallArgs::default()
    };
    call(Syscall::SocketSetSockOpt.raw(), args)
}

/// What a socket got: the bytes, and the type and the data of each control message.
type Got = (Vec<u8>, Vec<(i32, Vec<u8>)>);

fn receive(fd: u64) -> Option<Got> {
    const MSG_DONTWAIT: u64 = 0x40;
    let mut data = [0u8; 128];
    let mut ctrl = [0u8; 256];
    let mut iov = [0u8; 16];
    iov[..8].copy_from_slice(&(data.as_mut_ptr() as u64).to_ne_bytes());
    iov[8..].copy_from_slice(&(data.len() as u64).to_ne_bytes());
    let mut msg = [0u8; 56];
    msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
    msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
    msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
    msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
    let args = a2(fd, msg.as_mut_ptr() as u64, MSG_DONTWAIT);
    let n = usize::try_from(call(Syscall::SocketRecvMsg.raw(), args)?).ok()?;
    let word = |bytes: &[u8]| bytes.try_into().map(i32::from_ne_bytes).unwrap_or(0);
    let used = word(&msg[40..44]) as usize;
    let (mut records, mut at) = (Vec::new(), 0);
    while at + 16 <= used {
        let len = word(&ctrl[at..at + 4]) as usize;
        let record = ctrl.get(at + 16..at + len)?;
        records.push((word(&ctrl[at + 12..at + 16]), record.to_vec()));
        at += len.next_multiple_of(8);
    }
    Some((data.get(..n)?.to_vec(), records))
}

/// Run `body` with the device `name`, a router's.
fn on_a_router(name: &str, body: impl FnOnce() -> Outcome) -> TestResult {
    iface::register(name, MAC, discard);
    iface::set_link_state(name, true);
    iface::add_addr(name, OWN, 24);
    ipv4_conf::set_device(name, Key::Forwarding, 1);
    ipv4_conf::set_device(name, Key::RpFilter, 0);
    let outcome = with_setup(body);
    iface::unregister(name);
    outcome
}

/// `ip_cmsg_recv_opts`, `ip_cmsg_recv_retopts`: a program hears of the options of a datagram
/// as this host has filled them in, and of those to set for an answer.
fn smoke_abi_the_options_of_a_datagram_are_told() -> TestResult {
    const DEV: &str = "ipopts-a";
    const PORT: u16 = 47_385;
    on_a_router(DEV, || {
        let fd = socket(SOCK_DGRAM, 0)?;
        let mut address = [0u8; 16];
        address[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
        address[2..4].copy_from_slice(&PORT.to_be_bytes());
        address[4..8].copy_from_slice(&OWN);
        let bind = a2(fd, address.as_ptr() as u64, 16);
        let bound = call(Syscall::SocketBind.raw(), bind) == Some(0);
        let mut datagram = [0u8; 12];
        datagram[..2].copy_from_slice(&PORT.to_be_bytes());
        datagram[2..4].copy_from_slice(&PORT.to_be_bytes());
        datagram[5] = 12;
        datagram[8..].copy_from_slice(b"narf");
        // Room for three addresses, and one to fill the word.
        let mut record = [0u8; 16];
        record[..3].copy_from_slice(&[7, 15, 4]);
        record[15] = 1;
        arrives(DEV, OWN, 17, &record, &datagram);
        let unasked = receive(fd);
        let asked = [IP_RECVOPTS, IP_RETOPTS].map(|name| set(fd, name, 1));
        arrives(DEV, OWN, 17, &record, &datagram);
        let told = receive(fd);
        arrives(DEV, OWN, 17, &[], &datagram);
        let without = receive(fd);
        let _ = call(Syscall::Close.raw(), a0(fd));
        if !bound || asked != [Some(0); 2] {
            return Err("the socket is not set up");
        }
        record[2] = 8;
        record[3..7].copy_from_slice(&OWN);
        let mut answer = record;
        answer[15] = 0;
        let options = alloc::vec![(6, record.to_vec()), (7, answer.to_vec())];
        let data = b"narf".to_vec();
        if unasked != Some((data.clone(), Vec::new())) {
            return Err("a datagram with options does not arrive, or tells of them unasked");
        }
        if told != Some((data.clone(), options)) {
            return Err("the options of a datagram are not told");
        }
        if without != Some((data, Vec::new())) {
            return Err("a datagram without options tells of some");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_the_options_of_a_datagram_are_told
);

/// `ip_rcv_options`: a datagram within the host has the options of its sender, with the address
/// of this host in a record of the route for each time that it was here.
fn smoke_abi_options_within_the_host_are_told() -> TestResult {
    const IP_OPTIONS: u64 = 4;
    const PORT: u16 = 47_386;
    with_setup(|| {
        let fd = socket(SOCK_DGRAM, 0)?;
        let mut address = [0u8; 16];
        address[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
        address[2..4].copy_from_slice(&PORT.to_be_bytes());
        address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        let to = address.as_ptr() as u64;
        let bound = call(Syscall::SocketBind.raw(), a2(fd, to, 16)) == Some(0);
        // Room for two addresses.
        let mut record = [0u8; 12];
        record[..3].copy_from_slice(&[7, 11, 4]);
        let options = SyscallArgs {
            arg0: fd,
            arg2: IP_OPTIONS,
            arg3: record.as_ptr() as u64,
            arg4: record.len() as u64,
            ..SyscallArgs::default()
        };
        let given = call(Syscall::SocketSetSockOpt.raw(), options);
        let asked = [IP_RECVOPTS, IP_RETOPTS].map(|name| set(fd, name, 1));
        let datagram = SyscallArgs {
            arg0: fd,
            arg1: b"narf".as_ptr() as u64,
            arg2: 4,
            arg4: to,
            arg5: 16,
            ..SyscallArgs::default()
        };
        let sent = call(Syscall::SocketSend.raw(), datagram);
        let told = receive(fd);
        let _ = call(Syscall::Close.raw(), a0(fd));
        if !bound || given != Some(0) || asked != [Some(0); 2] || sent != Some(4) {
            return Err("the socket is not set up");
        }
        record = [7, 11, 12, 127, 0, 0, 1, 127, 0, 0, 1, 0];
        let options = alloc::vec![(6, record.to_vec()), (7, record.to_vec())];
        if told != Some((b"narf".to_vec(), options)) {
            return Err("the options of a datagram within the host are not told");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_options_within_the_host_are_told
);

/// `ip_ra_control`, `ip_call_ra_chain`: a raw socket gets the packets of its protocol with a
/// Router Alert that this host would pass on.
fn smoke_abi_router_alerts_go_to_raw_sockets() -> TestResult {
    const DEV: &str = "ipopts-b";
    const RSVP: u8 = 46;
    const ALERT: [u8; 4] = [148, 4, 0, 0];
    const OTHER: [u8; 4] = [10, 85, 1, 77];
    on_a_router(DEV, || {
        let datagrams = socket(SOCK_DGRAM, 0)?;
        let refused = set(datagrams, IP_ROUTER_ALERT, 1);
        let _ = call(Syscall::Close.raw(), a0(datagrams));
        let fd = socket(SOCK_RAW, u64::from(RSVP))?;
        let arrive = |options: &[u8]| arrives(DEV, OTHER, RSVP, options, b"path");
        arrive(&ALERT);
        let unasked = receive(fd);
        let first = [1, 1].map(|on| set(fd, IP_ROUTER_ALERT, on));
        let sent = arrive(&ALERT);
        let got = receive(fd);
        arrive(&[]);
        arrive(&[148, 4, 0, 1]);
        let others = receive(fd);
        let last = [0, 0].map(|on| set(fd, IP_ROUTER_ALERT, on));
        arrive(&ALERT);
        let after = receive(fd);
        let _ = call(Syscall::Close.raw(), a0(fd));
        if refused != Some(-22) || first != [Some(0), Some(-98)] || last != [Some(0), Some(-105)] {
            return Err("IP_ROUTER_ALERT has not the errno of Linux");
        }
        if got.map(|(packet, _)| packet) != Some(sent) {
            return Err("a packet with a Router Alert does not go to the socket");
        }
        if unasked.is_some() || others.is_some() || after.is_some() {
            return Err("the socket gets packets that it does not ask for");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_router_alerts_go_to_raw_sockets
);

/// `raw6_local_deliver`: a raw IPv6 socket gets what is behind the headers of the packets of
/// its protocol.
fn smoke_abi_raw_ipv6_sockets_get_their_protocol() -> TestResult {
    use narf_net::ipv6::addrs::{self, AddrScope, AddrState, Ipv6IfAddr};
    const AF_INET6: u64 = 10;
    const DEV: &str = "ipopts-c";
    const OWN6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0x85, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const PROTOCOL: u8 = 253;
    on_a_router(DEV, || {
        addrs::add(Ipv6IfAddr {
            iface: DEV.into(),
            addr: OWN6,
            prefix_len: 64,
            state: AddrState::Preferred,
            scope: AddrScope::Global,
            preferred_deadline_ns: u64::MAX,
            valid_deadline_ns: u64::MAX,
            temporary: false,
        });
        let args = a2(AF_INET6, SOCK_RAW, u64::from(PROTOCOL));
        let Some(fd) = call(Syscall::SocketOpen.raw(), args).and_then(|fd| u64::try_from(fd).ok())
        else {
            return Err("no socket");
        };
        let arrive = |protocol: u8| {
            let mut packet = [0u8; 44];
            (packet[0], packet[5], packet[6], packet[7]) = (0x60, 4, protocol, 64);
            packet[8..24].copy_from_slice(&OWN6);
            packet[23] = 9;
            packet[24..40].copy_from_slice(&OWN6);
            packet[40..].copy_from_slice(b"raw6");
            let mut frame = Vec::new();
            frame.extend_from_slice(&MAC);
            frame.extend_from_slice(&[2, 0, 0, 0, 0x85, 9]);
            frame.extend_from_slice(&[0x86, 0xdd]);
            frame.extend_from_slice(&packet);
            narf_net::tcp_stack::rx_handler(DEV, &mut frame);
        };
        arrive(PROTOCOL);
        let got = receive(fd);
        arrive(PROTOCOL - 1);
        let other = receive(fd);
        let _ = call(Syscall::Close.raw(), a0(fd));
        if got.map(|(data, _)| data) != Some(b"raw6".to_vec()) || other.is_some() {
            return Err("a raw socket does not get the packets of its protocol alone");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_raw_ipv6_sockets_get_their_protocol
);
