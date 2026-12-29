// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a host answers to IPv4 packets that it can make nothing of (`ip_rcv_options`,
//! `ip_protocol_deliver_rcu` of Linux v7.4): a device in a namespace of its own, with a
//! neighbour that sends them.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::pkt::{ip_checksum, ETH_HDR_LEN, IP_PROTO_ICMP};
use crate::{arp_cache, iface};

type Outcome = Result<(), &'static str>;

const MAC: [u8; 6] = [2, 0, 0, 0, 0x84, 1];
const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0x84, 9];
const OWN: [u8; 4] = [10, 84, 1, 1];
const PEER: [u8; 4] = [10, 84, 1, 9];
const TO_ALL: [u8; 4] = [10, 84, 1, 255];

static SENT: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn keep(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    SENT.lock().push(frame.to_vec());
    Ok(())
}

/// The IPv4 packets that left since the last look.
fn sent() -> Vec<Vec<u8>> {
    let mut frames = core::mem::take(&mut *SENT.lock());
    frames.retain(|f| f.len() > ETH_HDR_LEN + 20 && f[12..14] == [8, 0]);
    frames.iter().map(|f| f[ETH_HDR_LEN..].to_vec()).collect()
}

/// The ICMP message that left since the last look, if it is one and whole.
fn answer() -> Option<Vec<u8>> {
    let sent = sent();
    let [packet] = &sent[..] else {
        return None;
    };
    let message = packet.get(usize::from(packet[0] & 0x0f) * 4..)?;
    let sound = packet[9] == IP_PROTO_ICMP && ip_checksum(message) == 0;
    sound.then(|| message.to_vec())
}

/// The device `name` gets a packet with `options`, whose length is a multiple of four, and
/// `body` of `protocol` from [`PEER`] to `dst`.
fn arrives(name: &str, dst: [u8; 4], protocol: u8, options: &[u8], body: &[u8]) {
    let header = 20 + options.len();
    let mut packet = alloc::vec![0u8; header];
    packet[0] = 0x40 | (header / 4) as u8;
    packet[2..4].copy_from_slice(&((header + body.len()) as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&PEER);
    packet[16..20].copy_from_slice(&dst);
    packet[20..].copy_from_slice(options);
    let sum = ip_checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut frame = Vec::new();
    frame.extend_from_slice(&MAC);
    frame.extend_from_slice(&PEER_MAC);
    frame.extend_from_slice(&[8, 0]);
    frame.extend_from_slice(&packet);
    frame.extend_from_slice(body);
    crate::tcp_stack::rx_handler(name, &mut frame);
}

/// Run `body` with a new namespace `net` that has the device `name` with [`OWN`].
fn on_a_host(net: u64, name: &str, body: impl FnOnce() -> Outcome) -> TestResult {
    crate::create_network_namespace(net);
    iface::register(name, MAC, keep);
    iface::set_net_ns(name, net);
    iface::set_link_state(name, true);
    iface::add_addr(name, OWN, 24);
    arp_cache::insert(name, PEER, PEER_MAC);
    crate::icmp_limit::__reset_for_test();
    SENT.lock().clear();
    let outcome = body();
    iface::unregister(name);
    crate::release_network_namespace(net);
    SENT.lock().clear();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// `ip_rcv_options`: the sender of a packet with wrong options is told which byte is wrong,
/// but not of one to all, and the host writes its address into a record of the route.
fn wrong_options_are_told_of() -> TestResult {
    const NET: u64 = 0x7636_0107;
    const DEV: &str = "icmpans-g";
    on_a_host(NET, DEV, || {
        // A record of the route whose pointer is inside its own header.
        let wrong = [1, 7, 7, 3, 0, 0, 0, 0];
        arrives(DEV, OWN, 253, &wrong, b"options.");
        let Some(error) = answer() else {
            return Err("nobody is told of wrong options");
        };
        // The third byte of the option, which is behind 20 bytes and one that fills.
        if error[..2] != [12, 0] || error[4..8] != [23, 0, 0, 0] || error[8] != 0x47 {
            return Err("the error does not name the byte that is wrong");
        }
        arrives(DEV, TO_ALL, 253, &wrong, b"options.");
        if answer().is_some() {
            return Err("an error is sent that should not be");
        }
        let mut packet = alloc::vec![0u8; 28];
        packet[0] = 0x47;
        packet[12..16].copy_from_slice(&PEER);
        packet[16..20].copy_from_slice(&OWN);
        packet[20..28].copy_from_slice(&[7, 7, 4, 0, 0, 0, 0, 0]);
        let taken = crate::ip_options::receive(NET, DEV, true, &mut packet);
        let [a, b, c, d] = OWN;
        if !taken || packet[20..] != [7, 7, 8, a, b, c, d, 0] || ip_checksum(&packet) != 0 {
            return Err("the host is not in the record of the route");
        }
        Ok(())
    })
}
kernel_test_in!("net/icmp", wrong_options_are_told_of);

/// `ip_protocol_deliver_rcu`: the sender of a packet of a protocol that nobody wants is told
/// so, but not of one to all, and not for IGMP.
fn an_unknown_protocol_is_told_of() -> TestResult {
    const NET: u64 = 0x7636_0106;
    const DEV: &str = "icmpans-f";
    on_a_host(NET, DEV, || {
        let told = |dst, protocol| {
            arrives(DEV, dst, protocol, &[], b"unknown.");
            answer()
        };
        let Some(error) = told(OWN, 253) else {
            return Err("nobody is told of a protocol that is not there");
        };
        if error[..8] != [3, 2, error[2], error[3], 0, 0, 0, 0]
            || error.get(17) != Some(&253)
            || error.len() != 8 + 28
        {
            return Err("the error is not that the protocol is unreachable");
        }
        if told(TO_ALL, 253).is_some() || told(OWN, 2).is_some() {
            return Err("an error is sent that should not be");
        }
        if crate::ip_unknown::count_in(NET) != 2 {
            return Err("packets of an unknown protocol are not counted");
        }
        Ok(())
    })
}
kernel_test_in!("net/icmp", an_unknown_protocol_is_told_of);

/// `icmpv4_xrlim_allow`: a sender hears of six such packets at once and of no more until
/// `icmp_ratelimit` has passed, and of all where that is 0.
fn a_sender_hears_of_six_packets_at_once() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_lib::sysctl::ipv4::ICMP_RATELIMIT;
    const NET: u64 = 0x7636_0108;
    const DEV: &str = "icmpans-h";
    on_a_host(NET, DEV, || {
        let told = |ms| {
            ICMP_RATELIMIT.store(ms, Ordering::Relaxed);
            let told = (0..9).filter(|_| {
                arrives(DEV, OWN, 253, &[], b"unknown.");
                answer().is_some()
            });
            told.count()
        };
        // No time passes for a token of an hour.
        let told = (told(3_600_000), told(0));
        ICMP_RATELIMIT.store(1000, Ordering::Relaxed);
        if told != (6, 9) {
            return Err("a sender does not hear of six packets and no more");
        }
        Ok(())
    })
}
kernel_test_in!("net/icmp", a_sender_hears_of_six_packets_at_once);
