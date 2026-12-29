// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the settings of a device do to the ARP messages that it gets
//! (`Documentation/networking/ip-sysctl.rst`): two devices in a namespace of their own.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4_conf::{self as conf, Key};

use crate::pkt::{write_arp, ArpPacket, ARP_OP_REPLY, ARP_OP_REQUEST, ETH_HDR_LEN};
use crate::{arp_cache, iface};

type Outcome = Result<(), &'static str>;

const NET: u64 = 0x7636_00b7;
const A: &str = "arprule-a";
const B: &str = "arprule-b";
const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x77, 0x01];
const PEER: [u8; 6] = [0x02, 0, 0, 0, 0x77, 0x09];
const A_IP: [u8; 4] = [10, 77, 1, 1];
const B_IP: [u8; 4] = [10, 77, 2, 1];
const NEAR: [u8; 4] = [10, 77, 1, 9];
const FAR: [u8; 4] = [10, 77, 2, 9];

static SENT: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn capture(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    SENT.lock().push(frame.to_vec());
    Ok(())
}

/// Device A gets a message; the address that it answers for.
fn arrives(op: u16, sha: [u8; 6], spa: [u8; 4], tpa: [u8; 4]) -> Option<[u8; 4]> {
    let mut body = [0u8; 28];
    let tha = [0; 6];
    let message = ArpPacket {
        op,
        sha,
        spa,
        tha,
        tpa,
    };
    let _ = write_arp(&mut body, &message);
    SENT.lock().clear();
    crate::tcp_stack::handle_arp_on_in(&body, NET, Some(A));
    let sent = core::mem::take(&mut *SENT.lock());
    sent.iter().find_map(|frame| {
        let arp = frame.get(ETH_HDR_LEN..ETH_HDR_LEN + 28)?;
        let reply = frame[12..14] == [8, 6] && arp[6..8] == ARP_OP_REPLY.to_be_bytes();
        (reply && arp[8..14] == MAC).then(|| [arp[14], arp[15], arp[16], arp[17]])
    })
}

fn asks(spa: [u8; 4], tpa: [u8; 4]) -> bool {
    arrives(ARP_OP_REQUEST, PEER, spa, tpa) == Some(tpa)
}

fn known(ip: [u8; 4]) -> bool {
    arp_cache::entry_state(A, ip).is_some()
}

fn check(ok: bool, why: &'static str) -> Outcome {
    ok.then_some(()).ok_or(why)
}

fn answers() -> Outcome {
    let set = |key, value| conf::set_device(A, key, value);
    check(
        asks(NEAR, B_IP),
        "no answer for an address of another device",
    )?;
    set(Key::ArpIgnore, 1);
    let sender = [10, 77, 1, 10];
    check(
        !asks(sender, B_IP),
        "arp_ignore 1: answer for another device",
    )?;
    check(
        !known(sender),
        "a request without an answer made a neighbour",
    )?;
    check(
        asks(NEAR, A_IP),
        "arp_ignore 1: no answer for its own address",
    )?;
    set(Key::ArpIgnore, 2);
    check(!asks(FAR, A_IP), "arp_ignore 2: answer to another subnet")?;
    check(asks(NEAR, A_IP), "arp_ignore 2: no answer to its subnet")?;
    set(Key::ArpIgnore, 8);
    check(!asks(NEAR, A_IP), "arp_ignore 8: answer")?;
    check(!asks([0; 4], A_IP), "arp_ignore 8: answer to a probe")?;
    set(Key::ArpIgnore, 0);
    check(asks(FAR, A_IP), "no answer to another subnet")?;
    set(Key::ArpFilter, 1);
    check(!asks(FAR, A_IP), "arp_filter: answer where B leads to")?;
    check(asks(NEAR, A_IP), "arp_filter: no answer where A leads to")?;
    set(Key::ArpFilter, 0);
    Ok(())
}

fn neighbours() -> Outcome {
    let set = |key, value| conf::set_device(A, key, value);
    let (near, far) = ([10, 77, 1, 50], [10, 99, 0, 1]);
    let announces = |mac, ip| arrives(ARP_OP_REQUEST, mac, ip, ip);
    announces(PEER, near);
    check(!known(near), "arp_accept 0: a new neighbour")?;
    set(Key::ArpAccept, 2);
    announces(PEER, near);
    announces(PEER, far);
    check(known(near), "arp_accept 2: no neighbour in the subnet")?;
    check(!known(far), "arp_accept 2: a neighbour out of the subnet")?;
    set(Key::ArpAccept, 1);
    arrives(ARP_OP_REPLY, PEER, far, A_IP);
    check(known(far), "arp_accept 1: no neighbour from a reply")?;
    set(Key::ArpAccept, 0);
    let mut moved = PEER;
    moved[5] = 0x0a;
    set(Key::DropGratuitousArp, 1);
    announces(moved, near);
    let mac = arp_cache::get_entry(A, near).map(|e| e.mac);
    check(
        mac == Some(PEER),
        "drop_gratuitous_arp: the neighbour moved",
    )?;
    set(Key::DropGratuitousArp, 0);
    Ok(())
}

fn proxies() -> Outcome {
    let set = |key, value| conf::set_device(A, key, value);
    let beside = [10, 77, 1, 77];
    set(Key::ProxyArp, 1);
    set(Key::Forwarding, 0);
    check(!asks(NEAR, FAR), "proxy_arp: answer without forwarding")?;
    set(Key::Forwarding, 1);
    check(asks(NEAR, FAR), "proxy_arp: no answer")?;
    check(!asks(NEAR, beside), "proxy_arp: answer for its own link")?;
    set(Key::MediumId, 5);
    conf::set_device(B, Key::MediumId, 5);
    check(!asks(NEAR, FAR), "medium_id: answer within one medium")?;
    conf::set_device(B, Key::MediumId, 6);
    check(asks(NEAR, FAR), "medium_id: no answer between two")?;
    set(Key::ProxyArp, 0);
    check(!asks(NEAR, FAR), "answer without proxy_arp")?;
    set(Key::ProxyArpPvlan, 1);
    check(asks(NEAR, beside), "proxy_arp_pvlan: no answer")?;
    check(!asks(NEAR, FAR), "proxy_arp_pvlan: answer for another link")
}

fn arp_goes_by_the_settings_of_the_device() -> TestResult {
    crate::create_network_namespace(NET);
    for (name, ip) in [(A, A_IP), (B, B_IP)] {
        iface::register(name, MAC, capture);
        iface::set_net_ns(name, NET);
        iface::set_link_state(name, true);
        iface::add_addr(name, ip, 24);
    }
    let outcome = answers()
        .and_then(|()| neighbours())
        .and_then(|()| proxies());
    for name in [A, B] {
        iface::unregister(name);
    }
    crate::release_network_namespace(NET);
    SENT.lock().clear();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/arp-rules", arp_goes_by_the_settings_of_the_device);
