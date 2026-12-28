// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! In-situ telemetry (net/ipv6/exthdrs.c, ioam6.c).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6::{self as sysctl, Key, Target};
use narf_lib::sysctl::ipv6_net::{self as net6, NetKey};

use crate::ipv6::conf;
use crate::ipv6::seg6::push;
use crate::ipv6_conf_tests::attr;
use crate::ipv6_net_tests::{echo, global, packet, sent, with_net, Outcome};
use crate::ipv6_seg6_tests::{command, context};
use crate::ipv6_stack;
use crate::netlink_generic as genl;

const IOAM6: u16 = 0x22;
/// The number of the IOAM namespace here.
const NAMESPACE: u16 = 123;

fn number(kind: u16, value: u32) -> Vec<u8> {
    let mut attrs = Vec::new();
    push(&mut attrs, kind, &value.to_ne_bytes());
    attrs
}

/// `IOAM6_ATTR_NS_ID`.
fn of_namespace(id: u16) -> Vec<u8> {
    let mut attrs = Vec::new();
    push(&mut attrs, 1, &id.to_ne_bytes());
    attrs
}

/// The option of a trace for `kinds`, where each node has `words` times 4 bytes, and
/// `room` as many are left, in a hop-by-hop header in front of ICMPv6.
fn trace(kinds: u32, words: u8, room: u8) -> Vec<u8> {
    let size = 16 + usize::from(room) * 4;
    let units = size.div_ceil(8) as u8;
    // The option begins behind a padding of two bytes.
    let mut header = alloc::vec![58, units - 1, 1, 0, 49, 10 + room * 4, 0, 0];
    header.extend_from_slice(&NAMESPACE.to_be_bytes());
    header.extend_from_slice(&[words << 3, room]);
    header.extend_from_slice(&kinds.to_be_bytes());
    header.resize(size, 0);
    if size % 8 != 0 {
        header.extend_from_slice(&[1, 2, 0, 0]);
    }
    header
}

/// An echo request to `to` behind `header`.
fn traced(to: [u8; 16], header: &[u8]) -> Vec<u8> {
    let from = global(0, 2);
    let mut body = header.to_vec();
    body.extend_from_slice(&echo(from, to)[40..]);
    packet(from, to, 0, &body)
}

/// Bit `n` of the type of a trace.
const fn bit(n: u32) -> u32 {
    1 << (31 - n)
}

/// `ipv6_hop_ioam`, `ioam6_fill_trace_data`: a node fills in what a trace of a namespace
/// that it knows asks for, in front of what the nodes before it said, and says when there
/// is no room.
fn traces_are_filled_in() -> TestResult {
    const IN: &str = "v6ioam-in";
    const OUT: &str = "v6ioam-out";
    with_net(0x7636_0066, &[IN, OUT], |net| {
        let far = global(1, 2);
        let _ = conf::write(net, Target::All, Key::Forwarding, 1);
        net6::set(net, NetKey::Ioam6Id, 0x01_0203);
        net6::set(net, NetKey::Ioam6IdWide, 0x04_0506_0708_090a);
        for (name, id) in [(IN, 5), (OUT, 6)] {
            sysctl::set_device_in(net, name, Key::Ioam6Id, id);
            sysctl::set_device_in(net, name, Key::Ioam6IdWide, id + 0x10000);
        }
        let mut attrs = of_namespace(NAMESPACE);
        push(&mut attrs, 2, &0x0b0c_0d0e_u32.to_ne_bytes());
        push(&mut attrs, 3, &0x1112_1314_1516_1718_u64.to_ne_bytes());
        let mut schema = number(4, 9);
        push(&mut schema, 5, b"narf!");
        let mut link = of_namespace(NAMESPACE);
        push(&mut link, 4, &9u32.to_ne_bytes());
        for (request, attrs) in [(1, &attrs), (4, &schema), (7, &link)] {
            if command(net, IOAM6, request, attrs, true) != 0 {
                return Err("a namespace has no schema");
            }
        }
        // What is sent on for a packet with `header`.
        let pass = |header: &[u8]| {
            let _ = crate::ip_forward::try_forward6(net, IN, &traced(far, header));
            let mut packets = sent();
            let packet = packets.pop().filter(|_| packets.is_empty());
            packet.map(|p| p[40..40 + header.len()].to_vec())
        };
        // The hop limit and the node, the devices, the data of the namespace, the queue, a
        // word that means nothing yet, the first two again and that data in more bits, and
        // the schema.
        let kinds = [0, 1, 5, 6, 12, 8, 9, 10, 22];
        let kinds = kinds.iter().fold(0, |all, n| all | bit(*n));
        let asked = trace(kinds, 11, 15);
        if pass(&asked).as_ref() != Some(&asked) {
            return Err("a device that takes no traces filled one in");
        }
        sysctl::set_device_in(net, IN, Key::Ioam6Enabled, 1);
        let mut right = asked.clone();
        // One word of the room is left, behind which are those of this node.
        right[11] = 1;
        let said: [&[u8]; 9] = [
            &[63, 1, 2, 3, 0, 5, 0, 6],
            &[0x0b, 0x0c, 0x0d, 0x0e],
            &[0, 0, 0, 0],
            &[63, 4, 5, 6, 7, 8, 9, 10],
            &[0, 1, 0, 5, 0, 1, 0, 6],
            &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
            &[0xff; 4],
            &[2, 0, 0, 9],
            b"narf!\0\0\0",
        ];
        let said = said.concat();
        right[20..20 + said.len()].copy_from_slice(&said);
        if pass(&asked) != Some(right) {
            return Err("the trace is not filled in as it asks for");
        }
        let full = trace(kinds, 11, 13);
        let mut right = full.clone();
        right[10] |= 4;
        if pass(&full).as_ref() != Some(&right) || pass(&right).as_ref() != Some(&right) {
            return Err("a trace without room is not marked");
        }
        let mut other = asked.clone();
        other[9] += 1;
        if pass(&other).as_ref() != Some(&other) {
            return Err("a trace of a namespace that is not known is filled in");
        }
        // Not as long as it says, a node that has not what is asked for, and not where a
        // word begins.
        let mut short = asked.clone();
        short[11] = 16;
        let uneven = trace(kinds, 10, 15);
        let mut shifted = trace(bit(0), 1, 1);
        shifted.copy_within(4..20, 3);
        shifted[2] = 0;
        shifted[19] = 0;
        for wrong in [short, uneven, shifted] {
            if pass(&wrong).is_some() {
                return Err("a packet with a wrong trace is sent on");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_ioam6", traces_are_filled_in);

/// What the group `ioam6_events` was told of the namespace that the test below runs in.
static TOLD: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
const EVENTS_IN: u64 = 0x7636_0067;

fn hear(net: u64, group: u32, message: &[u8]) {
    if net == EVENTS_IN && group == 42 {
        TOLD.lock().push(message.to_vec());
    }
}

/// `ioam6_genl_*`: namespaces and schemas are set, tied to each other, listed and taken
/// away; `ioam6_event`: whoever listens is told of the traces.
fn namespaces_have_their_schemas() -> TestResult {
    const NAME: &str = "v6ioam-genl";
    let body = |net: u64| -> Outcome {
        let ask = |request: u8, attrs: &[u8]| command(net, IOAM6, request, attrs, true);
        if command(net, IOAM6, 1, &of_namespace(1), false) != 1 {
            return Err("anybody adds a namespace");
        }
        if ask(1, &[]) != 22 || ask(1, &of_namespace(1)) != 0 || ask(1, &of_namespace(1)) != 17 {
            return Err("a namespace is not added once");
        }
        let schema = |id: u32, len: usize| {
            let mut attrs = number(4, id);
            push(&mut attrs, 5, &alloc::vec![7; len]);
            attrs
        };
        if ask(4, &number(4, 3)) != 22 || ask(4, &schema(3, 1021)) != 34 {
            return Err("a wrong schema is taken");
        }
        if ask(4, &schema(3, 1020)) != 0 || ask(4, &schema(3, 4)) != 17 {
            return Err("a schema is not added once");
        }
        let link = |namespace: u16, schema: u32| {
            let mut attrs = of_namespace(namespace);
            push(&mut attrs, 4, &schema.to_ne_bytes());
            attrs
        };
        if ask(1, &of_namespace(2)) != 0 || ask(7, &link(3, 3)) != 2 || ask(7, &link(1, 4)) != 2 {
            return Err("a schema that is not there is tied to a namespace");
        }
        // The schema of each namespace.
        let schemas = || -> Vec<Option<u32>> {
            let listed = genl::__dump(IOAM6, 3, &[], context(net, true));
            let of = |reply: &genl::GenlReply| {
                let mut message = alloc::vec![0; 16];
                message.extend_from_slice(&reply.attrs);
                let id = attr(&message, 0, 4)?;
                Some(u32::from_ne_bytes(id.try_into().ok()?))
            };
            listed.unwrap_or_default().iter().map(of).collect()
        };
        if ask(7, &link(1, 3)) != 0 || schemas() != [Some(3), None] {
            return Err("a namespace has not the schema that it was given");
        }
        if ask(7, &link(2, 3)) != 0 || schemas() != [None, Some(3)] {
            return Err("two namespaces have the same schema");
        }
        let mut none = of_namespace(2);
        push(&mut none, 6, &[]);
        if ask(7, &none) != 0 || schemas() != [None, None] || ask(7, &of_namespace(2)) != 22 {
            return Err("a namespace keeps its schema");
        }
        if ask(7, &link(1, 3)) != 0 || ask(5, &number(4, 3)) != 0 || schemas() != [None, None] {
            return Err("a schema that was taken away is there");
        }
        if ask(5, &number(4, 3)) != 2 || ask(2, &of_namespace(2)) != 0 || schemas().len() != 1 {
            return Err("a namespace that was taken away is there");
        }

        if ask(1, &of_namespace(NAMESPACE)) != 0 {
            return Err("a namespace is not added");
        }
        sysctl::set_device_in(net, NAME, Key::Ioam6Enabled, 1);
        sysctl::set_device_in(net, NAME, Key::Ioam6Id, 5);
        TOLD.lock().clear();
        let request = traced(global(0, 1), &trace(bit(1), 1, 1));
        let _ = ipv6_stack::rx_frame_csum(net, NAME, &request, false);
        let told = core::mem::take(&mut *TOLD.lock());
        let [event] = &told[..] else {
            return Err("nobody is told of a trace");
        };
        // The packet stays here, so that it leaves by no device.
        let right = event[16] == 1
            && attr(event, 4, 1) == Some(&NAMESPACE.to_ne_bytes()[..])
            && attr(event, 4, 2) == Some(&[1][..])
            && attr(event, 4, 3) == Some(&bit(1).to_ne_bytes()[..])
            && attr(event, 4, 4) == Some(&[0, 5, 0xff, 0xff][..]);
        if !right {
            return Err("what is told of a trace is not right");
        }
        Ok(())
    };
    let prior = genl::install_event_sink(hear);
    let outcome = with_net(EVENTS_IN, &[NAME], body);
    if let Some(prior) = prior {
        genl::install_event_sink(prior);
    }
    *TOLD.lock() = Vec::new();
    outcome
}
kernel_test_in!("net/ipv6_ioam6", namespaces_have_their_schemas);
