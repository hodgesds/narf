// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/sock_reuseport.c (run_bpf_filter).
// Linux kernel credits: see LICENSES.md.

//! The program of a `SO_REUSEPORT` group reads the packet that came.

use super::*;
use crate::cbpf::{Program, SKF_LL_OFF, SKF_NET_OFF};
use crate::pkt::{set_ipv4_checksum, IPV4_HDR_LEN};
use crate::raw_sock::SkFilter;
use crate::reuseport::Group;
use crate::tcp::core::{connect_start_in, ConnectOptions};
use crate::tcp::listeners::{set_choice, Choice};

/// The program that gives the byte at `offset`.
fn byte_at(offset: i32) -> Result<SkFilter, &'static str> {
    const LD_B_ABS: u16 = 0x30;
    const RET_A: u16 = 0x16;
    let mut image = Vec::new();
    for (code, k) in [(LD_B_ABS, offset as u32), (RET_A, 0)] {
        image.extend_from_slice(&u16::to_ne_bytes(code));
        image.extend_from_slice(&[0, 0]);
        image.extend_from_slice(&k.to_ne_bytes());
    }
    let program = Program::from_bytes(&image).ok_or("a program was refused")?;
    Ok(SkFilter::Classic(alloc::sync::Arc::new(program)))
}

/// Send the SYN of a new connection with `change` made to its frame, and give the listener
/// that took it.
fn taken_by(change: impl Fn(&mut [u8])) -> Result<Option<u32>, &'static str> {
    let before = live_ids();
    WIRE.lock().queue.clear();
    connect_start_in(0, SERVER_IP, SERVER_PORT, ConnectOptions::default())
        .map_err(|_| "connect failed")?;
    let syn = WIRE.lock().queue.pop_front();
    let mut syn = syn.ok_or("no SYN was sent")?;
    change(&mut syn);
    set_ipv4_checksum(&mut syn[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]);
    crate::tcp_stack::rx_handler(IFACE, &mut syn);
    let mut made = live_ids().into_iter().filter(|id| !before.contains(id));
    Ok(made.find_map(|id| __with_tcb(id, |t| t.parent_listener).flatten()))
}

fn program_reads_the_received_headers() -> Result<(), &'static str> {
    reset();
    let listeners = [(); 2].map(|()| listen(SERVER_IP, SERVER_PORT, 16));
    let [Ok(first), Ok(second)] = listeners else {
        return Err("listen failed");
    };
    let group = Group::of(u64::from(first), -1);
    group.add(u64::from(second), -1);
    for id in [first, second] {
        let choice = Choice {
            group: Some(group.clone()),
            key: u64::from(id),
            ..Choice::default()
        };
        set_choice(id, choice);
    }
    // The identification of the IP header, and the sender in the Ethernet header.
    const PLACES: [(i32, usize); 2] = [(SKF_NET_OFF + 5, ETH_HDR_LEN + 5), (SKF_LL_OFF + 11, 11)];
    for (offset, at) in PLACES {
        group.set_program(Some(byte_at(offset)?));
        for (number, listener) in [(0, first), (1, second), (1, second), (0, first)] {
            if taken_by(|syn| syn[at] = number)? != Some(listener) {
                return Err("the program did not see the header as it was received");
            }
        }
    }
    group.set_program(None);
    Ok(())
}

/// `run_bpf_filter`: the program gets the packet itself, with the IP header and the link
/// header that it came with.
fn smoke_tcp_e2e_a_group_program_reads_the_received_headers() -> TestResult {
    finish(program_reads_the_received_headers())
}
kernel_test_in!(
    "net/tcp_e2e",
    smoke_tcp_e2e_a_group_program_reads_the_received_headers
);
