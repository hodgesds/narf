// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the table of neighbours hears of a connection, and the connection of it.

use super::*;
use crate::arp_cache::ArpEntry;
use narf_scheduler::narf_time::monotonic_ns;

const IFACE: &str = "tcp-rob-neigh";
const LOCAL: [u8; 4] = [10, 0, 141, 1];
const PORT: u16 = 40_350;
/// SND.UNA of a connection of [`established`].
const UNA: u32 = 0x10000;

/// Send `data` once the jiffy of the last segment is over. Returns the frame.
fn sends(id: u32, data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let start = monotonic_ns();
    while monotonic_ns() < start + 2_000_000 {
        ::core::hint::spin_loop();
    }
    let _ = drain();
    if send(id, data) != Ok(data.len()) {
        return Err("setup: a send was refused");
    }
    let frames = drain();
    let frame = tcp_frames(&frames).first().map(|frame| frame.to_vec());
    frame.ok_or("setup: no segment left")
}

fn progress(peer: [u8; 4], id: u32) -> Result<(), &'static str> {
    let neighbour = || arp_cache::get_entry(IFACE, peer).ok_or("the neighbour is gone");
    let ends = |entry: ArpEntry| entry.expires_at;
    let acknowledges = |ack| {
        inject(Seg {
            flags: FLAG_ACK,
            ack: UNA + ack,
            window: 60_000,
            ..syn(LOCAL, PORT, peer, 80, 0x20000)
        });
    };
    let first = neighbour()?;
    sends(id, b"one")?;
    let used = neighbour()?;
    if used.last_used_ns <= first.last_used_ns {
        return Err("a segment does not use its neighbour");
    }
    if ends(used) != ends(first) {
        return Err("a segment confirms a neighbour that nobody has heard from");
    }
    acknowledges(3);
    sends(id, b"two")?;
    let confirmed = neighbour()?;
    if ends(confirmed) <= ends(used) {
        return Err("what the peer has acknowledged does not confirm the neighbour");
    }
    acknowledges(6);
    // Another host has the address now.
    let other = [0x52, 0x54, 0, 0, 0, 7];
    arp_cache::insert(IFACE, peer, other);
    if sends(id, b"six")?[..6] != other {
        return Err("a segment goes to the hardware address that the neighbour had");
    }
    acknowledges(9);
    // Somebody has taken it out of the table.
    arp_cache::remove(IFACE, peer);
    if sends(id, b"ten").is_ok() || arp_cache::__pending_count(IFACE, peer) != 1 {
        return Err("a segment for a neighbour that is not known does not wait");
    }
    Ok(())
}

/// `tcp_ack`, `sock_confirm_neigh`: what the peer acknowledges says that the neighbour is
/// there, which the next segment tells the table. Each segment uses the neighbour, at the
/// hardware address that it has now, and asks for one that is not known any more.
fn smoke_progress_confirms_the_neighbour() -> TestResult {
    let peer = reset(IFACE, LOCAL);
    let id = established(LOCAL, PORT, peer, 80);
    let result = progress(peer, id);
    tcp_core::__reset_for_test();
    arp_cache::__reset_for_test();
    iface::unregister(IFACE);
    let _ = drain();
    verdict(result)
}
kernel_test_in!("net/tcp/robust", smoke_progress_confirms_the_neighbour);
