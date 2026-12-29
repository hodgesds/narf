// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `net.ipv4.neigh.*`: `arp_tbl` (net/ipv4/arp.c of Linux v7.4). How a table goes by them
//! is in [`super::neigh`].

pub use super::neigh::{File, Gc, Stat, Table, Unit, Var, What};

static FILES: [File; 21] = super::neigh::files(Unit::Ticks);

/// `arp_tbl`.
pub static ARP: Table = Table::new(
    [
        3, 3, 0, 0, 1000, 30_000, 5000, 5000, 60_000, 212_992, 64, 1000, 800, 1000,
    ],
    [30_000, 128, 512, 1024],
    &FILES,
);
