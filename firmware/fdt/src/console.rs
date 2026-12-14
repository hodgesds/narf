// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PL011 UARTs in the devicetree: the boot console and every enabled one.
//!
//! The early console has to come up before anything else, so this is a
//! narrow lookup rather than a driver match: the PL011 that `/chosen`
//! `stdout-path` names, the way Linux's `of_alias_scan` reads that property
//! (a path or an alias, with any `:options` suffix ignored), and failing
//! that the first enabled `arm,pl011` in the tree. The second step is what
//! the Raspberry Pi 4 needs: its firmware points `stdout-path` at the mini
//! UART (`serial1`), which NARF has no driver for, while its PL011
//! (`uart0`) is enabled and is also the UART QEMU's raspi4b wires to the
//! first serial port.
//!
//! [`pl011_nodes`] is the same walk without the console preference: every
//! enabled `arm,pl011` in tree order, for the serial driver's registry
//! (Linux's `amba` bus match on `arm,pl011`, `drivers/tty/serial/
//! amba-pl011.c` `pl011_ids`).
//!
//! Addresses are translated through every `ranges` above the node
//! ([`crate::translate`]), so a PL011 under the Pi's `/soc` comes back as
//! its CPU physical address (0xfe20_1000), not its bus address.
//!
//! The UART clock is reported only when the tree states a rate: a
//! `clock-frequency` on the node itself, or on the fixed-clock provider
//! its `uartclk` clock names. A provider that is a clock controller (the
//! Pi 4's BCM2835 clocks, whose UART rate the tree does not state) yields
//! `None` — the rate is not guessed, and callers keep whatever line
//! settings the firmware programmed instead of deriving divisors from an
//! invented clock.

use crate::translate::{split_path, walk_with_translation};
use crate::{compatible_matches, node_status, Status, MAX_PATH_DEPTH};

/// The `compatible` string a PL011 node has to carry.
pub const PL011_COMPATIBLE: &str = "arm,pl011";

/// Longest `stdout-path` or alias value considered.
const PATH_CAP: usize = 128;

/// One enabled `arm,pl011` node, with its `reg` translated to a CPU
/// physical address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Pl011Node {
    /// CPU physical base of the register block.
    pub base: u64,
    /// Size of the first `reg` window, as the tree states it.
    pub size: u64,
    /// UARTCLK in Hz when the tree states a rate (see the module
    /// notes); `None` when it does not, as on the Pi 4.
    pub clock_hz: Option<u32>,
    /// The `uartclk` clock's provider phandle and first
    /// specifier cell, when the node declares `clocks`. The
    /// serial driver resolves this through the clock framework
    /// (#1052) once providers register; the early console, which
    /// runs before any framework exists, uses `clock_hz` only.
    pub clock: Option<(u32, u32)>,
}

/// The boot console's PL011: the one `stdout-path` names when that is an
/// enabled PL011, else the first enabled PL011 in the tree. `None` when
/// the tree has no usable PL011 or its `reg` does not translate.
pub fn stdout_pl011_node(blob: &[u8]) -> Option<Pl011Node> {
    let mut buf = [0u8; PATH_CAP];
    let n = crate::chosen_stdout_path(blob, &mut buf);
    let named = core::str::from_utf8(&buf[..n])
        .ok()
        .and_then(|s| s.split(':').next())
        .filter(|s| !s.is_empty());
    if let Some(stdout) = named {
        let mut alias = [0u8; PATH_CAP];
        let path = if stdout.starts_with('/') {
            Some(stdout)
        } else {
            let m = crate::alias_path(blob, stdout, &mut alias);
            core::str::from_utf8(&alias[..m]).ok()
        };
        if let Some(node) = path.and_then(|p| pl011_at(blob, p)) {
            return Some(node);
        }
    }
    let mut first = [Pl011Node {
        base: 0,
        size: 0,
        clock_hz: None,
        clock: None,
    }; 1];
    if pl011_nodes(blob, &mut first) == 1 {
        Some(first[0])
    } else {
        None
    }
}

/// CPU physical address of the boot console's PL011
/// ([`stdout_pl011_node`]'s base).
pub fn stdout_pl011(blob: &[u8]) -> Option<u64> {
    stdout_pl011_node(blob).map(|node| node.base)
}

/// Every enabled `arm,pl011` in tree order whose `reg` translates,
/// written into `out`; returns how many were written. A second node at
/// a base already written is skipped, so one physical port is never
/// enumerated twice. Nodes past `out`'s capacity are dropped.
pub fn pl011_nodes(blob: &[u8], out: &mut [Pl011Node]) -> usize {
    let mut found = 0usize;
    walk_with_translation(blob, |_, props, cells, tr| {
        if found >= out.len() {
            return;
        }
        if let Some(node) = usable_pl011(blob, props, cells, tr) {
            if out[..found].iter().any(|n| n.base == node.base) {
                return;
            }
            out[found] = node;
            found += 1;
        }
    });
    found
}

/// The PL011 at `path`, if the node exists, is an enabled PL011 and its
/// first `reg` entry translates.
fn pl011_at(blob: &[u8], path: &str) -> Option<Pl011Node> {
    let mut segs = [""; MAX_PATH_DEPTH];
    let n = split_path(path, &mut segs)?;
    let mut out = None;
    walk_with_translation(blob, |p, props, cells, tr| {
        if out.is_none() && p.matches(&segs[..n]) {
            out = Some(usable_pl011(blob, props, cells, tr));
        }
    });
    out.flatten()
}

fn usable_pl011(
    blob: &[u8],
    props: crate::PropIter<'_>,
    cells: crate::Cells,
    tr: &crate::Translator<'_>,
) -> Option<Pl011Node> {
    if node_status(props) != Status::Okay {
        return None;
    }
    let mut compatible = false;
    let mut reg = None;
    let mut clock_frequency = None;
    let mut clocks = None;
    let mut clock_names = None;
    for (name, value) in props {
        match name {
            "compatible" => compatible = compatible_matches(value, PL011_COMPATIBLE),
            "reg" => reg = Some(value),
            "clock-frequency" => clock_frequency = read_u32(value),
            "clocks" => clocks = Some(value),
            "clock-names" => clock_names = Some(value),
            _ => {}
        }
    }
    if !compatible {
        return None;
    }
    let (base, size) = tr.translate_reg(cells, reg?, 0)?;
    let clock_hz = clock_frequency
        .filter(|&hz| hz != 0)
        .or_else(|| clocks.and_then(|c| uartclk_hz(blob, c, clock_names)));
    let clock = clocks.and_then(|c| uartclk_spec(blob, c, clock_names));
    Some(Pl011Node {
        base,
        size,
        clock_hz,
        clock,
    })
}

fn read_u32(value: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = value.get(..4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

/// The rate of the node's `uartclk` clock, when its provider states
/// one. `clocks` entries are a provider phandle followed by that
/// provider's `#clock-cells` argument cells (Linux
/// `of_clk_get_from_provider`); the entry named `uartclk` in
/// `clock-names` wins, else the first entry is taken (the PL011
/// binding lists `uartclk` first). Only a provider carrying
/// `clock-frequency` — a fixed clock — yields a rate; a clock
/// controller without one yields `None`, never a guessed rate.
fn uartclk_hz(blob: &[u8], clocks: &[u8], clock_names: Option<&[u8]>) -> Option<u32> {
    let want =
        clock_names.and_then(|names| names.split(|&b| b == 0).position(|name| name == b"uartclk"));
    let mut offset = 0usize;
    let mut index = 0usize;
    while let Some(phandle) = clocks.get(offset..).and_then(read_u32) {
        let (cells, frequency) = provider_clock(blob, phandle);
        if want.is_none() || want == Some(index) {
            return frequency.filter(|&hz| hz != 0);
        }
        offset += 4 * (1 + cells as usize);
        index += 1;
    }
    None
}

/// The `uartclk` entry's provider phandle and first specifier
/// cell (0 for a `#clock-cells = 0` provider), selected by
/// `clock-names` exactly as [`uartclk_hz`] selects the rate
/// entry. `None` when `clocks` carries no such entry.
fn uartclk_spec(blob: &[u8], clocks: &[u8], clock_names: Option<&[u8]>) -> Option<(u32, u32)> {
    let want =
        clock_names.and_then(|names| names.split(|&b| b == 0).position(|name| name == b"uartclk"));
    let mut offset = 0usize;
    let mut index = 0usize;
    while let Some(phandle) = clocks.get(offset..).and_then(read_u32) {
        let (cells, _) = provider_clock(blob, phandle);
        if want.is_none() || want == Some(index) {
            let specifier = if cells == 0 {
                0
            } else {
                clocks.get(offset + 4..).and_then(read_u32)?
            };
            return Some((phandle, specifier));
        }
        offset += 4 * (1 + cells as usize);
        index += 1;
    }
    None
}

/// A clock provider's `#clock-cells` (0 when unstated, the fixed-clock
/// shape) and its `clock-frequency`, if it carries one.
fn provider_clock(blob: &[u8], phandle: u32) -> (u32, Option<u32>) {
    let mut out = (0, None);
    crate::for_phandle(blob, phandle, |_, props, _| {
        out = (
            crate::prop_u32(props, "#clock-cells").unwrap_or(0),
            crate::prop_u32(props, "clock-frequency"),
        );
    });
    out
}

#[path = "console_tests.rs"]
mod tests;
