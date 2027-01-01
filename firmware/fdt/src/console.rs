// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UARTs in the devicetree: the boot console and every enabled PL011.
//!
//! The early console has to come up before anything else, so this is a
//! narrow lookup rather than a driver match: the UART that `/chosen`
//! `stdout-path` names, the way Linux's `of_alias_scan` reads that property
//! (a path or an alias, with any `:options` suffix ignored), and failing
//! that the first enabled `arm,pl011` in the tree. The named node may be
//! a PL011 or the BCM2835 mini-UART (`brcm,bcm2835-aux-uart`): on a
//! Raspberry Pi with Bluetooth owning the PL011, firmware points
//! `stdout-path` at the mini-UART (`serial0`/`serial1` by overlay), and
//! honouring that is the only console route that reaches the GPIO
//! header pins the user wired. The PL011 fallback stays for trees that
//! name nothing usable — QEMU's raspi4b wires the PL011 (`uart0`) to
//! the first serial port, and its firmware tree still names the
//! mini-UART, so the named node wins there too and the fallback is
//! for absent/disabled/untranslatable named nodes only.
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

/// The `compatible` string a BCM2835 mini-UART node has to carry
/// (Linux `8250_bcm2835aux`'s `of_match` row).
pub const AUX_UART_COMPATIBLE: &str = "brcm,bcm2835-aux-uart";

/// Smallest mini-UART `reg` window the binding states
/// (`<0x7e215040 0x40>`); a smaller window cannot hold the BAUD
/// register at +0x28 the probed driver programs, so the console
/// lookup refuses it exactly as that probe does.
const AUX_UART_REG_WINDOW: u64 = 0x40;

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

/// Which UART family the boot console resolved to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConsoleKind {
    /// `arm,pl011`.
    Pl011,
    /// `brcm,bcm2835-aux-uart`, the BCM2835/BCM2711 mini-UART.
    Bcm2835Aux,
    /// No usable UART: the tree describes none the early console
    /// can drive (Pixel 7/GS201: Exynos UARTs, disabled, no
    /// PL011 — #5675). The framebuffer console is the output;
    /// nothing may poke a guessed UART address.
    None,
}

/// The boot console UART, whichever family `stdout-path` named (or
/// the PL011 fallback picked).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ConsoleNode {
    /// UART family, selecting the early-console register model.
    pub kind: ConsoleKind,
    /// CPU physical base of the register block.
    pub base: u64,
    /// Size of the first `reg` window, as the tree states it.
    pub size: u64,
    /// Input clock in Hz when the tree states a rate; always `None`
    /// for the mini-UART, whose aux clock is a clock-controller
    /// output the tree does not state a rate for — the early
    /// console preserves the firmware's baud instead of deriving
    /// a divisor from an invented clock.
    pub clock_hz: Option<u32>,
}

/// The boot console: the UART `stdout-path` names when that is an
/// enabled PL011 or mini-UART, else the first enabled PL011 in the
/// tree. `None` when neither exists or no `reg` translates. An
/// unnamed mini-UART is never picked: without `stdout-path` there
/// is no evidence firmware programmed its baud or muxed its pins,
/// and the PL011 is the port QEMU wires up.
pub fn stdout_console_node(blob: &[u8]) -> Option<ConsoleNode> {
    let mut buf = [0u8; PATH_CAP];
    if let Some(path) = stdout_named_path(blob, &mut buf) {
        if let Some(node) = pl011_at(blob, path) {
            return Some(ConsoleNode {
                kind: ConsoleKind::Pl011,
                base: node.base,
                size: node.size,
                clock_hz: node.clock_hz,
            });
        }
        if let Some(node) = aux_uart_at(blob, path) {
            return Some(node);
        }
    }
    stdout_pl011_node(blob).map(|node| ConsoleNode {
        kind: ConsoleKind::Pl011,
        base: node.base,
        size: node.size,
        clock_hz: node.clock_hz,
    })
}

/// The path `stdout-path` resolves to (alias expanded, `:options`
/// stripped), copied into `buf`; `None` when the property is
/// absent, empty, or names an unknown alias.
fn stdout_named_path<'a>(blob: &[u8], buf: &'a mut [u8; PATH_CAP]) -> Option<&'a str> {
    let mut raw = [0u8; PATH_CAP];
    let n = crate::chosen_stdout_path(blob, &mut raw);
    let named = core::str::from_utf8(&raw[..n])
        .ok()
        .and_then(|s| s.split(':').next())
        .filter(|s| !s.is_empty())?;
    if named.starts_with('/') {
        buf[..named.len()].copy_from_slice(named.as_bytes());
        core::str::from_utf8(&buf[..named.len()]).ok()
    } else {
        let m = crate::alias_path(blob, named, buf);
        core::str::from_utf8(&buf[..m])
            .ok()
            .filter(|s| !s.is_empty())
    }
}

/// The boot console's PL011: the one `stdout-path` names when that is an
/// enabled PL011, else the first enabled PL011 in the tree. `None` when
/// the tree has no usable PL011 or its `reg` does not translate. This
/// stays PL011-only for the serial driver's console identification;
/// when `stdout-path` names the mini-UART the console is not a PL011
/// at all and callers must ask [`stdout_console_node`] instead.
pub fn stdout_pl011_node(blob: &[u8]) -> Option<Pl011Node> {
    let mut buf = [0u8; PATH_CAP];
    if let Some(path) = stdout_named_path(blob, &mut buf) {
        if let Some(node) = pl011_at(blob, path) {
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
    node_at(blob, path, usable_pl011)
}

/// The mini-UART at `path`, if the node exists, is enabled and its
/// first `reg` entry translates to a window the binding allows.
fn aux_uart_at(blob: &[u8], path: &str) -> Option<ConsoleNode> {
    node_at(blob, path, usable_aux_uart)
}

fn node_at<T>(
    blob: &[u8],
    path: &str,
    usable: impl Fn(&[u8], crate::PropIter<'_>, crate::Cells, &crate::Translator<'_>) -> Option<T>,
) -> Option<T> {
    let mut segs = [""; MAX_PATH_DEPTH];
    let n = split_path(path, &mut segs)?;
    let mut out = None;
    walk_with_translation(blob, |p, props, cells, tr| {
        if out.is_none() && p.matches(&segs[..n]) {
            out = Some(usable(blob, props, cells, tr));
        }
    });
    out.flatten()
}

/// An enabled mini-UART node as a console candidate. No clock rate
/// is reported (see [`ConsoleNode::clock_hz`]).
fn usable_aux_uart(
    _blob: &[u8],
    props: crate::PropIter<'_>,
    cells: crate::Cells,
    tr: &crate::Translator<'_>,
) -> Option<ConsoleNode> {
    if node_status(props) != Status::Okay {
        return None;
    }
    let mut compatible = false;
    let mut reg = None;
    for (name, value) in props {
        match name {
            "compatible" => compatible = compatible_matches(value, AUX_UART_COMPATIBLE),
            "reg" => reg = Some(value),
            _ => {}
        }
    }
    if !compatible {
        return None;
    }
    let (base, size) = tr.translate_reg(cells, reg?, 0)?;
    if size < AUX_UART_REG_WINDOW {
        return None;
    }
    Some(ConsoleNode {
        kind: ConsoleKind::Bcm2835Aux,
        base,
        size,
        clock_hz: None,
    })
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
