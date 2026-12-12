// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Where the boot console is, from the devicetree.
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
//! The address is translated through every `ranges` above the node
//! ([`crate::translate`]), so a PL011 under the Pi's `/soc` comes back as
//! its CPU physical address (0xfe20_1000), not its bus address.

use crate::translate::{split_path, walk_with_translation};
use crate::{compatible_matches, node_status, Status, MAX_PATH_DEPTH};

/// The `compatible` string the boot console has to carry.
pub const PL011_COMPATIBLE: &str = "arm,pl011";

/// Longest `stdout-path` or alias value considered.
const PATH_CAP: usize = 128;

/// CPU physical address of the boot console's PL011: the one `stdout-path`
/// names when that is an enabled PL011, else the first enabled PL011 in the
/// tree. `None` when the tree has no usable PL011 or its `reg` does not
/// translate.
pub fn stdout_pl011(blob: &[u8]) -> Option<u64> {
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
        if let Some(base) = path.and_then(|p| pl011_at(blob, p)) {
            return Some(base);
        }
    }
    first_pl011(blob)
}

/// The PL011 at `path`, if the node exists, is an enabled PL011 and its
/// first `reg` entry translates.
fn pl011_at(blob: &[u8], path: &str) -> Option<u64> {
    let mut segs = [""; MAX_PATH_DEPTH];
    let n = split_path(path, &mut segs)?;
    let mut out = None;
    walk_with_translation(blob, |p, props, cells, tr| {
        if out.is_none() && p.matches(&segs[..n]) {
            out = Some(usable_pl011(props, cells, tr));
        }
    });
    out.flatten()
}

/// The first enabled PL011 in tree order whose `reg` translates.
fn first_pl011(blob: &[u8]) -> Option<u64> {
    let mut out = None;
    walk_with_translation(blob, |_, props, cells, tr| {
        if out.is_none() {
            out = usable_pl011(props, cells, tr);
        }
    });
    out
}

fn usable_pl011(
    props: crate::PropIter<'_>,
    cells: crate::Cells,
    tr: &crate::Translator<'_>,
) -> Option<u64> {
    if node_status(props) != Status::Okay {
        return None;
    }
    let mut compatible = false;
    let mut reg = None;
    for (name, value) in props {
        match name {
            "compatible" => compatible = compatible_matches(value, PL011_COMPATIBLE),
            "reg" => reg = Some(value),
            _ => {}
        }
    }
    if !compatible {
        return None;
    }
    tr.translate_reg(cells, reg?, 0).map(|(base, _)| base)
}

#[path = "console_tests.rs"]
mod tests;
