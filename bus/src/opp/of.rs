// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! OPP tables from the Devicetree: Linux `drivers/opp/of.c`.
//!
//! [`add_table_indexed`] is `dev_pm_opp_of_add_table_indexed` for the
//! device node at a path in a flattened Devicetree blob. The node's
//! `operating-points-v2` phandle (the `index`th, or the only one) names an
//! `operating-points-v2` table whose available children are its points
//! (`_of_add_opp_table_v2` / `_opp_add_static_v2`); without one, the
//! legacy `operating-points` `<kHz µV>` pairs are (`_of_add_opp_table_v1`).
//!
//! Per point, as `_opp_add_static_v2` reads it:
//! - the key: `opp-hz` (one 64-bit rate per clock of the table),
//!   `opp-peak-kBps` / `opp-avg-kBps` (one word per interconnect path) and
//!   `opp-level`; a point with none of them fails the table (`-ENODEV`),
//!   and a count that does not match the table's clocks or paths is
//!   `-EINVAL` (`_read_rate`, `_read_bw`);
//! - `opp-supported-hw`, matched against the platform's versions
//!   ([`OppTable::set_supported_hw`]); a point that does not match, or that
//!   names versions on a platform that set none, is skipped
//!   (`_opp_is_supported`);
//! - `turbo-mode`, `opp-suspend`, `clock-latency-ns`;
//! - `opp-microvolt`, `opp-microamp` and `opp-microwatt` (or their
//!   `-<name>` variants, [`OppTable::set_prop_name`]): one word per supply,
//!   or a `<target min max>` triplet per supply for the voltage. The first
//!   point that has any of them fixes the supply count at one; a later
//!   count that does not fit is `-EINVAL` (`_parse_named_prop`);
//! - `required-opps`: each phandle names a point of another table, which
//!   becomes one of this table's required tables (the first point's links
//!   name them, `_opp_table_alloc_required_tables`); a point whose link is
//!   missing fails the table (`_link_required_opps`).
//!
//! A table that ends with no point is `-ENOENT`. Any failure removes the
//! points already added (`_opp_remove_all_static`). An `opp-shared` table
//! named by several devices is built once and handed to each
//! (`_managed_opp`).

extern crate alloc;

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

use super::{Bandwidth, Opp, OppData, OppError, OppEvent, OppTable, RequiredOpp, Supply, TableRef};

/// A node copied out of the blob.
#[derive(Clone, Debug)]
struct Node {
    path: String,
    depth: u8,
    props: Vec<(String, Vec<u8>)>,
}

impl Node {
    fn prop(&self, name: &str) -> Option<&[u8]> {
        self.props
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }

    fn present(&self, name: &str) -> bool {
        self.prop(name).is_some()
    }

    fn u32_at(&self, name: &str, i: usize) -> Option<u32> {
        let v = self.prop(name)?;
        let b = v.get(i * 4..i * 4 + 4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u32s(&self, name: &str) -> Option<Vec<u32>> {
        let v = self.prop(name)?;
        Some(
            v.chunks_exact(4)
                .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
                .collect(),
        )
    }

    /// `of_device_is_available`: no `status`, or `okay` / `ok`.
    fn available(&self) -> bool {
        match self.prop("status") {
            None => true,
            Some(v) => matches!(v.strip_suffix(&[0]).unwrap_or(v), b"okay" | b"ok"),
        }
    }
}

fn path_string(path: &fdt::Path<'_>) -> String {
    let mut s = String::new();
    for i in 0..path.depth() as usize {
        s.push('/');
        s.push_str(path.segment(i).unwrap_or(""));
    }
    s
}

fn copy_node(path: &fdt::Path<'_>, props: fdt::PropIter<'_>) -> Node {
    Node {
        path: path_string(path),
        depth: path.depth(),
        props: props.map(|(n, v)| (String::from(n), v.to_vec())).collect(),
    }
}

/// The node at `path` (`/` separated, no trailing slash).
fn node_at(blob: &[u8], path: &str) -> Option<Node> {
    let mut out = None;
    fdt::walk_nodes(blob, |p, props| {
        if out.is_none() && path_string(p) == path {
            out = Some(copy_node(p, props));
        }
    });
    out
}

/// The node whose `phandle` is `ph`.
fn node_by_phandle(blob: &[u8], ph: u32) -> Option<Node> {
    let mut out = None;
    fdt::for_phandle(blob, ph, |p, props, _| out = Some(copy_node(p, props)));
    out
}

/// `for_each_available_child_of_node(parent)`, in tree order.
fn available_children(blob: &[u8], parent: &Node) -> Vec<Node> {
    let prefix = alloc::format!("{}/", parent.path);
    let mut out = Vec::new();
    fdt::walk_nodes(blob, |p, props| {
        if p.depth() == parent.depth + 1 {
            let s = path_string(p);
            if s.starts_with(&prefix) {
                let n = copy_node(p, props);
                if n.available() {
                    out.push(n);
                }
            }
        }
    });
    out
}

fn parent_path(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(i) => String::from(&path[..i]),
    }
}

/// The `link_key` of the point a `required-opps` phandle names.
fn required_link(blob: &[u8], ph: u32) -> Option<RequiredOpp> {
    let n = node_by_phandle(blob, ph)?;
    let rate = n.prop("opp-hz").and_then(|v| {
        v.get(..8)
            .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    });
    let key = match rate {
        Some(r) if r != 0 => r,
        _ => u64::from(n.u32_at("opp-level", 0).unwrap_or(0)),
    };
    Some(RequiredOpp {
        table: TableRef::Node(parent_path(&n.path)),
        key,
    })
}

/// `opp-shared` tables already built, by node path (`_managed_opp`).
static SHARED: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(narf_lib::tcb_arena::TcbString, Weak<OppTable>)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `dev_pm_opp_of_add_table(dev)`.
pub fn add_table(blob: &[u8], dev_path: &str) -> Result<Arc<OppTable>, OppError> {
    add_table_indexed(blob, dev_path, 0, |_| {})
}

/// `dev_pm_opp_of_add_table_indexed(dev, index)` for the device node at
/// `dev_path`. `configure` runs on a new table before its points are
/// parsed: the `dev_pm_opp_set_config` a driver does first (supported
/// hardware, prop name, clock and path counts).
pub fn add_table_indexed(
    blob: &[u8],
    dev_path: &str,
    index: usize,
    configure: impl FnOnce(&OppTable),
) -> Result<Arc<OppTable>, OppError> {
    let dev = node_at(blob, dev_path).ok_or(OppError::NoDevice)?;
    let phandles = dev.u32s("operating-points-v2").unwrap_or_default();
    // A single phandle serves every index.
    let index = if phandles.len() == 1 { 0 } else { index };
    let Some(&ph) = phandles.get(index) else {
        return add_table_v1(&dev, configure);
    };
    let table_np = node_by_phandle(blob, ph).ok_or(OppError::NoDevice)?;
    let shared = table_np.present("opp-shared");
    if shared {
        let g = SHARED.lock();
        if let Some(t) = g
            .iter()
            .find(|(p, _)| p.as_str() == table_np.path.as_str())
            .and_then(|(_, w)| w.upgrade())
        {
            // `parsed_static_opps++`.
            t.inner.lock().parsed_static += 1;
            return Ok(t);
        }
    }
    let table = OppTable::with_node(Some(table_np.path.clone()));
    table.inner.lock().shared = shared;
    init_from_dev(&table, &dev);
    configure(&table);
    add_table_v2(blob, &table, &table_np)?;
    table.inner.lock().parsed_static = 1;
    if shared {
        let mut g = SHARED.lock();
        g.retain(|(_, w)| w.strong_count() > 0);
        g.push((
            narf_lib::tcb_arena::TcbString::copy_from_str(&table_np.path),
            Arc::downgrade(&table),
        ));
    }
    Ok(table)
}

/// `_of_init_opp_table`'s device-node properties: `clock-latency` (the
/// table's maximum transition latency) and `voltage-tolerance` (the v1
/// voltage window, percent).
fn init_from_dev(table: &OppTable, dev: &Node) {
    let mut g = table.inner.lock();
    if let Some(lat) = dev.u32_at("clock-latency", 0) {
        g.clock_latency_ns_max = u64::from(lat);
    }
    if let Some(tol) = dev.u32_at("voltage-tolerance", 0) {
        g.voltage_tolerance_v1 = u64::from(tol);
    }
}

/// `_of_add_opp_table_v2`.
fn add_table_v2(blob: &[u8], table: &Arc<OppTable>, table_np: &Node) -> Result<(), OppError> {
    let children = available_children(blob, table_np);
    // `_opp_table_alloc_required_tables`: the first point's links name
    // the required tables.
    if let Some(first) = children.first() {
        let mut tables = Vec::new();
        for ph in first.u32s("required-opps").unwrap_or_default() {
            match required_link(blob, ph) {
                Some(r) => tables.push(r.table),
                None => return Err(OppError::NoDevice),
            }
        }
        table.inner.lock().required_tables = tables.into();
    }
    let mut count = 0;
    for child in &children {
        match add_static_v2(blob, table, child) {
            Ok(true) => count += 1,
            Ok(false) => {}
            Err(e) => {
                remove_all_static(table);
                return Err(e);
            }
        }
    }
    if count == 0 {
        remove_all_static(table);
        return Err(OppError::NoEntry);
    }
    Ok(())
}

/// `_opp_remove_all_static`.
fn remove_all_static(table: &OppTable) {
    let removed: narf_lib::tcb_arena::TcbVec<Opp> = {
        let mut g = table.inner.lock();
        let (stat, dynamic): (
            narf_lib::tcb_arena::TcbVec<Opp>,
            narf_lib::tcb_arena::TcbVec<Opp>,
        ) = core::mem::take(&mut g.opps)
            .into_iter()
            .partition(|o| !o.dynamic);
        g.opps = dynamic;
        stat
    };
    for o in &removed {
        table.notify(OppEvent::Remove, o);
    }
}

/// `_opp_is_supported`.
fn is_supported(supported_hw: Option<&[u32]>, np: &Node) -> bool {
    let Some(hw) = supported_hw else {
        return !np.present("opp-supported-hw");
    };
    let levels = hw.len();
    let vals = np.u32s("opp-supported-hw").unwrap_or_default();
    if levels == 0 || vals.is_empty() || vals.len() % levels != 0 {
        return false;
    }
    vals.chunks_exact(levels)
        .any(|version| version.iter().zip(hw).all(|(v, h)| v & h != 0))
}

/// `_parse_named_prop(opp, dev, table, prop_type, triplet)`: the words of
/// `opp-<type>-<name>` or `opp-<type>`, checked against the supply count
/// (which the first such property fixes at one). `Ok(None)` when absent.
fn named_prop(
    np: &Node,
    prop_name: Option<&str>,
    regulator_count: &mut i32,
    prop_type: &str,
    triplet: Option<&mut bool>,
) -> Result<Option<Vec<u32>>, OppError> {
    let named = prop_name.map(|n| alloc::format!("opp-{prop_type}-{n}"));
    let plain = alloc::format!("opp-{prop_type}");
    let name = match named {
        Some(n) if np.present(&n) => n,
        _ if np.present(&plain) => plain,
        _ => return Ok(None),
    };
    let raw = np.prop(&name).unwrap_or(&[]);
    if raw.len() % 4 != 0 {
        return Err(OppError::Invalid);
    }
    let words = np.u32s(&name).unwrap_or_default();
    let count = words.len() as i32;
    if *regulator_count == -1 {
        *regulator_count = 1;
    }
    let is_triplet = triplet.is_some() && count == *regulator_count * 3;
    if count != *regulator_count && !is_triplet {
        return Err(OppError::Invalid);
    }
    if let Some(t) = triplet {
        *t = count != *regulator_count;
    }
    Ok(Some(words))
}

/// `opp_parse_supplies`.
fn parse_supplies(table: &OppTable, np: &Node, opp: &mut Opp) -> Result<(), OppError> {
    let mut g = table.inner.lock();
    let prop_name = g.prop_name.clone();
    let first = g.opps.is_empty();
    let mut regs = g.regulator_count;
    let mut triplet = false;
    let microvolt = named_prop(
        np,
        prop_name.as_deref(),
        &mut regs,
        "microvolt",
        Some(&mut triplet),
    )?;
    if microvolt.is_none() && first && regs > 0 {
        // `opp_parse_microvolt`: required when regulators are managed.
        return Err(OppError::Invalid);
    }
    let microamp = named_prop(np, prop_name.as_deref(), &mut regs, "microamp", None)?;
    let microwatt = named_prop(np, prop_name.as_deref(), &mut regs, "microwatt", None)?;
    if regs == -1 {
        g.regulator_count = 0;
        return Ok(());
    }
    g.regulator_count = regs;
    let mut supplies = alloc::vec![Supply::default(); (regs as usize).max(1)];
    let mut j = 0;
    for (i, s) in supplies.iter_mut().enumerate().take(regs as usize) {
        if let Some(mv) = &microvolt {
            s.u_volt = u64::from(mv[j]);
            j += 1;
            if triplet {
                s.u_volt_min = u64::from(mv[j]);
                s.u_volt_max = u64::from(mv[j + 1]);
                j += 2;
            } else {
                s.u_volt_min = s.u_volt;
                s.u_volt_max = s.u_volt;
            }
        }
        if let Some(ma) = &microamp {
            s.u_amp = u64::from(ma[i]);
        }
        if let Some(mw) = &microwatt {
            s.u_watt = u64::from(mw[i]);
        }
    }
    opp.supplies = supplies;
    Ok(())
}

/// `_read_opp_key`: rates, bandwidth, level.
fn read_key(table: &OppTable, np: &Node, opp: &mut Opp) -> Result<(), OppError> {
    let (clk_count, path_count) = {
        let g = table.inner.lock();
        (g.clk_count, g.path_count)
    };
    let mut found = false;
    // `_read_rate`.
    if let Some(v) = np.prop("opp-hz") {
        if v.len() / 8 != clk_count {
            return Err(OppError::Invalid);
        }
        opp.rates = v
            .chunks_exact(8)
            .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
            .collect();
        found = true;
    } else {
        opp.rates = alloc::vec![0; clk_count];
    }
    // `_read_bw(peak)`, then `_read_bw(avg)`.
    if let Some(peak) = np.u32s("opp-peak-kBps") {
        if peak.len() != path_count {
            return Err(OppError::Invalid);
        }
        opp.bandwidth = peak
            .iter()
            .map(|&p| Bandwidth { peak: p, avg: 0 })
            .collect();
        found = true;
        if let Some(avg) = np.u32s("opp-avg-kBps") {
            if avg.len() != path_count {
                return Err(OppError::Invalid);
            }
            for (b, a) in opp.bandwidth.iter_mut().zip(avg) {
                b.avg = a;
            }
        }
    }
    if let Some(level) = np.u32_at("opp-level", 0) {
        opp.level = level;
        found = true;
    }
    if found {
        Ok(())
    } else {
        Err(OppError::NoDevice)
    }
}

/// `_opp_add_static_v2`: `Ok(true)` when the point was added, `Ok(false)`
/// for one the hardware does not support or an ignored duplicate.
fn add_static_v2(blob: &[u8], table: &Arc<OppTable>, np: &Node) -> Result<bool, OppError> {
    let mut opp = Opp::blank();
    let supported = {
        let g = table.inner.lock();
        is_supported(g.supported_hw.as_deref(), np)
    };
    if !supported {
        return Ok(false);
    }
    opp.turbo = np.present("turbo-mode");
    opp.dynamic = false;
    opp.available = true;
    // `_of_opp_alloc_required_opps` + `_link_required_opps`: the i-th
    // phandle must name a point of the i-th required table.
    let tables = table.inner.lock().required_tables.clone();
    if !tables.is_empty() {
        let phs = np.u32s("required-opps").unwrap_or_default();
        for (i, t) in tables.iter().enumerate() {
            match phs.get(i).and_then(|&ph| required_link(blob, ph)) {
                Some(link) if link.table == *t => opp.required.push(link),
                _ => return Err(OppError::NoDevice),
            }
        }
    }
    if let Some(lat) = np.u32_at("clock-latency-ns", 0) {
        opp.clock_latency_ns = u64::from(lat);
    }
    parse_supplies(table, np, &mut opp)?;
    read_key(table, np, &mut opp)?;
    opp.suspend = np.present("opp-suspend");
    table.add_static(opp)
}

/// `_of_add_opp_table_v1`: the device node's `operating-points`.
fn add_table_v1(dev: &Node, configure: impl FnOnce(&OppTable)) -> Result<Arc<OppTable>, OppError> {
    let Some(raw) = dev.prop("operating-points") else {
        return Err(OppError::NoDevice);
    };
    if raw.is_empty() {
        return Err(OppError::NoData);
    }
    let words = dev.u32s("operating-points").unwrap_or_default();
    if words.len() % 2 != 0 {
        return Err(OppError::Invalid);
    }
    let table = OppTable::new();
    init_from_dev(&table, dev);
    configure(&table);
    for pair in words.chunks_exact(2) {
        let data = OppData::freq(u64::from(pair[0]) * 1000, u64::from(pair[1]));
        if let Err(e) = table.add_v1(data, false) {
            remove_all_static(&table);
            return Err(e);
        }
    }
    table.inner.lock().parsed_static = 1;
    Ok(table)
}
