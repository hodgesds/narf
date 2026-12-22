// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux counterparts: drivers/of/base.c (of_get_next_available_child,
// of_alias_from_compatible, __of_device_is_compatible).
// Linux kernel credits: see LICENSES.md.

//! Child nodes of a bus controller's Devicetree node.
//!
//! A serial or SPI controller's children are not platform devices: the
//! bus core creates them when the controller registers, one per enabled
//! child node (`for_each_available_child_of_node`). [`available_children`]
//! is that walk, handing each child back with its properties copied out so
//! the caller creates devices with no walk in progress.

use alloc::string::String;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;

/// A node of a live Devicetree blob, as a device keeps it
/// (`dev->of_node`).
#[derive(Clone)]
pub struct OfNode {
    /// The blob the node is in; phandle targets are looked up in it.
    pub blob: &'static [u8],
    /// Full path, `/soc/spi@7e204000/flash@0`.
    pub path: String,
}

impl core::fmt::Debug for OfNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "OfNode({})", self.path)
    }
}

impl PartialEq for OfNode {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.blob, other.blob) && self.path == other.path
    }
}

impl Eq for OfNode {}

/// One enabled child node with its properties.
#[derive(Clone, Debug)]
pub struct OfChild {
    pub node: OfNode,
    /// `compatible`, most specific first; empty without the property.
    pub compatible: Vec<String>,
    props: Vec<(String, Vec<u8>)>,
}

impl OfChild {
    /// The raw value of property `name`.
    pub fn prop(&self, name: &str) -> Option<&[u8]> {
        self.props
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }

    /// `of_property_read_bool`: the property exists.
    pub fn flag(&self, name: &str) -> bool {
        self.prop(name).is_some()
    }

    /// Every cell of `name`; `None` when it is absent, empty or not a
    /// whole number of cells.
    pub fn u32s(&self, name: &str) -> Option<Vec<u32>> {
        let v = self.prop(name)?;
        if v.is_empty() || v.len() % 4 != 0 {
            return None;
        }
        Some(
            v.chunks_exact(4)
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                .collect(),
        )
    }

    /// `of_property_read_u32`: the first cell of `name`.
    pub fn u32(&self, name: &str) -> Option<u32> {
        self.u32s(name).map(|c| c[0])
    }

    /// `of_alias_from_compatible`: the first `compatible` string with its
    /// vendor prefix dropped.
    pub fn alias(&self) -> Option<&str> {
        self.compatible.first().map(|c| strip_vendor(c))
    }
}

/// `compatible` without its `vendor,` prefix.
pub fn strip_vendor(compatible: &str) -> &str {
    compatible
        .split_once(',')
        .map_or(compatible, |(_, name)| name)
}

fn full_path(path: &fdt::Path<'_>) -> String {
    let mut full = String::new();
    for i in 0..path.depth() as usize {
        full.push('/');
        full.push_str(path.segment(i).unwrap_or(""));
    }
    full
}

/// `for_each_available_child_of_node(parent)`: the direct children of the
/// node at `parent` whose `status` is absent, `okay` or `ok`, in tree
/// order.
pub fn available_children(blob: &'static [u8], parent: &str) -> Vec<OfChild> {
    let mut out = Vec::new();
    let parent = parent.trim_end_matches('/');
    fdt::walk_with_cells(blob, |path, props, _| {
        if path.depth() == 0 || fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let path = full_path(path);
        if path.rsplit_once('/').map(|(p, _)| p) != Some(parent) {
            return;
        }
        let mut compatible = Vec::new();
        let mut copied = Vec::new();
        for (name, value) in props {
            if name == "compatible" {
                fdt::for_each_compatible_string(value, |c| compatible.push(String::from(c)));
            }
            copied.push((String::from(name), value.to_vec()));
        }
        out.push(OfChild {
            node: OfNode { blob, path },
            compatible,
            props: copied,
        });
    });
    out
}

/// The boot Devicetree, `None` without one (an ACPI boot).
pub fn boot_blob() -> Option<&'static [u8]> {
    const MAX_DTB_SIZE: usize = 4 * 1024 * 1024;
    let phys = crate::boot_dtb()?;
    // SAFETY: the boot path reserved the firmware DTB in RAM covered by
    // the kernel direct map; `discover` validates the header and bounds
    // the slice by the blob's own `totalsize` (capped here).
    unsafe { fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) }
}
