// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `simple-framebuffer` node parser smokes (#3681).

extern crate alloc;
use crate::pci::tests::{build_rooted, TreeNode};
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi-shaped tree: a disabled simplefb first, then the enabled
/// one behind `/soc` ranges (bus 0x7e00_0000 → CPU 0xfe00_0000),
/// plus an enabled node missing `format` that must not win.
fn tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let ranges = be(&[0x7e00_0000, 0, 0xfe00_0000, 0x0180_0000]);
    let reg = be(&[0x7e10_0000, 0x0080_0000]);
    let width = be(&[1920]);
    let height = be(&[1080]);
    let stride = be(&[1920 * 4]);
    let children = [
        TreeNode {
            name: "framebuffer@7e100000",
            props: &[
                ("compatible", b"simple-framebuffer\0"),
                ("reg", &reg[..]),
                ("width", &width[..]),
                ("height", &height[..]),
                ("stride", &stride[..]),
                ("format", b"x8r8g8b8\0"),
                ("status", b"disabled\0"),
            ],
            children: &[],
        },
        TreeNode {
            name: "framebuffer@7e100000",
            props: &[
                ("compatible", b"simple-framebuffer\0"),
                ("reg", &reg[..]),
                ("width", &width[..]),
                ("height", &height[..]),
                ("stride", &stride[..]),
                ("format", b"a8r8g8b8\0"),
                ("status", b"okay\0"),
            ],
            children: &[],
        },
    ];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[TreeNode {
            name: "soc",
            props: &[
                ("#address-cells", &one[..]),
                ("#size-cells", &one[..]),
                ("ranges", &ranges[..]),
            ],
            children: &children,
        }],
    )
}

fn smoke_simplefb_node_parse() -> TestResult {
    let blob = tree();
    let Some(node) = simple_framebuffer_node(&blob) else {
        return TestResult::Fail("enabled simplefb not found");
    };
    if node.base != 0xfe10_0000
        || node.size != 0x0080_0000
        || node.width != 1920
        || node.height != 1080
        || node.stride != 1920 * 4
        || node.format != SimpleFbFormat::Argb8888
        || !node.format.presentable()
        || !node.geometry_valid()
    {
        return TestResult::Fail("simplefb decode/translation wrong");
    }
    // Format table + presentability honesty.
    for (name, format, bpp, presentable) in [
        ("x8r8g8b8", SimpleFbFormat::Xrgb8888, 32, true),
        ("a8b8g8r8", SimpleFbFormat::Abgr8888, 32, false),
        ("r5g6b5", SimpleFbFormat::Rgb565, 16, false),
        ("yuyv", SimpleFbFormat::Unknown, 0, false),
    ] {
        let parsed = SimpleFbFormat::parse(name);
        if parsed != format || parsed.bpp() != bpp || parsed.presentable() != presentable {
            return TestResult::Fail("simplefb format table wrong");
        }
    }
    // Geometry refusals: stride short of a row, window short of
    // the mode, zero base.
    let mut bad = node;
    bad.stride = 1920 * 2;
    if bad.geometry_valid() {
        return TestResult::Fail("short stride accepted");
    }
    bad = node;
    bad.size = 4096;
    if bad.geometry_valid() {
        return TestResult::Fail("short reg window accepted");
    }
    bad = node;
    bad.base = 0;
    if bad.geometry_valid() {
        return TestResult::Fail("zero base accepted");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt/simplefb", smoke_simplefb_node_parse);
