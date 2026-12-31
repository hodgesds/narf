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

/// A panther-shaped tree (#5683): `/memory` from 0x8000_0000, an
/// optional `/reserved-memory` carve-out, an optional initrd in
/// `/chosen`, and one framebuffer node at `base` with the given
/// geometry. `format: None` omits the property (incomplete).
#[allow(clippy::too_many_arguments)]
fn panther_tree(
    base: u32,
    size: u32,
    width: u32,
    height: u32,
    stride: u32,
    format: Option<&[u8]>,
    reserved: Option<(u32, u32)>,
    initrd: Option<(u32, u32)>,
) -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let mem_reg = be(&[0, 0x8000_0000, 0x8000_0000]);
    let fb_reg = be(&[0, base, size]);
    let (w, h, s) = (be(&[width]), be(&[height]), be(&[stride]));
    let mut fb_props: Vec<(&str, &[u8])> = alloc::vec![
        ("compatible", b"simple-framebuffer\0"),
        ("reg", &fb_reg[..]),
        ("width", &w[..]),
        ("height", &h[..]),
        ("stride", &s[..]),
    ];
    if let Some(format) = format {
        fb_props.push(("format", format));
    }
    let res_reg = reserved.map(|(addr, len)| be(&[0, addr, len]));
    let res_children: Vec<TreeNode<'_>> = match &res_reg {
        Some(reg) => alloc::vec![TreeNode {
            name: "framebuffer@90000000",
            props: &[("reg", &reg[..]), ("no-map", &[][..])],
            children: &[],
        }],
        None => Vec::new(),
    };
    let initrd_props: Vec<(&str, Vec<u8>)> = match initrd {
        Some((start, end)) => alloc::vec![
            ("linux,initrd-start", be(&[0, start])),
            ("linux,initrd-end", be(&[0, end])),
        ],
        None => Vec::new(),
    };
    let chosen_props: Vec<(&str, &[u8])> = initrd_props
        .iter()
        .map(|(name, value)| (*name, &value[..]))
        .collect();
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "memory@80000000",
                props: &[("device_type", b"memory\0"), ("reg", &mem_reg[..])],
                children: &[],
            },
            TreeNode {
                name: "reserved-memory",
                props: &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
                children: &res_children,
            },
            TreeNode {
                name: "chosen",
                props: &chosen_props,
                children: &[],
            },
            TreeNode {
                name: "framebuffer@90000000",
                props: &fb_props,
                children: &[],
            },
        ],
    )
}

const PANTHER_BASE: u32 = 0x9000_0000;
const PANTHER_SIZE: u32 = 1080 * 4 * 2400;

fn smoke_simplefb_panther_selection() -> TestResult {
    // 1080x2400 XRGB8888 inside its reserved carve-out: valid,
    // and the whole stated window is the allocator reservation.
    let blob = panther_tree(
        PANTHER_BASE,
        PANTHER_SIZE,
        1080,
        2400,
        1080 * 4,
        Some(b"x8r8g8b8\0"),
        Some((PANTHER_BASE, PANTHER_SIZE)),
        None,
    );
    let SimpleFbSelection::Valid(node) = simple_framebuffer(&blob) else {
        return TestResult::Fail("panther simplefb not valid");
    };
    if (node.base, node.width, node.height, node.stride)
        != (u64::from(PANTHER_BASE), 1080, 2400, 1080 * 4)
        || simple_framebuffer_reservation(&blob)
            != Some(crate::Reservation {
                addr: u64::from(PANTHER_BASE),
                size: u64::from(PANTHER_SIZE),
            })
    {
        return TestResult::Fail("panther simplefb decode/reservation wrong");
    }
    // No carve-out at all (plain RAM framebuffer) is also valid:
    // the boot reservation is what keeps the allocator out.
    let blob = panther_tree(
        PANTHER_BASE,
        PANTHER_SIZE,
        1080,
        2400,
        1080 * 4,
        Some(b"a8r8g8b8\0"),
        None,
        None,
    );
    if !matches!(simple_framebuffer(&blob), SimpleFbSelection::Valid(_)) {
        return TestResult::Fail("uncarved simplefb refused");
    }
    // Absent: no node, a disabled node, and a garbage blob are
    // all Absent (a fallback display source may decide).
    if simple_framebuffer(&build_rooted(&[], &[])) != SimpleFbSelection::Absent
        || simple_framebuffer(&[0u8; 64]) != SimpleFbSelection::Absent
        || simple_framebuffer(&[]) != SimpleFbSelection::Absent
    {
        return TestResult::Fail("absent simplefb not absent");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt/simplefb", smoke_simplefb_panther_selection);

fn smoke_simplefb_refusals_fail_closed() -> TestResult {
    let refused = |blob: &[u8], reason: SimpleFbRefusal| {
        matches!(
            simple_framebuffer(blob),
            SimpleFbSelection::Refused { reason: r, .. } if r == reason
        ) && simple_framebuffer_node(blob).is_none()
    };
    // Incomplete: no format property.
    let blob = panther_tree(
        PANTHER_BASE,
        PANTHER_SIZE,
        1080,
        2400,
        1080 * 4,
        None,
        None,
        None,
    );
    if !refused(&blob, SimpleFbRefusal::Incomplete) {
        return TestResult::Fail("incomplete simplefb not refused");
    }
    // Unpresentable format with sound geometry: refused as a
    // scanout, but its window is still reserved — firmware is
    // scanning out of it.
    let blob = panther_tree(
        PANTHER_BASE,
        PANTHER_SIZE,
        1080,
        2400,
        1080 * 4,
        Some(b"a8b8g8r8\0"),
        None,
        None,
    );
    if !refused(&blob, SimpleFbRefusal::UnpresentableFormat)
        || simple_framebuffer_reservation(&blob).is_none()
    {
        return TestResult::Fail("unpresentable simplefb not refused/reserved");
    }
    // Bad geometry, one defect at a time: stride not a whole
    // pixel count, stride padded past alignment, base
    // misaligned, window short, dimensions past the scanout
    // limits, zero height.
    for (base, size, w, h, stride) in [
        (PANTHER_BASE, PANTHER_SIZE, 1080, 2400, 1080 * 4 + 2),
        (PANTHER_BASE, PANTHER_SIZE * 2, 1080, 2400, 1080 * 8),
        (PANTHER_BASE + 2, PANTHER_SIZE, 1080, 2400, 1080 * 4),
        (PANTHER_BASE, 4096, 1080, 2400, 1080 * 4),
        (PANTHER_BASE, PANTHER_SIZE, 1080, 0, 1080 * 4),
        (PANTHER_BASE, PANTHER_SIZE, 65_535, 2400, 1080 * 4),
    ] {
        let blob = panther_tree(base, size, w, h, stride, Some(b"x8r8g8b8\0"), None, None);
        if !refused(&blob, SimpleFbRefusal::BadGeometry) {
            return TestResult::Fail("bad-geometry simplefb not refused");
        }
    }
    // Straddling a reserved carve-out or the initrd refuses;
    // the same node wholly inside the carve-out was valid above.
    let blob = panther_tree(
        PANTHER_BASE,
        PANTHER_SIZE,
        1080,
        2400,
        1080 * 4,
        Some(b"x8r8g8b8\0"),
        Some((PANTHER_BASE + PANTHER_SIZE / 2, PANTHER_SIZE)),
        None,
    );
    if !refused(&blob, SimpleFbRefusal::OverlapsCarveout) {
        return TestResult::Fail("carve-out straddle not refused");
    }
    let blob = panther_tree(
        PANTHER_BASE,
        PANTHER_SIZE,
        1080,
        2400,
        1080 * 4,
        Some(b"x8r8g8b8\0"),
        None,
        Some((PANTHER_BASE + PANTHER_SIZE / 2, PANTHER_BASE + PANTHER_SIZE)),
    );
    if !refused(&blob, SimpleFbRefusal::OverlapsCarveout) {
        return TestResult::Fail("initrd straddle not refused");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt/simplefb", smoke_simplefb_refusals_fail_closed);
