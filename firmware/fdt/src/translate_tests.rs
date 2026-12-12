// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `ranges` translation smokes (`translate::Translator`, `node_reg`).

extern crate alloc;
use crate as fdt;
use crate::pci::tests::{build_rooted, TreeNode};
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

const EMPTY: &[u8] = &[];

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// A Raspberry Pi 4 shaped tree (Linux `bcm2711.dtsi`): 2/1 root cells,
/// `/soc` with 1/1 cells and three `ranges` windows, plus buses with
/// empty and missing `ranges`.
fn pi_tree() -> Vec<u8> {
    let root_cells = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[
        0x7e00_0000,
        0,
        0xfe00_0000,
        0x0180_0000,
        0x7c00_0000,
        0,
        0xfc00_0000,
        0x0200_0000,
        0x4000_0000,
        0,
        0xff80_0000,
        0x0080_0000,
    ]);
    let uart_reg = be(&[0x7e20_1000, 0x200]);
    let gic_reg = be(&[0x4004_1000, 0x1000, 0x4004_2000, 0x2000]);
    let outside_reg = be(&[0x1000_0000, 0x100]);
    let dev_reg = be(&[0x10, 4]);
    let mem_reg = be(&[0, 0x4000_0000, 0x4000_0000]);
    let flat_child_reg = be(&[0x1000, 0x10]);
    let soc_children = [
        TreeNode {
            name: "serial@7e201000",
            props: &[("reg", &uart_reg[..])],
            children: &[],
        },
        TreeNode {
            name: "interrupt-controller@40041000",
            props: &[("reg", &gic_reg[..])],
            children: &[],
        },
        TreeNode {
            name: "outside@10000000",
            props: &[("reg", &outside_reg[..])],
            children: &[],
        },
        TreeNode {
            name: "opaque",
            props: &[("#address-cells", &one[..]), ("#size-cells", &one[..])],
            children: &[TreeNode {
                name: "dev@10",
                props: &[("reg", &dev_reg[..])],
                children: &[],
            }],
        },
    ];
    let flat_children = [TreeNode {
        name: "child@1000",
        props: &[("reg", &flat_child_reg[..])],
        children: &[],
    }];
    build_rooted(
        &[
            ("#address-cells", &root_cells[..]),
            ("#size-cells", &one[..]),
        ],
        &[
            TreeNode {
                name: "memory@40000000",
                props: &[("reg", &mem_reg[..])],
                children: &[],
            },
            TreeNode {
                name: "soc",
                props: &[
                    ("#address-cells", &one[..]),
                    ("#size-cells", &one[..]),
                    ("ranges", &soc_ranges[..]),
                ],
                children: &soc_children,
            },
            TreeNode {
                name: "flat",
                props: &[
                    ("#address-cells", &one[..]),
                    ("#size-cells", &one[..]),
                    ("ranges", EMPTY),
                ],
                children: &flat_children,
            },
        ],
    )
}

fn smoke_fdt_translate_soc_ranges() -> TestResult {
    let blob = pi_tree();
    let mut seen = 0u32;
    let mut bad = false;
    fdt::walk_with_translation(&blob, |path, props, cells, tr| {
        let mut reg = None;
        for (name, value) in props {
            if name == "reg" {
                reg = Some(value);
            }
        }
        let Some(reg) = reg else { return };
        let got = tr.translate_reg(cells, reg, 0);
        let want = match path.last_segment() {
            "memory@40000000" => Some((0x4000_0000, 0x4000_0000)),
            "serial@7e201000" => Some((0xfe20_1000, 0x200)),
            "interrupt-controller@40041000" => Some((0xff84_1000, 0x1000)),
            "outside@10000000" => None,
            "dev@10" => None,
            "child@1000" => Some((0x1000, 0x10)),
            _ => return,
        };
        seen += 1;
        if got != want {
            bad = true;
        }
        if path.last_segment() == "interrupt-controller@40041000"
            && tr.translate_reg(cells, reg, 1) != Some((0xff84_2000, 0x2000))
        {
            bad = true;
        }
    });
    if bad {
        return TestResult::Fail("ranges translation mismatch");
    }
    if seen != 6 {
        return TestResult::Fail("walker missed a node");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_translate_soc_ranges);

fn smoke_fdt_node_reg_by_path() -> TestResult {
    let blob = pi_tree();
    if fdt::node_reg(&blob, "/soc/serial@7e201000", 0) != Some((0xfe20_1000, 0x200)) {
        return TestResult::Fail("node_reg did not translate the PL011");
    }
    if fdt::node_reg(&blob, "/soc/interrupt-controller@40041000", 1) != Some((0xff84_2000, 0x2000))
    {
        return TestResult::Fail("node_reg index 1");
    }
    if fdt::node_reg(&blob, "/soc/serial@7e201000", 1).is_some() {
        return TestResult::Fail("node_reg past the last entry");
    }
    if fdt::node_reg(&blob, "/soc/opaque/dev@10", 0).is_some() {
        return TestResult::Fail("bus without ranges must not translate");
    }
    if fdt::node_reg(&blob, "/soc/missing", 0).is_some() || fdt::node_reg(&blob, "soc", 0).is_some()
    {
        return TestResult::Fail("missing node or relative path");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_node_reg_by_path);
