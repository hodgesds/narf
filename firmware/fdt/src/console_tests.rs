// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Boot console lookup smokes (`console::stdout_pl011`).

extern crate alloc;
use crate as fdt;
use crate::pci::tests::{build_rooted, TreeNode};
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

const PL011: &[u8] = b"arm,pl011\0arm,primecell\0";

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// A Raspberry Pi 4 shaped tree: `stdout-path` names the mini UART through
/// an alias, a disabled PL011 comes first in tree order, and the enabled one
/// sits behind `/soc`'s `ranges`.
fn pi_tree(stdout: &[u8]) -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[0x7e00_0000, 0, 0xfe00_0000, 0x0180_0000]);
    let uart2_reg = be(&[0x7e20_1400, 0x200]);
    let uart0_reg = be(&[0x7e20_1000, 0x200]);
    let aux_reg = be(&[0x7e21_5040, 0x40]);
    let soc_children = [
        TreeNode {
            name: "serial@7e201400",
            props: &[
                ("compatible", PL011),
                ("reg", &uart2_reg[..]),
                ("status", b"disabled\0"),
            ],
            children: &[],
        },
        TreeNode {
            name: "serial@7e201000",
            props: &[
                ("compatible", PL011),
                ("reg", &uart0_reg[..]),
                ("status", b"okay\0"),
            ],
            children: &[],
        },
        TreeNode {
            name: "serial@7e215040",
            props: &[
                ("compatible", b"brcm,bcm2835-aux-uart\0"),
                ("reg", &aux_reg[..]),
            ],
            children: &[],
        },
    ];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "aliases",
                props: &[
                    ("serial0", b"/soc/serial@7e201000\0"),
                    ("serial1", b"/soc/serial@7e215040\0"),
                ],
                children: &[],
            },
            TreeNode {
                name: "chosen",
                props: &[("stdout-path", stdout)],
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
        ],
    )
}

/// QEMU virt's shape: 2/2 cells, the PL011 at the root, named by path.
fn virt_tree(stdout: &[u8]) -> Vec<u8> {
    let two = be(&[2]);
    let reg = be(&[0, 0x0900_0000, 0, 0x1000]);
    let other_reg = be(&[0, 0x0904_0000, 0, 0x1000]);
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &two[..])],
        &[
            TreeNode {
                name: "chosen",
                props: &[("stdout-path", stdout)],
                children: &[],
            },
            TreeNode {
                name: "aliases",
                props: &[("serial1", b"/pl011@9040000\0")],
                children: &[],
            },
            TreeNode {
                name: "pl011@9000000",
                props: &[("compatible", PL011), ("reg", &reg[..])],
                children: &[],
            },
            TreeNode {
                name: "pl011@9040000",
                props: &[("compatible", PL011), ("reg", &other_reg[..])],
                children: &[],
            },
        ],
    )
}

fn smoke_fdt_console_stdout_pl011() -> TestResult {
    let console = fdt::console::stdout_pl011;
    if console(&virt_tree(b"/pl011@9000000\0")) != Some(0x0900_0000) {
        return TestResult::Fail("stdout-path by full path");
    }
    if console(&virt_tree(b"serial1:115200n8\0")) != Some(0x0904_0000) {
        return TestResult::Fail("stdout-path by alias, options stripped");
    }
    if console(&virt_tree(b"/nowhere\0")) != Some(0x0900_0000) {
        return TestResult::Fail("missing stdout node falls back to the first PL011");
    }
    // The Pi's firmware names the mini UART: fall back past it, past the
    // disabled PL011, to uart0 translated through /soc.
    if console(&pi_tree(b"serial1:115200n8\0")) != Some(0xfe20_1000) {
        return TestResult::Fail("Pi 4 fallback to the enabled PL011");
    }
    if console(&pi_tree(b"serial0\0")) != Some(0xfe20_1000) {
        return TestResult::Fail("Pi 4 alias to the PL011");
    }
    let bare = build_rooted(&[], &[]);
    if console(&bare).is_some() {
        return TestResult::Fail("a tree without a PL011");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_console_stdout_pl011);
