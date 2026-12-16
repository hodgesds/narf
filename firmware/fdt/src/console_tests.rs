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
/// an alias, a disabled PL011 comes first in tree order, and the enabled
/// ones sit behind `/soc`'s `ranges`. Their `uartclk` comes from a clock
/// controller (`#clock-cells = 1`, no `clock-frequency`): the tree states
/// no rate, so none may be reported. The clock specifier values are
/// fixture placeholders — nothing interprets them.
fn pi_tree(stdout: &[u8]) -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[0x7e00_0000, 0, 0xfe00_0000, 0x0180_0000]);
    let uart2_reg = be(&[0x7e20_1400, 0x200]);
    let uart0_reg = be(&[0x7e20_1000, 0x200]);
    let uart3_reg = be(&[0x7e20_1600, 0x200]);
    let aux_reg = be(&[0x7e21_5040, 0x40]);
    // <&clocks uart> <&clocks apb>, phandle 0x10 below.
    let uart_clocks = be(&[0x10, 2, 0x10, 3]);
    let clock_names: &[u8] = b"uartclk\0apb_pclk\0";
    let clocks_phandle = be(&[0x10]);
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
                ("clocks", &uart_clocks[..]),
                ("clock-names", clock_names),
            ],
            children: &[],
        },
        TreeNode {
            name: "serial@7e201600",
            props: &[
                ("compatible", PL011),
                ("reg", &uart3_reg[..]),
                ("status", b"okay\0"),
                ("clocks", &uart_clocks[..]),
                ("clock-names", clock_names),
            ],
            children: &[],
        },
        TreeNode {
            name: "clocks@7e101000",
            props: &[
                ("compatible", b"brcm,bcm2835-cprman\0"),
                ("#clock-cells", &one[..]),
                ("phandle", &clocks_phandle[..]),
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

/// QEMU virt's shape: 2/2 cells, the PL011 at the root, named by path,
/// its `uartclk` a fixed clock stating 24 MHz. The second PL011 lists
/// `apb_pclk` first (fixture-only reversal) so the `uartclk` name, not
/// the position, has to pick the clock; the APB rate is a distinct
/// fixture value so a wrong pick cannot pass.
fn virt_tree(stdout: &[u8]) -> Vec<u8> {
    let two = be(&[2]);
    let zero = be(&[0]);
    let reg = be(&[0, 0x0900_0000, 0, 0x1000]);
    let other_reg = be(&[0, 0x0904_0000, 0, 0x1000]);
    let uartclk_phandle = be(&[0x20]);
    let apb_phandle = be(&[0x21]);
    let uartclk_hz = be(&[24_000_000]);
    let apb_hz = be(&[12_000_000]);
    let clocks = be(&[0x20, 0x21]);
    let clocks_reversed = be(&[0x21, 0x20]);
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
                props: &[
                    ("compatible", PL011),
                    ("reg", &reg[..]),
                    ("clocks", &clocks[..]),
                    ("clock-names", b"uartclk\0apb_pclk\0"),
                ],
                children: &[],
            },
            TreeNode {
                name: "pl011@9040000",
                props: &[
                    ("compatible", PL011),
                    ("reg", &other_reg[..]),
                    ("clocks", &clocks_reversed[..]),
                    ("clock-names", b"apb_pclk\0uartclk\0"),
                ],
                children: &[],
            },
            TreeNode {
                name: "uartclk",
                props: &[
                    ("compatible", b"fixed-clock\0"),
                    ("#clock-cells", &zero[..]),
                    ("clock-frequency", &uartclk_hz[..]),
                    ("phandle", &uartclk_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "apb-pclk",
                props: &[
                    ("compatible", b"fixed-clock\0"),
                    ("#clock-cells", &zero[..]),
                    ("clock-frequency", &apb_hz[..]),
                    ("phandle", &apb_phandle[..]),
                ],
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
    // The console node carries the clock only when the tree states it:
    // QEMU virt's fixed-clock uartclk, never an invented Pi rate.
    match fdt::console::stdout_pl011_node(&virt_tree(b"/pl011@9000000\0")) {
        Some(node) if node.clock_hz == Some(24_000_000) && node.size == 0x1000 => {}
        _ => return TestResult::Fail("QEMU console node clock from fixed-clock"),
    }
    match fdt::console::stdout_pl011_node(&pi_tree(b"serial0\0")) {
        Some(node) if node.clock_hz.is_none() && node.size == 0x200 => {}
        _ => return TestResult::Fail("Pi console node must not invent a clock"),
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_console_stdout_pl011);

fn smoke_fdt_console_stdout_mini_uart() -> TestResult {
    use fdt::console::{ConsoleKind, ConsoleNode};
    // The Pi default with Bluetooth on the PL011: stdout-path names
    // the mini-UART by alias. It resolves through /soc ranges, with
    // no clock rate invented for the aux clock.
    let want_aux = ConsoleNode {
        kind: ConsoleKind::Bcm2835Aux,
        base: 0xfe21_5040,
        size: 0x40,
        clock_hz: None,
    };
    if fdt::console::stdout_console_node(&pi_tree(b"serial1:115200n8\0")) != Some(want_aux) {
        return TestResult::Fail("stdout-path alias to the mini-UART");
    }
    if fdt::console::stdout_console_node(&pi_tree(b"/soc/serial@7e215040\0")) != Some(want_aux) {
        return TestResult::Fail("stdout-path path to the mini-UART");
    }
    // Naming the PL011 still picks the PL011, and an unusable named
    // node (the disabled uart2) falls back to the first enabled
    // PL011 — never to the unnamed mini-UART.
    for stdout in [&b"serial0\0"[..], b"/soc/serial@7e201400\0", b"/nowhere\0"] {
        match fdt::console::stdout_console_node(&pi_tree(stdout)) {
            Some(node)
                if node.kind == ConsoleKind::Pl011
                    && node.base == 0xfe20_1000
                    && node.clock_hz.is_none() => {}
            _ => return TestResult::Fail("PL011 console / fallback selection"),
        }
    }
    // QEMU virt keeps its stated fixed-clock rate through the
    // family-agnostic lookup.
    match fdt::console::stdout_console_node(&virt_tree(b"/pl011@9000000\0")) {
        Some(node)
            if node.kind == ConsoleKind::Pl011
                && node.base == 0x0900_0000
                && node.clock_hz == Some(24_000_000) => {}
        _ => return TestResult::Fail("QEMU virt console node"),
    }
    let bare = build_rooted(&[], &[]);
    if fdt::console::stdout_console_node(&bare).is_some() {
        return TestResult::Fail("a tree without a UART");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_console_stdout_mini_uart);

fn smoke_fdt_pl011_nodes_enumeration() -> TestResult {
    use fdt::console::Pl011Node;
    let blank = Pl011Node {
        base: 0,
        size: 0,
        clock_hz: None,
        clock: None,
    };
    // Pi 4 shape: the disabled PL011 and the mini UART are skipped, the
    // enabled pair comes back translated through /soc in tree order,
    // with no clock rate stated.
    let mut out = [blank; 4];
    let n = fdt::console::pl011_nodes(&pi_tree(b"serial1:115200n8\0"), &mut out);
    if n != 2
        || out[0].base != 0xfe20_1000
        || out[1].base != 0xfe20_1600
        || out[..n].iter().any(|node| node.clock_hz.is_some())
        // The uartclk specifier is recorded for clock-framework
        // resolution even though the tree states no rate: the
        // fixture's <&clocks 2> entry, picked by name.
        || out[..n].iter().any(|node| node.clock != Some((0x10, 2)))
    {
        return TestResult::Fail("Pi 4 PL011 enumeration through /soc ranges");
    }
    // Capacity caps the enumeration instead of overflowing it.
    let mut one = [blank; 1];
    if fdt::console::pl011_nodes(&pi_tree(b"serial0\0"), &mut one) != 1
        || one[0].base != 0xfe20_1000
    {
        return TestResult::Fail("PL011 enumeration respects output capacity");
    }
    // QEMU virt shape: both PL011s, each with the fixed-clock uartclk
    // rate picked by name (the second lists apb_pclk first).
    let mut out = [blank; 4];
    let n = fdt::console::pl011_nodes(&virt_tree(b"/pl011@9000000\0"), &mut out);
    if n != 2
        || out[0].base != 0x0900_0000
        || out[1].base != 0x0904_0000
        || out[..n]
            .iter()
            .any(|node| node.clock_hz != Some(24_000_000))
        // Both nodes resolve uartclk to the same fixed-clock
        // provider (phandle 0x20, no specifier cells), the second
        // by name despite listing apb_pclk first.
        || out[..n].iter().any(|node| node.clock != Some((0x20, 0)))
    {
        return TestResult::Fail("QEMU virt PL011 enumeration with uartclk");
    }
    let bare = build_rooted(&[], &[]);
    if fdt::console::pl011_nodes(&bare, &mut out) != 0 {
        return TestResult::Fail("a tree without a PL011 enumerates none");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_pl011_nodes_enumeration);
