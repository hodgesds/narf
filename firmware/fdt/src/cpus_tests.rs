// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/cpus` enable-method smokes (`cpus::enable_method`).

extern crate alloc;
use crate as fdt;
use crate::cpus::EnableMethod;
use crate::pci::tests::{build_rooted, TreeNode};
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

const CPU: &[u8] = b"cpu\0";
const SPIN: &[u8] = b"spin-table\0";

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// A Raspberry Pi 4 shaped `/cpus`: one-cell `reg`, spin tables at
/// 0xd8.. with 64-bit `cpu-release-addr`, a `cpu-map` child that is not a
/// CPU, CPU 3 with a zero release address and CPU 2 with a 32-bit one.
fn pi_cpus() -> Vec<u8> {
    let one = be(&[1]);
    let zero = be(&[0]);
    let r = [be(&[0]), be(&[1]), be(&[2]), be(&[3])];
    let rel0 = be(&[0, 0xd8]);
    let rel1 = be(&[0, 0xe0]);
    let rel2_short = be(&[0xe8]);
    let rel3_zero = be(&[0, 0]);
    let cpus = [
        TreeNode {
            name: "cpu-map",
            props: &[("reg", &r[1][..])],
            children: &[],
        },
        TreeNode {
            name: "cpu@0",
            props: &[
                ("device_type", CPU),
                ("reg", &r[0][..]),
                ("enable-method", SPIN),
                ("cpu-release-addr", &rel0[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "cpu@1",
            props: &[
                ("device_type", CPU),
                ("reg", &r[1][..]),
                ("enable-method", SPIN),
                ("cpu-release-addr", &rel1[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "cpu@2",
            props: &[
                ("device_type", CPU),
                ("reg", &r[2][..]),
                ("enable-method", SPIN),
                ("cpu-release-addr", &rel2_short[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "cpu@3",
            props: &[
                ("device_type", CPU),
                ("reg", &r[3][..]),
                ("enable-method", SPIN),
                ("cpu-release-addr", &rel3_zero[..]),
            ],
            children: &[],
        },
    ];
    build_rooted(
        &[],
        &[TreeNode {
            name: "cpus",
            props: &[("#address-cells", &one[..]), ("#size-cells", &zero[..])],
            children: &cpus,
        }],
    )
}

/// A QEMU virt shaped `/cpus`: two-cell `reg`, PSCI, and an Aff1 CPU
/// (`cpu@16` is MPIDR 0x100) plus one with no method.
fn virt_cpus() -> Vec<u8> {
    let two = be(&[2]);
    let zero = be(&[0]);
    let r0 = be(&[0, 0]);
    let r16 = be(&[0, 0x100]);
    let r17 = be(&[0, 0x101]);
    let cpus = [
        TreeNode {
            name: "cpu@0",
            props: &[
                ("device_type", CPU),
                ("reg", &r0[..]),
                ("enable-method", b"psci\0"),
            ],
            children: &[],
        },
        TreeNode {
            name: "cpu@16",
            props: &[
                ("device_type", CPU),
                ("reg", &r16[..]),
                ("enable-method", b"psci\0"),
            ],
            children: &[],
        },
        TreeNode {
            name: "cpu@17",
            props: &[("device_type", CPU), ("reg", &r17[..])],
            children: &[],
        },
    ];
    build_rooted(
        &[],
        &[TreeNode {
            name: "cpus",
            props: &[("#address-cells", &two[..]), ("#size-cells", &zero[..])],
            children: &cpus,
        }],
    )
}

fn smoke_fdt_cpus_enable_method() -> TestResult {
    let method = fdt::cpus::enable_method;
    let pi = pi_cpus();
    if method(&pi, 0)
        != Some(EnableMethod::SpinTable {
            release_addr: Some(0xd8),
        })
    {
        return TestResult::Fail("Pi CPU 0 spin table at 0xd8");
    }
    // MPIDR bit 31 (RES1) and the MT/U bits are outside the HWID mask.
    if method(&pi, 0x8000_0001)
        != Some(EnableMethod::SpinTable {
            release_addr: Some(0xe0),
        })
    {
        return TestResult::Fail("Pi CPU 1 matched under the HWID mask");
    }
    if method(&pi, 2) != Some(EnableMethod::SpinTable { release_addr: None }) {
        return TestResult::Fail("a 32-bit cpu-release-addr is not one");
    }
    if method(&pi, 3) != Some(EnableMethod::SpinTable { release_addr: None }) {
        return TestResult::Fail("a zero cpu-release-addr is not one");
    }
    if method(&pi, 4).is_some() {
        return TestResult::Fail("no such CPU");
    }
    let virt = virt_cpus();
    if method(&virt, 0x100) != Some(EnableMethod::Psci) {
        return TestResult::Fail("virt Aff1 CPU via two-cell reg");
    }
    if method(&virt, 0x101) != Some(EnableMethod::Other) {
        return TestResult::Fail("a CPU without enable-method");
    }
    if method(&build_rooted(&[], &[]), 0).is_some() {
        return TestResult::Fail("a tree without /cpus");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_cpus_enable_method);

/// The release words the boot path must reserve before donating the
/// low RAM that holds them: exactly the usable spin-table addresses,
/// in tree order, and overflow reported instead of truncated.
fn smoke_fdt_cpus_spin_table_release_addrs() -> TestResult {
    let pi = pi_cpus();
    let mut out = [0u64; 4];
    if fdt::cpus::copy_spin_table_release_addrs(&pi, &mut out) != Some(2)
        || out[..2] != [0xd8, 0xe0]
    {
        return TestResult::Fail("Pi spin-table release addresses not enumerated");
    }
    let mut one = [0u64; 1];
    if fdt::cpus::copy_spin_table_release_addrs(&pi, &mut one).is_some() {
        return TestResult::Fail("release-address overflow was truncated, not reported");
    }
    let virt = virt_cpus();
    if fdt::cpus::copy_spin_table_release_addrs(&virt, &mut out) != Some(0) {
        return TestResult::Fail("PSCI tree reported spin-table release addresses");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_cpus_spin_table_release_addrs);
