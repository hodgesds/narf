// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the discovery of the PMUs in a devicetree and in the MADT.

use alloc::vec::Vec;

use narf_arch::aarch64::pmu_events::CacheMap;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::cpumask::CpuMask;

use super::pmu_probe::{acpi_pmus, dt_pmus, AcpiCpu, FwPmu};

fn cells(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

/// The properties of a node of the tree.
type Props<'a> = [(&'a str, &'a [u8])];

/// The PMUs of a tree with four CPUs, whose MPIDRs are 0, 1, 0x100 and 0x101
/// (phandles 0x10 to 0x13), a GICv3 with the partitions 0x20 (CPUs 0 and 1)
/// and 0x21 (CPUs 2 and 3), and `nodes` below the root.
fn pmus_of(nodes: &[(&str, &Props<'_>)]) -> Vec<FwPmu> {
    let gic = cells(&[1]);
    let four = cells(&[4]);
    let one = cells(&[1]);
    let zero = cells(&[0]);
    let regs: Vec<_> = [0, 1, 0x100, 0x101].map(|mpidr| cells(&[mpidr])).into();
    let phandles: Vec<_> = [0x10, 0x11, 0x12, 0x13, 0x20, 0x21]
        .map(|phandle| cells(&[phandle]))
        .into();
    let little = cells(&[0x10, 0x11]);
    let big = cells(&[0x12, 0x13]);
    let cpu_props: Vec<[(&str, &[u8]); 2]> = regs
        .iter()
        .zip(&phandles)
        .map(|(reg, phandle)| [("reg", &reg[..]), ("phandle", &phandle[..])])
        .collect();
    let cpu_nodes: Vec<TreeNode<'_>> = ["cpu@0", "cpu@1", "cpu@100", "cpu@101"]
        .into_iter()
        .zip(&cpu_props)
        .map(|(name, props)| TreeNode {
            name,
            props,
            children: &[],
        })
        .collect();
    let base = [
        TreeNode {
            name: "cpus",
            props: &[("#address-cells", &one[..]), ("#size-cells", &zero[..])],
            children: &cpu_nodes,
        },
        TreeNode {
            name: "interrupt-controller@8000000",
            props: &[
                ("#interrupt-cells", &four[..]),
                ("interrupt-controller", &[]),
                ("phandle", &gic[..]),
            ],
            children: &[TreeNode {
                name: "ppi-partitions",
                props: &[],
                children: &[
                    TreeNode {
                        name: "interrupt-partition-0",
                        props: &[("affinity", &little[..]), ("phandle", &phandles[4][..])],
                        children: &[],
                    },
                    TreeNode {
                        name: "interrupt-partition-1",
                        props: &[("affinity", &big[..]), ("phandle", &phandles[5][..])],
                        children: &[],
                    },
                ],
            }],
        },
    ];
    let mut children: Vec<TreeNode<'_>> = nodes
        .iter()
        .map(|&(name, props)| TreeNode {
            name,
            props,
            children: &[],
        })
        .collect();
    children.extend(base);
    let blob = build_rooted(&[("interrupt-parent", &gic[..])], &children);
    dt_pmus(&blob, CpuMask::first_n(4), |aff| {
        [0, 1, 0x100, 0x101].iter().position(|&own| own == aff)
    })
}

/// One PMU as (CPUs, has an interrupt, interrupt of each CPU).
fn is(pmu: &FwPmu, name: &str, cpus: u64, has_irq: bool, irqs: &[(usize, u32)]) -> bool {
    pmu.name == name
        && pmu.cpus == CpuMask::from_u64(cpus)
        && pmu.has_irq == has_irq
        && pmu.irqs == irqs
}

/// `pmu_parse_irqs` for interrupts per CPU: a PPI of all CPUs, one PMU for
/// each GIC partition, and a node with no interrupt.
fn smoke_pmu_dt_ppi() -> TestResult {
    let ppi7 = cells(&[1, 7, 4, 0]);
    let all = pmus_of(&[(
        "pmu",
        &[
            ("compatible", b"arm,cortex-a53-pmu\0arm,armv8-pmuv3\0"),
            ("interrupts", &ppi7[..]),
        ],
    )]);
    if all.len() != 1
        || !is(
            &all[0],
            "armv8_cortex_a53",
            0xf,
            true,
            &[(0, 23), (1, 23), (2, 23), (3, 23)],
        )
        || all[0].cache_map != CacheMap::A53
    {
        return TestResult::Fail("a PPI is not the interrupt of every CPU");
    }

    let (little, big) = (cells(&[1, 7, 4, 0x20]), cells(&[1, 7, 4, 0x21]));
    let two = pmus_of(&[
        (
            "pmu-a53",
            &[
                ("compatible", b"arm,cortex-a53-pmu\0"),
                ("interrupts", &little[..]),
            ],
        ),
        (
            "pmu-a72",
            &[
                ("compatible", b"arm,cortex-a72-pmu\0"),
                ("interrupts", &big[..]),
            ],
        ),
    ]);
    if two.len() != 2
        || !is(&two[0], "armv8_cortex_a53", 0x3, true, &[(0, 23), (1, 23)])
        || !is(&two[1], "armv8_cortex_a72", 0xc, true, &[(2, 23), (3, 23)])
    {
        return TestResult::Fail("the PMUs of two CPU types do not have their own CPUs");
    }

    let none = pmus_of(&[("pmu", &[("compatible", b"arm,armv8-pmuv3\0")])]);
    if none.len() != 1 || !is(&none[0], "armv8_pmuv3", 0xf, false, &[]) {
        return TestResult::Fail("a PMU without an interrupt is not one that cannot sample");
    }
    let disabled = pmus_of(&[(
        "pmu",
        &[
            ("compatible", b"arm,armv8-pmuv3\0"),
            ("status", b"disabled\0"),
            ("interrupts", &ppi7[..]),
        ],
    )]);
    if !disabled.is_empty() {
        return TestResult::Fail("a disabled PMU node registers a PMU");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/pmu", smoke_pmu_dt_ppi);

/// `pmu_parse_irqs` for shared interrupts: one for each CPU, which
/// `interrupt-affinity` names, and the mixtures it refuses.
fn smoke_pmu_dt_spi() -> TestResult {
    let pmu = |interrupts: &[u32], affinity: Option<&[u32]>| {
        let interrupts = cells(interrupts);
        let affinity = affinity.map(cells);
        let mut props: Vec<(&str, &[u8])> = alloc::vec![
            ("compatible", &b"arm,cortex-a72-pmu\0"[..]),
            ("interrupts", &interrupts[..]),
        ];
        if let Some(affinity) = &affinity {
            props.push(("interrupt-affinity", &affinity[..]));
        }
        pmus_of(&[("pmu", &props[..])])
    };
    let spis = [0, 50, 4, 0, 0, 51, 4, 0];
    let placed = pmu(&spis, Some(&[0x13, 0x12]));
    if placed.len() != 1
        || !is(
            &placed[0],
            "armv8_cortex_a72",
            0xc,
            true,
            &[(3, 82), (2, 83)],
        )
    {
        return TestResult::Fail("interrupt-affinity does not place the SPIs");
    }
    let guessed = pmu(&spis, None);
    if guessed.len() != 1
        || !is(
            &guessed[0],
            "armv8_cortex_a72",
            0x3,
            true,
            &[(0, 82), (1, 83)],
        )
    {
        return TestResult::Fail("SPIs without an affinity are not those of the CPUs in order");
    }
    if !pmu(&spis, Some(&[0x10, 0x10])).is_empty() {
        return TestResult::Fail("two SPIs for one CPU are taken");
    }
    if !pmu(&[1, 7, 4, 0, 0, 51, 4, 0], None).is_empty()
        || !pmu(&[1, 7, 4, 0, 1, 8, 4, 0], None).is_empty()
    {
        return TestResult::Fail("a PPI among other interrupts is taken");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/pmu", smoke_pmu_dt_spi);

/// `arm_pmu_acpi_probe`: the CPUs of one model make one PMU, and the MADT's
/// performance interrupt is each CPU's.
fn smoke_pmu_acpi_groups_by_model() -> TestResult {
    let cpu = |cpu: usize, midr: u32, gsi: u32| AcpiCpu { cpu, midr, gsi };
    const LITTLE: u32 = 0x410f_d034;
    const BIG: u32 = 0x410f_d083;
    let pmus = acpi_pmus(&[
        cpu(0, LITTLE, 23),
        cpu(1, BIG, 40),
        cpu(2, LITTLE, 23),
        cpu(3, BIG, 41),
    ]);
    if pmus.len() != 2
        || !is(&pmus[0], "armv8_pmuv3", 0x5, true, &[(0, 23), (2, 23)])
        || !is(&pmus[1], "armv8_pmuv3", 0xa, true, &[(1, 40), (3, 41)])
    {
        return TestResult::Fail("the CPUs are not grouped by their model");
    }
    // A GSI of 0 is none, and a PPI has the same number on every CPU.
    let odd = acpi_pmus(&[cpu(0, LITTLE, 0), cpu(1, LITTLE, 23), cpu(2, LITTLE, 24)]);
    if odd.len() != 1 || !is(&odd[0], "armv8_pmuv3", 0x7, true, &[(1, 23)]) {
        return TestResult::Fail("an interrupt the MADT does not give, or gives wrong, is used");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/pmu", smoke_pmu_acpi_groups_by_model);

/// The CPU this runs on has the PMU and the interrupt that its firmware
/// describes: on QEMU's `virt` one PMU whose interrupt is PPI 7.
fn smoke_pmu_registered_for_this_cpu() -> TestResult {
    use narf_arch::aarch64::pmu;
    if !pmu::available() {
        return TestResult::Skip("PMUv3 not exposed by this CPU");
    }
    let cpu = narf_lib::percpu::current_cpu();
    let Some(own) = pmu::pmus().find(|pmu| pmu.cpus.contains(cpu)) else {
        return TestResult::Skip("firmware describes no PMU");
    };
    if own.has_irq && super::gic::pmu_irq(cpu).is_none() {
        return TestResult::Fail("the interrupt of the PMU was not recorded");
    }
    if own.type_ <= 8 || pmu::pmu_by_type(own.type_).map(|pmu| &pmu.name) != Some(&own.name) {
        return TestResult::Fail("the type of the PMU does not name it");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/pmu", smoke_pmu_registered_for_this_cpu);
