// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF per-CPU policy: arch/src/speculation.rs. Linux CPU vulnerability ABI:
// drivers/base/cpu.c and arch/x86/kernel/cpu/bugs.c. See LICENSES.md.

//! Linux CPU vulnerability ABI consumed by util-linux lscpu.
//! Each read samples the current online set and published register readbacks.

use super::{get_or_create_child, kobject_add_attr, Kobject};
use alloc::sync::Arc;
use narf_arch::speculation::{x86_controls, X86Controls};

#[derive(Clone, Copy)]
enum Vulnerability {
    SpectreV2,
    StoreBypass,
}

impl Vulnerability {
    fn describe(self, controls: X86Controls) -> &'static str {
        if controls == X86Controls::default() {
            return "Unknown: NARF baseline disabled, CPU susceptibility unassessed\n";
        }
        match self {
            Self::SpectreV2 if controls.auto_ibrs && controls.stibp => {
                "Mitigation: AMD Automatic IBRS; IBPB: disabled; STIBP: always-on\n"
            }
            Self::SpectreV2 if controls.auto_ibrs => {
                "Mitigation: AMD Automatic IBRS; IBPB: disabled; STIBP: unverified\n"
            }
            // Asserting legacy IBRS once cannot establish kernel-entry protection.
            Self::SpectreV2 if controls.ibrs && controls.stibp => {
                "Unknown: IBRS enabled, kernel-entry protection unverified; STIBP: always-on\n"
            }
            Self::SpectreV2 if controls.ibrs => {
                "Unknown: IBRS enabled, kernel-entry protection unverified\n"
            }
            Self::SpectreV2 => "Unknown: no verified kernel branch prediction mitigation\n",
            Self::StoreBypass if controls.ssbd => "Mitigation: Speculative Store Bypass disabled\n",
            Self::StoreBypass => {
                "Unknown: no verified SSBD mitigation, CPU susceptibility unassessed\n"
            }
        }
    }

    fn status(self, mut online: u64, get: impl Fn(usize) -> Option<X86Controls>) -> &'static str {
        let mut result = None;
        while online != 0 {
            let cpu = online.trailing_zeros() as usize;
            online &= online - 1;
            let Some(controls) = get(cpu) else {
                return "Unknown: controls unverified on one or more online CPUs\n";
            };
            let current = self.describe(controls);
            if result.is_some_and(|prior| prior != current) {
                return "Unknown: mitigation state differs across online CPUs\n";
            }
            result = Some(current);
        }
        result.unwrap_or("Unknown: no online CPUs\n")
    }
}

pub(super) fn populate(cpu_dir: &Arc<Kobject>, online_mask: fn() -> u64) {
    let dir = get_or_create_child(cpu_dir, "vulnerabilities");
    for (name, issue) in [
        ("spectre_v2", Vulnerability::SpectreV2),
        ("spec_store_bypass", Vulnerability::StoreBypass),
    ] {
        kobject_add_attr(&dir, name, move || {
            issue.status(online_mask(), x86_controls).into()
        });
    }
}

fn smoke_sysfs_vulnerability_reports() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let enabled = X86Controls {
        auto_ibrs: true,
        stibp: true,
        ssbd: true,
        ibrs: false,
    };
    let disabled = X86Controls::default();
    let get = |cpu| match cpu {
        0 | 3 => Some(enabled),
        2 => Some(disabled),
        _ => None,
    };
    if Vulnerability::SpectreV2.status(0b1001, get)
        != "Mitigation: AMD Automatic IBRS; IBPB: disabled; STIBP: always-on\n"
        || Vulnerability::StoreBypass.status(0b1001, get)
            != "Mitigation: Speculative Store Bypass disabled\n"
    {
        return TestResult::Fail("offline CPUs affected a vulnerability result");
    }
    for mask in [0, 0b0011, 0b1101] {
        if !Vulnerability::SpectreV2
            .status(mask, get)
            .starts_with("Unknown")
            || !Vulnerability::StoreBypass
                .status(mask, get)
                .starts_with("Unknown")
        {
            return TestResult::Fail("empty, unknown or mixed CPU set reported a mitigation");
        }
    }
    let root = Kobject::new_root("cpu");
    populate(&root, || 1);
    let Some(dir) = root.get_child("vulnerabilities") else {
        return TestResult::Fail("missing Linux vulnerabilities directory");
    };
    for name in ["spectre_v2", "spec_store_bypass"] {
        if !dir.attr_show(name).is_some_and(|v| v.ends_with('\n')) {
            return TestResult::Fail("missing Linux vulnerability status line");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/lscpu", smoke_sysfs_vulnerability_reports);
