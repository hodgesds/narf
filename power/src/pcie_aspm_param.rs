// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/module/pcie_aspm/parameters/policy` (drivers/pci/pcie/aspm.c).
//!
//! NARF leaves each link's ASPM as firmware configured it; only drivers
//! that need a link out of L0s/L1 touch their own function's field
//! (`narf_bus::module_pcie_aspm`). That is Linux's `default` policy with
//! the OS not in control of ASPM (`aspm_disabled`), so the file reads as
//! `pcie_aspm_get_policy` prints it and every write fails with EPERM, as
//! `pcie_aspm_set_policy` does then.

use alloc::string::String;

use narf_filesystem::FsError;

/// `policy_str`, in `aspm_policy` order.
const POLICIES: [&str; 4] = ["default", "performance", "powersave", "powersupersave"];
/// `aspm_policy`: `POLICY_DEFAULT`.
const POLICY: usize = 0;

/// `pcie_aspm_get_policy`: every policy, the current one bracketed, each
/// followed by a space, then a newline.
pub fn policy_text() -> String {
    let mut out = String::new();
    for (i, p) in POLICIES.iter().enumerate() {
        if i == POLICY {
            out.push('[');
            out.push_str(p);
            out.push_str("] ");
        } else {
            out.push_str(p);
            out.push(' ');
        }
    }
    out.push('\n');
    out
}

/// Publish the parameter (`module_param_call(policy, ..., 0644)`).
pub fn install() {
    narf_filesystem::sysfs::add_builtin_param_rw("pcie_aspm", "policy", 0o644, policy_text, |_| {
        // pcie_aspm_set_policy with aspm_disabled.
        Err(FsError::OperationNotPermitted)
    });
}

#[cfg(feature = "kernel-test")]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn pcie_aspm_policy_param() -> TestResult {
        super::install();
        let Some(p) = narf_filesystem::sysfs::find_module_kobject("pcie_aspm")
            .and_then(|k| k.get_child("parameters"))
        else {
            return TestResult::Fail("no /sys/module/pcie_aspm/parameters");
        };
        if p.attr_show("policy").as_deref()
            != Some("[default] performance powersave powersupersave \n")
            || p.attr_mode("policy") != Some(0o644)
        {
            return TestResult::Fail("policy differs from pcie_aspm_get_policy");
        }
        for w in ["powersave", "default", "bogus"] {
            if p.attr_store("policy", w.as_bytes())
                != Some(Err(narf_filesystem::FsError::OperationNotPermitted))
            {
                return TestResult::Fail("policy writes must be EPERM without ASPM control");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("power/module-params", pcie_aspm_policy_param);
}
