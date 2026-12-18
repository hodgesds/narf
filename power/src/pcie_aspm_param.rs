// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/module/pcie_aspm/parameters/policy` (drivers/pci/pcie/aspm.c).
//!
//! The platform ASPM policy (#1849): `default` at boot leaves each
//! link's ASPM as firmware configured it; writing another policy
//! selects it in the bus layer and re-applies it to every
//! enumerated link, as `pcie_aspm_set_policy` does. The file reads
//! as `pcie_aspm_get_policy` prints it, current policy bracketed.

use alloc::string::String;

use narf_filesystem::FsError;

/// `policy_str`, in `aspm_policy` order.
const POLICIES: [&str; 4] = ["default", "performance", "powersave", "powersupersave"];

/// `pcie_aspm_get_policy`: every policy, the current one bracketed, each
/// followed by a space, then a newline.
pub fn policy_text() -> String {
    let mut out = String::new();
    let current = narf_bus::pci_express::aspm_policy().name();
    for p in POLICIES.iter() {
        if *p == current {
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
    narf_filesystem::sysfs::add_builtin_param_rw(
        "pcie_aspm",
        "policy",
        0o644,
        policy_text,
        |bytes| {
            // `pcie_aspm_set_policy`: parse the name, select it,
            // re-apply to every link. Unknown names are EINVAL,
            // as in Linux.
            let text = core::str::from_utf8(bytes).map_err(|_| FsError::InvalidData)?;
            let policy =
                narf_bus::pci_express::AspmPolicy::parse(text).ok_or(FsError::InvalidData)?;
            narf_bus::pci_express::set_aspm_policy(policy);
            narf_bus::pci_express::reapply_aspm_policy_all();
            Ok(())
        },
    );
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
        // A policy write selects it and the read side brackets
        // it; an unknown name is EINVAL and changes nothing.
        // Restore `default` afterwards: other fixtures share the
        // platform policy static.
        if p.attr_store("policy", b"powersave") != Some(Ok(()))
            || p.attr_show("policy").as_deref()
                != Some("default performance [powersave] powersupersave \n")
            || p.attr_store("policy", b"bogus") != Some(Err(narf_filesystem::FsError::InvalidData))
            || p.attr_store("policy", b"default") != Some(Ok(()))
            || p.attr_show("policy").as_deref()
                != Some("[default] performance powersave powersupersave \n")
        {
            return TestResult::Fail("policy write must select and bracket the policy");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/module-params", pcie_aspm_policy_param);
}
