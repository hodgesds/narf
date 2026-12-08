// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/module/snd_hda_intel/parameters/`: the HDA controller's
//! power-save knobs (sound/hda/controllers/intel.c), both `0644`:
//!
//! - `power_save`: the autosuspend delay in seconds, 0 to keep the
//!   controller up (`param_set_xint` applies a change to every probed
//!   controller, and 0 wakes one that is parked);
//! - `power_save_controller`: whether the autosuspend may reset the
//!   controller too, not only suspend its codecs (`azx_runtime_idle`).

use alloc::format;

use narf_filesystem::sysfs::{
    add_builtin_param_rw, param_bool_text, param_set_bool, param_set_int,
};

use crate::hda;

/// Publish the parameters.
pub fn register() {
    add_builtin_param_rw(
        "snd_hda_intel",
        "power_save",
        0o644,
        || format!("{}\n", hda::power_save()),
        |buf| {
            hda::set_power_save(param_set_int(buf)?);
            Ok(())
        },
    );
    add_builtin_param_rw(
        "snd_hda_intel",
        "power_save_controller",
        0o644,
        || param_bool_text(hda::power_save_controller()),
        |buf| {
            hda::set_power_save_controller(param_set_bool(buf)?);
            Ok(())
        },
    );
}

#[cfg(feature = "kernel-test")]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use crate::hda;

    fn snd_hda_intel_power_save_params() -> TestResult {
        super::register();
        let Some(p) = narf_filesystem::sysfs::find_module_kobject("snd_hda_intel")
            .and_then(|k| k.get_child("parameters"))
        else {
            return TestResult::Fail("no /sys/module/snd_hda_intel/parameters");
        };
        let (saved, saved_ctl) = (hda::power_save(), hda::power_save_controller());
        let r = (|| {
            if p.attr_show("power_save") != Some(alloc::format!("{saved}\n"))
                || p.attr_mode("power_save") != Some(0o644)
            {
                return Err("power_save does not show the driver's delay");
            }
            if p.attr_store("power_save", b"5\n") != Some(Ok(()))
                || hda::power_save() != 5
                || p.attr_show("power_save").as_deref() != Some("5\n")
            {
                return Err("power_save store did not reach the driver");
            }
            if p.attr_store("power_save", b"five")
                != Some(Err(narf_filesystem::FsError::InvalidData))
            {
                return Err("power_save accepted a non-number");
            }
            if p.attr_store("power_save_controller", b"N") != Some(Ok(()))
                || hda::power_save_controller()
                || p.attr_show("power_save_controller").as_deref() != Some("N\n")
            {
                return Err("power_save_controller=N not applied");
            }
            if p.attr_store("power_save_controller", b"1") != Some(Ok(()))
                || p.attr_show("power_save_controller").as_deref() != Some("Y\n")
            {
                return Err("power_save_controller=1 not applied");
            }
            Ok(())
        })();
        hda::set_power_save(saved);
        hda::set_power_save_controller(saved_ctl);
        match r {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    kernel_test_in!("audio/hda-params", snd_hda_intel_power_save_params);
}
