// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux device placement: drivers/base/core.c (get_device_parent,
// device_add_class_symlinks).
// Linux kernel credits: see LICENSES.md.

//! A class device with a parent device: its directory, its three links.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::sysfs::get_root;

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

/// `<parent>/<class>/<name>`, `device` / `subsystem` links and the
/// `/sys/class/<class>/<name>` link, all relative; a second call returns
/// the same directory.
fn smoke_sysfs_class_device_with_parent() -> TestResult {
    let devices = get_or_create_child(&get_root(), "devices");
    let parent = get_or_create_child(&devices, "narf-class-glue-test");
    let node = class_device_with_parent(&parent, "power_supply", "NARFTBAT");
    let class = class_register("power_supply");
    let r = (|| {
        check(
            node.path() == "/sys/devices/narf-class-glue-test/power_supply/NARFTBAT",
            "class device not in <parent>/<class>/",
        )?;
        check(
            node.get_symlink("device").as_deref() == Some("../../../narf-class-glue-test"),
            "device link",
        )?;
        check(
            node.get_symlink("subsystem").as_deref() == Some("../../../../class/power_supply"),
            "subsystem link",
        )?;
        check(
            class.get_symlink("NARFTBAT").as_deref()
                == Some("../../devices/narf-class-glue-test/power_supply/NARFTBAT"),
            "/sys/class link",
        )?;
        check(
            Arc::ptr_eq(
                &node,
                &class_device_with_parent(&parent, "power_supply", "NARFTBAT"),
            ),
            "second call made another directory",
        )?;
        Ok(())
    })();
    class.remove_symlink("NARFTBAT");
    devices.remove_child("narf-class-glue-test");
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "filesystem/sysfs_class",
    smoke_sysfs_class_device_with_parent
);
