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
    let Some(node) = class_device_with_parent(&parent, "power_supply", "NARFTBAT") else {
        devices.remove_child("narf-class-glue-test");
        return TestResult::Fail("class device refused");
    };
    let class = class_register("power_supply");
    let other = get_or_create_child(&devices, "narf-class-glue-other");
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
            class_device_with_parent(&parent, "power_supply", "NARFTBAT")
                .is_some_and(|again| Arc::ptr_eq(&node, &again)),
            "second call made another directory",
        )?;
        check(
            class_device_with_parent(&other, "power_supply", "NARFTBAT").is_none(),
            "a second device of the same name in the class",
        )?;
        Ok(())
    })();
    class.remove_symlink("NARFTBAT");
    devices.remove_child("narf-class-glue-test");
    devices.remove_child("narf-class-glue-other");
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "filesystem/sysfs_class",
    smoke_sysfs_class_device_with_parent
);

/// A parentless class device: `/sys/devices/virtual/<class>/<name>`, no
/// `device` link.
fn smoke_sysfs_class_device_virtual() -> TestResult {
    let class = class_register("thermal");
    let r = (|| {
        let node = class_device_virtual("thermal", "narf_glue_zone").ok_or("refused")?;
        check(
            node.path() == "/sys/devices/virtual/thermal/narf_glue_zone",
            "parentless class device not under /sys/devices/virtual",
        )?;
        check(
            node.get_symlink("device").is_none(),
            "device link without a parent",
        )?;
        check(
            node.get_symlink("subsystem").as_deref() == Some("../../../../class/thermal"),
            "subsystem link",
        )?;
        check(
            class.get_symlink("narf_glue_zone").as_deref()
                == Some("../../devices/virtual/thermal/narf_glue_zone"),
            "/sys/class link",
        )?;
        Ok(())
    })();
    class.remove_symlink("narf_glue_zone");
    if let Some(glue) = get_root()
        .get_child("devices")
        .and_then(|d| d.get_child("virtual"))
        .and_then(|v| v.get_child("thermal"))
    {
        glue.remove_child("narf_glue_zone");
    }
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("filesystem/sysfs_class", smoke_sysfs_class_device_virtual);
