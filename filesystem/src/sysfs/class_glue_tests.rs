// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux device placement: drivers/base/core.c (get_device_parent,
// device_add_class_symlinks).
// Linux kernel credits: see LICENSES.md.

//! A class device with a parent device: its directory, its three links.

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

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
                .is_some_and(|again| TcbArc::ptr_eq(&node, &again)),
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

/// `class_device_unregister` (#942): removes the class entry in both
/// placements — legacy directory under `/sys/class/<class>/` and the
/// class link of a parent-placed device — is idempotent, and frees
/// the name for a fresh registration.
fn smoke_sysfs_class_device_unregister() -> TestResult {
    let class = class_register("narf_unreg_test");
    let r = (|| {
        // Legacy placement: the device directory is the class entry.
        let node = super::super::class_device_register(class.clone(), "dev0");
        check(class.get_child("dev0").is_some(), "legacy device missing")?;
        check(
            super::super::class_device_unregister(&class, "dev0"),
            "legacy unregister refused",
        )?;
        check(class.get_child("dev0").is_none(), "legacy device remains")?;
        // The kobject survives in the caller's Arc; only the name went.
        check(
            node.path() == "/sys/class/narf_unreg_test/dev0",
            "node path",
        )?;
        check(
            !super::super::class_device_unregister(&class, "dev0"),
            "second unregister not a no-op",
        )?;
        // The freed name registers again.
        let _again = super::super::class_device_register(class.clone(), "dev0");
        check(class.get_child("dev0").is_some(), "re-register refused")?;
        check(
            super::super::class_device_unregister(&class, "dev0"),
            "re-registered unregister refused",
        )?;
        // Link placement: the class entry is a symlink to the device.
        let devices = get_or_create_child(&get_root(), "devices");
        let parent = get_or_create_child(&devices, "narf-unreg-test");
        let placed = class_device_with_parent(&parent, "narf_unreg_test", "dev1")
            .ok_or("placed device refused")?;
        check(class.get_symlink("dev1").is_some(), "class link missing")?;
        check(
            super::super::class_device_unregister(&class, "dev1"),
            "link unregister refused",
        )?;
        check(class.get_symlink("dev1").is_none(), "class link remains")?;
        check(
            placed.path() == "/sys/devices/narf-unreg-test/narf_unreg_test/dev1",
            "placed node path",
        )?;
        devices.remove_child("narf-unreg-test");
        Ok(())
    })();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "filesystem/sysfs_class",
    smoke_sysfs_class_device_unregister
);
