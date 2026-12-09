// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sysfs bridge — populates `/sys/class/extcon/` and
//! `/sys/class/typec/` from the extcon + Type-C global registries.
//!
//! ## `/sys/class/extcon/extcon<N>/`
//!
//! Per registered `ExtconDevice`:
//! - `name`              — device name string
//! - `state`             — `"USB=0\nUSB-HOST=0\n..."` bitmap (all supported cables)
//! - `cable.<i>/name`    — cable name string (one sub-kobject per cable)
//! - `cable.<i>/state`   — `"0"` or `"1"`
//!
//! Linux ref: `drivers/extcon/extcon.c::cable_state_show` (line ~462).
//!
//! ## `/sys/class/typec/`
//!
//! Type-C ports, partners, cables and plugs are published live as port
//! drivers register them (`crate::typec::devices`); this bridge only
//! re-publishes registered ports whose nodes a sysfs reset dropped.

#![cfg_attr(not(any(test, feature = "kernel-test")), allow(dead_code))]

extern crate alloc;

use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;

use narf_filesystem::sysfs::{class_device_register, class_register, kobject_add_attr};

use crate::class;
use crate::typec_class;

// ── Extcon class ──────────────────────────────────────────────────────

/// Populate `/sys/class/extcon/extcon<N>/` for every device in the
/// extcon global registry.
///
/// Linux ref: `extcon_dev_register()` → `device_create_file()` in
/// `drivers/extcon/extcon.c` (line ~713).
pub fn populate_extcon_class() {
    let class_kobj = class_register("extcon");

    let registry = class::REGISTRY.lock();
    for (idx, dev) in registry.iter().enumerate() {
        let dev_name = format!("extcon{}", idx);
        let dev_kobj = class_device_register(class_kobj.clone(), &dev_name);

        // `name` attr — Linux extcon.c::extcon_name_show (line ~432).
        let name_str = dev.name().to_string();
        kobject_add_attr(&dev_kobj, "name", move || format!("{}\n", name_str));

        // `state` attr — bitmap of all supported cables.
        // Linux ref: `extcon.c::cable_state_show` (line ~462):
        //   prints "CABLE_NAME=0\n" or "CABLE_NAME=1\n" for each cable.
        let dev_arc = dev.clone();
        let cables: Vec<_> = dev.supported_cables().to_vec();
        kobject_add_attr(&dev_kobj, "state", move || {
            let mut s = alloc::string::String::new();
            for &cable in &cables {
                let attached = dev_arc.cable_state(cable);
                s.push_str(&format!("{}={}\n", cable, if attached { 1 } else { 0 }));
            }
            s
        });

        // `cable.<i>/name` and `cable.<i>/state` sub-kobjects.
        // Linux ref: `extcon.c` — cable attrs are under a `cable.N`
        // subdirectory (kobject) per `EXTCON_*` ID (line ~481).
        for (cidx, &cable) in dev.supported_cables().iter().enumerate() {
            let cable_name = format!("cable.{}", cidx);
            let cable_kobj =
                narf_filesystem::sysfs::Kobject::new_child(dev_kobj.clone(), cable_name);

            let cname_str = format!("{}", cable);
            kobject_add_attr(&cable_kobj, "name", move || format!("{}\n", cname_str));

            let dev_arc2 = dev.clone();
            kobject_add_attr(&cable_kobj, "state", move || {
                if dev_arc2.cable_state(cable) {
                    "1\n".to_string()
                } else {
                    "0\n".to_string()
                }
            });
        }
    }
}

// ── Type-C class ──────────────────────────────────────────────────────

/// Make sure `/sys/class/typec` exists and every registered port is in the
/// current sysfs tree. Ports are published when they register
/// (`typec_class::typec_register`); this re-publishes the ones a sysfs
/// reset dropped, and is a no-op otherwise.
///
/// Linux ref: `typec_init` (`class_register(&typec_class)`).
pub fn populate_typec_class() {
    typec_class::republish_all();
}

// ── Smoke tests ───────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    extern crate alloc;

    use alloc::sync::Arc;

    use narf_filesystem::FsInstance;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_usbpd::tcpc::{CcState, CcStatus};

    use super::{populate_extcon_class, populate_typec_class};
    use crate::cable::Cable;
    use crate::typec::{Accessory, TypecCapability, TypecConnector, TypecPartnerDesc};
    use crate::typec_class;

    // ── Helpers ──────────────────────────────────────────────────────

    fn reset() {
        // Unregister the ports before the tree they live in goes.
        typec_class::__reset_for_test();
        narf_filesystem::sysfs::__reset_for_test();
        // Reset extcon registry.
        crate::class::REGISTRY.lock().clear();
    }

    /// The device directory of Type-C class device `name` (the class
    /// directory only links to it).
    const TYPEC_PORT0: [&str; 4] = ["devices", "virtual", "typec", "port0"];

    fn make_connector(name: &'static str) -> Arc<TypecConnector> {
        Arc::new(TypecConnector::new(name))
    }

    // ── Test 1: extcon0/name returns device name ──────────────────────
    //
    // Smoke: /sys/class/extcon/extcon0/name returns the device name

    fn smoke_extcon_sysfs_name() -> TestResult {
        reset();

        let conn = make_connector("typec-port0");
        crate::class::register(conn.clone());
        populate_extcon_class();

        let sys_root = narf_filesystem::sysfs::SysFs::new().root();

        let class_dir = match sys_root.lookup_dir("class") {
            Some(d) => d,
            None => return TestResult::Fail("class dir missing"),
        };
        let extcon_dir = match class_dir.lookup_dir("extcon") {
            Some(d) => d,
            None => return TestResult::Fail("extcon class dir missing"),
        };
        let dev_dir = match extcon_dir.lookup_dir("extcon0") {
            Some(d) => d,
            None => return TestResult::Fail("extcon0 dir missing"),
        };

        // Read the name attr.
        let name_file = match dev_dir.lookup("name") {
            Some(f) => f,
            None => return TestResult::Fail("name attr missing on extcon0"),
        };
        let mut buf = [0u8; 64];
        let n = poll_once(name_file.read(0, &mut buf));
        match n {
            Some(Ok(n)) if n > 0 => {
                let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
                if s.contains("typec-port0") {
                    TestResult::Pass
                } else {
                    TestResult::Fail("extcon0/name wrong value")
                }
            }
            _ => TestResult::Fail("extcon0/name read failed"),
        }
    }
    kernel_test_in!("drivers/extcon", smoke_extcon_sysfs_name);

    // ── Test 2: extcon0/state contains "USB=0\n" after init ──────────
    //
    // Smoke: /sys/class/extcon/extcon0/state contains "USB=0\n" after init

    fn smoke_extcon_sysfs_state_initial() -> TestResult {
        reset();

        let conn = make_connector("typec-port1");
        crate::class::register(conn.clone());
        populate_extcon_class();

        let sys_root = narf_filesystem::sysfs::SysFs::new().root();
        let dev_dir = descend_path(&sys_root, &["class", "extcon", "extcon0"]);
        let dev_dir = match dev_dir {
            Some(d) => d,
            None => return TestResult::Fail("extcon0 path missing"),
        };

        let state_file = match dev_dir.lookup("state") {
            Some(f) => f,
            None => return TestResult::Fail("state attr missing"),
        };

        let mut buf = [0u8; 256];
        let n = poll_once(state_file.read(0, &mut buf));
        match n {
            Some(Ok(n)) if n > 0 => {
                let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
                if s.contains("USB=0") {
                    TestResult::Pass
                } else {
                    TestResult::Fail("state missing USB=0 line")
                }
            }
            _ => TestResult::Fail("state read failed"),
        }
    }
    kernel_test_in!("drivers/extcon", smoke_extcon_sysfs_state_initial);

    // ── Test 3: extcon0/cable.0/name returns cable string ────────────
    //
    // Smoke: /sys/class/extcon/extcon0/cable.0/name returns cable string

    fn smoke_extcon_sysfs_cable_name() -> TestResult {
        reset();

        let conn = make_connector("typec-port2");
        crate::class::register(conn.clone());
        populate_extcon_class();

        let sys_root = narf_filesystem::sysfs::SysFs::new().root();

        // Descend: class → extcon → extcon0 → cable.0
        let cable_dir = descend_path(&sys_root, &["class", "extcon", "extcon0", "cable.0"]);
        let cable_dir = match cable_dir {
            Some(d) => d,
            None => return TestResult::Fail("cable.0 subdir missing"),
        };

        let name_file = match cable_dir.lookup("name") {
            Some(f) => f,
            None => return TestResult::Fail("cable.0/name attr missing"),
        };

        let mut buf = [0u8; 64];
        let n = poll_once(name_file.read(0, &mut buf));
        match n {
            Some(Ok(n)) if n > 0 => {
                let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
                // The first cable in TypecConnector::SUPPORTED is Usb → "USB"
                if !s.is_empty() {
                    TestResult::Pass
                } else {
                    TestResult::Fail("cable.0/name empty")
                }
            }
            _ => TestResult::Fail("cable.0/name read failed"),
        }
    }
    kernel_test_in!("drivers/extcon", smoke_extcon_sysfs_cable_name);

    // ── Test 4: cable.0 attach → state line updates ───────────────────
    //
    // Smoke: After cable.0 attach → state line updates

    fn smoke_extcon_sysfs_state_after_attach() -> TestResult {
        reset();

        let conn = Arc::new(TypecConnector::new("typec-port3"));
        crate::class::register(conn.clone());
        populate_extcon_class();

        // Now attach the first cable (Cable::Usb for TypecConnector).
        conn.update_cable_state(Cable::Usb, true);

        let sys_root = narf_filesystem::sysfs::SysFs::new().root();
        let dev_dir = descend_path(&sys_root, &["class", "extcon", "extcon0"]);
        let dev_dir = match dev_dir {
            Some(d) => d,
            None => return TestResult::Fail("extcon0 path missing"),
        };

        let state_file = match dev_dir.lookup("state") {
            Some(f) => f,
            None => return TestResult::Fail("state attr missing"),
        };

        let mut buf = [0u8; 256];
        let n = poll_once(state_file.read(0, &mut buf));
        match n {
            Some(Ok(n)) if n > 0 => {
                let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
                if s.contains("USB=1") {
                    TestResult::Pass
                } else {
                    TestResult::Fail("state should show USB=1 after attach")
                }
            }
            _ => TestResult::Fail("state read failed after attach"),
        }
    }
    kernel_test_in!("drivers/extcon", smoke_extcon_sysfs_state_after_attach);

    // ── Test 5: typec port0/orientation returns "normal" initially ────
    //
    // Smoke: /sys/class/typec/port0/orientation returns "normal" initially

    fn smoke_typec_sysfs_orientation() -> TestResult {
        reset();

        let conn = Arc::new(TypecConnector::new("port0"));
        // `orientation` exists only on an orientation-aware port.
        conn.set_capability(TypecCapability {
            orientation_aware: true,
            ..TypecCapability::default()
        });
        // Set CC1 active → Normal orientation.
        conn.update_cc(CcStatus {
            cc1: CcState::Rp3A0,
            cc2: CcState::Open,
        });
        typec_class::typec_register(conn.clone());
        populate_typec_class();

        let sys_root = narf_filesystem::sysfs::SysFs::new().root();
        let port_dir = descend_path(&sys_root, &TYPEC_PORT0);
        let port_dir = match port_dir {
            Some(d) => d,
            None => return TestResult::Fail("virtual/typec/port0 path missing"),
        };

        let orient_file = match port_dir.lookup("orientation") {
            Some(f) => f,
            None => return TestResult::Fail("orientation attr missing"),
        };

        let mut buf = [0u8; 32];
        let n = poll_once(orient_file.read(0, &mut buf));
        match n {
            Some(Ok(n)) if n > 0 => {
                let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
                if s.contains("normal") {
                    TestResult::Pass
                } else {
                    TestResult::Fail("orientation should be 'normal'")
                }
            }
            _ => TestResult::Fail("orientation read failed"),
        }
    }
    kernel_test_in!("drivers/extcon", smoke_typec_sysfs_orientation);

    // ── Test 6: typec port0/data_role reads "[host] device" ───────────
    //
    // Smoke: /sys/class/typec/port0/data_role reads "[host] device"

    fn smoke_typec_sysfs_data_role() -> TestResult {
        reset();

        let conn = Arc::new(TypecConnector::new("port0"));
        conn.set_data_role(crate::typec::DataRole::Host);
        typec_class::typec_register(conn.clone());
        populate_typec_class();

        let sys_root = narf_filesystem::sysfs::SysFs::new().root();
        let port_dir = descend_path(&sys_root, &TYPEC_PORT0);
        let port_dir = match port_dir {
            Some(d) => d,
            None => return TestResult::Fail("typec/port0 missing"),
        };

        let dr_file = match port_dir.lookup("data_role") {
            Some(f) => f,
            None => return TestResult::Fail("data_role attr missing"),
        };

        let mut buf = [0u8; 32];
        let n = poll_once(dr_file.read(0, &mut buf));
        match n {
            Some(Ok(n)) if n > 0 => {
                let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
                if s == "[host] device\n" {
                    TestResult::Pass
                } else {
                    TestResult::Fail("data_role should be '[host] device'")
                }
            }
            _ => TestResult::Fail("data_role read failed"),
        }
    }
    kernel_test_in!("drivers/extcon", smoke_typec_sysfs_data_role);

    // ── Test 7: typec port0/power_role reads "[source] sink" ──────────
    //
    // Smoke: /sys/class/typec/port0/power_role reads "[source] sink"

    fn smoke_typec_sysfs_power_role() -> TestResult {
        reset();

        let conn = Arc::new(TypecConnector::new("port0"));
        conn.set_power_role(crate::typec::PowerRole::Source);
        typec_class::typec_register(conn.clone());
        populate_typec_class();

        let sys_root = narf_filesystem::sysfs::SysFs::new().root();
        let port_dir = descend_path(&sys_root, &TYPEC_PORT0);
        let port_dir = match port_dir {
            Some(d) => d,
            None => return TestResult::Fail("typec/port0 missing"),
        };

        let pr_file = match port_dir.lookup("power_role") {
            Some(f) => f,
            None => return TestResult::Fail("power_role attr missing"),
        };

        let mut buf = [0u8; 32];
        let n = poll_once(pr_file.read(0, &mut buf));
        match n {
            Some(Ok(n)) if n > 0 => {
                let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
                if s == "[source] sink\n" {
                    TestResult::Pass
                } else {
                    TestResult::Fail("power_role should be '[source] sink'")
                }
            }
            _ => TestResult::Fail("power_role read failed"),
        }
    }
    kernel_test_in!("drivers/extcon", smoke_typec_sysfs_power_role);

    // ── Test 8: a sysfs reset loses no port ──────────────────────────
    //
    // Smoke: after a sysfs reset, populate_typec_class() puts registered
    // ports and their partners back, and a second call adds nothing.

    fn smoke_typec_sysfs_republish_after_reset() -> TestResult {
        reset();

        let conn = Arc::new(TypecConnector::new("port0"));
        typec_class::typec_register(conn.clone());
        if crate::typec::devices::typec_register_partner(
            &conn,
            TypecPartnerDesc {
                usb_pd: false,
                accessory: Accessory::None,
                pd_revision: 0,
            },
        )
        .is_err()
        {
            return TestResult::Fail("partner registration failed");
        }
        narf_filesystem::sysfs::__reset_for_test();
        populate_typec_class();
        populate_typec_class();

        let sys_root = narf_filesystem::sysfs::SysFs::new().root();
        let Some(port_dir) = descend_path(&sys_root, &TYPEC_PORT0) else {
            return TestResult::Fail("port0 not republished");
        };
        if port_dir.lookup_dir("port0-partner").is_none() {
            return TestResult::Fail("port0-partner not republished");
        }
        let class = narf_filesystem::sysfs::class_register("typec");
        if class.get_symlink("port0").as_deref() != Some("../../devices/virtual/typec/port0")
            || class.get_symlink("port0-partner").as_deref()
                != Some("../../devices/virtual/typec/port0/port0-partner")
        {
            return TestResult::Fail("class links not republished");
        }
        let virt = narf_filesystem::sysfs::get_or_create_child(
            &narf_filesystem::sysfs::get_or_create_child(
                &narf_filesystem::sysfs::get_root(),
                "devices",
            ),
            "virtual",
        );
        let typec = narf_filesystem::sysfs::get_or_create_child(&virt, "typec");
        if typec.child_names().len() != 1 {
            return TestResult::Fail("second populate duplicated the port");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/extcon", smoke_typec_sysfs_republish_after_reset);

    // ── Helpers ───────────────────────────────────────────────────────

    /// Walk an array of path components from a DirOps root.
    fn descend_path(
        root: &Arc<dyn narf_filesystem::DirOps>,
        parts: &[&str],
    ) -> Option<Arc<dyn narf_filesystem::DirOps>> {
        let mut cur: Arc<dyn narf_filesystem::DirOps> = root.clone();
        for &part in parts {
            cur = cur.lookup_dir(part)?;
        }
        Some(cur)
    }

    fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
        use core::pin::Pin;
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn raw_waker() -> RawWaker {
            unsafe fn no_clone(_: *const ()) -> RawWaker {
                raw_waker()
            }
            unsafe fn no_op(_: *const ()) {}
            const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let pinned = unsafe { Pin::new_unchecked(&mut fut) };
        match pinned.poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }
}
