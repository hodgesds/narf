// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sysfs bridge — re-publishes the extcon and Type-C class devices a sysfs
//! reset dropped.
//!
//! ## `/sys/class/extcon/`
//!
//! Extcon devices are published as providers register them
//! (`crate::class::register`), with `name`, `state` and `cable.<i>/` —
//! see `crate::class`.
//!
//! ## `/sys/class/typec/`
//!
//! Type-C ports, partners, cables and plugs are published live as port
//! drivers register them (`crate::typec::devices`).

#![cfg_attr(not(any(test, feature = "kernel-test")), allow(dead_code))]

extern crate alloc;

use crate::class;
use crate::typec_class;
use narf_lib::tcb_arena::TcbArc;

// ── Extcon class ──────────────────────────────────────────────────────

/// Make sure `/sys/class/extcon` exists and every registered extcon device
/// is in the current sysfs tree. Devices are published when they register
/// (`class::register`); this re-publishes the ones a sysfs reset dropped,
/// and is a no-op otherwise.
///
/// Linux ref: `extcon_class_init` (`class_create("extcon")`).
pub fn populate_extcon_class() {
    class::republish_all();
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

    use narf_lib::tcb_arena::TcbArc;

    use super::{populate_extcon_class, populate_typec_class};
    use crate::cable::Cable;
    use crate::typec::{Accessory, TypecCapability, TypecConnector, TypecPartnerDesc};
    use crate::typec_class;

    // ── Helpers ──────────────────────────────────────────────────────

    fn reset() {
        // Unregister the devices before the tree they live in goes.
        typec_class::__reset_for_test();
        crate::class::__reset_for_test();
        narf_filesystem::sysfs::__reset_for_test();
    }

    /// The device directory of extcon class device `extcon0` (the class
    /// directory only links to it).
    const EXTCON0: [&str; 4] = ["devices", "virtual", "extcon", "extcon0"];

    /// The device directory of Type-C class device `name` (the class
    /// directory only links to it).
    const TYPEC_PORT0: [&str; 4] = ["devices", "virtual", "typec", "port0"];

    fn make_connector(name: &'static str) -> Arc<TypecConnector> {
        Arc::new(TypecConnector::new(name))
    }

    /// Read attribute `attr` of the VFS directory at `path`.
    fn read_attr(path: &[&str], attr: &str) -> Result<alloc::string::String, &'static str> {
        let sys_root = narf_filesystem::sysfs::SysFs::new().root();
        let dir = descend_path(&sys_root, path).ok_or("device directory missing")?;
        let file = dir.lookup(attr).ok_or("attribute missing")?;
        let mut buf = [0u8; 256];
        match poll_once(file.read(0, &mut buf)) {
            Some(Ok(n)) => Ok(alloc::string::String::from(
                core::str::from_utf8(&buf[..n]).unwrap_or(""),
            )),
            _ => Err("attribute read failed"),
        }
    }

    fn check(r: Result<(), &'static str>) -> TestResult {
        match r {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }

    // ── Test 1: extcon0/name returns device name ──────────────────────
    //
    // Smoke: /sys/class/extcon/extcon0 links to the device, whose `name`
    // is the provider's name.

    fn smoke_extcon_sysfs_name() -> TestResult {
        reset();
        let conn = make_connector("typec-port0");
        crate::class::register(conn.clone());
        populate_extcon_class();
        check((|| {
            let class = narf_filesystem::sysfs::class_register("extcon");
            if class.get_symlink("extcon0").as_deref()
                != Some("../../devices/virtual/extcon/extcon0")
            {
                return Err("class link wrong");
            }
            if read_attr(&EXTCON0, "name")? != "typec-port0\n" {
                return Err("extcon0/name wrong value");
            }
            Ok(())
        })())
    }
    kernel_test_in!("drivers/extcon", smoke_extcon_sysfs_name);

    // ── Test 2: extcon0/state lists the shown cables, all 0 ───────────
    //
    // Smoke: /sys/class/extcon/extcon0/state lists the connector's cables
    // with their Linux names, all detached after init.

    fn smoke_extcon_sysfs_state_initial() -> TestResult {
        reset();
        let conn = make_connector("typec-port1");
        crate::class::register(conn.clone());
        populate_extcon_class();
        check((|| {
            if read_attr(&EXTCON0, "state")? != "USB=0\nUSB-HOST=0\nDP=0\nHEADPHONE=0\n" {
                return Err("initial state wrong");
            }
            Ok(())
        })())
    }
    kernel_test_in!("drivers/extcon", smoke_extcon_sysfs_state_initial);

    // ── Test 3: extcon0/cable.0/name returns cable string ────────────
    //
    // Smoke: /sys/class/extcon/extcon0/cable.0/name is the first cable's
    // Linux name; the Thunderbolt dock (no Linux id) has no group.

    fn smoke_extcon_sysfs_cable_name() -> TestResult {
        reset();
        let conn = make_connector("typec-port2");
        crate::class::register(conn.clone());
        populate_extcon_class();
        check((|| {
            let cable0 = ["devices", "virtual", "extcon", "extcon0", "cable.0"];
            let cable3 = ["devices", "virtual", "extcon", "extcon0", "cable.3"];
            if read_attr(&cable0, "name")? != "USB\n"
                || read_attr(&cable0, "state")? != "0\n"
                || read_attr(&cable3, "name")? != "HEADPHONE\n"
            {
                return Err("cable group name or state wrong");
            }
            let sys_root = narf_filesystem::sysfs::SysFs::new().root();
            if descend_path(
                &sys_root,
                &["devices", "virtual", "extcon", "extcon0", "cable.4"],
            )
            .is_some()
            {
                return Err("a cable without a Linux name is shown");
            }
            Ok(())
        })())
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
        // Attach the first cable (Cable::Usb for TypecConnector).
        conn.update_cable_state(Cable::Usb, true);
        check((|| {
            if read_attr(&EXTCON0, "state")? != "USB=1\nUSB-HOST=0\nDP=0\nHEADPHONE=0\n"
                || read_attr(
                    &["devices", "virtual", "extcon", "extcon0", "cable.0"],
                    "state",
                )? != "1\n"
            {
                return Err("state not updated after attach");
            }
            Ok(())
        })())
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
        root: &TcbArc<dyn narf_filesystem::DirOps>,
        parts: &[&str],
    ) -> Option<TcbArc<dyn narf_filesystem::DirOps>> {
        let mut cur: TcbArc<dyn narf_filesystem::DirOps> = root.clone();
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
