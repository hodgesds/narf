// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `firmware-attributes` device class
//! (`drivers/firmware/firmware_attributes_class.c`): the
//! `/sys/class/firmware-attributes/<driver>/` directories that fwupd,
//! GNOME Firmware and vendor BIOS tools read and write BIOS settings
//! through (`Documentation/ABI/testing/sysfs-class-firmware-attributes`).
//!
//! The class owns no settings; a firmware driver (Think-LMI, Dell
//! sysman) creates its class device with [`device_create`], then hangs
//! its settings under the `attributes` kset and its passwords under the
//! `authentication` kset. [`add_attr`] declares one `kobj_attribute`
//! with its mode and either callback, as the drivers' `__ATTR_RO` /
//! `__ATTR_WO` / `__ATTR_RW_MODE(…, 0600)` declarations do.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

use super::{get_or_create_child, get_root, kobject_add_uevent_attr, kobject_emit_uevent, Kobject};
use crate::published;
use crate::uevent::UeventAction;
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

/// `firmware_attributes_class.name`.
pub const CLASS_NAME: &str = "firmware-attributes";

/// A show callback that may fail with the driver's errno.
pub type Show = Arc<dyn Fn() -> Result<String, FsError> + Send + Sync>;
/// A store callback; `Ok` reports the whole write consumed.
pub type Store = Arc<dyn Fn(&[u8]) -> Result<(), FsError> + Send + Sync>;

/// One registered class device and its two ksets.
#[derive(Clone, Debug)]
pub struct ClassDevice {
    /// `/sys/devices/virtual/firmware-attributes/<name>`.
    pub device: TcbArc<Kobject>,
    /// `<device>/attributes` (`kset_create_and_add("attributes", …)`).
    pub attributes: TcbArc<Kobject>,
    /// `<device>/authentication`.
    pub authentication: TcbArc<Kobject>,
}

fn virtual_class_dir() -> TcbArc<Kobject> {
    let devices = get_or_create_child(&get_root(), "devices");
    let virtual_devices = get_or_create_child(&devices, "virtual");
    get_or_create_child(&virtual_devices, CLASS_NAME)
}

/// `class_register(&firmware_attributes_class)`: `/sys/class/firmware-attributes/`.
pub fn class() -> TcbArc<Kobject> {
    super::class_register(CLASS_NAME)
}

/// `device_create(&firmware_attributes_class, NULL, MKDEV(0, 0), NULL,
/// "%s", name)` followed by `kset_create_and_add("attributes")` and
/// `kset_create_and_add("authentication")`, as every firmware-attributes
/// driver's probe does (`think-lmi.c::tlmi_sysfs_init`,
/// `dell-wmi-sysman/sysman.c::sysman_init`).
///
/// A device without a parent lands under `/sys/devices/virtual/<class>/`
/// with a `subsystem` link, a writable `uevent` (empty: no devt, no
/// driver, no class `dev_uevent`), and the class link; `device_add`
/// broadcasts `KOBJ_ADD`. A second device of the same name is
/// `-EEXIST`, as `kobject_add` refuses a duplicate.
pub fn device_create(name: &str) -> Result<ClassDevice, FsError> {
    if name.is_empty() || name.contains('/') {
        return Err(FsError::InvalidData);
    }
    let class = class();
    let dir = virtual_class_dir();
    if dir.get_child(name).is_some() || class.get_symlink(name).is_some() {
        return Err(FsError::AlreadyExists);
    }
    let device = get_or_create_child(&dir, name);
    device.add_symlink("subsystem", format!("../../../../class/{}", CLASS_NAME));
    kobject_add_uevent_attr(&device, String::new());
    let attributes = get_or_create_child(&device, "attributes");
    let authentication = get_or_create_child(&device, "authentication");
    class.add_symlink(
        String::from(name),
        format!("../../devices/virtual/{}/{}", CLASS_NAME, name),
    );
    kobject_emit_uevent(&device, UeventAction::Add);
    Ok(ClassDevice {
        device,
        attributes,
        authentication,
    })
}

/// `device_unregister`: `KOBJ_REMOVE`, then the class link and the
/// device directory (with everything the driver hung below it) go.
pub fn device_unregister(name: &str) {
    let dir = virtual_class_dir();
    if let Some(device) = dir.get_child(name) {
        kobject_emit_uevent(&device, UeventAction::Remove);
    }
    class().remove_symlink(name);
    dir.remove_child(name);
}

/// `-EIO` as a show/store result, for drivers outside the block layer.
pub fn eio() -> FsError {
    FsError::Io(narf_block::BlockError::IOError)
}

/// The registered device `name`, if any.
pub fn find_device(name: &str) -> Option<TcbArc<Kobject>> {
    virtual_class_dir().get_child(name)
}

/// `KOBJ_CHANGE` on the class device: drivers send it when
/// `pending_reboot` turns 1 or a password changes, so userspace
/// re-reads them.
pub fn notify_change(device: &Kobject) {
    kobject_emit_uevent(device, UeventAction::Change);
}

/// Declare one `kobj_attribute` with `mode`. A missing `show` reads as
/// `-EIO` (`kobj_attr_show` with no `->show`), the answer a root
/// reader of a 0200 file gets; a missing `store` leaves the file
/// read-only. Re-declaring a name replaces it.
pub fn add_attr(
    kobj: &Kobject,
    name: &'static str,
    mode: u16,
    show: Option<Show>,
    store: Option<Store>,
) {
    // The device's callbacks may be its driver's memory.
    let show = match show {
        Some(show) => published::show(move || show()),
        None => published::show(|| Err(eio())),
    };
    // The callbacks before are dropped at the end, with no lock held.
    let _show = kobj.attrs.lock().insert(name, show);
    let _store = match store {
        Some(store) => {
            let store = published::store(move |data: &[u8]| store(data));
            kobj.store_attrs.lock().insert(name, store)
        }
        None => kobj.store_attrs.lock().remove(name),
    };
    kobj.modes.lock().insert(name, mode);
}
