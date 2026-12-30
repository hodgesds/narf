// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The device of a video node in sysfs (`__video_register_device` and
//! `video_unregister_device` in `drivers/media/v4l2-core/v4l2-dev.c`, Linux v7.4):
//! `video4linux/video<N>/` in the directory of the camera's interface, or in
//! `/sys/devices/virtual/` if that is not known, with `name`, `index`, `dev_debug`,
//! `dev` and `uevent`, its links in `/sys/class/video4linux` and `/sys/dev/char`,
//! and the uevents of its coming and going.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::num::IntErrorKind;
use core::sync::atomic::{AtomicU16, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::sysfs::{
    class_device_unregister,
    class_glue::{class_device_virtual, class_device_with_parent},
    class_register, kobject_add_attr, kobject_add_uevent_attr, kobject_add_writable_attr,
    kobject_emit_uevent, register_char_dev_link, sysfs_root, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;

use super::VIDEO_MAJOR;

const CLASS: &str = "video4linux";

/// The most bytes of `video_device::name`, which ends with a NUL.
const NAME_LEN: usize = 31;

/// `kstrtou16` with base 0.
fn parse_u16(text: &[u8]) -> Result<u16, FsError> {
    let text = core::str::from_utf8(text).map_err(|_| FsError::InvalidData)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let text = text.strip_prefix('+').unwrap_or(text);
    let hex = text.strip_prefix("0x").or(text.strip_prefix("0X"));
    let (digits, radix) = match hex {
        Some(digits) => (digits, 16),
        None if text.len() > 1 && text.starts_with('0') => (&text[1..], 8),
        None => (text, 10),
    };
    if digits.starts_with('+') {
        return Err(FsError::InvalidData);
    }
    u16::from_str_radix(digits, radix).map_err(|e| match e.kind() {
        IntErrorKind::PosOverflow => FsError::OutOfRange,
        _ => FsError::InvalidData,
    })
}

/// As much of `name` as `strscpy` keeps.
fn cut_name(name: &str) -> &str {
    let mut end = name.len().min(NAME_LEN);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

/// Publish `video<number>`, which is node `index` of its camera.
pub(super) fn publish(number: usize, index: usize, name: &str, parent: Option<&TcbArc<Kobject>>) {
    // Who reads the files is of another domain than the camera's driver.
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    let node = format!("video{number}");
    let kobj = match parent {
        Some(parent) => class_device_with_parent(parent, CLASS, &node),
        None => class_device_virtual(CLASS, &node),
    };
    let Some(kobj) = kobj else {
        return;
    };
    let name = String::from(cut_name(name));
    kobject_add_attr(&kobj, "name", move || format!("{name}\n"));
    kobject_add_attr(&kobj, "index", move || format!("{index}\n"));
    kobject_add_attr(&kobj, "dev", move || format!("{VIDEO_MAJOR}:{number}\n"));
    let level = Arc::new(AtomicU16::new(0));
    let shown = level.clone();
    kobject_add_writable_attr(
        &kobj,
        "dev_debug",
        move || format!("{}\n", shown.load(Ordering::Relaxed)),
        move |text| {
            level.store(parse_u16(text)?, Ordering::Relaxed);
            Ok(())
        },
    );
    kobject_add_uevent_attr(
        &kobj,
        format!("MAJOR={VIDEO_MAJOR}\nMINOR={number}\nDEVNAME={node}\n"),
    );
    register_char_dev_link(VIDEO_MAJOR, number as u32, CLASS, &node);
    kobject_emit_uevent(&kobj, UeventAction::Add);
}

/// The directory that has the devices of the class with this parent.
fn directory(parent: Option<&TcbArc<Kobject>>) -> Option<TcbArc<Kobject>> {
    if let Some(parent) = parent {
        return parent.get_child(CLASS);
    }
    let devices = sysfs_root().get_child("devices")?;
    devices.get_child("virtual")?.get_child(CLASS)
}

/// Take `video<number>` away again.
pub(super) fn withdraw(number: usize, parent: Option<&TcbArc<Kobject>>) {
    let node = format!("video{number}");
    let char_devices = sysfs_root()
        .get_child("dev")
        .and_then(|dev| dev.get_child("char"));
    if let Some(links) = char_devices {
        links.remove_symlink(&format!("{VIDEO_MAJOR}:{number}"));
    }
    class_device_unregister(&class_register(CLASS), &node);
    let Some(directory) = directory(parent) else {
        return;
    };
    if let Some(kobj) = directory.get_child(&node) {
        kobject_emit_uevent(&kobj, UeventAction::Remove);
        directory.remove_child(&node);
    }
}
