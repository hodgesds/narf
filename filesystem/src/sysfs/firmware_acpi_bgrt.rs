// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI BGRT ABI: drivers/acpi/bgrt.c (bgrt_init, BGRT_SHOW) and
// drivers/firmware/efi/efi-bgrt.c (efi_bgrt_init).
// Linux kernel credits: see LICENSES.md.

//! `/sys/firmware/acpi/bgrt/`: the Boot Graphics Resource Table.
//!
//! The boot handoff checked the table and kept the image out of the page
//! allocator (`narf_boot::bgrt`); this publishes what `bgrt_init` does:
//! the table's fields and the image, a BMP of the firmware's boot logo.

use alloc::format;
use alloc::sync::Arc;

use narf_boot::bgrt::Bgrt;

use super::super::{get_or_create_child, kobject_add_attr, kobject_add_sized_bin_attr, Kobject};
use super::PhysRead;
use narf_lib::tcb_arena::TcbArc;

/// Publish `bgrt/` under `acpi` for the BGRT the boot handoff accepted.
pub(super) fn populate(acpi: &TcbArc<Kobject>, read: &PhysRead) {
    populate_with(acpi, read, narf_boot::bgrt::accepted());
}

fn populate_with(acpi: &TcbArc<Kobject>, read: &PhysRead, bgrt: Option<Bgrt>) {
    acpi.remove_child("bgrt");
    let Some(b) = bgrt else {
        return;
    };
    let size = u64::from(b.image_size);
    // memremap: "Ignoring BGRT: failed to map image memory".
    let last = b.image_address.checked_add(size.saturating_sub(1));
    if size > 0 && !last.is_some_and(|at| read(at, &mut [0u8; 1])) {
        return;
    }
    let dir = get_or_create_child(acpi, "bgrt");
    // BGRT_SHOW: "%d\n" of each `bgrt_tab` member, promoted to int.
    let fields: [(&'static str, i32); 5] = [
        ("version", i32::from(b.version)),
        ("status", i32::from(b.status)),
        ("type", i32::from(b.image_type)),
        ("xoffset", b.image_offset_x as i32),
        ("yoffset", b.image_offset_y as i32),
    ];
    for (name, value) in fields {
        kobject_add_attr(&dir, name, move || format!("{value}\n"));
    }
    // BIN_ATTR_SIMPLE_RO(image): 0444, sized to the BMP header's size.
    let read = read.clone();
    let phys = b.image_address;
    kobject_add_sized_bin_attr(
        &dir,
        "image",
        0o444,
        size,
        Arc::new(move |offset: usize, buf: &mut [u8]| {
            let offset = offset as u64;
            if offset >= size {
                return 0;
            }
            let n = (size - offset).min(buf.len() as u64) as usize;
            if read(phys + offset, &mut buf[..n]) {
                n
            } else {
                0
            }
        }),
    );
}

// ── Smoke tests ───────────────────────────────────────────────────────

fn smoke_sysfs_acpi_bgrt() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let mut image = alloc::vec![0x5au8; 40];
    image[..2].copy_from_slice(b"BM");
    let read = super::fake_memory(alloc::vec![(0x10_0000, image.clone())]);
    let bgrt = Bgrt {
        version: 1,
        status: 1,
        image_type: 0,
        image_address: 0x10_0000,
        image_offset_x: 0x8000_0000,
        image_offset_y: 300,
        image_size: 40,
    };
    super::super::__reset_for_test();
    let acpi = get_or_create_child(&get_or_create_child(&super::get_root(), "firmware"), "acpi");
    let result = (|| -> Result<(), &'static str> {
        populate_with(&acpi, &read, Some(bgrt));
        let dir = acpi.get_child("bgrt").ok_or("no bgrt/")?;
        if dir.attr_show("version").as_deref() != Some("1\n")
            || dir.attr_show("type").as_deref() != Some("0\n")
            || dir.attr_show("yoffset").as_deref() != Some("300\n")
            || dir.attr_show("xoffset").as_deref() != Some("-2147483648\n")
        {
            return Err("bgrt fields differ from BGRT_SHOW's %d");
        }
        let mut buf = [0u8; 64];
        if dir.attr_mode("image") != Some(0o444)
            || dir.bin_attr_size("image") != Some(40)
            || dir.bin_attr_read("image", 0, &mut buf) != Some(40)
            || buf[..40] != image[..]
        {
            return Err("bgrt/image must be the 0444 BMP");
        }
        // An image NARF cannot read is "failed to map image memory".
        populate_with(
            &acpi,
            &read,
            Some(Bgrt {
                image_size: 41,
                ..bgrt
            }),
        );
        if acpi.get_child("bgrt").is_some() {
            return Err("an unreadable image must not publish bgrt/");
        }
        populate_with(&acpi, &read, None);
        if acpi.get_child("bgrt").is_some() {
            return Err("no accepted BGRT, no bgrt/");
        }
        Ok(())
    })();
    super::super::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/firmware-acpi", smoke_sysfs_acpi_bgrt);
