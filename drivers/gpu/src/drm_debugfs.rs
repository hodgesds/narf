// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DRM core debugfs: `/sys/kernel/debug/dri/` (Linux 7.4-rc6
//! `drivers/gpu/drm/drm_debugfs.c`).
//!
//! - `drm_debugfs_dev_init`: every device gets a directory named after
//!   `dev->unique`, which `drm_dev_init` copies from `dev_name(parent)` —
//!   the PCI function (`0000:03:00.0`) or the platform device
//!   (`simple-framebuffer.0`). A NARF card with neither (an in-kernel test
//!   card) gets a directory named after its minor instead, and no links.
//! - `drm_debugfs_register`: every primary and render minor gets a symlink
//!   `dri/<minor index>` → `<unique>` (`0`, `128`, …).
//! - `drm_debugfs_dev_register` → `drm_debugfs_list`: `name`
//!   (`drm_name_info`), `clients` (`drm_clients_info`, from the
//!   device's open-file list in [`crate::drm_file`]) and `gem_names`
//!   (`drm_gem_name_info`): every NARF card is a GEM driver, but NARF does
//!   not implement `DRM_IOCTL_GEM_FLINK`, so `object_name_idr` is always
//!   empty and the file is the header line alone.
//! - `drm_framebuffer_debugfs_init` (a card with mode-setting state,
//!   DRIVER_MODESET): `framebuffer` (`drm_framebuffer_info`, in
//!   [`crate::drm_kms_debugfs`]). The atomic `state` dump
//!   (`drm_state_info`) is not created: its CRTC lines carry the last
//!   commit's change flags, which NARF's KMS model does not record.
//!
//! The directory follows the DRM registry: a refresh hook on `dri/` adds a
//! card's directory when it registers and removes it (with everything other
//! owners put in it, `debugfs_remove_recursive`) when it is unplugged or
//! replaced. Drivers put their own files in [`device_dir`].

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_lib::sync::IrqSafeSpinLock;

/// `drm_gem_name_info`'s header; no flink name exists to follow it.
pub(crate) const GEM_NAMES_HEADER: &str = "  name     size handles refcount\n";

/// This module's refresh-hook owner name on `dri/`.
const OWNER: &str = "drm";

/// The render minor's index offset (`DRM_MINOR_RENDER` minors start at 128).
const RENDER_MINOR_BASE: u32 = 128;

/// A device directory this module made: the card index, the identity of
/// the card object it was made for, the directory name and the minor links.
struct Made {
    card: u32,
    identity: usize,
    name: String,
    links: Vec<String>,
}

static MADE: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Made>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `drm_core_init` → `debugfs_create_dir("dri", NULL)`, and the hook that
/// keeps it in step with the registry.
pub fn init() {
    if let Some(dri) = dri_dir() {
        dri.set_refresh(OWNER, refresh);
    }
}

/// `/sys/kernel/debug/dri`, created if absent.
pub fn dri_dir() -> Option<DebugDir> {
    DebugDir::root().dir("dri")
}

/// The `dev_name()` of a card's parent device (`dev->unique`): the PCI
/// function as `pci_setup_device` names it (`%04x:%02x:%02x.%d`), or the
/// platform device's name.
pub(crate) fn unique(card: u32) -> Option<String> {
    let entry = crate::drm_registry::card(card)?;
    if let Some(platform) = entry.platform_device() {
        return Some(String::from(platform.name));
    }
    let a = crate::drm_sysfs_bridge::pci_addr_for_card(entry.as_ref(), card)?;
    Some(alloc::format!(
        "{:04x}:{:02x}:{:02x}.{}",
        a.segment,
        a.bus,
        a.device,
        a.function
    ))
}

/// The master's unique name as `drm_set_busid` fills it on SET_VERSION
/// 1.1+: `drm_pci_set_busid`'s `pci:%04x:%02x:%02x.%d` for a PCI device,
/// a copy of `dev->unique` otherwise.
fn master_unique(card: u32) -> Option<String> {
    let entry = crate::drm_registry::card(card)?;
    if entry.platform_device().is_some() {
        return unique(card);
    }
    let a = crate::drm_sysfs_bridge::pci_addr_for_card(entry.as_ref(), card)?;
    Some(alloc::format!(
        "pci:{:04x}:{:02x}:{:02x}.{}",
        a.segment,
        a.bus,
        a.device,
        a.function
    ))
}

/// `drm_name_info`: the driver name, then ` dev=` (the parent device),
/// ` master=` (the current master's unique name, once set) and ` unique=`
/// (`dev->unique`) where present, and a newline.
pub(crate) fn name_text(
    driver: &str,
    dev: Option<&str>,
    master: Option<&str>,
    unique: Option<&str>,
) -> String {
    let mut text = String::from(driver);
    if let Some(dev) = dev {
        let _ = write!(text, " dev={dev}");
    }
    if let Some(master) = master {
        let _ = write!(text, " master={master}");
    }
    if let Some(unique) = unique {
        let _ = write!(text, " unique={unique}");
    }
    text.push('\n');
    text
}

fn show_name(card: u32, out: &mut String) -> Result<(), narf_filesystem::FsError> {
    let entry = crate::drm_registry::card(card).ok_or(narf_filesystem::FsError::NoDevice)?;
    let unique = unique(card);
    // `dev->driver->name`: what DRM_IOCTL_VERSION reports, from the card's
    // mode-setting state; the registry's short name for a card without one.
    let (driver, has_unique_master) = match crate::drm_registry::mode_state(card) {
        Some(state) => {
            let kms = state.lock();
            let master = kms.current_master().is_some_and(|m| kms.has_unique(m));
            (kms.driver_name, master)
        }
        None => ("", false),
    };
    let driver = if driver.is_empty() {
        entry.driver()
    } else {
        driver
    };
    let master = if has_unique_master {
        master_unique(card)
    } else {
        None
    };
    out.push_str(&name_text(
        driver,
        unique.as_deref(),
        master.as_deref(),
        unique.as_deref(),
    ));
    Ok(())
}

/// The core files of card `card`'s directory (`drm_debugfs_list`, then
/// `drm_framebuffer_debugfs_init` once the card has mode-setting state;
/// DRM files are 0444). Idempotent: a refresh re-runs it so a card whose
/// KMS state attaches after it registered gains its modeset files.
fn populate(card: u32, dir: &DebugDir) {
    dir.ensure_file("name", || {
        DebugFile::show(0o444, move |out| show_name(card, out))
    });
    dir.ensure_file("clients", || {
        DebugFile::show(0o444, move |out| {
            out.push_str(&crate::drm_file::clients_text(card));
            Ok(())
        })
    });
    dir.ensure_file("gem_names", || {
        DebugFile::show(0o444, |out| {
            out.push_str(GEM_NAMES_HEADER);
            Ok(())
        })
    });
    if crate::drm_registry::mode_state(card).is_some() {
        dir.ensure_file("framebuffer", || {
            DebugFile::show(0o444, move |out| {
                let state = crate::drm_registry::mode_state(card)
                    .ok_or(narf_filesystem::FsError::NoDevice)?;
                let text = crate::drm_kms_debugfs::framebuffer_text(&state.lock());
                out.push_str(&text);
                Ok(())
            })
        });
    }
}

/// What the registry says `dri/` should hold: per present card, its
/// identity, directory name and minor links.
fn wanted() -> Vec<Made> {
    let mut want = Vec::new();
    for card in 0..crate::drm_registry::count() as u32 {
        if !crate::drm_registry::is_present(card) {
            continue;
        }
        let Some(entry) = crate::drm_registry::card(card) else {
            continue;
        };
        let identity = Arc::as_ptr(&entry) as *const () as usize;
        let mut links = Vec::new();
        let name = match unique(card) {
            Some(name) => {
                links.push(alloc::format!("{card}"));
                if crate::drm_registry::has_render_node(card) {
                    links.push(alloc::format!("{}", RENDER_MINOR_BASE + card));
                }
                name
            }
            None => alloc::format!("{card}"),
        };
        want.push(Made {
            card,
            identity,
            name,
            links,
        });
    }
    want
}

fn same(a: &Made, b: &Made) -> bool {
    a.card == b.card && a.identity == b.identity && a.name == b.name && a.links == b.links
}

/// Bring `dri/` in step with the registry.
fn refresh() {
    // The cards are the drivers' to read; the rows and the files stay behind
    // for a reader of any domain.
    let _scope = crate::domain::enter();
    narf_lib::sync::with_shared_alloc(sync_with_registry);
}

/// Make and remove device directories until they match the registry.
fn sync_with_registry() {
    let Some(dri) = dri_dir() else {
        return;
    };
    let want = wanted();
    let mut made = MADE.lock();
    made.retain(|m| {
        let keep = want.iter().any(|w| same(w, m));
        if !keep {
            dri.remove(&m.name);
            for link in &m.links {
                dri.remove(link);
            }
        }
        keep
    });
    for w in want {
        if made.iter().any(|m| same(m, &w)) {
            if let Some(dir) = dri.child(&w.name) {
                populate(w.card, &dir);
            }
            continue;
        }
        let Some(dir) = dri.dir(&w.name) else {
            continue;
        };
        populate(w.card, &dir);
        for link in &w.links {
            if dri.symlink_target(link).as_deref() != Some(w.name.as_str()) {
                dri.remove(link);
                let _ = dri.create_symlink(link, &w.name);
            }
        }
        made.push(w);
    }
}

/// Card `card`'s directory (`dri/<unique>`, `drm_device.debugfs_root`),
/// for a driver's own entries; `None` when the card is absent.
pub fn device_dir(card: u32) -> Option<DebugDir> {
    refresh();
    let name = MADE
        .lock()
        .iter()
        .find(|m| m.card == card)
        .map(|m| m.name.clone())?;
    dri_dir()?.child(&name)
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "drm_debugfs_tests.rs"]
pub(crate) mod tests;
