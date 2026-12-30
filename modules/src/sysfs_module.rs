// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! /sys/module/<name>/ adapter.
//!
//! Linux ref: `linux/kernel/module/sysfs.c::mod_sysfs_setup`
//! (`sysfs.c:401`).
//!
//! Per loaded module:
//!   * `name`     — module name
//!   * `version`  — manifest version
//!   * `refcnt`   — current refcount
//!   * `taint`    — placeholder
//!   * `holders/` — directory listing dependent modules
//!   * `parameters/<p>` — per-module parameter (rw)
//!   * `sections/<sect>` — section address (privileged read)
//!   * `notes/.note.<name>` — ELF notes (placeholder)

use alloc::format;
use alloc::string::ToString;

use narf_filesystem::sysfs::{
    kobject_add_attr, kobject_add_attr_mode, kobject_add_writable_attr, Kobject,
};

use crate::loader::Module;
use narf_lib::tcb_arena::TcbArc;

/// Install `/sys/module/<name>/` for the supplied module.
///
/// Idempotent — re-installing on the same name replaces the
/// previous kobject tree (which lets reloads work cleanly).
pub fn install_module(module: &narf_lib::tcb_arena::TcbArc<Module>) -> TcbArc<Kobject> {
    // The module kset, shared with built-in parameters
    // (`mod_sysfs_init`); its `uevent` comes with the kobject.
    let kobj = narf_filesystem::sysfs::module_kobject(module.name());

    // ── Basic attributes ────────────────────────────────────────────
    let name = module.manifest.name.clone();
    kobject_add_attr(&kobj, "name", move || format!("{}\n", name));

    let version = module.manifest.version.clone();
    kobject_add_attr(&kobj, "version", move || format!("{}\n", version));

    let m_for_refcnt = module.clone();
    kobject_add_attr(&kobj, "refcnt", move || {
        format!("{}\n", m_for_refcnt.refcount.snapshot())
    });

    kobject_add_attr(&kobj, "taint", || "\n".to_string());

    let m_for_state = module.clone();
    kobject_add_attr(&kobj, "initstate", move || {
        format!("{}\n", m_for_state.state.lock().as_str())
    });

    let m_for_size = module.clone();
    kobject_add_attr(&kobj, "size", move || {
        format!("{}\n", m_for_size.total_size())
    });

    // ── Holders ─────────────────────────────────────────────────────
    // Linux makes this a directory of symlinks
    // (`/sys/module/<name>/holders/`); we surface the same information as a
    // newline-separated attribute, now that the loader records real
    // dependency edges rather than the empty placeholder this was.
    let id_for_holders = module.id;
    kobject_add_attr(&kobj, "holders", move || {
        let mut out = alloc::string::String::new();
        for n in crate::registry::holders_of(id_for_holders) {
            out.push_str(&n);
            out.push('\n');
        }
        out
    });

    // ── Parameters ──────────────────────────────────────────────────
    let params_kobj = narf_filesystem::sysfs::class_device_register(kobj.clone(), "parameters");
    // The cleanest writable-attr install needs a static lifetime for
    // the attr name. Since module-supplied parameter names are dynamic,
    // we leak the name into a static slot from the TCB arena
    // (`crate::leak_tcb_str`), so the buffer is not keyed to the
    // registering module domain.
    // The number of modules + parameters in any sane system is small,
    // so the leak is bounded and equivalent to Linux's kobject_attr
    // strings (which are also typically static const).
    for p in &module.params {
        let name_static: &'static str = crate::leak_tcb_str(&p.name);
        // Both show + store closures need their own Arc<ParamSlot>
        // clone. The module owns the slot via its `params` table
        // — we capture a raw pointer through a TcbArc<Module> clone so the
        // slot stays alive as long as the module does.
        let m_show = module.clone();
        let m_store = module.clone();
        let p_name_show = p.name.clone();
        let p_name_store = p.name.clone();
        kobject_add_writable_attr(
            &params_kobj,
            name_static,
            move || {
                if let Some(slot) = crate::params::find(&m_show.params, &p_name_show) {
                    format!("{}\n", slot.read())
                } else {
                    "\n".to_string()
                }
            },
            move |bytes: &[u8]| {
                let s = core::str::from_utf8(bytes)
                    .map_err(|_| narf_filesystem::FsError::InvalidData)?;
                if let Some(slot) = crate::params::find(&m_store.params, &p_name_store) {
                    slot.write(s.trim_end());
                    Ok(())
                } else {
                    Err(narf_filesystem::FsError::NotFound)
                }
            },
        );
    }

    // ── Sections directory (addresses) ──────────────────────────────
    // Linux `mod_sysfs_setup` publishes each section under its real
    // ELF name at 0400 (`kernel/module/sysfs.c` section attrs are
    // `__ATTR_RO_MODE(..., 0400)`): module addresses defeat KASLR, so
    // only root may open them — these were 0444 under synthetic
    // `.sec<N>` names (#4162).
    let sections_kobj = narf_filesystem::sysfs::class_device_register(kobj.clone(), "sections");
    let mut seen: alloc::vec::Vec<alloc::string::String> = alloc::vec::Vec::new();
    for p in &module.placements {
        // A name sysfs cannot carry (empty, or containing '/') and a
        // duplicate (two `.text` sections in one image) fall back to
        // the synthetic index name rather than colliding silently.
        let usable = !p.name.is_empty()
            && !p.name.contains('/')
            && !seen.iter().any(|n| n.as_str() == p.name.as_str());
        let nm: &'static str = if usable {
            seen.push(alloc::string::String::from(p.name.as_str()));
            crate::leak_tcb_str(&p.name)
        } else {
            crate::leak_tcb_str(&format!(".sec{}", p.section_idx))
        };
        let addr = p.target_addr;
        kobject_add_attr_mode(&sections_kobj, nm, 0o400, move || {
            format!("0x{:016x}\n", addr)
        });
    }

    kobj
}

/// Remove `/sys/module/<name>/` for an unloaded module.
///
/// Returns false if no entry for `name` was installed. The entry must go
/// on unload: its attribute closures hold `TcbArc<Module>` clones, so leaving
/// it would keep a dead module alive, and `get_or_create_child` returns an
/// existing child rather than replacing it, so a reload would otherwise
/// inherit the previous load's tree.
pub fn remove_module(name: &str) -> bool {
    narf_filesystem::sysfs::remove_module_kobject(name)
}

/// Install `/sys/kernel/abi_hash`.
///
/// `MODULE_AUTHORING.md` tells authors to read this file to get the value for
/// their `kernel_abi=` line. It did not exist, so the instruction could not
/// be followed and the only way to learn the hash was to read kernel source.
///
/// Printed as the same `0x%08x` form the manifest parser expects, so the
/// value can be copied straight across.
pub fn install_abi_hash() {
    let root = narf_filesystem::sysfs::get_root();
    let kernel = narf_filesystem::sysfs::get_or_create_child(&root, "kernel");
    kobject_add_attr(&kernel, "abi_hash", || {
        format!("0x{:08x}\n", crate::symbols::kernel_abi())
    });
}
