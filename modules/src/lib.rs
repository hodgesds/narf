// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NARF loadable kernel modules.
//!
//! Runtime-loadable Rust modules: authenticate and optionally decompress a
//! bounded module envelope, parse a relocatable ELF64,
//! resolve undefined symbols against the kernel's exported symbol
//! table (cap-gated), apply per-arch relocations, call the module's
//! `narf_module_init`, and register the module in a per-name registry
//! that backs `/proc/modules` and `/sys/module/<name>/`.
//!
//! NARF deviates from Linux in three load-bearing ways:
//!   1. **Cap-typed exports.** A kernel export may declare a
//!      `required_cap`; the relocator refuses to resolve the symbol
//!      unless the module's effective cap set covers it. The
//!      manifest's `required_caps=` is a request: beyond a narrow
//!      ambient allowlist it takes an operator grant (`caps=` load
//!      parameter or `modules_caps=` command line) to make a
//!      declared cap effective — see `operator_grant`. Linux's
//!      `EXPORT_SYMBOL_GPL` is the closest analogue but it's a coarse
//!      bool, not a per-cap predicate.
//!   2. **Domain placement.** Every module declares `target_domain`;
//!      under PKS the loader maps its text + data into that
//!      key-isolated driver domain. On backends that cannot separate
//!      module images (PCID, MTE, none) cross-domain coexistence is
//!      refused unless the operator accepts it — see
//!      `operator_grant`. FRAME remains reachable on every backend.
//!   3. **Versioned ABI hash.** Every exported symbol carries a CRC;
//!      every module carries a `kernel_abi=` line. Mismatches are
//!      caught at load time, not at first call.
//!
//! Linux refs read during design:
//!   * `kernel/module/main.c::load_module` — overall pipeline.
//!   * `kernel/module/main.c::find_symbol` — kernel symbol resolution.
//!   * `kernel/module/main.c::do_init_module` — init invocation +
//!     state transition.
//!   * `kernel/module/procfs.c::m_show` — /proc/modules format.
//!   * `kernel/module/sysfs.c::mod_sysfs_setup` — /sys/module layout.
//!   * `arch/x86/kernel/module.c::apply_relocate_add` — x86_64 relocs.
//!   * `arch/arm64/kernel/module.c::apply_relocate_add` — aarch64 relocs.
//!
//! See `DESIGN.md` and `MODULE_AUTHORING.md` in this crate's root.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

/// Leak `s` from the TCB arena: interned registry names are read
/// from FRAME and every domain, so the leaked buffer must not be
/// keyed to whichever domain happened to register it first (the
/// old `String::leak` on the caller-routed heap was). The arena
/// block is intentionally never freed, exactly like the leak it
/// replaces.
pub(crate) fn leak_tcb_str(s: &str) -> &'static str {
    let owned = narf_lib::tcb_arena::TcbString::copy_from_str(s);
    let (ptr, len) = (owned.as_str().as_ptr(), owned.len());
    core::mem::forget(owned);
    // SAFETY: the forgotten arena buffer is never freed, moved
    // or mutated, and held valid UTF-8 copied from `s`.
    unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr, len)) }
}

/// [`leak_tcb_str`] for a registry table of `&'static` entries.
pub(crate) fn leak_tcb_slice<T>(v: narf_lib::tcb_arena::TcbVec<T>) -> &'static [T] {
    let (ptr, len) = (v.as_slice().as_ptr(), v.len());
    core::mem::forget(v);
    // SAFETY: as `leak_tcb_str`: forgotten arena buffer, never
    // freed or mutated after this point.
    unsafe { core::slice::from_raw_parts(ptr, len) }
}

pub mod callback_scope;
pub mod compression;
pub mod config_resolve;
mod creator;
mod device_pm;
pub mod domain;
pub mod elf;
pub mod fault_containment;
pub mod fault_guard;
pub mod fs_cabi_file_ops;
pub mod fs_cabi_mount;
pub mod fs_module_unload;
pub mod got;
pub mod kabi;
mod kabi_accel;
pub mod kabi_cpufreq;
pub mod kabi_crypto;
pub mod kabi_ctl;
pub mod kabi_data;
pub mod kabi_data_rx;
pub mod kabi_data_xdp;
pub mod kabi_dmaengine;
pub mod kabi_dt;
pub mod kabi_export_gate;
pub mod kabi_gpu;
pub mod kabi_gpu_abi;
pub mod kabi_hci;
pub mod kabi_input;
pub mod kabi_macsec;
pub mod kabi_net;
pub mod kabi_pci_firmware;
pub mod kabi_pci_firmware_abi;
pub mod kabi_platform;
pub mod kabi_ptp;
pub mod kabi_sound;
pub mod lifecycle;
pub mod loader;
pub mod manifest;
pub mod module_block;
pub mod module_fs;
pub mod module_pm;
mod nic_control;
pub mod operator_grant;
pub mod params;
pub mod pks_verify;
pub mod plt;
pub mod proc_modules;
pub mod refcount;
pub mod relocator;
pub mod sign;
pub mod symbols;
pub mod syscalls;
pub mod sysfs_module;
mod usb4_control;
pub mod usb_wifi;
pub mod versions;

#[cfg(test)]
mod tests;

#[cfg(feature = "kernel-test")]
mod shared_registry_tests;

#[doc(hidden)]
mod tests_smoke;

#[doc(hidden)]
mod tests_e2e;

pub use lifecycle::ModuleState;
pub use loader::{
    load_image, load_image_with_domain, load_image_with_options, LoadOptions, Module,
};

fn canonical_initramfs_name(name: &str) -> &str {
    let name = name.strip_prefix("./").unwrap_or(name);
    name.strip_prefix('/').unwrap_or(name)
}

fn autoload_params(
    requested_path: &str,
    operator_named: bool,
) -> Result<alloc::string::String, &'static str> {
    let mut selected = None;
    if let Some(mappings) = narf_boot::args().value("modules_domains") {
        for mapping in mappings.split(',').filter(|mapping| !mapping.is_empty()) {
            let Some((path, domain)) = mapping.split_once('=') else {
                return Err("invalid modules_domains mapping");
            };
            if path.is_empty() || domain.is_empty() {
                return Err("invalid modules_domains mapping");
            }
            if canonical_initramfs_name(path) == requested_path
                && selected.replace(domain).is_some()
            {
                return Err("duplicate modules_domains mapping");
            }
        }
    }
    let mut params = selected
        .or_else(|| narf_boot::args().value("modules_domain"))
        .map(|domain| alloc::format!("domain={domain}"))
        .unwrap_or_default();
    if operator_named {
        // Naming a module in `modules_load=` is the operator
        // explicitly composing the resident set, so it accepts
        // cross-domain coexistence on backends that cannot separate
        // module images (see `operator_grant`). A mount-triggered fs
        // autoload names no module and gets no such acceptance.
        if !params.is_empty() {
            params.push(' ');
        }
        params.push_str("allow_unconfined=1");
    }
    Ok(params)
}

/// Staged `.ko` paths that may provide filesystem type `name`, in
/// preference order: the composition staging name
/// (`lib/modules/narf_drivers_fs_<name>.ko`, package stem with
/// `-` folded to `_`), the Linux `fs-<name>` alias shape, and the
/// bare name; each also with the compressed `.ko.lz4` suffix the
/// composition may stage. `vfat` is provided by the `fat` crate.
/// Pure: the candidate list is the whole naming contract.
pub fn fs_module_candidates(name: &str) -> alloc::vec::Vec<alloc::string::String> {
    let base = name.split('.').next().unwrap_or(name);
    if base.is_empty()
        || base.len() > 31
        || !base
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return alloc::vec::Vec::new();
    }
    let stem = base.replace('-', "_");
    let crate_stem = if stem == "vfat" { "fat" } else { &stem };
    let mut out = alloc::vec::Vec::new();
    for path in [
        alloc::format!("lib/modules/narf_drivers_fs_{crate_stem}.ko"),
        alloc::format!("lib/modules/fs-{base}.ko"),
        alloc::format!("lib/modules/{base}.ko"),
    ] {
        out.push(alloc::format!("{path}.lz4"));
        out.push(path);
    }
    out
}

/// Mount-time `fs-<name>` autoload (Linux `request_module` in
/// `get_fs_type`, `fs/filesystems.c:400`, issue #3978): load the
/// staged `.ko` that provides filesystem type `name` from the
/// initramfs, through the same authenticated loader and domain
/// policy as `modules_load=` autoload. Returns whether a module
/// was loaded; the caller re-looks-up the type and reports
/// `-ENODEV` if it is still absent. The root mount path never
/// calls this: root filesystems stay built-in and root never
/// autoloads.
pub fn request_fs_module(name: &str) -> bool {
    use core::fmt::Write as _;
    let Some(initramfs) = narf_initramfs::staged() else {
        return false;
    };
    for candidate in fs_module_candidates(name) {
        let Some((_, bytes)) = initramfs
            .iter_files()
            .find(|(path, _)| canonical_initramfs_name(path) == candidate)
        else {
            continue;
        };
        let params = match autoload_params(&candidate, false) {
            Ok(params) => params,
            Err(_) => return false,
        };
        match syscalls::sys_init_module_with_params(bytes, &params) {
            Ok(module) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  modules: fs autoloaded {} from {} in {:?}",
                    module.name(),
                    candidate,
                    module.domain,
                );
                return true;
            }
            Err(error) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  modules: fs autoload failed for {}: {:?}",
                    candidate,
                    error,
                );
                return false;
            }
        }
    }
    false
}

#[cfg(test)]
mod fs_autoload_tests {
    use super::fs_module_candidates;

    #[test]
    fn candidates_cover_staging_alias_and_bare_names() {
        let candidates = fs_module_candidates("squashfs");
        assert!(candidates
            .iter()
            .any(|p| p == "lib/modules/narf_drivers_fs_squashfs.ko"));
        assert!(candidates.iter().any(|p| p == "lib/modules/fs-squashfs.ko"));
        assert!(candidates.iter().any(|p| p == "lib/modules/squashfs.ko"));
    }

    #[test]
    fn vfat_maps_to_fat_crate_and_bad_names_refuse() {
        assert!(fs_module_candidates("vfat")
            .iter()
            .any(|p| p == "lib/modules/narf_drivers_fs_fat.ko"));
        assert!(fs_module_candidates("../etc/passwd").is_empty());
        assert!(fs_module_candidates("").is_empty());
        assert!(fs_module_candidates("ext4.subtype")
            .iter()
            .any(|p| p == "lib/modules/fs-ext4.ko"));
    }
}

/// Load the comma-separated initramfs paths named by `modules_load=`.
///
/// This runs after the KABI table is finalized but before `Stage::Device`, so
/// a driver module can register its PCI match before the ordinary bus probe.
/// `modules_domains=path=domain,...` selects placement per module;
/// `modules_domain=` remains the fallback applied to every unmatched module.
/// The loader still rejects `FRAME` and enforces the module signature, ABI
/// hash, and capability manifest normally. All values come from the
/// bootloader-supplied command line.
fn autoload_initramfs_modules() -> narf_init::InitResult {
    use core::fmt::Write as _;

    let Some(requested) = narf_boot::args().value("modules_load") else {
        return narf_init::InitResult::NotPresent;
    };
    let Some(initramfs) = narf_initramfs::staged() else {
        return narf_init::InitResult::Error("modules_load requires an initramfs");
    };
    let mut loaded = 0usize;

    for requested_path in requested.split(',').filter(|path| !path.is_empty()) {
        let requested_path = canonical_initramfs_name(requested_path);
        let params = match autoload_params(requested_path, true) {
            Ok(params) => params,
            Err(error) => return narf_init::InitResult::Error(error),
        };
        let Some((_, bytes)) = initramfs
            .iter_files()
            .find(|(name, _)| canonical_initramfs_name(name) == requested_path)
        else {
            let _ = writeln!(
                narf_console::Writer,
                "  modules: autoload path not found: {requested_path}"
            );
            return narf_init::InitResult::Error("module autoload path not found");
        };
        match syscalls::sys_init_module_with_params(bytes, &params) {
            Ok(module) => {
                loaded += 1;
                let _ = writeln!(
                    narf_console::Writer,
                    "  modules: autoloaded {} from {} in {:?}",
                    module.name(),
                    requested_path,
                    module.domain,
                );
            }
            Err(error) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  modules: autoload failed for {}: {:?}",
                    requested_path,
                    error,
                );
                return narf_init::InitResult::Error("module autoload failed");
            }
        }
    }

    if loaded == 0 {
        narf_init::InitResult::NotPresent
    } else {
        narf_init::InitResult::Ok
    }
}

/// Enter a loaded module's effective isolation frame before the bus invokes
/// its separately compiled probe callback. The bus stores only the opaque
/// module id and delegates placement policy back here.
fn call_in_module_context(owner: u64, call: impl FnOnce() -> i32) -> i32 {
    use core::fmt::Write as _;

    if owner == symbols::KERNEL_MODULE_ID.0 {
        return call();
    }
    let Some(module) = registry::lookup_by_id(symbols::ModuleId(owner)) else {
        return -19; // -ENODEV: owner disappeared or was never registered.
    };
    // Pin while holding the lifecycle lock. This makes "Live -> Going" and
    // "admit a new callback" mutually exclusive: unload either observes the
    // reference and returns Busy, or the callback observes Going and refuses
    // to enter module text.
    let state = module.state.lock();
    if *state != lifecycle::ModuleState::Live {
        return -19;
    }
    module.refcount.get();
    drop(state);
    let previous_owner = symbols::swap_execution_context(module.id);
    let scope = domain::enter(module.domain);
    // Fault-contained entry (#4011 S2): a domain-enforcement fault
    // inside the module image abandons the callback's frames and
    // lands here instead of panicking. The scope exit below restores
    // PKRS/CR3 exactly as on the normal path.
    let outcome = fault_guard::run_module_code(&module, call);
    domain::exit(scope);
    symbols::swap_execution_context(previous_owner);
    let rc = match outcome {
        Ok(rc) => rc,
        Err(fault) => {
            // Quarantine before dropping the pin: the gate admits only
            // Live, so no new callback can enter while in-flight ones
            // on other CPUs finish. The image and registrations are
            // deliberately leaked until reboot — the abandoned frames
            // may have held locks, and running exit or retire sweeps
            // against that state is how containment becomes corruption.
            if fault_guard::quarantine(&module) {
                let _ = writeln!(
                    narf_console::Writer,
                    "  modules: {} quarantined after domain fault at {:#x} (rip {:#x})",
                    module.name(),
                    fault.addr,
                    fault.rip
                );
            }
            -5 // -EIO: the callback faulted against its domain fence.
        }
    };
    module.refcount.put();
    rc
}

fn module_pci_probe_call_gate(
    owner: u64,
    probe: narf_bus::ModuleProbeFn,
    dev_token: u64,
    reserved: u64,
) -> i32 {
    call_in_module_context(owner, || probe(dev_token, reserved))
}

/// Pin a provider module for a consumer that resolved one of its symbols:
/// Linux `strong_try_module_get` (`kernel/module/main.c:184`) — the
/// reference is taken only while the provider is Live, under the same
/// state lock `invoke_exit` uses for the Live → Going transition, so a
/// provider that has started unloading can never gain a new pin. The
/// relocator calls this at resolve time, the moment the address is
/// first used; the pin then becomes the consumer's dependency
/// reference for as long as it stays loaded, and is dropped by
/// `drop_dependency_refs` on unload or init failure. Returns false
/// when the provider is absent or no longer Live.
/// Boot-flag polarity for the isolation defaults (#4165/#4011):
/// on unless the cmdline opts out with `<name>=off|0|no|false`.
/// The bare `<name>` flag (the old opt-in spelling) also enables.
fn isolation_default_on(cmdline: &str, name: &str) -> bool {
    let mut on = true;
    for token in cmdline.split_whitespace() {
        if token == name {
            on = true;
        } else if let Some(v) = token.strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
            on = !matches!(v, "off" | "0" | "no" | "false");
        }
    }
    on
}

pub fn pin_module(id: crate::symbols::ModuleId) -> bool {
    let Some(module) = registry::lookup_by_id(id) else {
        return false;
    };
    let state = module.state.lock();
    if *state != lifecycle::ModuleState::Live {
        return false;
    }
    module.refcount.get();
    true
}

/// Resolve the module that owns the block device named by a mount
/// source (`/dev/<name>`), if any: Linux `bdev.c:994` pins
/// `disk->fops->owner` while the device is open; NARF has no block
/// open/close, so the mount takes the pin instead. A `/dev/mapper/`
/// source (LUKS) names the device-mapper mapping, not the disk, and
/// resolves to no owner — the dm backing-device pin is follow-up
/// work, recorded in DESIGN.md §6.1.
fn resolve_module_disk_owner(devname: &str) -> Option<u64> {
    let name = devname.strip_prefix("/dev/")?;
    if name.contains('/') {
        return None;
    }
    crate::module_block::owner_of_disk(name)
}

fn pin_owner_hook(owner: u64) -> bool {
    pin_module(crate::symbols::ModuleId(owner))
}

fn unpin_owner_hook(owner: u64) {
    unpin_module(crate::symbols::ModuleId(owner));
}

/// Install the mount-pin hooks in the filesystem crate: mounts take
/// a reference on the module owning their filesystem or their block
/// device, and drop it on unmount. Called once at boot from the
/// `modules-abi` initcall; idempotent, so tests may call it directly.
pub fn install_module_mount_pin_hooks() {
    narf_filesystem::set_module_mount_pin_hooks(
        resolve_module_disk_owner,
        pin_owner_hook,
        unpin_owner_hook,
    );
}

/// Drop one reference [`pin_module`] took. A no-op when the provider
/// has already left the registry, which cannot happen while a pin is
/// held (leaving the registry requires a zero refcount) but keeps the
/// helper total if it ever does.
pub fn unpin_module(id: crate::symbols::ModuleId) {
    if let Some(module) = registry::lookup_by_id(id) {
        module.refcount.put();
    }
}

/// Drop every provider pin in `deps`, emptying it so a second error
/// path cannot drop the same pin twice (`RefCount::put` panics on
/// underflow). The loader calls this when a load fails after
/// relocation has already pinned providers.
pub(crate) fn drop_provider_pins(deps: &mut narf_lib::tcb_arena::TcbVec<crate::symbols::ModuleId>) {
    for id in core::mem::take(deps) {
        unpin_module(id);
    }
}

fn module_callback_call_gate(owner: u64, callback: narf_bus::ModuleCallbackFn, cookie: u64) -> i32 {
    call_in_module_context(owner, || callback(cookie))
}

fn module_tx_call_gate(
    owner: u64,
    callback: narf_bus::ModuleTxCallback,
    token: u64,
    frame: &[u8],
    meta: narf_net::TxMeta,
) -> i32 {
    call_in_module_context(owner, || match callback {
        narf_bus::ModuleTxCallback::Metadata(callback) => {
            let flags = match meta.csum_l4 {
                None => 0,
                Some(narf_net::L4CsumKind::Tcp) => 1,
                Some(narf_net::L4CsumKind::Udp) => 2,
                Some(narf_net::L4CsumKind::Sctp) => return -95,
            } | (u64::from(meta.tso_mss.is_some()) << 2)
                | (u64::from(meta.vlan_tag.is_some()) << 3)
                | (u64::from(meta.more) << 4)
                | (u64::from(meta.tso_mss.unwrap_or(0)) << 16)
                | (u64::from(meta.vlan_tag.unwrap_or(0)) << 32);
            callback(token, frame.as_ptr(), frame.len(), flags)
        }
        narf_bus::ModuleTxCallback::Legacy(callback) => callback(frame.as_ptr(), frame.len()),
        narf_bus::ModuleTxCallback::WithDevice(callback) => {
            callback(token, frame.as_ptr(), frame.len())
        }
        narf_bus::ModuleTxCallback::WithMeta(callback, meta) => {
            callback(token, frame.as_ptr(), frame.len(), meta)
        }
    })
}

/// Enter the module's effective domain and deliver one wireless
/// control-plane event to its per-session callback. The payload is
/// kernel-owned and borrowed only for the call.
fn module_wireless_event_call_gate(
    owner: u64,
    callback: narf_bus::ModuleWirelessEventFn,
    token: u64,
    event: u32,
    payload: &[u8],
) -> i32 {
    call_in_module_context(owner, || {
        callback(token, event, payload.as_ptr(), payload.len())
    })
}

fn install_bus_call_gate() {
    narf_bus::set_module_probe_call_gate(module_pci_probe_call_gate);
    narf_bus::set_module_callback_call_gate(module_callback_call_gate);
    narf_bus::set_module_tx_call_gate(module_tx_call_gate);
    narf_bus::set_module_wireless_event_call_gate(module_wireless_event_call_gate);
    narf_bus::set_module_context_retired_hook(module_context_retired);
    narf_bus::driver_match::set_module_shutdown_hook(kabi_ctl::module_shutdown);
    narf_bus::driver_match::set_module_remove_hook(kabi_ctl::module_remove);
}

/// A module device context (bus or USB) went away: retire every sink tied
/// to it — module disks, USB Wi-Fi interfaces and pollers, and device PM
/// registrations.
fn module_context_retired(owner: u64, token: u64) {
    device_pm::retire(owner, token);
    module_block::retire_token(owner, token);
    kabi_hci::retire_token(owner, token);
    kabi_accel::retire_token(owner, token);
    kabi_dmaengine::retire_token(owner, token);
    kabi_gpu::retire_token(owner, token);
    usb_wifi::retire_token(owner, token);
    kabi_net::retire_token(owner, token);
    kabi_ctl::retire_token(owner, token);
    kabi_ptp::retire_token(owner, token);
    kabi_sound::retire_token(owner, token);
    kabi_macsec::retire_token(owner, token);
    kabi_data::retire_token(owner, token);
    module_pm::retire_token(owner, token);
}

/// Per-name registry of loaded modules. Acts as the single source
/// of truth for `/proc/modules` + `/sys/module/`.
pub mod registry {
    use alloc::vec::Vec;

    use narf_lib::sync::IrqSafeSpinLock;

    use crate::loader::Module;

    static MODULES: IrqSafeSpinLock<
        narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<Module>>,
    > = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

    /// True iff a module with `name` is registered.
    pub fn contains(name: &str) -> bool {
        MODULES.lock().iter().any(|m| m.name() == name)
    }

    /// Look up a module by name.
    pub fn lookup(name: &str) -> Option<narf_lib::tcb_arena::TcbArc<Module>> {
        MODULES.lock().iter().find(|m| m.name() == name).cloned()
    }

    /// Look up a module by its `ModuleId`. Used to resolve dependency edges,
    /// which are recorded by id rather than by name — a name can be reused
    /// across a load/unload cycle, an id never is.
    pub fn lookup_by_id(
        id: crate::symbols::ModuleId,
    ) -> Option<narf_lib::tcb_arena::TcbArc<Module>> {
        MODULES.lock().iter().find(|m| m.id == id).cloned()
    }

    /// Insert a module unless one of that name is already registered.
    /// Returns false if one was.
    ///
    /// Atomic against a concurrent insert of the same name, which a
    /// `contains` check followed by `insert` is not: two `init_module` calls
    /// racing on the same name could both observe "absent" and both push.
    pub fn insert_unique(module: narf_lib::tcb_arena::TcbArc<Module>) -> bool {
        let mut g = MODULES.lock();
        if g.iter().any(|m| m.name() == module.name()) {
            return false;
        }
        g.push(module);
        true
    }

    /// Why [`insert_unique_confined`] refused a module.
    #[derive(Debug, PartialEq, Eq)]
    pub enum InsertRefusal {
        NameTaken,
        CrossModuleUnconfined,
    }

    /// [`insert_unique`] plus the cross-module confinement check,
    /// atomic under the registry lock: on a backend that cannot
    /// separate module images/heaps, a module may not join a
    /// resident module in a different domain unless the operator
    /// accepted unconfined coexistence. This is the race-closing
    /// half of the loader's early check.
    pub fn insert_unique_confined(
        module: narf_lib::tcb_arena::TcbArc<Module>,
        allow_unconfined: bool,
    ) -> Result<(), InsertRefusal> {
        let mut g = MODULES.lock();
        if g.iter().any(|m| m.name() == module.name()) {
            return Err(InsertRefusal::NameTaken);
        }
        let resident: alloc::vec::Vec<narf_lib::id::DomainId> = g
            .iter()
            .filter(|m| {
                matches!(
                    *m.state.lock(),
                    crate::lifecycle::ModuleState::Loading
                        | crate::lifecycle::ModuleState::Live
                        | crate::lifecycle::ModuleState::Going
                )
            })
            .map(|m| m.domain)
            .collect();
        if crate::operator_grant::cross_module_refused(
            crate::operator_grant::backend_separates_cross_module(),
            allow_unconfined,
            &resident,
            module.domain,
        ) {
            return Err(InsertRefusal::CrossModuleUnconfined);
        }
        g.push(module);
        Ok(())
    }

    /// Modules holding a reference on `id`, by name. Backs the holders column
    /// of `/proc/modules`, which Linux fills the same way
    /// (`kernel/module/procfs.c::m_show`).
    pub fn holders_of(id: crate::symbols::ModuleId) -> Vec<alloc::string::String> {
        MODULES
            .lock()
            .iter()
            .filter(|m| m.deps.contains(&id))
            .map(|m| alloc::string::String::from(m.name()))
            .collect()
    }

    /// Remove a module by name. Returns true iff one was removed.
    pub fn remove(name: &str) -> bool {
        let mut g = MODULES.lock();
        let before = g.len();
        g.retain(|m| m.name() != name);
        g.len() < before
    }

    /// Snapshot the current registry.
    pub fn snapshot() -> Vec<narf_lib::tcb_arena::TcbArc<Module>> {
        MODULES.lock().iter().cloned().collect()
    }

    /// Number of loaded modules.
    pub fn len() -> usize {
        MODULES.lock().len()
    }

    /// Test helper.
    #[doc(hidden)]
    pub fn __reset_for_test() {
        MODULES.lock().clear();
    }
}

/// Wire the modules subsystem into the kernel at boot. Called from
/// `frame/src/bare_main.rs`.
///
/// Order within `modules-abi` matters: the ABI hash is *derived from* the
/// export table, so the exports have to be registered first. That is the
/// point of deriving it rather than accepting one — the hash cannot drift
/// from the surface it describes, because there is nowhere for it to drift
/// to. `/sys/module/<name>/` entries are installed per-module on load.
///
/// Split across two stages. The ABI surface, the domain table and the
/// signature verifier are `Subsys`: they are pure registration, and every one
/// of them has to be in place before the first `init_module(2)` — which,
/// arriving from userspace, cannot happen until long after `Late`.
///
/// `/proc/modules` waits for `Fs`, after `procfs-mount`. `register_proc`
/// records into a registry that `ProcFs` consults per lookup, so the order is
/// not load-bearing, but installing a `/proc` entry before `/proc` exists
/// reads as a bug even when it works.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};

    narf_init::register(Stage::Subsys, "modules-abi", || {
        // #4011 S5: `frame_confinement` reclaims key 15 (SCRATCH)
        // as FRAME_TCB, on by default (Daniel most-secure call;
        // `frame_confinement=off` opts out): undeclared modules
        // refuse to load instead of sharing the TCB key. TCB page
        // tagging/alias audit remain the hardware-gated remainder
        // in docs/FRAME_CONFINEMENT.md. Set before any module can
        // resolve a domain.
        domain::set_frame_confinement(isolation_default_on(
            narf_boot::cmdline(),
            "frame_confinement",
        ));
        // #4165: per-domain slab backing on by default (Daniel
        // most-secure call); `domain_slab=off` opts out, sysfs
        // (/sys/kernel/mm/domain_slab/enabled) toggles at runtime.
        // Pages are segregated per domain and keyed/tagged in the
        // slab window where a backend is live, except USERSPACE_K:
        // system calls allocate from the shared heap. Past a driver
        // quota the global allocator quarantines in the domain's
        // module-heap window, charged — no shared-heap fallback.
        // FRAME closure remains the gated slice, not claimed here.
        narf_memory::slab::domain::set_enabled(isolation_default_on(
            narf_boot::cmdline(),
            "domain_slab",
        ));
        domain::install_standard_domains();
        // Domains exist now: open the domain-slab ready phase (before any
        // driver probe). Before this point domain allocation fails closed.
        narf_memory::slab::domain::mark_domains_ready();
        install_bus_call_gate();
        install_module_mount_pin_hooks();
        kabi::register_all();
        // The table's own hash, as `cargo narf` stamps it, whatever else
        // has been exported by now.
        symbols::set_kernel_abi(kabi::table_hash());
        sign::install_build_trusted_signers();
        sign::install_verifier(alloc::boxed::Box::new(sign::SignatureVerifier::from_build()));
        InitResult::Ok
    });

    narf_init::register(
        Stage::Subsys,
        "modules-initramfs-autoload",
        autoload_initramfs_modules,
    );

    narf_init::register(Stage::Fs, "modules-sysfs", || {
        proc_modules::install_proc_modules();
        // `/sys/kernel/abi_hash` — the value a module author has to put in
        // their `kernel_abi=` line. Registered here rather than with the ABI
        // surface at `Subsys` because it needs `/sys` to exist.
        sysfs_module::install_abi_hash();
        InitResult::Ok
    });
}
