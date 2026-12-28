// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Module-management syscalls.
//!
//! Linux ref: `linux/kernel/module/main.c::SYSCALL_DEFINE3(init_module)`
//! (`main.c:3580`) + `SYSCALL_DEFINE3(finit_module)` (`main.c:3700`) +
//! `SYSCALL_DEFINE2(delete_module)` (`main.c:3045`).
//!
//! These functions are the pure-Rust kernel side; the userspace
//! syscall dispatcher in `narf-userspace` calls them with the
//! caller's arguments already extracted from the trap frame.

use alloc::vec::Vec;

use crate::loader::{self, LoadError, Module};
use crate::registry;

/// `sys_init_module(image_ptr, len, params_ptr)` — load a module
/// from an in-memory image. The caller's address space must already
/// hold the image bytes; the kernel copies them into its own buffer
/// before parsing.
///
/// Returns the freshly-loaded module on success.
///
/// # Safety
/// `bytes` must be a valid slice for `len` bytes. Caller checks the
/// user pointer first (this function is the kernel-side wrapper, not
/// the syscall trap directly).
pub fn sys_init_module(
    bytes: &[u8],
) -> Result<narf_lib::tcb_arena::TcbArc<Module>, ModuleSyscallError> {
    sys_init_module_with_params(bytes, "")
}

/// Load an in-memory module while applying Linux-shaped load parameters.
///
/// The first datapath-relevant parameter is `domain=<name>`: it selects the
/// module's effective isolation frame and overrides the author's
/// `target_domain=` manifest hint. Other parameters remain available for the
/// existing module-parameter work and are ignored here for now.
pub fn sys_init_module_with_params(
    bytes: &[u8],
    params: &str,
) -> Result<narf_lib::tcb_arena::TcbArc<Module>, ModuleSyscallError> {
    // One load or unload at a time, whole (Linux `module_mutex`):
    // relocation, the registry claim, init and the failure unwind
    // must not interleave with another load resolving against a
    // provider this one is retiring, or an unload sweeping exports
    // mid-resolution. Reentrant for the owning task, so an init
    // that loads a dependency synchronously nests.
    let _lifecycle = loader::claim_lifecycle();
    // The normal boot initcall installs this before userspace can load a
    // module; repeat it here so isolated loader tests exercise the same
    // fail-closed callback path.
    crate::install_bus_call_gate();
    let domain = params
        .split_ascii_whitespace()
        .filter_map(|param| param.strip_prefix("domain="))
        .next_back();
    // Operator grant (`crate::operator_grant`): `caps=Kind:Right,...`
    // in the load parameters is the load-authority holder granting
    // caps beyond the ambient allowlist; `modules_caps=` on the
    // kernel command line is the boot-time, name-keyed equivalent
    // and is resolved in the loader once the manifest name is known.
    let mut granted_caps = Vec::new();
    for spec in params
        .split_ascii_whitespace()
        .filter_map(|param| param.strip_prefix("caps="))
    {
        granted_caps.extend(
            crate::operator_grant::parse_grant(spec)
                .map_err(|e| ModuleSyscallError::Load(LoadError::BadOperatorGrant(e)))?,
        );
    }
    let allow_unconfined = params.split_ascii_whitespace().any(|param| {
        matches!(
            param,
            "allow_unconfined" | "allow_unconfined=1" | "allow_unconfined=yes"
        )
    }) || narf_boot::args().has_key("modules_allow_unconfined");
    let options = loader::LoadOptions {
        domain,
        granted_caps,
        cmdline_caps: narf_boot::args().value("modules_caps"),
        allow_unconfined,
    };
    let module =
        loader::load_image_with_options(bytes, &options).map_err(ModuleSyscallError::Load)?;

    // Claim the name atomically. A `contains` check followed by a separate
    // insert lets two concurrent loads of the same name both observe
    // "absent" and both register. A built-in module's name is taken too:
    // its `/sys/module/<name>/` exists (`mod_sysfs_init`).
    // The loader already checked cross-module confinement against
    // the resident set; `insert_unique_confined` repeats it under
    // the registry lock so two concurrent loads in different
    // domains cannot both pass on an unconfining backend.
    let insert = if narf_filesystem::sysfs::is_builtin_module(module.name()) {
        Err(registry::InsertRefusal::NameTaken)
    } else {
        registry::insert_unique_confined(module.clone(), options.allow_unconfined)
    };
    if let Err(refusal) = insert {
        // The relocator already pinned every provider this image
        // resolved a symbol from; drop those pins before the image
        // goes away, or the provider could never unload.
        drop_dependency_refs(&module);
        // SAFETY: the module never entered the registry and its init never
        // ran, so nothing can be referencing its image.
        unsafe { loader::release_image(&module) };
        return Err(ModuleSyscallError::Load(match refusal {
            registry::InsertRefusal::NameTaken => LoadError::AlreadyLoaded(module.name().into()),
            registry::InsertRefusal::CrossModuleUnconfined => LoadError::CrossModuleUnconfined,
        }));
    }

    // The relocator took a reference on every provider this image
    // resolved a symbol from, at resolve time (`pin_module`, Linux
    // `strong_try_module_get`) — before `invoke_init`, because init
    // is the first moment the module can call through one of those
    // pointers. Nothing left to take here; the pins are dropped by
    // `drop_dependency_refs` on init failure or unload.

    // Parameter values the module's init must already see: the kernel
    // command line's `<module>.<param>=value`, then this load's own
    // `param=value` arguments.
    apply_param_overrides(
        module.name(),
        &module.params,
        narf_boot::args().tokens(),
        params,
    );

    // Call the init function; if it fails, unwind everything the load put in
    // place and surface the error.
    // SAFETY: we just loaded the module and own its placements.
    let invoke = unsafe { loader::invoke_init(&module) };
    if let Err(e) = invoke {
        drop_dependency_refs(&module);
        crate::module_block::retire_owner(module.id.0);
        crate::module_fs::retire_owner(module.id.0);
        narf_firmware::module_fetch::retire_owner(module.id.0);
        narf_bus::unregister_module_pci_drivers(module.id.0);
        narf_bus::unregister_module_vmd_child_buses(module.id.0);
        crate::kabi_data::retire_owner(module.id.0);
        crate::kabi_gpu::retire_owner(module.id.0);
        crate::kabi_crypto::retire_owner(module.id.0);
        crate::kabi_dmaengine::retire_owner(module.id.0);
        narf_bus::module_usb::unregister_module_usb_drivers(module.id.0);
        narf_bus::module_sdio::unregister_module_sdio_drivers(module.id.0);
        narf_bus::module_dt::unregister_module_dt_drivers(module.id.0);
        crate::kabi_platform::unregister_module_acpi_drivers(module.id.0);
        crate::kabi_platform::unregister_module_notify_shims(module.id.0);
        crate::kabi_platform::unregister_module_fixed_event_subscribers(module.id.0);
        crate::kabi_platform::unregister_module_leds(module.id.0);
        crate::kabi_platform::unregister_module_triggers(module.id.0);
        crate::kabi_input::unregister_module_input_sinks(module.id.0);
        crate::kabi_cpufreq::unregister_module_cpufreq_drivers(module.id.0);
        crate::kabi_sound::retire_owner(module.id.0);
        crate::kabi_dt::retire_owner(module.id.0);
        let _removed = crate::symbols::unregister_exports_of(module.id);
        registry::remove(module.name());
        // SAFETY: init failed, so the module is not Live; its exports are
        // swept and it is out of the registry. It may have registered
        // resources before failing, which is the module's own contract to
        // clean up before returning non-zero — same as Linux, where a failed
        // `do_init_module` frees the module regardless.
        unsafe { loader::release_image(&module) };
        return Err(ModuleSyscallError::InitFailed(e));
    }

    // The module is Live: publish /sys/module/<name>/. Installed here,
    // after a successful init, so a failed init leaves no stale entry —
    // and this one call covers both the syscall and the initramfs-autoload
    // paths, which both funnel through here.
    crate::sysfs_module::install_module(&module);
    Ok(module)
}

/// Apply load-time values to the parameters `module` declares (its
/// `.narf_kparams` section): first every `<module>.<param>=value` token of the
/// kernel command line, in order, then every `param=value` of the load's own
/// parameter string — so an explicit load argument wins, as with Linux's
/// `modprobe`, which merges `/proc/cmdline` options before the command
/// line's. `domain=` is the loader's placement option, not a parameter.
/// Values for parameters the module does not declare are ignored, matching
/// Linux's "unknown parameter ignored" for command-line module options.
pub(crate) fn apply_param_overrides<'a>(
    name: &str,
    slots: &[crate::params::ParamSlot],
    cmdline: impl Iterator<Item = &'a str>,
    params: &str,
) {
    for token in cmdline {
        let Some(rest) = token
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('.'))
        else {
            continue;
        };
        if let Some((key, value)) = rest.split_once('=') {
            if let Some(slot) = crate::params::find(slots, key) {
                slot.write(value);
            }
        }
    }
    for token in params.split_ascii_whitespace() {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        if matches!(key, "domain" | "caps" | "allow_unconfined") {
            continue;
        }
        if let Some(slot) = crate::params::find(slots, key) {
            slot.write(value);
        }
    }
}

/// Release the references the relocator took at resolve time
/// (`pin_module`).
///
/// A provider that has already been removed from the registry is skipped —
/// it cannot happen while this module is loaded, precisely because the
/// reference we are dropping is what prevented it.
fn drop_dependency_refs(module: &Module) {
    for dep in &module.deps {
        if let Some(provider) = registry::lookup_by_id(*dep) {
            provider.refcount.put();
        }
    }
}

/// `sys_finit_module(fd, params, flags)` — Linux variant that reads
/// the image from a file descriptor. NARF surfaces this as a thin
/// wrapper that asks the FS layer for the bytes; once read, the
/// load path is identical to `sys_init_module`.
pub fn sys_finit_module(
    bytes: &[u8],
) -> Result<narf_lib::tcb_arena::TcbArc<Module>, ModuleSyscallError> {
    sys_init_module(bytes)
}

/// File-backed load variant with the same parameter semantics as
/// [`sys_init_module_with_params`].
pub fn sys_finit_module_with_params(
    bytes: &[u8],
    params: &str,
) -> Result<narf_lib::tcb_arena::TcbArc<Module>, ModuleSyscallError> {
    sys_init_module_with_params(bytes, params)
}

/// `sys_delete_module(name, flags)` — unload `name` if its refcount
/// is zero. Linux's `flags` carries `O_NONBLOCK` etc.; NARF ignores
/// those today (we never block).
///
/// Sequence mirrors `linux/kernel/module/main.c::free_module`:
///   1. invoke_exit (Live → Going → Dead). Refused with `-EBUSY` unless the
///      module is Live with a zero refcount: not while `init` is running,
///      not while a call is inside its text, not twice.
///   2. sweep KSYMTAB — `unregister_exports_of` removes all entries
///      owned by this module, preventing use-after-free on any later
///      `resolve` call (DESIGN.md §6)
///   3. remove from registry (drops the Arc, freeing placements)
pub fn sys_delete_module(name: &str) -> Result<(), ModuleSyscallError> {
    // Serialised with loads whole; see `sys_init_module_with_params`.
    // The image unmap itself is deferred past this claim
    // (`module_text::free`), which is safe because the gate is
    // closed and exports are swept before the claim drops — a
    // reload under the next claim allocates fresh VA while the old
    // image drains.
    let _lifecycle = loader::claim_lifecycle();
    let module = registry::lookup(name).ok_or(ModuleSyscallError::NotFound)?;

    // SAFETY: registry::lookup gave us an TcbArc<Module> that owns its
    // placements; we hold it until invoke_exit returns, after which
    // registry::remove drops the registry's reference.
    unsafe { loader::invoke_exit(&module) }.map_err(ModuleSyscallError::ExitFailed)?;

    // Release this module's hold on its providers. After `invoke_exit`, so a
    // provider stays pinned for as long as the exit handler might still call
    // into it.
    drop_dependency_refs(&module);

    // Module exit has had its chance to quiesce the device. Remove bus
    // callbacks and cap-bearing datapath contexts before the module's text is
    // made unreachable or unmapped. Module disks go first: a running request
    // copies through the bus context's DMA buffers.
    crate::module_block::retire_owner(module.id.0);
    crate::kabi_hci::retire_owner(module.id.0);
    crate::kabi_gpu::retire_owner(module.id.0);
    crate::kabi_crypto::retire_owner(module.id.0);
    crate::kabi_dmaengine::retire_owner(module.id.0);
    crate::module_fs::retire_owner(module.id.0);
    narf_firmware::module_fetch::retire_owner(module.id.0);
    narf_bus::unregister_module_pci_drivers(module.id.0);
    narf_bus::unregister_module_vmd_child_buses(module.id.0);
    crate::kabi_data::retire_owner(module.id.0);
    narf_bus::module_usb::unregister_module_usb_drivers(module.id.0);
    narf_bus::module_sdio::unregister_module_sdio_drivers(module.id.0);
    narf_bus::module_dt::unregister_module_dt_drivers(module.id.0);
    crate::kabi_platform::unregister_module_acpi_drivers(module.id.0);
    crate::kabi_platform::unregister_module_notify_shims(module.id.0);
    crate::kabi_platform::unregister_module_fixed_event_subscribers(module.id.0);
    crate::kabi_platform::unregister_module_leds(module.id.0);
    crate::kabi_platform::unregister_module_triggers(module.id.0);
    crate::kabi_input::unregister_module_input_sinks(module.id.0);
    crate::kabi_cpufreq::unregister_module_cpufreq_drivers(module.id.0);
    crate::kabi_sound::retire_owner(module.id.0);
    crate::kabi_dt::retire_owner(module.id.0);

    // Sweep all KSYMTAB entries registered by this module during its
    // init.  Must happen before the Arc is dropped so that if the
    // module's exit handler re-exported anything, those are gone too.
    let _removed = crate::symbols::unregister_exports_of(module.id);

    registry::remove(name);

    // Drop /sys/module/<name>/ with the module. Its attribute closures
    // hold TcbArc<Module> clones, so leaving it would keep a dead module
    // alive and a reload would inherit the previous load's tree.
    crate::sysfs_module::remove_module(name);

    // Unmap the image last. Everything above has already made the module
    // unreachable — it is out of the registry and its exports are gone — so
    // this is the point at which returning the frames is safe.
    //
    // No CPU can be executing module text here. Module text runs in exactly
    // three ways: `init` (the module was Loading, and `invoke_exit` refuses
    // to start an unload then), `exit` (run once, by the unload that moved
    // the module Live -> Going), and calls through the module call gate.
    // A gate call checks Live and takes a reference under the state lock,
    // holding it until it returns, and `invoke_exit` requires both Live and
    // a zero count under that lock. So once it succeeds no gate call is in
    // flight and none can start. (Linux's `try_stop_module` makes the same
    // refcount-zero-then-GOING transition.) A module calling another
    // module's exports pins its provider through the resolve-time pin
    // (`pin_module`, taken by the relocator the moment the symbol was
    // resolved).
    //
    // SAFETY: `invoke_exit` returned, the refcount was zero, the exports are
    // swept, and the registry no longer names this module.
    unsafe { loader::release_image(&module) };
    Ok(())
}

/// User-facing error type. Each variant maps to a stable negative
/// errno in the syscall trap shim.
#[derive(Debug, PartialEq, Eq)]
pub enum ModuleSyscallError {
    Load(LoadError),
    InitFailed(crate::lifecycle::LifecycleError),
    ExitFailed(crate::lifecycle::LifecycleError),
    NotFound,
}

impl ModuleSyscallError {
    /// Whether this failure means "the image is not a NARF-loadable
    /// module" — a foreign Linux `.ko`, a builtin driver's stub, or
    /// anything lacking NARF's `.modinfo` / `narf_module_init`
    /// contract. NARF is monolithic: the drivers `modprobe(8)` and
    /// `systemd-modules-load` ask for (drm, etc.) are either compiled
    /// in or genuinely absent, never side-loadable. Linux answers a
    /// builtin `finit_module` with `EEXIST`, which libkmod/modprobe
    /// treat as success; the userspace shim maps this class to a
    /// success no-op so those units complete instead of failing the
    /// job (which would block dependents past the timeout).
    ///
    /// Genuine NARF modules that fail *after* being recognised as ours
    /// (`InitFailed`, `AlreadyLoaded`, a relocation fault) are NOT in
    /// this class — those surface a real errno.
    pub fn is_foreign_image(&self) -> bool {
        matches!(
            self,
            ModuleSyscallError::Load(LoadError::Header(_))
                | ModuleSyscallError::Load(LoadError::Manifest(_))
                | ModuleSyscallError::Load(LoadError::Domain(
                    crate::domain::DomainError::Unknown(_),
                ))
                | ModuleSyscallError::Load(LoadError::NoSymbols)
                | ModuleSyscallError::Load(LoadError::BadSection(_))
                | ModuleSyscallError::Load(LoadError::MissingInit)
                // An image built for another architecture is definitively
                // not a module this kernel could ever load — the same class
                // as a foreign Linux `.ko`.
                | ModuleSyscallError::Load(LoadError::WrongArch { .. })
        )
    }

    /// Convert to a negative errno suitable for the syscall return
    /// register. The wire numbers match Linux:
    ///   * `-EBUSY = -16` — refcount > 0, or the module is not Live
    ///     (still initialising, or another unload owns it), in delete_module.
    ///   * `-ENOENT = -2` — module name not found, or a declared
    ///     dependency could not be found.
    ///   * `-ELOOP = -40` — a declared dependency graph contains a cycle.
    ///   * `-EBADF = -9` — invalid image.
    ///   * `-EINVAL = -22` — manifest / arch / sig rejection.
    ///   * `-EKEYREJECTED = -129` — signature rejected.
    ///   * `-ENOEXEC = -8` — malformed/unsupported compressed envelope.
    ///   * `-ENOMEM = -12` — compressed output allocation failed.
    pub fn to_errno(&self) -> i32 {
        match self {
            ModuleSyscallError::Load(LoadError::SignatureRejected(_)) => -129,
            ModuleSyscallError::Load(LoadError::Compression(
                crate::compression::CompressionError::OutOfMemory,
            )) => -12,
            ModuleSyscallError::Load(LoadError::Compression(_)) => -8,
            ModuleSyscallError::Load(LoadError::Header(_)) => -8,
            ModuleSyscallError::Load(LoadError::Manifest(_)) => -22,
            ModuleSyscallError::Load(LoadError::Domain(_)) => -22,
            ModuleSyscallError::Load(LoadError::DomainOverride(_)) => -22,
            ModuleSyscallError::Load(LoadError::NoSymbols) => -22,
            ModuleSyscallError::Load(LoadError::BadSection(_)) => -22,
            // -EBUSY: the provider of an imported symbol started
            // unloading mid-load; retry once it is gone. Same class as
            // a busy delete_module.
            ModuleSyscallError::Load(LoadError::Relocator(
                crate::relocator::RelocatorError::ProviderGoing(_),
            )) => -16,
            ModuleSyscallError::Load(LoadError::Relocator(_)) => -8,
            // -ENOEXEC: a recognised NARF module that cannot be
            // version-checked (missing or malformed `.narf_versions`)
            // is the wrong module for this kernel, same class as a
            // relocation failure.
            ModuleSyscallError::Load(LoadError::MissingVersions) => -8,
            ModuleSyscallError::Load(LoadError::BadVersions(_)) => -8,
            ModuleSyscallError::Load(LoadError::AlreadyLoaded(_)) => -17,
            ModuleSyscallError::Load(LoadError::MissingDependency { .. }) => -2,
            ModuleSyscallError::Load(LoadError::CircularDependency { .. }) => -40,
            ModuleSyscallError::Load(LoadError::MissingInit) => -22,
            // -ENOMEM: no module VA, no frames, or the image could not be
            // given its final permissions.
            ModuleSyscallError::Load(LoadError::Image(_)) => -12,
            // -ENOEXEC: right file format, wrong machine.
            ModuleSyscallError::Load(LoadError::WrongArch { .. }) => -8,
            // -EPERM: operator policy refused unconfined cross-module
            // coexistence.
            ModuleSyscallError::Load(LoadError::CrossModuleUnconfined) => -1,
            ModuleSyscallError::Load(LoadError::BadOperatorGrant(_)) => -22,
            ModuleSyscallError::InitFailed(_) => -22,
            ModuleSyscallError::ExitFailed(crate::lifecycle::LifecycleError::Busy(_)) => -16,
            // Linux `delete_module`: a module still initialising or already
            // going away is -EBUSY.
            ModuleSyscallError::ExitFailed(crate::lifecycle::LifecycleError::BadState {
                ..
            }) => -16,
            ModuleSyscallError::ExitFailed(_) => -22,
            ModuleSyscallError::NotFound => -2,
        }
    }
}
