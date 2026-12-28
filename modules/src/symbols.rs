// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel symbol table — the set of symbols modules may link against.
//!
//! Mirrors Linux's `__ksymtab` / `EXPORT_SYMBOL` mechanism:
//!   * `linux/include/linux/export.h::EXPORT_SYMBOL` (`export.h:42`)
//!   * `linux/kernel/module/main.c::find_symbol` (`main.c:432`)
//!   * `linux/kernel/module/kallsyms.c::module_kallsyms_lookup_name` — the
//!     per-module symbol-table pattern NARF mirrors with `ModuleId` ownership.
//!   * `linux/kernel/module/main.c::free_module` — the sweep point at which
//!     NARF calls `unregister_exports_of`.
//!
//! Key differences in NARF:
//!   * Each export carries a `crc` — a 32-bit version hash of the
//!     symbol's type signature. A module that was compiled against
//!     a different signature gets `Mismatch` at resolution time
//!     rather than a runtime crash.
//!   * Some exports declare a `required_cap` — the module must have
//!     a matching `RequiredCap` in its manifest before the relocator
//!     resolves the reference. This makes cap requirements visible
//!     at link time, not just at first call. Linux has no equivalent.
//!   * Each export carries an `owner: ModuleId`. In-tree exports use
//!     `KERNEL_MODULE_ID`; LKM exports are attributed to the loading
//!     module via `current_init_id()`. `unregister_exports_of(id)`
//!     sweeps the table on unload, preventing use-after-free on
//!     subsequent `resolve` calls (see DESIGN.md §6).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_capabilities::{CapKind, Grant, Invoke, Read, Rights, Write};
use narf_lib::sync::IrqSafeSpinLock;

use crate::manifest::Manifest;

// ── ModuleId ─────────────────────────────────────────────────────────

/// Opaque identity for a loaded module (or the kernel itself).
///
/// Assigned at load time from a monotonically-increasing counter;
/// never reused within a boot session so stale pointers to a
/// deallocated module can't be confused with a subsequently loaded one.
///
/// Linux ref: the per-module `struct module *` is the Linux
/// equivalent; NARF uses a numeric ID to avoid lifetime entanglement.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ModuleId(pub u64);

/// The kernel itself — owns all exports registered via the bare
/// `register_export` / `export` / `narf_export!` helpers that are
/// called outside of a module init context.  These are built-in,
/// permanent exports that survive for the lifetime of the running
/// kernel and are never swept by `unregister_exports_of`.
pub const KERNEL_MODULE_ID: ModuleId = ModuleId(0);

/// Per-module ID allocator. Starts at 1; 0 is reserved for the kernel.
static MODULE_ID_ALLOC: AtomicU64 = AtomicU64::new(1);

/// Allocate a fresh `ModuleId`. Called once per `load_image`.
pub fn alloc_module_id() -> ModuleId {
    ModuleId(MODULE_ID_ALLOC.fetch_add(1, Ordering::Relaxed))
}

// ── CURRENT_INIT_MODULE_ID ────────────────────────────────────────────
//
// Set to the loading module's ID during `invoke_init` so that bare
// `register_export` / `export` / `export_with_cap` calls from inside a
// module's init function are automatically attributed to the right owner.
// After init returns the previous value is restored (the sentinel
// KERNEL_MODULE_ID for an outermost init), so any stray post-init
// calls from kernel code still land under the kernel owner and a
// nested init hands attribution back to its enclosing init.
//
// This is NARF's equivalent of Linux's use of `current->mm` /
// `module->init_layout` to know which module is mid-init. It is
// per-CPU, like the execution context below: the old single global
// atomic meant two loads racing on different CPUs attributed each
// other's exports to whichever init wrote last, and the first to
// finish reset the context under the other. Loads are additionally
// serialised by the lifecycle claim in `loader`, but attribution
// must not depend on every caller remembering to claim — direct
// `invoke_init` callers (tests, boot autoload) get correct
// attribution from the per-CPU slot alone. Caveat, shared with the
// execution context: an init that sleeps and resumes on another CPU
// leaves its slot set on the first; the claim bounds that to one
// init at a time, and the restore on return clears the slot of
// whichever CPU it resumes on.

static CURRENT_INIT_MODULE_ID: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(KERNEL_MODULE_ID.0) }; narf_lib::percpu::MAX_CPUS];

fn init_context_slot() -> &'static AtomicU64 {
    &CURRENT_INIT_MODULE_ID[narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1)]
}

/// Module whose non-lifecycle callback is executing through a kernel call
/// gate. Datapath exports use this owner id to keep opaque device handles from
/// becoming ambient authority shared by every loaded module.
static CURRENT_EXECUTION_MODULE_ID: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(KERNEL_MODULE_ID.0) }; narf_lib::percpu::MAX_CPUS];

fn execution_context_slot() -> &'static AtomicU64 {
    &CURRENT_EXECUTION_MODULE_ID
        [narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1)]
}

/// Set this CPU's module-init attribution context.
pub fn set_init_context(id: ModuleId) {
    init_context_slot().store(id.0, Ordering::Release);
}

/// Replace this CPU's init attribution and return the previous
/// value, so `loader::invoke_init` restores an enclosing init's
/// context exactly instead of resetting to the kernel sentinel.
pub fn swap_init_context(id: ModuleId) -> ModuleId {
    ModuleId(init_context_slot().swap(id.0, Ordering::AcqRel))
}

/// Retrieve the ID of the module whose init is running on this
/// CPU, or `KERNEL_MODULE_ID` if no init is in progress here.
pub fn current_init_id() -> ModuleId {
    ModuleId(init_context_slot().load(Ordering::Acquire))
}

/// Replace the current callback owner and return the previous value so nested
/// kernel-to-module calls can restore it exactly.
pub fn swap_execution_context(id: ModuleId) -> ModuleId {
    ModuleId(execution_context_slot().swap(id.0, Ordering::AcqRel))
}

/// Owner of the module callback currently running through a call gate.
pub fn current_execution_id() -> ModuleId {
    ModuleId(execution_context_slot().load(Ordering::Acquire))
}

/// The module on whose behalf the current export call runs: the call-gate
/// execution id inside a gate callback, else the init id inside
/// `narf_module_init`, else `KERNEL_MODULE_ID`. Registration exports must
/// refuse the kernel id (#4018 item 6): a registration attributed to owner
/// 0 is never swept on unload, so it would outlive the module text its
/// callback points into.
pub fn calling_owner() -> ModuleId {
    let exec = current_execution_id();
    if exec != KERNEL_MODULE_ID {
        return exec;
    }
    current_init_id()
}

/// Whether a manifest right satisfies an export's required right, following
/// the `narf_capabilities` subset lattice: `Read` is a subset of `Write`,
/// `Invoke` and `Grant`, and every operational right is a subset of
/// `Grant` (a Grant holder may derive each of them). `Read` therefore
/// never satisfies a `Write` export (#4018 item 5) — the check the old
/// kind-only resolution skipped.
pub fn right_satisfies(held: u32, required: u32) -> bool {
    if held & required == required {
        return true;
    }
    if held & Grant::BITS != 0 {
        return true;
    }
    required == Read::BITS && held & (Write::BITS | Invoke::BITS) != 0
}

// ── KernelExport ─────────────────────────────────────────────────────

/// One symbol the kernel exports to modules.
///
/// Linux equivalent: `struct kernel_symbol` in `include/linux/export.h`.
/// NARF extends it with an `owner` field for per-module symbol ownership
/// tracking (Design A — owner-id on each entry; see DESIGN.md §6).
#[derive(Copy, Clone, Debug)]
pub struct KernelExport {
    /// Linker-visible name (e.g. `"narf_io_alloc_coherent"`).
    pub name: &'static str,
    /// Address of the function or static the export resolves to.
    /// Stored as `usize` so const-context registration is possible
    /// without typing the closure.
    pub addr: usize,
    /// CRC of the symbol's type signature. Generated by the build
    /// at the EXPORT site; modules carry the same CRC in their
    /// relocation expectations.
    pub crc: u32,
    /// Cap holders only: a module must declare a matching RequiredCap —
    /// kind *and* a right satisfying the stored right bits
    /// ([`right_satisfies`]) — in its manifest before the relocator will
    /// resolve a reference.
    pub required_cap: Option<(CapKind, u32)>,
    /// Which module (or the kernel) owns this export.
    /// `KERNEL_MODULE_ID` for in-tree exports that never unload.
    /// A module's assigned `ModuleId` for LKM exports.
    pub owner: ModuleId,
}

/// Resolution result.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ResolveError {
    /// Symbol absent from the kernel table.
    Unknown,
    /// Symbol present but the caller didn't declare a required cap.
    CapMissing(CapKind),
    /// CRC mismatch — kernel and module disagree on the symbol's
    /// type signature.
    CrcMismatch { expected: u32, got: u32 },
}

/// Resolved address + the export entry it came from.
#[derive(Copy, Clone, Debug)]
pub struct Resolution {
    pub addr: usize,
    pub crc: u32,
    /// Who owns the symbol. `KERNEL_MODULE_ID` for the in-tree ABI surface;
    /// another module's id when one module resolves against another's export.
    ///
    /// The relocator records these so the load can take a reference on every
    /// module it links against — see `loader`'s dependency handling. Without
    /// it, unloading the provider leaves the consumer holding a raw pointer
    /// into freed text.
    pub owner: ModuleId,
}

/// The kernel's exported symbol table. Populated at boot via
/// `register_export` (typically through the `narf_export!` macro).
static KSYMTAB: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<KernelExport>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Hash version of the running kernel build. Generated by the boot
/// path from the LTO image. Modules carry a `kernel_abi=` line and
/// the manifest parser rejects mismatches.
static KERNEL_ABI: AtomicU32 = AtomicU32::new(0);

/// Set the kernel ABI hash. Idempotent — overwriting with the same
/// value is a no-op; overwriting with a different value (e.g. tests)
/// just replaces.
pub fn set_kernel_abi(hash: u32) {
    KERNEL_ABI.store(hash, Ordering::Release);
}

/// Derive the kernel ABI hash from the exported symbol table.
///
/// `DESIGN.md` lists "LTO-image hashing" as the intended source. Hashing the
/// export table is better on the axis that matters: it changes exactly when
/// the thing modules actually depend on changes, and not when an unrelated
/// subsystem is recompiled. An image hash would reject every module on every
/// kernel rebuild, which trains people to ignore it.
///
/// Order-independent — entries are combined with `wrapping_add`, because
/// KSYMTAB's order is registration order and carries no meaning. Sorting
/// first would need an allocation on a path that runs at boot with the
/// table locked.
///
/// Per-symbol CRCs still do the fine-grained work; this catches the coarse
/// "wrong kernel" case without per-symbol bookkeeping, which is the division
/// of labour DESIGN.md describes.
///
/// Of the boot surface this is [`crate::kabi::table_hash`], which boot
/// publishes and cargo-narf stamps into a `.ko`: the frame's stack-protector
/// pair ([`crate::kabi::RUNTIME_EXPORTS`]), registered from outside the
/// `kernel_abi!` table, is left out.
pub fn compute_abi_hash() -> u32 {
    let g = KSYMTAB.lock();
    let mut acc: u32 = 0;
    for e in g.iter().filter(|e| !is_runtime_export(e)) {
        acc = acc.wrapping_add(export_hash(e.name, e.crc));
    }
    acc
}

/// One export's share of the ABI hash. Name and CRC are folded together so
/// renaming a symbol is as visible as changing its signature.
pub(crate) fn export_hash(name: &str, crc: u32) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for b in name.bytes().chain(crc.to_le_bytes()) {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Whether `e` is the frame's compiler-runtime export, which is registered
/// at boot from outside the `kernel_abi!` table.
fn is_runtime_export(e: &KernelExport) -> bool {
    e.owner == KERNEL_MODULE_ID && crate::kabi::RUNTIME_EXPORTS.contains(&e.name)
}

/// Read the currently-configured kernel ABI hash.
pub fn kernel_abi() -> u32 {
    KERNEL_ABI.load(Ordering::Acquire)
}

/// Register a single kernel export owned by `owner`.
///
/// Idempotent on `name` for the *same* owner: a second call replaces the
/// prior entry. A different owner may not shadow an existing entry
/// (#4018 item 7): the old replace-anything rule let a module that
/// reached this path overwrite a kernel export, redirecting every later
/// consumer's relocation to module text while the CRC/cap gate still
/// described the kernel symbol. Returns `false` on a refused shadow;
/// the existing entry is left untouched.
///
/// Linux ref: `kernel/module/main.c::add_kallsyms` + the per-symbol
/// `owner` field NARF adds to track which module registered each export.
pub fn register_export_owned_by(owner: ModuleId, export: KernelExport) -> bool {
    let export = KernelExport { owner, ..export };
    let mut g = KSYMTAB.lock();
    if let Some(slot) = g.iter_mut().find(|e| e.name == export.name) {
        if slot.owner != owner {
            return false;
        }
        *slot = export;
    } else {
        g.push(export);
    }
    true
}

/// Register a single kernel export. The owner is resolved automatically:
/// when called from inside a module's `narf_module_init` (during
/// `invoke_init`) the export is attributed to the loading module via
/// `current_init_id()`; calls from kernel boot code (outside any init
/// context) attribute to `KERNEL_MODULE_ID`.
///
/// This is a hard-cutover drop-in for callers that do not need to
/// specify ownership explicitly. Callers that need explicit control
/// should use `register_export_owned_by`.
pub fn register_export(export: KernelExport) -> bool {
    register_export_owned_by(current_init_id(), export)
}

/// Bulk-register a slice (compile-time table). All entries are owned
/// by the kernel (`KERNEL_MODULE_ID`) unconditionally — these are
/// in-tree, permanent exports.
pub fn register_exports(exports: &[KernelExport]) -> bool {
    let mut all = true;
    for e in exports {
        all &= register_export_owned_by(KERNEL_MODULE_ID, *e);
    }
    all
}

/// Look up an export by name. Honours `required_cap` against the
/// caller's manifest; honours CRC if the caller supplied one.
pub fn resolve(
    name: &str,
    expected_crc: Option<u32>,
    manifest: &Manifest,
) -> Result<Resolution, ResolveError> {
    let g = KSYMTAB.lock();
    let entry = g.iter().find(|e| e.name == name).copied();
    drop(g);
    let entry = entry.ok_or(ResolveError::Unknown)?;
    if let Some((cap, required_right)) = entry.required_cap {
        // Union every declared right for the kind, then apply the subset
        // lattice: `NetIface:Read` must not satisfy a `NetIface:Write`
        // export, while `NetIface:Write` satisfies a read export.
        let held = manifest
            .required_caps
            .iter()
            .filter(|rc| rc.kind == cap)
            .fold(0u32, |acc, rc| acc | rc.right);
        if !right_satisfies(held, required_right) {
            return Err(ResolveError::CapMissing(cap));
        }
    }
    if let Some(want) = expected_crc {
        if want != entry.crc {
            return Err(ResolveError::CrcMismatch {
                expected: entry.crc,
                got: want,
            });
        }
    }
    Ok(Resolution {
        addr: entry.addr,
        crc: entry.crc,
        owner: entry.owner,
    })
}

/// Remove all KSYMTAB entries whose `owner` matches `module_id`.
///
/// Called from `sys_delete_module` after `narf_module_exit` returns
/// but before the module's memory is released.  This prevents a
/// subsequent `resolve` from returning a dangling pointer into freed
/// module memory (the use-after-free described in DESIGN.md §6).
///
/// Returns the number of entries removed.
///
/// Linux ref: `kernel/module/main.c::free_module` — Linux tears down
/// the per-module kallsyms table at the same point in the unload path.
pub fn unregister_exports_of(module_id: ModuleId) -> usize {
    let mut g = KSYMTAB.lock();
    let before = g.len();
    g.retain(|e| e.owner != module_id);
    before - g.len()
}

/// Number of registered exports — for `/sys/kernel/symbols_count`
/// and tests.
pub fn export_count() -> usize {
    KSYMTAB.lock().len()
}

/// Test helper: clear all exports and reset the init-context sentinel.
#[doc(hidden)]
pub fn __reset_for_test() {
    // The frame registers the stack-protector pair once, at boot, and only it
    // knows the addresses: keep them, `register_all` below cannot restore them.
    KSYMTAB.lock().retain(is_runtime_export);
    for owner in &CURRENT_INIT_MODULE_ID {
        owner.store(KERNEL_MODULE_ID.0, Ordering::Release);
    }
    for owner in &CURRENT_EXECUTION_MODULE_ID {
        owner.store(KERNEL_MODULE_ID.0, Ordering::Release);
    }
    // Reset to the BOOT state, not to an empty table. Since `kabi` began
    // registering a real ABI surface at `Stage::Subsys`, clearing outright
    // would leave every subsequent module load in this boot unable to resolve
    // a single kernel symbol, and would leave the published `kernel_abi` hash
    // describing a table that no longer exists — a cross-test failure
    // arbitrarily far from whichever smoke called this.
    crate::kabi::register_all();
    // Republish the hash too. Restoring the table but not the value derived
    // from it is only half a reset, and leaves exactly the inconsistency this
    // function exists to prevent. Smokes that deliberately want a different
    // published hash call `set_kernel_abi` after this, and still win.
    set_kernel_abi(compute_abi_hash());
}

/// Whether `name` is currently in KSYMTAB. Unlike [`resolve`] this needs no
/// manifest and performs no cap or CRC check — it answers presence only.
pub fn is_exported(name: &str) -> bool {
    KSYMTAB.lock().iter().any(|e| e.name == name)
}

/// Convenience: build + register an export by parts.
///
/// When called from inside a module's `narf_module_init` (during
/// `invoke_init`), the export is automatically attributed to the
/// loading module via `current_init_id()`. Calls from kernel boot
/// code (outside any init context) attribute to `KERNEL_MODULE_ID`.
///
/// Use the macro form `narf_export!(name, addr, crc)` in subsystems
/// instead of calling this directly.
pub fn export(name: &'static str, addr: usize, crc: u32) -> bool {
    register_export(KernelExport {
        name,
        addr,
        crc,
        required_cap: None,
        owner: KERNEL_MODULE_ID, // overridden by register_export → current_init_id()
    })
}

/// Cap-gated export requiring `Write` on the kind (the historical
/// default). Owner attribution follows the same rule as `export`.
pub fn export_with_cap(name: &'static str, addr: usize, crc: u32, required_cap: CapKind) -> bool {
    export_with_cap_right(name, addr, crc, required_cap, Write::BITS)
}

/// Cap-gated export with an explicit required right (bits per
/// `narf_capabilities::Rights::BITS`).
pub fn export_with_cap_right(
    name: &'static str,
    addr: usize,
    crc: u32,
    required_cap: CapKind,
    required_right: u32,
) -> bool {
    register_export(KernelExport {
        name,
        addr,
        crc,
        required_cap: Some((required_cap, required_right)),
        owner: KERNEL_MODULE_ID, // overridden by register_export → current_init_id()
    })
}

/// Macro for registering a kernel symbol export at boot.
///
/// ```ignore
/// narf_modules::narf_export!("narf_io_alloc_coherent",
///     narf_io::alloc_coherent as usize, 0xABCDEF12);
/// ```
///
/// To gate on a cap:
///
/// ```ignore
/// narf_modules::narf_export!("narf_block_register",
///     narf_block::register_block_device as usize, 0x12345678,
///     narf_capabilities::CapKind::BlockDevice);
/// ```
#[macro_export]
macro_rules! narf_export {
    ($name:literal, $addr:expr, $crc:expr) => {
        $crate::symbols::export($name, $addr as usize, $crc);
    };
    ($name:literal, $addr:expr, $crc:expr, $cap:expr) => {
        $crate::symbols::export_with_cap($name, $addr as usize, $crc, $cap);
    };
}
