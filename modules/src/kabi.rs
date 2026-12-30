// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The kernel ABI a loadable module may call.
//!
//! Until this file existed, KSYMTAB was empty — there was not one
//! `narf_export!` call site in the tree — so a module could be parsed,
//! relocated and started, but could not call a single kernel function.
//!
//! ## Why this is a hand-written surface
//!
//! Rust has no stable ABI. `narf_block::register_block_device(&dyn BlockDev)`
//! cannot be exported to a separately-compiled module: the layout of `&dyn`,
//! of every `repr(Rust)` struct, and of the calling convention itself are all
//! free to change between compilations, and nothing in the toolchain will tell
//! you when they do. The only things that can safely cross the boundary are
//! `extern "C"` functions over primitives and `repr(C)` types.
//!
//! So the module ABI is not a projection of the kernel's internal APIs — it is
//! a deliberate, curated set of C shims, and every addition is a promise. It
//! starts small on purpose. `bpf/src/kfuncs.rs` made the same call for the same
//! reason ("deliberately tiny"), and is the closest in-tree precedent.
//!
//! Conventions, so the surface stays predictable as it grows:
//!
//!   * Errors are a negative errno in an `i32`, matching the syscall layer.
//!   * Sizes and counts are `usize`; addresses are raw pointers.
//!   * Anything with kernel-side lifetime is an opaque `u64` handle, never a
//!     borrowed reference.
//!   * Arguments are flat C primitives: no `repr(C)` struct is shared
//!     across the boundary. A struct-pointer argument's signature CRC
//!     covers only the struct's *name*, not its layout, while flat
//!     arguments put every field into the stringified signature the
//!     CRC hashes — and a module redeclares the signatures by hand
//!     anyway, so a kernel-side struct definition would not prevent
//!     layout drift. (The USB register export states the same rule
//!     for `usb_device_id`.) Multi-field values cross as flat
//!     parallel arguments, NUL-separated buffers, or the AML quad
//!     stream (see `kabi_platform.rs`).
//!   * No function may unwind. Every one is `extern "C"` and the kernel is
//!     built `panic=abort`, so this holds by construction.
//!   * **Every export is `unsafe`**, including ones taking no pointers. The
//!     caller is separately-compiled kernel-mode code whose arguments nothing
//!     has verified, so the boundary is unsafe as a whole; marking only the
//!     pointer-taking ones would imply the rest had been checked, and would
//!     mean adding a pointer argument later silently changes a function's
//!     contract without changing its declaration.
//!
//! ## Versioning
//!
//! Each export carries a CRC derived from its signature *as written* —
//! `crc_for_signature` hashes the stringified argument and return types at
//! compile time. Change a parameter and the CRC changes, so a module built
//! against the old signature is refused by `symbols::resolve` with
//! `CrcMismatch` instead of being called with the wrong stack layout. This is
//! Linux's MODVERSIONS idea (`kernel/module/version.c`) without needing
//! genksyms: the macro sees the tokens, so it can hash them.
//!
//! `DESIGN.md` deferred CRC generation to "build-system integration". It turns
//! out none is needed.

use core::alloc::Layout;

/// Required-right bits for `requires (CapKind::X, CAP_WRITE);` entries.
/// The right is part of the gate (#4018 item 5): a manifest declaring
/// only `X:Read` no longer resolves a write export.
const CAP_READ: u32 = <narf_capabilities::Read as narf_capabilities::Rights>::BITS;
const CAP_WRITE: u32 = <narf_capabilities::Write as narf_capabilities::Rights>::BITS;

/// The deliberately ambient exports: no manifest cap, because each is
/// either a pure read of clock/CPU state, the caller's own module
/// parameters, console output, or the heap pair every module needs
/// before it could declare anything finer. Everything else in the
/// `kernel_abi!` block carries a `requires` gate; the smoke
/// `smoke_kabi_ambient_exports_are_pinned` fails if a new ungated export
/// appears without being added here as a reviewed decision (#4018).
pub const AMBIENT_EXPORTS: &[&str] = &[
    "narf_printk",
    "narf_kmalloc",
    "narf_kfree",
    "narf_monotonic_ns",
    "narf_udelay",
    "narf_preempt_disable",
    "narf_preempt_enable",
    "narf_sleep_lock_begin",
    "narf_sleep_lock_end",
    "narf_sleep_lock_wait",
    "narf_module_param",
    "narf_cpu_count",
    "narf_current_cpu",
    "narf_cpuid",
    "narf_cpu_current",
    "narf_wall_time",
];

macro_rules! register_kernel_abi_export {
    ($name:ident, $crc:expr) => {
        crate::symbols::export(stringify!($name), $name as usize, $crc)
    };
    ($name:ident, $crc:expr, $required_cap:expr) => {{
        let (kind, right) = $required_cap;
        crate::symbols::export_with_cap_right(stringify!($name), $name as usize, $crc, kind, right)
    }};
}

/// FNV-1a over a signature string, evaluated at compile time.
///
/// Not a real CRC despite the field name it feeds; the property that matters
/// is that any change to the signature changes the value, and FNV-1a gives
/// that in a `const fn` with no table.
/// CRCs for the stack-protector runtime pair modules reference.
/// Registered by the frame (which owns the symbols) into KSYMTAB;
/// cargo-narf's symvers table carries the same values.
pub const STACK_CHK_GUARD_CRC: u32 = crc_for_signature("__stack_chk_guard");
pub const STACK_CHK_FAIL_CRC: u32 = crc_for_signature("__stack_chk_fail()");
/// The names of that pair. They are compiler runtime, not part of the
/// `kernel_abi!` table, so the ABI hash leaves them out (as cargo-narf's
/// does) and their own CRCs guard them.
pub const RUNTIME_EXPORTS: [&str; 2] = ["__stack_chk_guard", "__stack_chk_fail"];

pub const fn crc_for_signature(sig: &str) -> u32 {
    let b = sig.as_bytes();
    let mut h: u32 = 0x811C_9DC5;
    let mut i = 0;
    while i < b.len() {
        h ^= b[i] as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    h
}

/// The module→frame crossing every `kernel_abi!` export runs
/// inside (#4011 S5 ABI trampoline, in Rust at the export entry
/// rather than as a generated gate-page stub).
///
/// A module calls an export directly, in its domain scope. Today
/// that scope is FRAME + module domain + TCB, so the export body
/// already reaches frame memory and this guard is one PKRS read
/// that finds the rights already correct and writes nothing.
/// When a module scope closes FRAME (`domain` read-write, TCB
/// read-only), the same guard widens to FRAME + TCB + caller
/// domain for the export and re-narrows on return — including
/// early returns, via `Drop`. FRAME-context callers (built-in
/// code, tests) and non-PKS backends have nothing to widen: PCID
/// clones share FRAME slots by construction, and closure is
/// refused there.
///
/// On every backend and for every caller the export allocates
/// shared memory. What it makes is the kernel's: registry rows,
/// names, `Arc`s and boxed callbacks that a system call, another
/// driver or an interrupt reads long after the module's scope is
/// left. The exports that hand memory to the module itself name
/// its domain ([`caller_domain`]): `narf_kmalloc` and the DMA
/// buffers and pools. A callback from an export into a module
/// goes through the call gate, whose scope sets this window
/// aside, so the module's own allocations stay its own.
///
/// Exports registered outside `kernel_abi!` (the stack-protector
/// runtime pair) do not cross here; they are compiler runtime,
/// not module-callable surface.
#[derive(Debug)]
struct KabiCrossing {
    #[cfg(target_arch = "x86_64")]
    saved: Option<narf_arch::x86_64::pks::SavedPkrs>,
}

impl KabiCrossing {
    fn enter() -> Self {
        // Enumerated ABI crossing (narf_lib::boundary::ABI_CROSSINGS).
        narf_lib::boundary::record_abi_crossing(narf_lib::boundary::AbiCrossing::KabiCall);
        let crossing = Self {
            #[cfg(target_arch = "x86_64")]
            saved: Self::widen(),
        };
        // Under the widened rights: the routing word is frame memory.
        narf_arch::routing::shared_alloc_enter();
        crossing
    }

    /// The rights to put back, if the export needs more than it was
    /// called with.
    #[cfg(target_arch = "x86_64")]
    fn widen() -> Option<narf_arch::x86_64::pks::SavedPkrs> {
        use narf_arch::x86_64::pks;
        if !pks::is_active() {
            return None;
        }
        let domain = narf_arch::current_domain_byte();
        if domain == narf_lib::id::DomainId::FRAME.raw() || domain >= 16 {
            return None;
        }
        // SAFETY: PKS is active (checked above).
        let saved = unsafe { pks::save() };
        let want = pks::pkrs_for_irq(domain);
        if saved.0 == want {
            return None;
        }
        // SAFETY: PKS is active; `want` is a defined PKRS value
        // (FRAME + TCB + caller domain), and the caller's stack
        // is reachable under it in both the FRAME-open scope
        // (FRAME stack) and a closed scope (domain stack).
        unsafe { pks::restore(pks::SavedPkrs(want)) };
        Some(saved)
    }
}

/// The domain that called the export: whose memory to hand out when
/// the result is for the module itself. `current_domain()` answers
/// FRAME here, because the export's own allocations are the kernel's
/// ([`KabiCrossing`]).
fn caller_domain() -> narf_lib::id::DomainId {
    narf_lib::id::DomainId::new(narf_arch::current_domain_byte() & 0xF)
}

impl Drop for KabiCrossing {
    fn drop(&mut self) {
        narf_arch::routing::shared_alloc_exit();
        #[cfg(target_arch = "x86_64")]
        if let Some(saved) = self.saved {
            // SAFETY: matching widen in `enter`, same CPU (the
            // export ran synchronously in the caller's scope).
            unsafe { narf_arch::x86_64::pks::restore(saved) };
        }
    }
}

/// Define the kernel ABI surface.
///
/// One invocation defines every export *and* the function that registers
/// them, so the two cannot drift — adding a function to the list is the only
/// step. Each export's CRC is computed from its own stringified signature.
macro_rules! kernel_abi {
    ($(
        $(#[$meta:meta])*
        $(requires $required_cap:expr;)?
        fn $name:ident ( $($arg:ident : $aty:ty),* $(,)? ) $(-> $ret:ty)? $body:block
    )*) => {
        $(
            $(#[$meta])*
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $name ( $($arg : $aty),* ) $(-> $ret)? {
                // Module→frame crossing: widen a FRAME-closed
                // caller scope for the export, re-narrow on
                // return (see `KabiCrossing`).
                let _kabi_crossing = KabiCrossing::enter();
                $body
            }
        )*

        /// Every export's name, for diagnostics and the `/proc` surface.
        pub const NAMES: &[&str] = &[$(stringify!($name)),*];

        /// An empty ABI surface would mean no module can call anything —
        /// a build-time mistake, so it fails at build time.
        const _: () = assert!(!NAMES.is_empty(), "kernel ABI surface is empty");

        /// Register the whole surface with KSYMTAB.
        ///
        /// Called from the `modules-abi` initcall before any module can be
        /// loaded, and again by `symbols::__reset_for_test` to restore the
        /// boot state. Idempotent for that reason: re-registering a name
        /// would otherwise duplicate the entry and skew the ABI hash, which
        /// sums over the table.
        pub fn register_all() {
            $(
                if !crate::symbols::is_exported(stringify!($name)) {
                register_kernel_abi_export!(
                    $name,
                    crc_for_signature(concat!(
                        stringify!($name),
                        "(",
                        $(stringify!($aty), ",",)*
                        ")",
                        $("->", stringify!($ret),)?
                    ))
                    $(, $required_cap)?
                );
                }
            )*
        }

        /// The ABI hash of this table alone, as cargo-narf stamps it.
        pub fn table_hash() -> u32 {
            const SIGNATURES: &[(&str, &str)] = &[$(
                (
                    stringify!($name),
                    concat!(
                        stringify!($name),
                        "(",
                        $(stringify!($aty), ",",)*
                        ")",
                        $("->", stringify!($ret),)?
                    ),
                ),
            )*];
            SIGNATURES.iter().fold(0, |acc: u32, (name, sig)| {
                acc.wrapping_add(crate::symbols::export_hash(name, crc_for_signature(sig)))
            })
        }
    };
}

// USB datapath export helpers. Kept above the `kernel_abi!` block: cargo narf
// compiles that block alone (to compute the ABI hash), without kernel crates.

/// Build a completion notification from an export's raw callback argument.
///
/// # Safety
/// `callback` is 0 or the address of an `extern "C" fn(u64) -> i32` in the
/// calling module's text, which stays mapped until the module's USB
/// contexts are retired at unload.
unsafe fn usb_completion(callback: usize, cookie: u64) -> narf_bus::module_usb::Completion {
    narf_bus::module_usb::Completion {
        callback: (callback != 0).then(|| {
            // SAFETY: the caller promises the documented C callback address.
            unsafe { core::mem::transmute::<usize, narf_bus::ModuleCallbackFn>(callback) }
        }),
        cookie,
    }
}

/// Store a submitted request id, or return the submit error.
///
/// # Safety
/// `out_urb` is non-null and names writable, aligned `u64` storage.
unsafe fn usb_submitted(result: Result<u64, i32>, out_urb: *mut u64) -> i32 {
    match result {
        Ok(urb) => {
            // SAFETY: the caller checked `out_urb` is non-null, and the
            // export contract promises writable, aligned storage.
            unsafe { out_urb.write(urb) };
            0
        }
        Err(e) => e,
    }
}

/// Non-blocking console write for the allocator's failure report
/// (`memory/src/frame.rs`), which runs with arbitrary locks held
/// and must never wait for the console: returns `-EAGAIN` when the
/// log-store or console lock is held, and the caller defers the
/// text to the executor pump. Deliberately outside `kernel_abi!`:
/// not a KSYMTAB export, no CRC, no module ABI promise — modules
/// get the blocking `narf_printk` below, whose callers choose
/// their context. The symbol exists in the image only so the
/// memory crate can link against it without depending on the
/// console crate (which depends on memory).
///
/// # Safety
/// As `narf_printk`: `ptr` must name `len` readable bytes valid for
/// the call; null/zero/invalid UTF-8 is rejected, not dereferenced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn narf_printk_try(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 {
        return -22;
    }
    // SAFETY: the caller promises `ptr` names `len` readable bytes,
    // as documented above.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    match core::str::from_utf8(bytes) {
        Ok(s) => {
            if narf_console::try_write_str(s) {
                0
            } else {
                -11 // -EAGAIN: console busy, caller defers
            }
        }
        Err(_) => -22,
    }
}

kernel_abi! {
    /// Write `len` bytes of UTF-8 at `ptr` to the kernel console.
    ///
    /// Returns 0, or `-EINVAL` if the pointer is null or the bytes are not
    /// valid UTF-8. Modules that want formatting do it on their own side and
    /// hand over the finished bytes — exporting a varargs printf across an
    /// ABI boundary is a supply of foot-guns for no gain.
    ///
    /// # Safety
    /// `ptr` must name `len` readable bytes that stay valid for the duration
    /// of the call. A null pointer or a zero length is rejected rather than
    /// dereferenced; nothing else is checked.
    fn narf_printk(ptr: *const u8, len: usize) -> i32 {
        if ptr.is_null() || len == 0 {
            return -22;
        }
        // SAFETY: the module promises `ptr` names `len` readable bytes. This
        // is the ABI's trust boundary — a module is kernel-mode code and can
        // corrupt its own domain regardless; the check above only catches the
        // common mistake.
        let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
        match core::str::from_utf8(bytes) {
            Ok(s) => {
                narf_console::write_str(s);
                0
            }
            Err(_) => -22,
        }
    }

    /// Allocate `size` bytes with `align` from the calling domain's
    /// heap. Returns null on failure or on an invalid layout.
    ///
    /// There is no shared-heap fallback (#4165 slice 1): a module
    /// allocation either lands in its own domain's window — which grows
    /// on demand up to its capacity — or it is refused by name
    /// (`narf_memory::domain_heap::AllocRefusal`, counted there, first
    /// occurrence logged here) and null is returned, as in FRAME context.
    /// On a CPU with neither PKS nor MTE the window is not protected from
    /// other modules; the first allocation there logs that.
    ///
    /// Paired strictly with [`narf_kfree`], which must be given the same size
    /// and alignment — the domain heap is not `malloc` and does not record
    /// the layout for you.
    ///
    /// # Safety
    /// No preconditions beyond the ABI's blanket one: an invalid or
    /// zero-sized layout returns null rather than allocating. The returned
    /// pointer must be released with [`narf_kfree`] and the same
    /// `size`/`align`, or it leaks.
    fn narf_kmalloc(size: usize, align: usize) -> *mut u8 {
        let Ok(layout) = Layout::from_size_align(size, align) else {
            return core::ptr::null_mut();
        };
        let domain = caller_domain();
        match narf_memory::domain_heap::alloc_result(layout, domain) {
            Ok(p) => {
                static LOGGED: core::sync::atomic::AtomicBool =
                    core::sync::atomic::AtomicBool::new(false);
                if !narf_memory::domain_heap::is_protected()
                    && !LOGGED.swap(true, core::sync::atomic::Ordering::Relaxed)
                {
                    narf_console::write_str(
                        "modules: no PKS or MTE; module memory is not isolated between modules\n",
                    );
                }
                p
            }
            Err(reason) => {
                // First occurrence only: a module retrying in a loop
                // must not turn the refusal log into a console flood.
                // The running total stays in the refusal census.
                if narf_memory::domain_heap::refusal_count(reason) == 1 {
                    narf_console::write_str("narf_kmalloc: refused (");
                    narf_console::write_str(reason.name());
                    narf_console::write_str("); no shared-heap fallback\n");
                }
                core::ptr::null_mut()
            }
        }
    }

    /// Release an allocation from [`narf_kmalloc`].
    ///
    /// # Safety
    /// `ptr` must have come from [`narf_kmalloc`], must not have been freed
    /// already, and `size`/`align` must be exactly the values it was
    /// allocated with — the domain heap does not record the layout, so a
    /// mismatch corrupts the allocator rather than failing. A null `ptr` is a
    /// no-op. A pointer the domain heap does not own is refused by name
    /// (`foreign-pointer`) and freed nowhere: no `narf_kmalloc`
    /// allocation lives in the shared heap any more, so forwarding it
    /// there would corrupt that allocator.
    fn narf_kfree(ptr: *mut u8, size: usize, align: usize) {
        if ptr.is_null() {
            return;
        }
        let Ok(layout) = Layout::from_size_align(size, align) else {
            return;
        };
        if layout.size() == 0 {
            return;
        }
        // Route by ADDRESS, not by current domain: a buffer may be freed
        // outside the scope that allocated it, or by a different domain, and
        // sending it to the wrong allocator corrupts one of them.
        if narf_memory::domain_heap::owns(ptr) {
            // SAFETY: forwarded from the module's contract — matched pair.
            unsafe { narf_memory::domain_heap::free(ptr, layout) };
            return;
        }
        let reason = narf_memory::domain_heap::AllocRefusal::ForeignPointer;
        if narf_memory::domain_heap::record_refusal(reason) == 1 {
            narf_console::write_str("narf_kfree: refused (");
            narf_console::write_str(reason.name());
            narf_console::write_str("); pointer not freed\n");
        }
    }

    /// Nanoseconds on the monotonic clock. The one every driver needs first,
    /// for timeouts and rate limiting.
    ///
    /// A module that waits reads it in its loop, so a caller with interrupts
    /// masked answers other CPUs' TLB flushes here: one of those CPUs may hold
    /// what the module waits for.
    ///
    /// # Safety
    /// None in practice — it takes no arguments and reads a clock. `unsafe`
    /// only because the whole ABI surface is; see the module docs.
    fn narf_monotonic_ns() -> u64 {
        if !narf_arch::interrupts_enabled() {
            narf_lib::sync::service_masked_spin();
        }
        narf_time::monotonic_ns()
    }

    /// Register a PCI driver match from a loadable module.
    ///
    /// The first export that lets a `.ko` *be a driver*. `name`/`name_len`
    /// name the driver; the bytes are copied into a kernel-owned intern table,
    /// so the module may later unmap its `.rodata`. `vendor`/`device` are the
    /// PCI IDs to claim. `probe` is a `ModuleProbeFn` — an
    /// `extern "C" fn(dev_token: u64, reserved: u64) -> i32` — passed as a raw
    /// address, because `PciProbeFn`'s `BusDevice`/`Cap` arguments are
    /// `repr(Rust)` and cannot cross this boundary. The kernel installs a
    /// trampoline that dispatches matching devices to the thunk. Returns 0, or
    /// `-EINVAL` for a null/empty name, a non-UTF-8 name, or a null probe.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes valid for the call. `probe`
    /// must be a valid `ModuleProbeFn` pointer that stays mapped for as long
    /// as the driver is registered. Module unload removes the callback and
    /// its device contexts before unmapping the owner's text.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_register_pci_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
        probe: usize,
    ) -> i32 {
        if name.is_null() || name_len == 0 || probe == 0 {
            return -22; // -EINVAL
        }
        // SAFETY: the module promises `name` names `name_len` readable bytes.
        let bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(bytes) else {
            return -22;
        };
        // SAFETY: `probe` is non-null (checked) and the module promises it is a
        // valid `ModuleProbeFn` for as long as the match is registered.
        let owner = crate::symbols::calling_owner().0;
        if owner == crate::symbols::KERNEL_MODULE_ID.0 {
            // Owner-0 registration is never swept on unload (#4018 item 6).
            return -13; // -EACCES
        }
        // SAFETY: the validated callback remains owned by `owner`; the module
        // unload path removes it before that owner's text is unmapped.
        unsafe { narf_bus::register_module_pci_driver(owner, name, vendor, device, probe) }
    }

    /// Register a virtio leaf driver (`register_virtio_driver`)
    /// for `device_id`; `probe` is an
    /// `extern "C" fn(name_ptr, name_len) -> i32` called for each
    /// bound device of that class. Returns 0 or `-EINVAL`.
    ///
    /// # Safety
    /// `probe` must stay mapped while registered; module unload
    /// removes it before unmapping the owner's text.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_virtio_register_driver(device_id: u32, probe: usize) -> i32 {
        if probe == 0 {
            return -22;
        }
        // SAFETY: module promises the callback stays mapped.
        unsafe { narf_drivers_virtio::register_module_leaf_driver(device_id, probe) }
    }

    /// Number of bound virtio-mmio devices.
    ///
    /// # Safety
    /// No preconditions beyond the ABI's blanket one.
    requires (narf_capabilities::CapKind::BusDevice, CAP_READ);
    fn narf_virtio_mmio_bound_count() -> usize {
        narf_drivers_virtio::mmio_bound_count()
    }

    /// Publish the child bus behind an Intel VMD bridge this
    /// module probed (#3955): enumerate the functions behind the
    /// bridge, register the MEMBAR resource domain and MSI remap
    /// domain, and append the children to the device registry so
    /// their drivers bind (Linux `vmd_probe`'s child-bus
    /// creation, drivers/pci/controller/vmd.c). Kernel-side
    /// sequence mirrors the built-in VMD driver; authority is
    /// the caller's live probe grant for `dev_token`, and only
    /// the eight Linux `vmd_ids[]` bridges are accepted. On
    /// success writes the minted generation, the synthetic
    /// segment and the child count through the out pointers.
    /// Returns `0`, `-EINVAL` for a null out pointer, `-ENODEV`
    /// when `dev_token` is not this module's live grant or not a
    /// VMD bridge, `-EBUSY` when this token already published,
    /// `-EIO` when bring-up fails (partial steps rolled back).
    /// Children appended during a `probe_all` walk are attempted
    /// by that same walk.
    ///
    /// # Safety
    /// Every out pointer must name writable storage of its type
    /// for the call.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_vmd_child_bus_publish(
        dev_token: u64,
        generation_out: *mut u64,
        segment_out: *mut u32,
        children_out: *mut u32,
    ) -> i32 {
        if generation_out.is_null() || segment_out.is_null() || children_out.is_null() {
            return -22; // -EINVAL
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_vmd_child_bus_publish(owner, dev_token) {
            Ok((generation, segment, children)) => {
                // `vmd_suspend` and `vmd_resume` stay in the kernel, as the
                // child bus does.
                if let Some((device, cap, segment)) =
                    narf_bus::module_vmd_bridge(owner, generation)
                {
                    narf_power::vmd_pm::register(cap, device, segment);
                }
                // SAFETY: out pointers validated non-null above.
                unsafe {
                    *generation_out = generation;
                    *segment_out = u32::from(segment);
                    *children_out = children;
                }
                0
            }
            Err(errno) => errno,
        }
    }

    /// Unpublish the VMD child bus `generation` minted by
    /// [`narf_pci_vmd_child_bus_publish`]: domains unregistered,
    /// unbound children removed from the registry. Returns `0`,
    /// `-ENODEV` for an unknown/stale/cross-owner generation,
    /// `-EBUSY` while any child is bound. The loader backstop
    /// drops an unbound bus on unload; a bus with bound children
    /// stays registered kernel-side rather than stranding them.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is
    /// part of the module ABI surface (see the header).
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_vmd_child_bus_unpublish(generation: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_vmd_child_bus_unpublish(owner, generation)
    }

    /// Register a loadable PCI driver for one exact class, subclass and
    /// programming interface. The probe receives the same owner-scoped
    /// device context as a vendor/device match.
    ///
    /// # Safety
    /// `name` must point to `name_len` readable bytes for this call, and
    /// `probe` must be a module probe callback that stays mapped while
    /// the registration is live.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_register_pci_class_driver(
        name: *const u8,
        name_len: usize,
        class: u8,
        subclass: u8,
        prog_if: u8,
        probe: usize,
    ) -> i32 {
        if name.is_null() || name_len == 0 || probe == 0 {
            return -22;
        }
        // SAFETY: the caller supplies a readable name for this call.
        let bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(bytes) else {
            return -22;
        };
        let owner = crate::symbols::calling_owner().0;
        if owner == crate::symbols::KERNEL_MODULE_ID.0 {
            // Owner-0 registration is never swept on unload (#4018 item 6).
            return -13; // -EACCES
        }
        // SAFETY: the module keeps the callback mapped until its match retires.
        unsafe {
            narf_bus::driver_match::register_module_pci_class_driver(
                owner, name, class, subclass, prog_if, probe,
            )
        }
    }

    /// Register a USB class-driver match for this module. `match_flags`
    /// selects which fields are compared, as Linux `usb_device_id`:
    /// bit 0 `(idVendor, idProduct)`, bit 1 interface class, bit 2 interface
    /// subclass, bit 3 interface protocol; unselected fields are ignored.
    /// Bit 4 is no match: with it the driver keeps a device that was reset over
    /// a system sleep (Linux `reset_resume`), and the resume callback of
    /// `narf_register_device_pm` says so. Without it such a device is probed
    /// again.
    /// Bit 5 is no match either: with it runtime PM may suspend the device while
    /// nobody uses it (Linux `supports_autosuspend`; `narf_usb_autopm_get`).
    /// `probe` is a `ModuleProbeFn` called through the module call gate, in
    /// task context, for a device no built-in driver claimed; its `dev_token`
    /// is an opaque USB device token, accepted by the `narf_usb_*` exports,
    /// and a 0 return claims the device. Returns 0, `-EINVAL` for a bad
    /// name, null probe, no match or unknown flags or a vendor match on VID 0,
    /// `-ENODEV` when the kernel has no USB stack, `-EBUSY` when another
    /// module holds the same match, or `-ENOSPC` when the module match table
    /// is full.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes valid for the call. `probe`
    /// must stay mapped for as long as the match is registered; module unload
    /// removes the match before unmapping the owner's text.
    // Flat C arguments, one per `usb_device_id` field, so no `repr(C)` struct
    // has to be shared with separately compiled modules.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_register_usb_driver(
        name: *const u8,
        name_len: usize,
        match_flags: u16,
        vendor: u16,
        product: u16,
        class: u8,
        subclass: u8,
        protocol: u8,
        probe: usize,
    ) -> i32 {
        if name.is_null() || name_len == 0 || probe == 0 {
            return -22; // -EINVAL
        }
        // SAFETY: the module promises `name` names `name_len` readable bytes.
        let bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(bytes) else {
            return -22;
        };
        let m = match narf_bus::module_usb::ModuleUsbMatch::from_flags(
            match_flags, vendor, product, class, subclass, protocol,
        ) {
            Ok(m) => m,
            Err(errno) => return errno,
        };
        let owner = crate::symbols::calling_owner().0;
        if owner == crate::symbols::KERNEL_MODULE_ID.0 {
            // Owner-0 registration is never swept on unload (#4018 item 6).
            return -13; // -EACCES
        }
        // SAFETY: `probe` is non-null (checked); the unload path removes the
        // match before the owner's text is unmapped.
        unsafe { narf_bus::module_usb::register_module_usb_driver(owner, name, m, probe) }
    }

    /// Register an SDIO function-driver match for this module. `vendor`/`device`
    /// are the card's SDIO ids and `function` the function number (F1..=F7) to
    /// claim. `probe` is a `ModuleProbeFn` called through the module call gate,
    /// in task context, for a card no built-in driver claimed; its `dev_token`
    /// is an opaque SDIO device token (no SDIO datapath export accepts it yet)
    /// and a 0 return claims the card. Returns 0, `-EINVAL` for a bad name,
    /// null probe or an out-of-range function, `-ENODEV` when the kernel has no
    /// SDIO stack, `-EBUSY` when another module owns the match.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes valid for the call. `probe`
    /// must be a valid `ModuleProbeFn` pointer that stays mapped for as long as
    /// the driver is registered; module unload removes the callback and its
    /// device contexts before unmapping the owner's text.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_register_sdio_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
        function: u8,
        probe: usize,
    ) -> i32 {
        if name.is_null() || name_len == 0 || probe == 0 {
            return -22; // -EINVAL
        }
        // SAFETY: the module promises `name` names `name_len` readable bytes.
        let bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(bytes) else {
            return -22;
        };
        let m = match narf_bus::module_sdio::ModuleSdioMatch::new(vendor, device, function) {
            Ok(m) => m,
            Err(errno) => return errno,
        };
        let owner = crate::symbols::calling_owner().0;
        if owner == crate::symbols::KERNEL_MODULE_ID.0 {
            // Owner-0 registration is never swept on unload (#4018 item 6).
            return -13; // -EACCES
        }
        // SAFETY: `probe` is non-null (checked); the unload path removes the
        // match before the owner's text is unmapped.
        unsafe { narf_bus::module_sdio::register_module_sdio_driver(owner, name, m, probe) }
    }

    /// Register a Devicetree driver match for this module. `name`/`name_len`
    /// name the driver; `compatible`/`compatible_len` are the single
    /// `of_device_id.compatible` string it claims. `probe` is a `ModuleProbeFn`
    /// called through the module call gate, in task context, for a DT node no
    /// built-in driver claimed; its `dev_token` is a real datapath token —
    /// the node's first `reg` window is BAR handle 1 for the `narf_mmio_*`
    /// exports, and DMA/netif/poller exports accept the token exactly as a
    /// PCI token — and a 0 return binds the node. Registration also walks
    /// the boot tree for this compatible, so a late-loaded module binds.
    /// Returns 0, `-EINVAL` for a bad/non-UTF-8 name or compatible or a
    /// null probe, `-EBUSY` when another module already claims the
    /// compatible.
    ///
    /// # Safety
    /// `name`/`compatible` must name their readable byte lengths for the call.
    /// `probe` must be a valid `ModuleProbeFn` pointer that stays mapped for as
    /// long as the driver is registered; module unload removes the callback and
    /// its device contexts before unmapping the owner's text.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_register_dt_driver(
        name: *const u8,
        name_len: usize,
        compatible: *const u8,
        compatible_len: usize,
        probe: usize,
    ) -> i32 {
        if name.is_null() || name_len == 0 || compatible.is_null() || compatible_len == 0 || probe == 0
        {
            return -22; // -EINVAL
        }
        // SAFETY: the module promises each pointer names its byte length.
        let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return -22;
        };
        // SAFETY: as above.
        let compat_bytes = unsafe { core::slice::from_raw_parts(compatible, compatible_len) };
        let Ok(compatible) = core::str::from_utf8(compat_bytes) else {
            return -22;
        };
        let owner = crate::symbols::calling_owner().0;
        if owner == crate::symbols::KERNEL_MODULE_ID.0 {
            // Owner-0 registration is never swept on unload (#4018 item 6).
            return -13; // -EACCES
        }
        // SAFETY: `probe` is non-null (checked); the unload path removes the
        // match before the owner's text is unmapped.
        unsafe { narf_bus::module_dt::register_module_dt_driver(owner, name, compatible, probe) }
    }


    /// Copy property `name` of the module's DT node into `out`
    /// (Linux `of_get_property`): raw bytes, `out_len` always set to
    /// the property length. Returns 0, `-ENODEV` for a foreign/non-DT
    /// token, `-ENOENT` when the node has no such property,
    /// `-ENOSPC` when `cap` is too small (nothing copied), `-EINVAL`
    /// for a bad name or null output.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes; `out`/`out_len`
    /// must name writable storage of `cap` bytes / one `usize`.
    requires (narf_capabilities::CapKind::BusDevice, CAP_READ);
    fn narf_dt_property(
        dev: u64,
        name: *const u8,
        name_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        if name.is_null() || name_len == 0 || name_len > 64 || out.is_null() || out_len.is_null() {
            return -22;
        }
        // SAFETY: the module promises `name` names `name_len` readable bytes.
        let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return -22;
        };
        let owner = crate::symbols::current_execution_id().0;
        if narf_bus::driver_match::module_dt_info(owner, dev).is_none() {
            return -19;
        }
        let Some(value) = narf_bus::driver_match::module_dt_property(owner, dev, name) else {
            // SAFETY: non-null checked; writable per contract.
            unsafe { out_len.write(0) };
            return -2;
        };
        // SAFETY: as above.
        unsafe { out_len.write(value.len()) };
        if value.len() > cap {
            return -28;
        }
        // SAFETY: `out` names `cap` writable bytes and the value fits.
        unsafe { core::ptr::copy_nonoverlapping(value.as_ptr(), out, value.len()) };
        0
    }

    /// Copy property `name` of the node this module's node references
    /// through its `handle_name` property's first cell (a phandle):
    /// `phy-handle` → the PHY node's `reg`, `clocks` → the provider's
    /// `#clock-cells`. Only nodes the module's own node references
    /// are reachable. Errors as `narf_dt_property`.
    ///
    /// # Safety
    /// Both names must name their readable byte lengths; `out` and
    /// `out_len` as `narf_dt_property`.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::BusDevice, CAP_READ);
    fn narf_dt_phandle_property(
        dev: u64,
        handle_name: *const u8,
        handle_name_len: usize,
        name: *const u8,
        name_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        if handle_name.is_null()
            || handle_name_len == 0
            || handle_name_len > 64
            || name.is_null()
            || name_len == 0
            || name_len > 64
            || out.is_null()
            || out_len.is_null()
        {
            return -22;
        }
        // SAFETY: the module promises both names name readable bytes.
        let handle_bytes = unsafe { core::slice::from_raw_parts(handle_name, handle_name_len) };
        let Ok(handle_name) = core::str::from_utf8(handle_bytes) else {
            return -22;
        };
        // SAFETY: as above.
        let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return -22;
        };
        let owner = crate::symbols::current_execution_id().0;
        if narf_bus::driver_match::module_dt_info(owner, dev).is_none() {
            return -19;
        }
        let Some(value) =
            narf_bus::driver_match::module_dt_phandle_property(owner, dev, handle_name, name)
        else {
            // SAFETY: non-null checked; writable per contract.
            unsafe { out_len.write(0) };
            return -2;
        };
        // SAFETY: as above.
        unsafe { out_len.write(value.len()) };
        if value.len() > cap {
            return -28;
        }
        // SAFETY: `out` names `cap` writable bytes and the value fits.
        unsafe { core::ptr::copy_nonoverlapping(value.as_ptr(), out, value.len()) };
        0
    }

    /// The phandle of the module's DT node (0 when the node carries
    /// none), through `out`. Provider registration derives identity
    /// from this same value kernel-side; this export is for logging
    /// and consumer matching.
    ///
    /// # Safety
    /// `out` must name writable `u32` storage.
    requires (narf_capabilities::CapKind::BusDevice, CAP_READ);
    fn narf_dt_phandle(dev: u64, out: *mut u32) -> i32 {
        if out.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        let Some(info) = narf_bus::driver_match::module_dt_info(owner, dev) else {
            return -19;
        };
        // SAFETY: non-null checked; writable per contract.
        unsafe { out.write(info.phandle) };
        0
    }

    /// Register this module as the clock provider for its DT node
    /// (Linux `of_clk_add_provider`): the phandle is the node's own,
    /// never module-supplied. `callback` is
    /// `extern "C" fn(cookie, op, spec, spec_len, value) -> i32`
    /// with ops 0 rate / 1 set_rate / 2 round_rate (value in/out,
    /// Hz) / 3 prepare / 4 unprepare / 5 enable / 6 disable, where 5
    /// follows a 3 that succeeded and 6 precedes a 4;
    /// `spec` is the consumer's specifier cells. Returns 0,
    /// `-ENODEV` for a foreign/non-DT token, `-EINVAL` for a null
    /// callback or a node without a phandle, `-EBUSY` when another
    /// module already provides this node.
    ///
    /// # Safety
    /// `callback` must stay mapped while registered; unload
    /// unregisters it before unmapping the owner's text.
    requires (narf_capabilities::CapKind::Clock, CAP_WRITE);
    fn narf_clk_register_provider(dev: u64, callback: usize, cookie: u64) -> i32 {
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_dt::register_clk_provider(owner, dev, callback, cookie)
    }

    /// Withdraw this module's clock provider for `dev`.
    ///
    /// # Safety
    /// `dev` must be the caller's DT token.
    requires (narf_capabilities::CapKind::Clock, CAP_WRITE);
    fn narf_clk_unregister_provider(dev: u64) -> i32 {
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_dt::unregister_clk_provider(owner, dev)
    }

    /// Prepare+enable the clock `spec` names at provider `phandle`
    /// (Linux `clk_prepare_enable`), ledgered to this module so its
    /// matching disable can never drop another consumer's gate.
    /// `-EPROBE_DEFER` (-517) when no provider has registered yet.
    ///
    /// # Safety
    /// `spec` must name `spec_len` readable cells.
    requires (narf_capabilities::CapKind::Clock, CAP_WRITE);
    fn narf_clk_prepare_enable(phandle: u32, spec: *const u32, spec_len: usize) -> i32 {
        if spec_len > 8 || (spec_len > 0 && spec.is_null()) {
            return -22;
        }
        let spec = if spec_len == 0 {
            &[][..]
        } else {
            // SAFETY: the module promises `spec` names `spec_len` cells.
            unsafe { core::slice::from_raw_parts(spec, spec_len) }
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_dt::clk_prepare_enable(owner, phandle, spec)
    }

    /// Drop one prepare+enable reference this module holds on the
    /// clock (Linux `clk_disable_unprepare`). `-EINVAL` when this
    /// module holds none — the shared framework count is untouched.
    ///
    /// # Safety
    /// As `narf_clk_prepare_enable`.
    requires (narf_capabilities::CapKind::Clock, CAP_WRITE);
    fn narf_clk_disable_unprepare(phandle: u32, spec: *const u32, spec_len: usize) -> i32 {
        if spec_len > 8 || (spec_len > 0 && spec.is_null()) {
            return -22;
        }
        let spec = if spec_len == 0 {
            &[][..]
        } else {
            // SAFETY: as `narf_clk_prepare_enable`.
            unsafe { core::slice::from_raw_parts(spec, spec_len) }
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_dt::clk_disable_unprepare(owner, phandle, spec)
    }

    /// Current rate in Hz of the clock through `out_hz`
    /// (Linux `clk_get_rate`). `-ENODATA` when the provider states
    /// no rate — never a guessed one.
    ///
    /// # Safety
    /// `spec` names `spec_len` cells; `out_hz` writable `u64`.
    requires (narf_capabilities::CapKind::Clock, CAP_READ);
    fn narf_clk_get_rate(
        phandle: u32,
        spec: *const u32,
        spec_len: usize,
        out_hz: *mut u64,
    ) -> i32 {
        if spec_len > 8 || (spec_len > 0 && spec.is_null()) || out_hz.is_null() {
            return -22;
        }
        let spec = if spec_len == 0 {
            &[][..]
        } else {
            // SAFETY: as `narf_clk_prepare_enable`.
            unsafe { core::slice::from_raw_parts(spec, spec_len) }
        };
        match crate::kabi_dt::clk_rate(phandle, spec) {
            Ok(hz) => {
                // SAFETY: non-null checked; writable per contract.
                unsafe { out_hz.write(hz) };
                0
            }
            Err(e) => e,
        }
    }

    /// Set the clock's rate; the achieved rate through `out_hz`
    /// (Linux `clk_set_rate`).
    ///
    /// # Safety
    /// As `narf_clk_get_rate`.
    requires (narf_capabilities::CapKind::Clock, CAP_WRITE);
    fn narf_clk_set_rate(
        phandle: u32,
        spec: *const u32,
        spec_len: usize,
        rate_hz: u64,
        out_hz: *mut u64,
    ) -> i32 {
        if spec_len > 8 || (spec_len > 0 && spec.is_null()) || out_hz.is_null() {
            return -22;
        }
        let spec = if spec_len == 0 {
            &[][..]
        } else {
            // SAFETY: as `narf_clk_prepare_enable`.
            unsafe { core::slice::from_raw_parts(spec, spec_len) }
        };
        match crate::kabi_dt::clk_set_rate(phandle, spec, rate_hz) {
            Ok(hz) => {
                // SAFETY: non-null checked; writable per contract.
                unsafe { out_hz.write(hz) };
                0
            }
            Err(e) => e,
        }
    }

    /// Closest achievable rate to `rate_hz` through `out_hz`
    /// (Linux `clk_round_rate`).
    ///
    /// # Safety
    /// As `narf_clk_get_rate`.
    requires (narf_capabilities::CapKind::Clock, CAP_READ);
    fn narf_clk_round_rate(
        phandle: u32,
        spec: *const u32,
        spec_len: usize,
        rate_hz: u64,
        out_hz: *mut u64,
    ) -> i32 {
        if spec_len > 8 || (spec_len > 0 && spec.is_null()) || out_hz.is_null() {
            return -22;
        }
        let spec = if spec_len == 0 {
            &[][..]
        } else {
            // SAFETY: as `narf_clk_prepare_enable`.
            unsafe { core::slice::from_raw_parts(spec, spec_len) }
        };
        match crate::kabi_dt::clk_round_rate(phandle, spec, rate_hz) {
            Ok(hz) => {
                // SAFETY: non-null checked; writable per contract.
                unsafe { out_hz.write(hz) };
                0
            }
            Err(e) => e,
        }
    }

    /// Register this module as the PWM controller for its DT node
    /// (Linux `pwmchip_add`): phandle from the node, `channels` the
    /// channel count. `callback` is
    /// `extern "C" fn(cookie, op, channel, frequency_hz, duty_ns,
    /// polarity) -> i32`, ops 0 set_config / 1 enable / 2 disable,
    /// polarity 0 normal / 1 inversed.
    ///
    /// # Safety
    /// `callback` must stay mapped while registered.
    requires (narf_capabilities::CapKind::Pwm, CAP_WRITE);
    fn narf_pwm_register_controller(
        dev: u64,
        channels: u32,
        callback: usize,
        cookie: u64,
    ) -> i32 {
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_dt::register_pwm_controller(owner, dev, channels, callback, cookie)
    }

    /// Withdraw this module's PWM controller for `dev`.
    ///
    /// # Safety
    /// `dev` must be the caller's DT token.
    requires (narf_capabilities::CapKind::Pwm, CAP_WRITE);
    fn narf_pwm_unregister_controller(dev: u64) -> i32 {
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_dt::unregister_pwm_controller(owner, dev)
    }

    /// Publish this module's DT node in the serial registry.
    /// `family`: 0 = 8250, 1 = PL011, 2 = BCM2835 mini-UART. The
    /// entry's base and kernel VA come from the node's `reg`
    /// context; `clock_hz`/`baud` are what the probe programmed.
    /// `-EBUSY` when the base is already published.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_serial_register_dt(
        dev: u64,
        family: u32,
        reg_shift: u32,
        clock_hz: u32,
        baud: u32,
        name: *const u8,
        name_len: usize,
    ) -> i32 {
        if name.is_null() || name_len == 0 || name_len > 32 {
            return -22;
        }
        // SAFETY: the module promises `name` names `name_len` bytes.
        let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return -22;
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_dt::register_serial_port(owner, dev, family, reg_shift, clock_hz, baud, name)
    }

    /// Withdraw this module's serial entry for `dev`.
    ///
    /// # Safety
    /// `dev` must be the caller's DT token.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_serial_unregister_dt(dev: u64) -> i32 {
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_dt::unregister_serial_port(owner, dev)
    }

    // ── Device datapath: PCI/MMIO (Stage 1) + coherent DMA (Stage 2) ───────
    //
    // These let a module's probe actually drive the device it was handed. The
    // kernel keeps the device cap + mapped BARs in a per-device context keyed
    // by `dev` (the token the probe received); the module holds only the `dev`
    // token and 1-based BAR handles. Every op is cap-gated through the stored
    // device authority. `dev` is the `dev_token` the `ModuleProbeFn` was called
    // with.

    /// Park inherited PCI decoding/mastering and enter D0 before initial
    /// BAR/DMA setup. Refused once this module context has live resources.
    ///
    /// # Safety
    /// `dev` is the caller's fresh probe token; no concurrent setup may run.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_prepare_probe(dev: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_pci_prepare_probe(owner, dev)
    }

    /// Read one fixed Intel Wi-Fi BIOS object from the bound PCI function.
    /// Sources: 1 = ACPI key 1..12 (WRDS..WPFC), 2 = Intel Wi-Fi DSM
    /// function 0..255, 3 = fixed EFI variable catalog key 1..17. ACPI
    /// and DSM require the delegated Power facade's exact endpoint.
    /// Writes the encoded AML quad stream, or raw EFI bytes. Zero needed
    /// means absent. Errors: -22 invalid input, -19 foreign/retired device,
    /// -13 authority, -76 ambiguous companion, -5 firmware, -7 budget,
    /// -28 output too short (needed is set). Every call executes firmware;
    /// callers should allocate the full source budget instead of retrying.
    ///
    /// # Safety
    /// Task context only, with no IRQ lock held. `out` names `out_len`
    /// writable bytes (at most 65536); `out_needed` is a separate writable
    /// usize. Both pointers remain valid for the call.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_firmware_query(
        dev: u64,
        source: u32,
        key: u32,
        out: *mut u8,
        out_len: usize,
        out_needed: *mut usize,
    ) -> i32 {
        if out.is_null() || out_needed.is_null()
            || out_len > crate::kabi_pci_firmware_abi::MAX_VARIABLE_BYTES {
            return -22;
        }
        let owner = crate::kabi_platform::calling_owner();
        match crate::kabi_pci_firmware::query(owner, dev, source, key) {
            // SAFETY: caller provides live, separate output ranges.
            Ok(response) => unsafe { response.publish(out, out_len, out_needed) },
            Err(error) => error,
        }
    }

    /// Claim/reset a fresh ConnectX-3 PF, restoring kernel-captured PCI state.
    /// Refuses another owner's token, other PCI IDs, and live resources. The
    /// resources may be live while the device resumes: its RESUME callback is
    /// running, and it rebuilds everything that the PF had.
    ///
    /// # Safety
    /// The caller serializes this fresh probe after `narf_pci_prepare_probe`,
    /// or stopped the PF in its SUSPEND callback.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_mlx4_reset(dev: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        let resuming = crate::module_pm::resuming(owner, dev);
        narf_bus::driver_match::module_mlx4_reset(owner, dev, resuming)
    }

    /// Enable PCI command bits (e.g. `MEM_SPACE | BUS_MASTER`) on the module's
    /// device so its BARs respond. Returns 0, or `-ENODEV`/`-EIO`.
    ///
    /// # Safety
    /// `dev` must be the token the module's probe was invoked with.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_enable(dev: u64, cmd_bits: u16) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_pci_enable(owner, dev, cmd_bits)
    }

    /// Map BAR `bar_idx` of the module's device; returns a 1-based BAR handle,
    /// or 0 on failure.
    ///
    /// # Safety
    /// `dev` must be the token the module's probe was invoked with.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_bar_map(dev: u64, bar_idx: u8) -> u64 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_bar_map(owner, dev, bar_idx)
    }

    /// Write the length in bytes of BAR handle `bar` through `out_len`.
    /// Returns 0, or `-EINVAL` for a bad handle or null pointer.
    ///
    /// # Safety
    /// `out_len` must point to writable `u64` storage.
    requires (narf_capabilities::CapKind::BusDevice, CAP_READ);
    fn narf_bar_len(dev: u64, bar: u64, out_len: *mut u64) -> i32 {
        if out_len.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::driver_match::module_bar_len(owner, dev, bar) {
            Some(len) => {
                // SAFETY: non-null; the module promises writable storage.
                unsafe { out_len.write(len) };
                0
            }
            None => -22,
        }
    }

    /// Read a 32-bit device register at `off` in BAR handle `bar`, storing it
    /// through `out`. Returns 0, or `-EINVAL` for a bad handle/offset/pointer.
    ///
    /// # Safety
    /// `out` must point to a writable `u32`. `dev`/`bar` identify a mapped BAR.
    requires (narf_capabilities::CapKind::BusDevice, CAP_READ);
    fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32 {
        if out.is_null() {
            return -22; // -EINVAL
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_mmio_read32(owner, dev, bar, off) {
            Some(v) => {
                // SAFETY: `out` is non-null; the module promises it is writable.
                unsafe { out.write(v) };
                0
            }
            None => -22,
        }
    }

    /// Write `val` to the 32-bit device register at `off` in BAR handle `bar`.
    /// Returns 0, or `-EINVAL` for a bad handle/offset.
    ///
    /// # Safety
    /// `dev`/`bar` identify a mapped BAR of the module's device.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_mmio_write32(dev: u64, bar: u64, off: u64, val: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_mmio_write32(owner, dev, bar, off, val)
    }

    /// Responsively wait until `(read32(off) & mask) == expected`, bounded by
    /// `timeout_ns` (1 ns through 1 s). Returns `-ETIMEDOUT` on expiry.
    ///
    /// # Safety
    /// `dev`/`bar` identify a mapped BAR and `off` names a register safe to
    /// poll repeatedly.
    requires (narf_capabilities::CapKind::BusDevice, CAP_READ);
    fn narf_mmio_wait32(
        dev: u64,
        bar: u64,
        off: u64,
        mask: u32,
        expected: u32,
        timeout_ns: u64,
    ) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_mmio_wait32(owner, dev, bar, off, mask, expected, timeout_ns)
    }

    /// Keep DMA allocations pinned after teardown if drain cannot be proven.
    /// Set retain=1 before exposing ring addresses; clear only after a terminal
    /// hardware drain/reset. Invalid owner/token or retain>1 fails closed.
    ///
    /// # Safety
    /// Clearing retention promises that no device can still access any buffer.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_dma_retain_on_teardown(dev:u64,retain:u32)->i32{
        if retain>1{return -22;}
        let owner=crate::symbols::current_execution_id().0;
        narf_bus::driver_match::module_dma_retain_on_teardown(owner,dev,retain!=0)
    }

    /// Allocate a coherent DMA buffer in the module's effective isolation
    /// domain. Returns a 1-based opaque handle, or 0 on failure.
    ///
    /// # Safety
    /// `dev` must be the token the module's probe was invoked with. The caller
    /// must not use the returned handle after `narf_dma_free` or unload.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_dma_alloc(dev: u64, len: usize) -> u64 {
        let owner = crate::symbols::current_execution_id().0;
        let domain = caller_domain();
        if owner == crate::symbols::KERNEL_MODULE_ID.0 || domain == narf_lib::id::DomainId::FRAME {
            return 0;
        }
        narf_bus::module_dma_alloc(owner, dev, len, domain)
    }

    /// Return the device-visible address of byte `off` in a DMA buffer.
    /// Returns 0 on success or `-EINVAL` for a stale handle, bad offset, or
    /// null output pointer.
    ///
    /// # Safety
    /// `out` must point to writable `u64` storage for the call's duration.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_dma_addr(dev: u64, dma: u64, off: u64, out: *mut u64) -> i32 {
        if out.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_dma_addr(owner, dev, dma, off) {
            Some(addr) => {
                // SAFETY: `out` is non-null and the caller promises writable
                // storage for one `u64`.
                unsafe { out.write(addr) };
                0
            }
            None => -22,
        }
    }

    /// Copy module bytes into a coherent DMA buffer. The kernel checks the
    /// complete range before copying and never exposes the CPU mapping.
    ///
    /// # Safety
    /// `src` must name `len` readable bytes. `dev`/`dma` must identify a live
    /// buffer owned by the current module callback.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_dma_write(dev: u64, dma: u64, off: u64, src: *const u8, len: usize) -> i32 {
        if src.is_null() {
            return -22;
        }
        // SAFETY: the module promises `src` names `len` readable bytes. The
        // bus bridge validates the destination range before copying.
        let src = unsafe { core::slice::from_raw_parts(src, len) };
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_dma_write(owner, dev, dma, off, src)
    }

    /// Copy coherent DMA bytes into module memory. The kernel checks the
    /// complete range before copying and never exposes the CPU mapping.
    ///
    /// # Safety
    /// `dst` must name `len` writable bytes. `dev`/`dma` must identify a live
    /// buffer owned by the current module callback.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_dma_read(dev: u64, dma: u64, off: u64, dst: *mut u8, len: usize) -> i32 {
        if dst.is_null() {
            return -22;
        }
        // SAFETY: the module promises `dst` names `len` writable bytes. The
        // bus bridge validates the source range before copying.
        let dst = unsafe { core::slice::from_raw_parts_mut(dst, len) };
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_dma_read(owner, dev, dma, off, dst)
    }

    /// Responsively wait until one DMA status byte matches. This is the
    /// synchronous completion primitive for copy-mode module TX paths.
    ///
    /// # Safety
    /// `dev`/`dma` identify a live DMA handle and `off` names a device-owned
    /// status byte safe to sample repeatedly.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_dma_wait8(
        dev: u64,
        dma: u64,
        off: u64,
        mask: u8,
        expected: u8,
        timeout_ns: u64,
    ) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_dma_wait8(owner, dev, dma, off, mask, expected, timeout_ns)
    }

    /// Revoke and release a coherent DMA buffer. Returns 0, `-ENODEV`, or
    /// `-EINVAL`; a second free of the same handle is rejected.
    ///
    /// # Safety
    /// `dev`/`dma` must be opaque handles returned to this module.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_dma_free(dev: u64, dma: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_dma_free(owner, dev, dma)
    }

    // ── Device datapath: MSI-X + task-context callbacks (Stage 3) ────

    /// Discover and retain the device's MSI-X table. Returns 0,
    /// `-EOPNOTSUPP` when the function has no MSI-X capability, or another
    /// negative errno for a stale device/configuration failure.
    ///
    /// # Safety
    /// `dev` must be the live token supplied to the current module callback.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_msix_enable(dev: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_msix_enable(owner, dev)
    }

    /// Register a NIC PM callback: extern C fn(device, event) -> errno.
    /// Events follow power::driver_pm::DriverPowerOps; callbacks are pinned
    /// through the live module/domain gate and removed with the device.
    /// # Safety
    /// callback must remain valid until context retirement.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_device_pm_register(dev: u64, callback: usize) -> i32 {
        if callback == 0 { return -22; }
        // SAFETY: module promises the documented C function and lifetime.
        let callback = unsafe { core::mem::transmute::<usize, extern "C" fn(u64, u32) -> i32>(callback) };
        crate::device_pm::register(crate::symbols::current_execution_id().0, dev, callback)
    }

    /// Saved PCI/MSI-X lifecycle for module NICs. op=0 park,1 D3hot,
    /// 2 restore D0,3 enable DMA,4 query PME,5 query platform ASPM policy,
    /// 6 disable unsafe endpoint L1.
    /// # Safety
    /// Driver serializes transitions and quiesces DMA before D3 entry.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_power(dev: u64, op: u32, arg: u32) -> i32 {
        narf_bus::driver_match::module_pci_power(crate::symbols::current_execution_id().0, dev, op, arg)
    }

    /// Allocate and program one MSI-X vector, writing its kernel vector number
    /// through `out_vector`.
    ///
    /// # Safety
    /// `out_vector` must point to writable `u16` storage for the call.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_msix_claim(dev: u64, out_vector: *mut u16) -> i32 {
        if out_vector.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_msix_claim(owner, dev) {
            Ok(vector) => {
                // SAFETY: non-null above; the module promises writable storage.
                unsafe { out_vector.write(vector) };
                0
            }
            Err(errno) => errno,
        }
    }

    /// Attach a synchronous module callback to a claimed vector. The callback
    /// runs from an executor task in the module's effective domain, never from
    /// the hard-IRQ handler. Returning non-zero stops the callback pump.
    ///
    /// # Safety
    /// `callback` must be a valid `extern "C" fn(u64) -> i32` address that
    /// remains mapped until device teardown.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_irq_set_handler(dev: u64, vector: u16, callback: usize, cookie: u64) -> i32 {
        if callback == 0 {
            return -22;
        }
        // SAFETY: the module supplies the documented C callback address and
        // unload removes the binding before its text is unmapped.
        let callback: narf_bus::ModuleCallbackFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_irq_set_handler(owner, dev, vector, callback, cookie)
    }

    /// Spawn one 1-ms periodic task-context callback for this device. The
    /// first poll is immediate; returning non-zero retires the poller.
    ///
    /// # Safety
    /// `callback` has the same lifetime/signature contract as
    /// [`narf_irq_set_handler`].
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32 {
        if callback == 0 {
            return -22;
        }
        // SAFETY: same callback contract as `narf_irq_set_handler`.
        let callback: narf_bus::ModuleCallbackFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_spawn_poller(owner, dev, callback, cookie)
    }

    /// Register this device's system-sleep and shutdown callback (Linux
    /// `struct dev_pm_ops` `.suspend` / `.resume` and
    /// `struct pci_driver::shutdown`). `callback` is an
    /// `extern "C" fn(cookie: u64, event: u32, arg: u32) -> i32`, entered
    /// through the module call gate in task context with `event`:
    /// 1 = suspend (`arg` = target: 0 suspend-to-idle, 3 S3, 4 S4), before
    /// the synchronous device fan-out gates interrupts; 2 = resume, after it
    /// restored them (`arg` = 1 when a USB device was reset over the sleep and
    /// its endpoints are set up again, else 0); 3 = shutdown, on reboot / power-off (synchronous and
    /// bounded; the return is ignored). Suspend and resume return 0 when
    /// done, 1 while still running (the kernel calls again about every
    /// millisecond, up to 120 s), or a negative errno. At suspend, `-EBUSY`,
    /// `-EAGAIN` or `-ETIMEDOUT` abort the transition as retryable. The disks
    /// of the device (`narf_blk_register`) take no request from before suspend
    /// until after resume, except for S4. The registration lives until the device context is retired. `dev` is a
    /// PCI/MMIO or USB probe token. Returns 0, `-EINVAL` for a null
    /// callback, `-ENODEV` when `dev` is not this module's live device,
    /// `-EBUSY` when it already has one.
    ///
    /// # Safety
    /// `callback` must be a valid callback of that signature in the
    /// module's text, mapped until the device context is retired.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_register_device_pm(dev: u64, callback: usize, cookie: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::module_pm::register(owner, dev, callback, cookie)
    }


    /// Budgeted task poller: return 1 for more work (yield), 0 for idle
    /// (sleep 1 ms), otherwise retire. Same callback lifetime as narf_spawn_poller.
    /// # Safety
    /// callback is valid module text until callback teardown completes.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_spawn_budgeted_poller(dev: u64, callback: usize, cookie: u64) -> i32 {
        if callback == 0 { return -22; }
        // SAFETY: caller supplies the documented callback signature/lifetime.
        let callback: narf_bus::ModuleCallbackFn = unsafe { core::mem::transmute(callback) };
        narf_bus::driver_match::module_spawn_budgeted_poller(crate::symbols::current_execution_id().0, dev, callback, cookie)
    }

    /// IRQ-woken budgeted poller with a 100-ms watchdog fallback.
    /// # Safety
    /// callback has the same signature/lifetime as narf_spawn_poller.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_spawn_irq_poller(dev: u64, vector: u16, callback: usize, cookie: u64) -> i32 {
        if callback == 0 { return -22; }
        // SAFETY: caller supplies the registered module callback signature.
        let callback: narf_bus::ModuleCallbackFn = unsafe { core::mem::transmute(callback) };
        narf_bus::driver_match::module_spawn_irq_poller(crate::symbols::current_execution_id().0, dev, vector, callback, cookie)
    }

    /// Clear a validated device mask register in the hard IRQ stub.
    /// # Safety
    /// offset names a 32-bit interrupt-mask register where zero masks delivery.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_irq_mask_on_entry(dev: u64, vector: u16, bar: u64, offset: u64) -> i32 {
        narf_bus::driver_match::module_irq_mask_on_entry(crate::symbols::current_execution_id().0, dev, vector, bar, offset)
    }

    /// Packet-only, nonblocking callback for synchronous network waits.
    /// # Safety
    /// Callback must not wait, configure PHY/firmware or reset hardware. It
    /// returns 1 on packet progress, 0 otherwise, and remains valid until unload.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_rx_drain(dev: u64, ifindex: u32, callback: usize) -> i32 {
        if callback == 0 { return -22; }
        // SAFETY: caller promises the ModuleCallbackFn signature/lifetime.
        let callback: narf_bus::ModuleCallbackFn = unsafe { core::mem::transmute(callback) };
        narf_bus::driver_match::module_netif_set_rx_drain(crate::symbols::current_execution_id().0, dev, ifindex, callback)
    }

    // ── Device datapath: identity, plain MSI, ASPM, mapped DMA ──────────
    //
    // What a PCIe driver with its own interrupt and ring programming needs
    // beyond Stages 1–4 (ath11k is the first consumer). See
    // `modules/DATAPATH_ABI_DESIGN.md`, "PCI identity, plain MSI and mapped
    // DMA".

    /// Fill `out` with the function's 16-byte identity record (vendor,
    /// device, subsystem ids, revision, class, segment/bus/devfn; layout in
    /// `narf_bus::driver_match::module_pci_identity`). `len` must be at least
    /// 16. Returns 0, `-EINVAL`, or `-ENODEV`.
    ///
    /// # Safety
    /// `out` must name `len` writable bytes for the call.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_identity(dev: u64, out: *mut u8, len: usize) -> i32 {
        if out.is_null() || len < narf_bus::driver_match::MODULE_PCI_IDENTITY_LEN {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::driver_match::module_pci_identity(owner, dev) {
            Ok(record) => {
                // SAFETY: non-null and at least `record.len()` writable bytes.
                unsafe { core::ptr::copy_nonoverlapping(record.as_ptr(), out, record.len()) };
                0
            }
            Err(errno) => errno,
        }
    }

    /// Program multi-message MSI: exactly `want` vectors (power of two,
    /// 1..=32) in an aligned block, delivery left disabled. Writes the vector
    /// count, the first kernel vector, the Message Address and vector 0's
    /// Message Data. Vector `i` is `base_vector + i` for
    /// `narf_irq_set_handler`. `-ENOSPC` when the block cannot be had (ask
    /// again with fewer), `-EOPNOTSUPP` without an MSI capability, `-EBUSY`
    /// when MSI or MSI-X is already set up on the device.
    ///
    /// # Safety
    /// Every output pointer must name writable storage of its type.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_msi_enable(
        dev: u64,
        want: u16,
        out_count: *mut u16,
        out_base_vector: *mut u16,
        out_addr: *mut u64,
        out_data: *mut u32,
    ) -> i32 {
        if out_count.is_null() || out_base_vector.is_null() || out_addr.is_null() || out_data.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::driver_match::module_msi_enable(owner, dev, want) {
            Ok(grant) => {
                // SAFETY: all four are non-null; the module promises writable
                // storage of each type.
                unsafe {
                    out_count.write(grant.count);
                    out_base_vector.write(grant.base_vector);
                    out_addr.write(grant.addr);
                    out_data.write(grant.data);
                }
                0
            }
            Err(errno) => errno,
        }
    }

    /// Enable (`enabled = 1`) or disable (`0`) delivery for the MSI block
    /// `narf_msi_enable` programmed.
    ///
    /// # Safety
    /// `dev` must be the live token supplied to the current module callback.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_msi_set_enabled(dev: u64, enabled: u32) -> i32 {
        if enabled > 1 {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::driver_match::module_msi_set_enabled(owner, dev, enabled != 0)
    }

    /// Set the PCIe Link Control ASPM field (bits 1:0: L0s, L1) to `aspmc`
    /// and write the previous field through `out_prev`. `-EOPNOTSUPP` on a
    /// function without a PCI Express capability.
    ///
    /// # Safety
    /// `out_prev` must point to writable `u16` storage.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pcie_aspm(dev: u64, aspmc: u16, out_prev: *mut u16) -> i32 {
        if out_prev.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::driver_match::module_pcie_aspm(owner, dev, aspmc) {
            Ok(previous) => {
                // SAFETY: non-null; the module promises writable storage.
                unsafe { out_prev.write(previous) };
                0
            }
            Err(errno) => errno,
        }
    }

    /// Attach this accelerator requester to a translated DMA domain.
    /// The function's bus master bit is cleared before attachment.
    ///
    /// # Safety
    /// The token must belong to the caller's bound accelerator.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_accel_dma_prepare(dev: u64) -> i32 {
        crate::kabi_accel::prepare_dma(crate::symbols::current_execution_id().0, dev)
    }

    /// Stop the requester and wait for IOMMU invalidation. A nonzero result
    /// requires retaining any memory still reachable by the device.
    ///
    /// # Safety
    /// The token must identify the caller's bound accelerator.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_accel_dma_stop(dev: u64) -> i32 {
        crate::kabi_accel::stop_dma(crate::symbols::current_execution_id().0, dev)
    }

    /// Allocate zeroed memory in the module's domain, mapped through the
    /// requester's IOMMU domain. The outputs are the CPU address, IOVA,
    /// and actual length. Zero means the allocation failed.
    ///
    /// # Safety
    /// Outputs must name disjoint writable storage, and the CPU address
    /// stays valid only for the lifetime of the returned DMA handle.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_accel_dma_alloc(dev: u64, len: usize, cpu: *mut usize, iova: *mut u64, actual: *mut usize) -> u64 {
        let owner = crate::symbols::current_execution_id().0;
        let domain = caller_domain();
        if cpu.is_null() || iova.is_null() || actual.is_null()
            || owner == crate::symbols::KERNEL_MODULE_ID.0 || domain == narf_lib::id::DomainId::FRAME
        {
            return 0;
        }
        let Ok(dma) = narf_bus::driver_match::module_dma_alloc_translated(owner, dev, len, domain) else {
            return 0;
        };
        // SAFETY: all three outputs are non-null and the module promises disjoint storage.
        unsafe {
            cpu.write(dma.cpu);
            iova.write(dma.bus);
            actual.write(dma.len);
        }
        dma.handle
    }

    /// Synchronize a checked subrange of an owner-scoped DMA buffer.
    /// Direction 0 publishes CPU writes. Direction 1 collects device writes.
    ///
    /// # Safety
    /// Use the handle only while the module still owns its DMA allocation.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_accel_dma_sync(dev: u64, dma: u64, offset: usize, len: usize, direction: u32) -> i32 {
        if direction > 1 {
            return -22;
        }
        narf_bus::driver_match::module_dma_sync(
            crate::symbols::current_execution_id().0, dev, dma, offset, len, direction == 1,
        )
    }

    /// Publish an accelerator after firmware readiness. Callback operations
    /// are SUBMIT, POLL, and ABORT, as documented in accel §3.
    ///
    /// # Safety
    /// Callback is valid module text with signature
    /// `extern "C" fn(u64, u32, u64, *const u8, usize) -> i32`.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_accel_register(dev: u64, version: u32, compute_units: u32, callback: usize) -> i32 {
        if version != narf_accel::module_abi::VERSION || callback == 0 {
            return -22;
        }
        crate::kabi_accel::register(crate::symbols::current_execution_id().0, dev, compute_units, callback)
    }

    /// Bind a display-class PCI function as a GPU-class module device
    /// (#1027). `caps` declares the surfaces the driver services
    /// (`kabi_gpu_abi::caps`); the stamped bind generation is written to
    /// `out_generation` and must be presented to every later GPU export
    /// and checked on every callback upcall. Registration records bind
    /// identity only — it is not a modeset, and the probe must not claim
    /// the display until scanout publish succeeds.
    ///
    /// # Safety
    /// `out_generation` must name writable storage. Callback is valid
    /// module text with signature
    /// `extern "C" fn(u64, u64, u32, u64) -> i32` (token, generation, op,
    /// arg), mapped until the bind retires.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_gpu_register(dev: u64, version: u32, caps: u32, callback: usize, out_generation: *mut u64) -> i32 {
        if !(1..=crate::kabi_gpu_abi::VERSION).contains(&version) || callback == 0 || out_generation.is_null() {
            return -22;
        }
        match crate::kabi_gpu::register(crate::symbols::current_execution_id().0, dev, caps, callback) {
            Ok(generation) => {
                // SAFETY: non-null; the module promises writable storage.
                unsafe { out_generation.write(generation) };
                0
            }
            Err(errno) => errno,
        }
    }

    /// Withdraw a GPU bind. A stale `generation` is `-ESTALE` and leaves
    /// the current bind untouched.
    ///
    /// # Safety
    /// The token/generation pair must be the caller's own bind.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_gpu_unregister(dev: u64, generation: u64) -> i32 {
        crate::kabi_gpu::unregister(crate::symbols::current_execution_id().0, dev, generation)
    }

    /// Publish a scanout framebuffer geometry for console/modeset
    /// handoff (ownership follows framebuffer registration; the boot fb
    /// is the fallback). `format` is a DRM fourcc (`kabi_gpu_abi::fourcc`).
    /// With no display host installed this is `-ENODEV` and nothing is
    /// recorded — never a fake takeover.
    ///
    /// # Safety
    /// The framebuffer memory behind the geometry stays module-owned and
    /// must remain valid until unpublish/retire.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_gpu_scanout_publish(dev: u64, generation: u64, width: u32, height: u32, stride: u32, format: u32) -> i32 {
        crate::kabi_gpu::scanout_publish(
            crate::symbols::current_execution_id().0,
            dev,
            generation,
            crate::kabi_gpu_abi::ScanoutDesc { width, height, stride, format, fb_dma: 0, fb_offset: 0 },
        )
    }

    /// Withdraw a published scanout; the console falls back to the boot fb.
    ///
    /// # Safety
    /// The token/generation pair must be the caller's own bind.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_gpu_scanout_unpublish(dev: u64, generation: u64) -> i32 {
        crate::kabi_gpu::scanout_unpublish(crate::symbols::current_execution_id().0, dev, generation)
    }


    /// Publish scanout geometry naming framebuffer memory (GPU ABI
    /// v2, #3976): `fb_dma` is a generic DMA handle of this device
    /// and `fb_offset` the framebuffer offset inside it. Publish
    /// registers the framebuffer; console ownership follows
    /// registration and unpublish/retire falls back to the boot fb.
    ///
    /// # Safety
    /// The DMA handle must stay live and mapped until
    /// unpublish/retire; the token/generation pair must be the
    /// caller's own bind.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_gpu_scanout_publish_fb(dev: u64, generation: u64, width: u32, height: u32, stride: u32, format: u32, fb_dma: u64, fb_offset: u64) -> i32 {
        crate::kabi_gpu::scanout_publish_fb(
            crate::symbols::current_execution_id().0,
            dev,
            generation,
            crate::kabi_gpu_abi::ScanoutDesc { width, height, stride, format, fb_dma, fb_offset },
        )
    }

    /// Record a command submission for this GPU bind (ABI v2):
    /// `bytes` of ring work under monotonic sequence `seq`. The
    /// DRM host records it generation-fenced; vendor command
    /// buffers stay module-owned and are never parsed kernel-side.
    ///
    /// # Safety
    /// The token/generation pair must be the caller's own bind.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_gpu_submit(dev: u64, generation: u64, bytes: u64, seq: u64) -> i32 {
        crate::kabi_gpu::submit(crate::symbols::current_execution_id().0, dev, generation, bytes, seq)
    }

    /// Allocate a coherent DMA buffer the module's CPU code may dereference:
    /// at least `len` bytes, wholly below `2^addr_bits` (32..=64), zeroed.
    /// Writes the CPU address, the device address and the reserved length,
    /// and returns a 1-based handle shared with `narf_dma_free`/`narf_dma_addr`
    /// (0 on failure). The CPU mapping is valid until `narf_dma_free` of the
    /// handle or device teardown.
    ///
    /// # Safety
    /// Each output pointer must name writable storage of its type. The module
    /// must not touch the mapping after freeing the handle.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_dma_alloc_mapped(
        dev: u64,
        len: usize,
        addr_bits: u32,
        out_cpu: *mut usize,
        out_bus: *mut u64,
        out_len: *mut usize,
    ) -> u64 {
        if out_cpu.is_null() || out_bus.is_null() || out_len.is_null() {
            return 0;
        }
        let owner = crate::symbols::current_execution_id().0;
        let domain = caller_domain();
        if owner == crate::symbols::KERNEL_MODULE_ID.0 || domain == narf_lib::id::DomainId::FRAME {
            return 0;
        }
        match narf_bus::driver_match::module_dma_alloc_mapped(owner, dev, len, addr_bits, domain) {
            Ok(dma) => {
                // SAFETY: all three non-null; the module promises storage.
                unsafe {
                    out_cpu.write(dma.cpu);
                    out_bus.write(dma.bus);
                    out_len.write(dma.len);
                }
                dma.handle
            }
            Err(_) => 0,
        }
    }

    // ── Runtime services: delay, entropy, platform tables, parameters ───

    /// Busy-wait `ns` nanoseconds (1 ns ..= 1 s) on the monotonic clock while
    /// keeping the kernel's sleep pumps (framebuffer, cursor, console) ticking
    /// — for hardware sequences with a mandated synchronous delay.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract; it holds the calling upcall.
    fn narf_udelay(ns: u64) -> i32 {
        if ns == 0 || ns > 1_000_000_000 {
            return -22;
        }
        let deadline = narf_time::Deadline::after_ns(ns);
        narf_scheduler::responsive_spin_until(|| deadline.expired(), narf_time::Deadline::after_ns(ns + 1_000));
        0
    }

    /// Keep the CPU for the calling upcall: no other task runs on it until
    /// [`narf_preempt_enable`] (Linux `preempt_disable`). For the holder of a
    /// lock that others spin for, from before it takes the lock until after it
    /// has released it. Calls nest. The upcall must not wait for another task
    /// meanwhile. What is left when the upcall returns is undone.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    fn narf_preempt_disable() {
        narf_scheduler::callback_state::pin();
    }

    /// Undo one [`narf_preempt_disable`] of the calling upcall; nothing without
    /// one.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    fn narf_preempt_enable() {
        let _ = narf_scheduler::callback_state::unpin();
    }

    /// The calling upcall takes a lock that it may sleep with, and that others
    /// wait for with [`narf_sleep_lock_wait`] (Linux `mutex_lock`): no task is
    /// polled on top of its waits, and a waiter of the same CPU lets it go on.
    /// From before the attempt until [`narf_sleep_lock_end`]. Calls nest. What
    /// is left when the upcall returns is undone.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    fn narf_sleep_lock_begin() {
        narf_scheduler::callback_state::hold();
    }

    /// The lock of one [`narf_sleep_lock_begin`] is released, or was not free.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    fn narf_sleep_lock_end() {
        let _ = narf_scheduler::callback_state::unhold();
    }

    /// One step of a wait for a lock whose holder may sleep: other tasks of
    /// this CPU run, the holder perhaps among them.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    fn narf_sleep_lock_wait() {
        narf_scheduler::device_lock::wait_for_holder();
    }

    /// Fill `len` bytes (at most 4096 per call) with output of the kernel's
    /// health-tested entropy source. `-EAGAIN` when no healthy source is
    /// available — never a deterministic fallback.
    ///
    /// # Safety
    /// `buf` must name `len` writable bytes.
    requires (narf_capabilities::CapKind::Rng, CAP_READ);
    fn narf_random_bytes(buf: *mut u8, len: usize) -> i32 {
        if buf.is_null() || len == 0 || len > 4096 {
            return -22;
        }
        // SAFETY: non-null; the module promises `len` writable bytes.
        let out = unsafe { core::slice::from_raw_parts_mut(buf, len) };
        match narf_crypto::try_fill_random_bytes(out) {
            Ok(()) => 0,
            Err(_) => {
                out.fill(0);
                -11
            }
        }
    }

    /// Queue a crypto API algorithm served by this module (Linux
    /// `crypto_register_alg`). `desc` is a `kabi_crypto::AlgDesc` of
    /// `desc_len` bytes for `version` 1 (hash, skcipher, AEAD), or a
    /// `kabi_crypto::AlgDescV2` for `version` 2 (adds kpp, akcipher and
    /// the fallback flag), or a `kabi_crypto::AlgDescV3` for
    /// `version` 3 (sig and kem, with their object sizes); the handle
    /// is written to `out_handle`. The
    /// self-test runs after this call returns; poll
    /// `narf_crypto_alg_state`. `-EINVAL` for an unknown version, a bad
    /// descriptor or callback, `-EEXIST` for a driver name already
    /// queued, `-EACCES` outside a module's init or callbacks (the
    /// registration could not be swept on unload).
    ///
    /// # Safety
    /// `desc` must name `desc_len` readable bytes and `out_handle`
    /// writable storage. Callback is valid module text with signature
    /// `extern "C" fn(u64, u32, *const u8, usize, *mut u8, usize,
    /// *mut usize) -> i32` (`kabi_crypto::AlgCallback`), mapped until
    /// the algorithm is unregistered.
    requires (narf_capabilities::CapKind::HwCrypto, CAP_WRITE);
    fn narf_crypto_register_alg(version: u32, desc: *const u8, desc_len: usize, callback: usize, cookie: u64, out_handle: *mut u64) -> i32 {
        use crate::kabi_crypto::{AlgDesc, AlgDescV2, AlgDescV3, VERSION_1, VERSION_2, VERSION_3};
        if desc.is_null() || out_handle.is_null() {
            return -22;
        }
        let owner = crate::symbols::calling_owner().0;
        if owner == crate::symbols::KERNEL_MODULE_ID.0 {
            // Owner-0 registrations are never swept on unload (#4018 item 6).
            return -13; // -EACCES
        }
        let r = match version {
            VERSION_1 if desc_len == core::mem::size_of::<AlgDesc>() => {
                // SAFETY: non-null, `desc_len` bytes promised readable;
                // the descriptor is plain data, read unaligned.
                let d = unsafe { desc.cast::<AlgDesc>().read_unaligned() };
                crate::kabi_crypto::register_alg(owner, &d, callback, cookie)
            }
            VERSION_2 if desc_len == core::mem::size_of::<AlgDescV2>() => {
                // SAFETY: as above, for the version-2 layout.
                let d = unsafe { desc.cast::<AlgDescV2>().read_unaligned() };
                crate::kabi_crypto::register_alg_v2(owner, &d, callback, cookie)
            }
            VERSION_3 if desc_len == core::mem::size_of::<AlgDescV3>() => {
                // SAFETY: as above, for the version-3 layout.
                let d = unsafe { desc.cast::<AlgDescV3>().read_unaligned() };
                crate::kabi_crypto::register_alg_v3(owner, &d, callback, cookie)
            }
            _ => return -22,
        };
        match r {
            Ok(handle) => {
                // SAFETY: non-null; the module promises writable storage.
                unsafe { out_handle.write_unaligned(handle) };
                0
            }
            Err(e) => e,
        }
    }

    /// Where this module's algorithm `handle` stands: 0 queued, 1 live,
    /// `-ELIBBAD` failed its self-test, `-EEXIST` refused, `-ENOENT`
    /// unknown.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract; it holds the calling upcall.
    requires (narf_capabilities::CapKind::HwCrypto, CAP_WRITE);
    fn narf_crypto_alg_state(handle: u64) -> i32 {
        crate::kabi_crypto::alg_state(crate::symbols::calling_owner().0, handle)
    }

    /// Remove this module's algorithm `handle` from the crypto API
    /// (Linux `crypto_unregister_alg`). Transforms still holding it fail
    /// with `NotFound` from then on.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract; it holds the calling upcall.
    requires (narf_capabilities::CapKind::HwCrypto, CAP_WRITE);
    fn narf_crypto_unregister_alg(handle: u64) -> i32 {
        crate::kabi_crypto::unregister_alg(crate::symbols::calling_owner().0, handle)
    }

    /// Register an entropy source (Linux `hwrng_register`); `quality`
    /// is entropy bits per 1024 bits, 0 for the default. Errors are
    /// `-EEXIST` (name taken), `-EINVAL`, `-EIO` (its init failed),
    /// `-EACCES` outside a module's init or callbacks.
    ///
    /// # Safety
    /// `name` must name `name_len` readable UTF-8 bytes. Callback is
    /// valid module text with signature
    /// `extern "C" fn(u64, *mut u8, usize, u32) -> i64`
    /// (`kabi_crypto::RngCallback`), mapped until unregistered.
    requires (narf_capabilities::CapKind::HwCrypto, CAP_WRITE);
    fn narf_hwrng_register(version: u32, name: *const u8, name_len: usize, quality: u32, callback: usize, cookie: u64) -> i32 {
        if !(crate::kabi_crypto::VERSION_1..=crate::kabi_crypto::VERSION).contains(&version)
            || name.is_null()
            || name_len == 0
            || name_len > 64
        {
            return -22;
        }
        // SAFETY: non-null; the module promises `name_len` readable bytes.
        let raw = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(raw) else {
            return -22;
        };
        let quality = u16::try_from(quality).unwrap_or(u16::MAX);
        let owner = crate::symbols::calling_owner().0;
        if owner == crate::symbols::KERNEL_MODULE_ID.0 {
            // As for narf_crypto_register_alg.
            return -13; // -EACCES
        }
        crate::kabi_crypto::register_hwrng(owner, name, quality, callback, cookie)
    }

    /// Remove this module's entropy source `name`.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes.
    requires (narf_capabilities::CapKind::HwCrypto, CAP_WRITE);
    fn narf_hwrng_unregister(name: *const u8, name_len: usize) -> i32 {
        if name.is_null() || name_len == 0 || name_len > 64 {
            return -22;
        }
        // SAFETY: non-null; the module promises `name_len` readable bytes.
        let raw = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(raw) else {
            return -22;
        };
        crate::kabi_crypto::unregister_hwrng(crate::symbols::calling_owner().0, name)
    }

    /// Register a DMA engine memcpy device served by this module for its
    /// bound device `dev` (Linux `dma_async_device_register` with
    /// `DMA_MEMCPY`, as `ccp-dmaengine.c` offers the CCP passthrough):
    /// `channels` channels (1..=16), segments up to `max_segment` bytes,
    /// named `name` (1..=64 printable ASCII bytes, unique among DMA
    /// devices). The kernel runs each descriptor through `callback`
    /// synchronously, with the channel lock held; it must return once
    /// the copy has finished. The handle is written to `out_handle`.
    /// `-EINVAL`, `-EEXIST` (name taken), `-ENODEV` (`dev` is not this
    /// module's live device), `-EACCES` outside a module's init or
    /// callbacks. The device goes away with `dev`, on
    /// `narf_dmaengine_unregister` and at unload.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes and `out_handle`
    /// writable storage. Callback is valid module text with signature
    /// `extern "C" fn(u64, u32, u64, u64, u64) -> i32`
    /// (`kabi_dmaengine::MemcpyCallback`), mapped until unregistered.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_dmaengine_register_memcpy(version: u32, dev: u64, name: *const u8, name_len: usize, channels: u32, max_segment: u64, callback: usize, cookie: u64, out_handle: *mut u64) -> i32 {
        if version != crate::kabi_dmaengine::VERSION
            || name.is_null()
            || name_len == 0
            || name_len > crate::kabi_dmaengine::NAME_LEN
            || out_handle.is_null()
        {
            return -22;
        }
        let owner = crate::symbols::calling_owner().0;
        if owner == crate::symbols::KERNEL_MODULE_ID.0 {
            // Owner-0 registrations are never swept on unload (#4018 item 6).
            return -13; // -EACCES
        }
        // SAFETY: non-null; the module promises `name_len` readable bytes.
        let raw = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(raw) else {
            return -22;
        };
        match crate::kabi_dmaengine::register_memcpy(owner, dev, name, channels, max_segment, callback, cookie) {
            Ok(handle) => {
                // SAFETY: non-null; the module promises writable storage.
                unsafe { out_handle.write_unaligned(handle) };
                0
            }
            Err(e) => e,
        }
    }

    /// Remove this module's memcpy device `handle` (Linux
    /// `dma_async_device_unregister`); channels clients still hold fail
    /// with `Gone` from then on.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract; it holds the calling upcall.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_dmaengine_unregister(handle: u64) -> i32 {
        crate::kabi_dmaengine::unregister(crate::symbols::calling_owner().0, handle)
    }

    /// Copy the firmware's SMBIOS structure table, starting `off` bytes in,
    /// into `buf` (up to `len` bytes; `len` may be 0 to only size it). The
    /// table's total length is written through `out_total`. `-ENODATA` when
    /// the firmware published no table, `-EINVAL` for `off` past its end.
    ///
    /// # Safety
    /// `buf` must name `len` writable bytes (or be null with `len == 0`);
    /// `out_total` must point to writable `usize` storage.
    requires (narf_capabilities::CapKind::Firmware, CAP_READ);
    fn narf_smbios_read(off: usize, buf: *mut u8, len: usize, out_total: *mut usize) -> i32 {
        if out_total.is_null() || (buf.is_null() && len != 0) {
            return -22;
        }
        let Some(table) = narf_firmware_smbios::boot_table() else {
            return -61;
        };
        let bytes = table.bytes();
        if off > bytes.len() {
            return -22;
        }
        let n = len.min(bytes.len() - off);
        // SAFETY: `out_total` non-null; `buf` names `len >= n` writable bytes.
        unsafe {
            out_total.write(bytes.len());
            if n != 0 {
                core::ptr::copy_nonoverlapping(bytes[off..].as_ptr(), buf, n);
            }
        }
        0
    }

    /// Report whether open firmware `handle` carries a verified signer: 1
    /// signed, 0 unsigned, or a negative errno (`-EBADF`). Drivers that refuse
    /// unsigned board or regulatory data (ath11k, as built in) check this
    /// before using the bytes.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::Firmware, CAP_READ);
    fn narf_firmware_signed(handle: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        match narf_firmware::module_fetch::signed(owner, handle) {
            Ok(true) => 1,
            Ok(false) => 0,
            Err(errno) => errno,
        }
    }

    /// Copy the calling module's parameter `name` (its current value, after
    /// any `<module>.<name>=` from the kernel command line) into `out`, and
    /// write its length through `out_len`. `-ENOENT` if the module declares
    /// no such parameter; `-ENOBUFS` (with the needed length written) when
    /// `cap` is too small.
    ///
    /// # Safety
    /// `name` names `name_len` readable bytes; `out` names `cap` writable
    /// bytes (or is null with `cap == 0`); `out_len` names writable `usize`.
    fn narf_module_param(
        name: *const u8,
        name_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        if name.is_null() || name_len == 0 || out_len.is_null() || (out.is_null() && cap != 0) {
            return -22;
        }
        // SAFETY: the module promises `name_len` readable bytes at `name`.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name) else {
            return -22;
        };
        // Init runs under the init-attribution context; probe, poller and
        // IRQ callbacks under the execution context. Either names the caller.
        let mut owner = crate::symbols::current_execution_id();
        if owner == crate::symbols::KERNEL_MODULE_ID {
            owner = crate::symbols::current_init_id();
        }
        let Some(module) = crate::registry::lookup_by_id(owner) else {
            return -19;
        };
        let Some(slot) = crate::params::find(&module.params, name) else {
            return -2;
        };
        let value = slot.read();
        // SAFETY: `out_len` is non-null and names writable `usize` storage.
        unsafe { out_len.write(value.len()) };
        if value.len() > cap {
            return -105; // -ENOBUFS, with the needed length reported
        }
        if !value.is_empty() {
            // SAFETY: `out` is non-null here (cap >= len > 0) and names
            // `cap >= value.len()` writable bytes.
            unsafe { core::ptr::copy_nonoverlapping(value.as_ptr(), out, value.len()) };
        }
        0
    }

    // ── Device datapath: copy-mode network interface (Stage 4) ──────

    /// Register one Ethernet interface for the device and return its ifindex.
    /// `tx_callback` is an `extern "C" fn(*const u8, usize) -> i32`; it runs in
    /// the module's effective domain and must consume the borrowed frame before
    /// returning.
    ///
    /// # Safety
    /// `mac` names six readable bytes, `out_ifindex` names writable `u32`
    /// storage, and `tx_callback` remains valid until device teardown.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_register(
        dev: u64,
        mac: *const u8,
        tx_callback: usize,
        out_ifindex: *mut u32,
    ) -> i32 {
        if mac.is_null() || tx_callback == 0 || out_ifindex.is_null() {
            return -22;
        }
        // SAFETY: the module promises six readable bytes.
        let mut mac_bytes = [0u8; 6];
        // SAFETY: the module promises six readable bytes.
        mac_bytes.copy_from_slice(unsafe { core::slice::from_raw_parts(mac, 6) });
        // SAFETY: the callback address has the documented C signature and the
        // bus context removes it before module text is unmapped.
        let tx_callback: narf_bus::ModuleTxFn = unsafe { core::mem::transmute(tx_callback) };
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_netif_register(owner, dev, mac_bytes, tx_callback) {
            Ok(ifindex) => {
                // SAFETY: non-null above; caller promises writable storage.
                unsafe { out_ifindex.write(ifindex) };
                0
            }
            Err(errno) => errno,
        }
    }

    /// Register a device-aware Ethernet TX callback and return its ifindex.
    /// `tx_callback` is an `extern "C" fn(u64, *const u8, usize) -> i32`; it runs in
    /// the module's effective domain, receives `dev`, and consumes the frame before
    /// returning.
    ///
    /// # Safety
    /// `mac` names six readable bytes, `out_ifindex` names writable `u32`
    /// storage, and `tx_callback` remains valid until device teardown.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_register_with_context(
        dev: u64,
        mac: *const u8,
        tx_callback: usize,
        out_ifindex: *mut u32,
    ) -> i32 {
        if mac.is_null() || tx_callback == 0 || out_ifindex.is_null() {
            return -22;
        }
        // SAFETY: the module promises six readable bytes.
        let mut mac_bytes = [0u8; 6];
        // SAFETY: the module promises six readable bytes.
        mac_bytes.copy_from_slice(unsafe { core::slice::from_raw_parts(mac, 6) });
        // SAFETY: the callback address has the documented C signature and the
        // bus context removes it before module text is unmapped.
        let tx_callback: narf_bus::ModuleTxCtxFn = unsafe { core::mem::transmute(tx_callback) };
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_netif_register_with_context(owner, dev, mac_bytes, tx_callback) {
            Ok(ifindex) => {
                // SAFETY: non-null above; caller promises writable storage.
                unsafe { out_ifindex.write(ifindex) };
                0
            }
            Err(errno) => errno,
        }
    }

    /// Deregister the Ethernet interface `ifindex` on device `dev`: the
    /// explicit counterpart of [`narf_netif_register_with_context`]. The
    /// interface leaves the net registry and the bus context, so no new
    /// frame reaches module text through the TX bridge afterwards. The
    /// unload sweep still tears down an interface the module never
    /// deregisters (`teardown_device_ctx` unregisters whatever remains),
    /// so this is the deterministic per-device path, not the only one.
    /// `-ENODEV` for a foreign device or no interface on it, `-EINVAL`
    /// when the device has an interface under another ifindex.
    ///
    /// # Safety
    /// The caller must use its module execution context. The kernel
    /// validates device/interface ownership.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_unregister(dev: u64, ifindex: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::driver_match::module_netif_unregister(owner, dev, ifindex)
    }

    /// Register metadata-aware copy-mode TX (nic_protocol ABI v1).
    /// # Safety
    /// MAC/output must be valid and callback has signature
    /// extern C fn(device, frame, len, metadata:u64)->i32 until retirement.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_register_with_metadata(dev:u64, mac:*const u8, callback:usize, out:*mut u32)->i32 {
        if mac.is_null() || callback==0 || out.is_null() {return -22;}
        let mut address=[0;6];
        // SAFETY: module promises six readable bytes.
        address.copy_from_slice(unsafe {core::slice::from_raw_parts(mac,6)});
        // SAFETY: module promises the C callback signature and lifetime above.
        let callback=unsafe {core::mem::transmute::<usize,extern "C" fn(u64,*const u8,usize,u64)->i32>(callback)};
        match narf_bus::driver_match::module_netif_register_with_metadata(crate::symbols::current_execution_id().0,dev,address,callback) {
            Ok(index)=>{
                // SAFETY: caller promises writable output.
                unsafe {out.write(index)}; 0
            }, Err(e)=>e,
        }
    }

    /// Install RTL8125 v1 NIC controls on a metadata-aware interface.
    /// # Safety
    /// callback is extern C fn(device, op, buffer, len)->i32; buffer is
    /// borrowed for the call and callback remains live until retirement.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_control(dev:u64,index:u32,callback:usize)->i32 {
        if callback==0 {return -22;}
        // SAFETY: caller promises the signature and lifetime above.
        let callback=unsafe {core::mem::transmute::<usize,extern "C" fn(u64,u32,*mut u8,usize)->i32>(callback)};
        crate::nic_control::register(crate::symbols::current_execution_id().0,dev,index,callback)
    }

    /// Publish physical carrier for this module's own device and ifindex.
    /// Administrative IFF_UP is unchanged. `carrier` must be 0 or 1.
    ///
    /// # Safety
    /// The caller must use its module execution context. The kernel validates
    /// device/interface ownership and rejects invalid carrier values.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_link(dev: u64, ifindex: u32, carrier: u32) -> i32 {
        if carrier > 1 { return -22; }
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::driver_match::module_netif_set_link(owner, dev, ifindex, carrier != 0)
    }

    /// Enable FIFO TX backpressure. TX callbacks must only copy/enqueue;
    /// they must never wait or reenter the stack/completion exports.
    /// # Safety
    /// Caller obeys the nonblocking enqueue and ordered completion contract.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_enable_tx_queue(dev: u64, ifindex: u32, ring_len: u32) -> i32 {
        narf_bus::driver_match::module_netif_enable_tx_queue(crate::symbols::current_execution_id().0, dev, ifindex, ring_len)
    }

    /// Complete an ordered batch; validates packet and byte counts.
    /// # Safety
    /// Module serializes completion and recovery, outside its ring locks.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_tx_complete(dev: u64, ifindex: u32, packets: u32, bytes: u64) -> i32 {
        narf_bus::driver_match::module_netif_tx_complete(crate::symbols::current_execution_id().0, dev, ifindex, packets, bytes)
    }

    /// Stop admissions and drain active enqueue callbacks before a reset.
    /// # Safety
    /// Called outside the driver's ring locks, never from TX callback.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_tx_quiesce(dev: u64, ifindex: u32) -> i32 {
        narf_bus::driver_match::module_netif_tx_quiesce(crate::symbols::current_execution_id().0, dev, ifindex)
    }

    /// Discard pending accounting after quiesce; running=1 reopens TX,
    /// running=0 fails it permanently; running=2 retains a resumable stopped
    /// queue after suspend. Does not release DMA resources.
    /// # Safety
    /// Caller reopens only after hardware reset/rearm succeeds.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_tx_reset(dev: u64, ifindex: u32, running: u32) -> i32 {
        if running > 2 { return -22; }
        if running == 2 { return narf_bus::driver_match::module_netif_tx_suspend(crate::symbols::current_execution_id().0, dev, ifindex); }
        narf_bus::driver_match::module_netif_tx_reset(crate::symbols::current_execution_id().0, dev, ifindex, running != 0)
    }

    /// Deliver one copied Ethernet frame from a module RX ring into the kernel
    /// stack. The stack may rewrite bytes in place for XDP before the call
    /// returns; the module retains ownership of the backing storage.
    ///
    /// # Safety
    /// `frame` names `len` writable bytes for the duration of the call.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_rx(dev: u64, ifindex: u32, frame: *mut u8, len: usize) -> i32 {
        if frame.is_null() || len == 0 || len > u16::MAX as usize {
            return -22;
        }
        // SAFETY: the module promises this writable range; the stack borrows
        // it only synchronously and never retains the pointer.
        let frame = unsafe { core::slice::from_raw_parts_mut(frame, len) };
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_netif_rx(owner, dev, ifindex, frame)
    }

    /// Copy the kernel's name of this module's interface (`eth%d` as
    /// registered) into `out` and write its length through `out_len`.
    /// `-ENOBUFS` with the needed length when `cap` is short; `-EINVAL` for a
    /// foreign ifindex.
    ///
    /// # Safety
    /// `out` names `cap` writable bytes (or is null with `cap == 0`);
    /// `out_len` names writable `usize` storage.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_name(dev: u64, ifindex: u32, out: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
        if out_len.is_null() || (out.is_null() && cap != 0) {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        let name = match crate::kabi_net::netif_name(owner, dev, ifindex) {
            Ok(n) => n,
            Err(e) => return e,
        };
        // SAFETY: non-null; the module promises writable storage.
        unsafe { out_len.write(name.len()) };
        if name.len() > cap {
            return -105;
        }
        // SAFETY: `out` names `cap >= name.len()` writable bytes.
        unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), out, name.len()) };
        0
    }

    /// [`narf_netif_rx`] with the skb fields the driver's RX clean set:
    /// `queue` (`skb_record_rx_queue`, `u32::MAX` none), `vlan` (bit 16 a
    /// hardware-stripped tag, low 16 bits its TCI), `csum` (bit 0 / bit 1
    /// the L3 / L4 verdict, bits 4..7 the `CHECKSUM_UNNECESSARY` level + 1,
    /// bits 16..31 `gro_segs`), `hash` and `hash_type` (`skb_set_hash`: 0
    /// none, 1 L2, 2 L3, 3 L4) and the hardware timestamp (`u64::MAX`
    /// none). The frame is borrowed for the call, as for `narf_netif_rx`.
    ///
    /// # Safety
    /// `frame` names `len` writable bytes for the duration of the call.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_rx_meta(
        dev: u64,
        ifindex: u32,
        frame: *mut u8,
        len: usize,
        queue: u32,
        vlan: u32,
        csum: u32,
        hash: u32,
        hash_type: u32,
        timestamp_ns: u64,
    ) -> i32 {
        if frame.is_null() || len == 0 || len > u16::MAX as usize {
            return -22;
        }
        // SAFETY: the module promises this writable range; the stack borrows
        // it only synchronously.
        let frame = unsafe { core::slice::from_raw_parts_mut(frame, len) };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_net::netif_rx_meta(owner, dev, ifindex, frame, queue, vlan, csum, hash, hash_type, timestamp_ns)
    }

    /// Publish carrier with the link facts `ethtool` reports: speed in
    /// Mbit/s (0 unknown) and duplex (0 unknown, 1 half, 2 full).
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_link_info(dev: u64, ifindex: u32, carrier: u32, speed_mbps: u32, duplex: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_net::set_link_info(owner, dev, ifindex, carrier, speed_mbps, duplex)
    }

    /// Advertise the frame-contract offloads: `flags` bit 0 TX checksum,
    /// bit 1 RX checksum, bit 2 VLAN insertion, and the largest TSO frame.
    /// TX offloads need [`narf_netif_set_tx_meta_callback`] first
    /// (`-EOPNOTSUPP` otherwise).
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_offloads(dev: u64, ifindex: u32, flags: u32, max_tso_bytes: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_net::set_offloads(owner, dev, ifindex, flags, max_tso_bytes)
    }

    /// Publish the driver's own `NETIF_F_*` bits (`hw_features`,
    /// `features`) outside the frame contract, for `ethtool -k`.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_hw_features(dev: u64, ifindex: u32, hw_features: u64, features: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_net::set_hw_features(owner, dev, ifindex, hw_features, features)
    }

    /// Set the interface's administrative state (`IFF_UP`) from the driver:
    /// a `dev_open` / `dev_close` it runs itself, or a failed open taken
    /// back down. `up` must be 0 or 1.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_admin(dev: u64, ifindex: u32, up: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_net::set_admin(owner, dev, ifindex, up)
    }

    /// Replace the interface's transmit callback with
    /// `extern "C" fn(dev, frame, len, meta: u64) -> i32`, which also
    /// receives the frame's offload requests (`meta`: bits 0..1 L4
    /// checksum 0 none / 1 TCP / 2 UDP / 3 SCTP, bit 2 `more`, bits 16..31
    /// TSO MSS, bit 32 a VLAN tag to insert, bits 48..63 its TCI).
    ///
    /// # Safety
    /// `callback` has that signature and stays mapped until device teardown.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_tx_meta_callback(dev: u64, ifindex: u32, callback: usize) -> i32 {
        if callback == 0 {
            return -22;
        }
        // SAFETY: the module supplies the documented C callback address and
        // device teardown removes it before its text is unmapped.
        let callback: narf_bus::ModuleTxMetaFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::driver_match::module_netif_set_tx_meta_callback(owner, dev, ifindex, callback)
    }

    /// Make the module's `extern "C" fn(cookie, mac, mtu, flags, addrs, n)
    /// -> i32` the interface's device control: the stack's MAC, MTU and
    /// rx-mode (bit 0 promiscuous, bit 1 all-multicast, and `n` 8-byte
    /// address records: MAC, 1 unicast / 0 multicast, pad) reach it in the
    /// module's domain (`ndo_set_mac_address`, `ndo_change_mtu`,
    /// `ndo_set_rx_mode`). A negative return fails the change.
    ///
    /// # Safety
    /// `callback` has that signature and stays mapped until device teardown
    /// (the interface, and with it the hook, goes with the context).
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_config_callback(dev: u64, ifindex: u32, callback: usize, cookie: u64) -> i32 {
        if callback == 0 {
            return -22;
        }
        // SAFETY: the module supplies the documented C callback address.
        let callback: crate::kabi_net::ModuleConfigFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_net::set_config_callback(owner, dev, ifindex, callback, cookie)
    }

    // ── Module netdev datapath (kernel side: kabi_data*.rs) ─────────────
    //
    // Owned-frame TX, the transmit-queue contract, zero-copy pools, TX
    // timestamps, the registry adapter's rings and native XDP. Kernel
    // objects stay in the kernel; the module holds `u64` handles
    // (`DATAPATH_ABI_DESIGN.md`, "Module netdev datapath").

    /// Owned frames reach the module through `extern "C" fn(dev, q, mode,
    /// frame, rec, rec_len, meta) -> i32` (`kabi_data::ModuleTxFrameFn`):
    /// the owned-frame send hook, the queue contract and the IPC TX ring.
    /// `-EBUSY` when installed.
    ///
    /// # Safety
    /// `callback` has that signature and stays mapped until device teardown.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_tx_frame_callback(dev: u64, ifindex: u32, callback: usize) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        let domain = caller_domain();
        if callback == 0 || owner == crate::symbols::KERNEL_MODULE_ID.0 || domain == narf_lib::id::DomainId::FRAME {
            return -22;
        }
        // SAFETY: the module supplies the documented C callback address; the
        // context-retirement hook drops it before module text goes.
        let callback: crate::kabi_data::ModuleTxFrameFn = unsafe { core::mem::transmute(callback) };
        crate::kabi_data::set_tx_frame_callback(owner, dev, ifindex, callback, domain)
    }

    /// The interface's per-queue transmit contract (`TxBackpressure`): the
    /// stack's `pfifo_fast` qdisc runs for it. `query(dev, op, q) -> u64`
    /// answers the queue count, queue `q`'s TX-queue handle and the link
    /// speed; `select(dev, frame, len, priority, rx_queue, mode) -> u32` is
    /// `ndo_select_queue`; `flags` bit 0 `tx_uses_picked_queue`. Needs
    /// [`narf_netif_set_tx_frame_callback`] first (`-EOPNOTSUPP`).
    ///
    /// # Safety
    /// Both callbacks have those signatures and stay mapped until teardown.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_tx_backpressure(dev: u64, ifindex: u32, query: usize, select: usize, flags: u32) -> i32 {
        if query == 0 || select == 0 {
            return -22;
        }
        // SAFETY: documented C callback addresses, dropped at teardown.
        let (query, select): (crate::kabi_data::ModuleTxQueryFn, crate::kabi_data::ModuleTxSelectFn) =
            unsafe {
                (
                    core::mem::transmute::<usize, crate::kabi_data::ModuleTxQueryFn>(query),
                    core::mem::transmute::<usize, crate::kabi_data::ModuleTxSelectFn>(select),
                )
            };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data::set_tx_backpressure(owner, dev, ifindex, query, select, flags)
    }

    /// `enable_zero_copy_tx_context`: the stack builds queue `i`'s frames in
    /// the module's pool `pools[i]` (`n` handles, `headroom` bytes before
    /// each payload, `flow_affine` 0/1) and sends them owned.
    ///
    /// # Safety
    /// `pools` names `n` readable `u64`s (or is null with `n == 0`).
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_tx_pools(dev: u64, ifindex: u32, pools: *const u64, n: usize, headroom: usize, flow_affine: u32) -> i32 {
        if (pools.is_null() && n != 0) || n > crate::kabi_data_rx::RING_QUEUES_MAX || flow_affine > 1 {
            return -22;
        }
        let pools = if n == 0 {
            &[][..]
        } else {
            // SAFETY: non-null; the module promises `n` readable handles.
            unsafe { core::slice::from_raw_parts(pools, n) }
        };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data::set_tx_pools(owner, dev, ifindex, pools, headroom, flow_affine != 0)
    }

    /// A kernel TX queue (`struct netdev_queue`) for a `ring_len`-descriptor
    /// ring whose worst frame takes `max_frame_descs`; owned by the calling
    /// module until [`narf_txq_release`] or unload. 0 on failure.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_txq_create(ring_len: u32, max_frame_descs: u32) -> u64 {
        let owner = crate::symbols::current_execution_id().0;
        if owner == crate::symbols::KERNEL_MODULE_ID.0 {
            return 0;
        }
        crate::kabi_data::txq_create(owner, ring_len, max_frame_descs)
    }

    /// One operation on the module's TX queue (`kabi_data::TXQ_*`: stopped,
    /// stop, wake, refused, reset, the wake pass, activate / deactivate,
    /// counters). Returns the value or a negative errno.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract. `TXQ_RUN_WAKEUPS` may call
    /// back into the module: hold none of its locks across it.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_txq_op(txq: u64, op: u32, a: u64, b: u64) -> i64 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data::txq_op(owner, txq, op, a, b)
    }

    /// The module's reference to its TX queue goes.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_txq_release(txq: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        if crate::kabi_data::owner_release(owner, txq) { 0 } else { -22 }
    }

    /// A kernel pool of up to `cap` coherent `buf_len`-byte TX buffers in the
    /// module's effective domain (`narf_io::pool::DmaPool`), for
    /// [`narf_netif_set_tx_pools`]. 0 on failure.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_txpool_create(buf_len: usize, cap: usize) -> u64 {
        let owner = crate::symbols::current_execution_id().0;
        let domain = caller_domain();
        if owner == crate::symbols::KERNEL_MODULE_ID.0 || domain == narf_lib::id::DomainId::FRAME {
            return 0;
        }
        crate::kabi_data::pool_create(owner, buf_len, cap, domain)
    }

    /// A TX pool mapped for an existing device token. The CPU label alone
    /// cannot select an IOMMU domain; prefer this over `narf_txpool_create`.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_txpool_create_for(dev: u64, buf_len: usize, cap: usize) -> u64 {
        let owner = crate::symbols::current_execution_id().0;
        let domain = caller_domain();
        if owner == crate::symbols::KERNEL_MODULE_ID.0 || domain == narf_lib::id::DomainId::FRAME {
            return 0;
        }
        crate::kabi_data::pool_create_for(owner, dev, buf_len, cap, domain)
    }

    /// One operation on the module's TX pool (`kabi_data::POOL_*`: prefill,
    /// available, buffer length).
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_txpool_op(pool: u64, op: u32, arg: u64) -> i64 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data::pool_op(owner, pool, op, arg)
    }

    /// The module's reference to its TX pool goes (the stack's references
    /// keep it while it builds frames in it).
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::DmaBuffer, CAP_WRITE);
    fn narf_txpool_release(pool: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        if crate::kabi_data::owner_release(owner, pool) { 0 } else { -22 }
    }

    /// `dev_kfree_skb_any` of an owned frame the module holds.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract; the module stops using the
    /// frame's buffer before the call.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_txf_free(dev: u64, frame: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data::frame_free(owner, dev, frame)
    }

    /// `pool.release(frame.into_parts().0)`: the frame ends, its buffer goes
    /// back to the module's TX pool `pool`.
    ///
    /// # Safety
    /// As [`narf_txf_free`].
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_txf_recycle(dev: u64, frame: u64, pool: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data::frame_recycle(owner, dev, frame, pool)
    }

    /// One operation on a frame's timestamp request
    /// (`kabi_data::TS_*`: cookie through `out`, `SKBTX_IN_PROGRESS`,
    /// keep, `skb_tx_timestamp`, release).
    ///
    /// # Safety
    /// `out` names writable `u64` storage.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_tx_tstamp_op(dev: u64, tstamp: u64, op: u32, out: *mut u64) -> i32 {
        if out.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        let mut v = 0u64;
        let r = crate::kabi_data::tstamp_op(owner, dev, tstamp, op, &mut v);
        // SAFETY: non-null; the module promises storage.
        unsafe { out.write(v) };
        r
    }

    /// A hardware transmit timestamp for `cookie` (`ns`), or the positive
    /// errno `error`, to the request's socket (`skb_tstamp_tx` with
    /// `skb_hwtstamps`). 1 matched, 0 none.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_tx_tstamp_complete(dev: u64, ifindex: u32, cookie: u64, ns: u64, error: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data::tstamp_complete(owner, dev, ifindex, cookie, ns, error)
    }

    /// Register the interface's `narf_net::Interface` adapter with its frame
    /// rings (`register_netdev`'s registry half). Needs
    /// [`narf_netif_set_tx_frame_callback`] first.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_publish_rings(dev: u64, ifindex: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        let domain = caller_domain();
        if domain == narf_lib::id::DomainId::FRAME {
            return -22;
        }
        crate::kabi_data_rx::publish_rings(owner, dev, ifindex, domain)
    }

    /// `real_num_rx_queues` / `real_num_tx_queues` for the adapter (1..=64).
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_queue_info(dev: u64, ifindex: u32, nrx: u32, ntx: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data_rx::set_queue_info(owner, dev, ifindex, nrx, ntx)
    }

    /// The RSS key and indirection table (stack queues) the hardware runs;
    /// both empty: RSS off.
    ///
    /// # Safety
    /// `key` / `table` name `key_len` / `table_len` readable bytes (or are
    /// null with a zero length).
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_rss(dev: u64, ifindex: u32, key: *const u8, key_len: usize, table: *const u8, table_len: usize) -> i32 {
        if (key.is_null() && key_len != 0) || (table.is_null() && table_len != 0)
            || key_len > crate::kabi_data_rx::RSS_KEY_MAX || table_len > crate::kabi_data_rx::RSS_TABLE_MAX
        {
            return -22;
        }
        // SAFETY: checked non-null for a non-zero length; the module promises
        // the bytes.
        let (key, table) = unsafe {
            (
                if key_len == 0 { &[][..] } else { core::slice::from_raw_parts(key, key_len) },
                if table_len == 0 { &[][..] } else { core::slice::from_raw_parts(table, table_len) },
            )
        };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data_rx::set_rss(owner, dev, ifindex, key, table)
    }

    /// Queue `q`'s CPU and kernel interrupt vector (`irq`, `u32::MAX` none).
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_queue_affinity(dev: u64, ifindex: u32, q: u32, core: u32, irq: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data_rx::set_queue_affinity(owner, dev, ifindex, q, core, irq)
    }

    /// Which of the adapter's rings consumers took: the aggregate ring
    /// (`out_all` 0/1) and each queue's own (`out_queues` bit per queue).
    ///
    /// # Safety
    /// Both outputs name writable storage.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_ring_attach_state(dev: u64, ifindex: u32, out_all: *mut u32, out_queues: *mut u64) -> i32 {
        if out_all.is_null() || out_queues.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match crate::kabi_data_rx::attach_state(owner, dev, ifindex) {
            Ok((all, queues)) => {
                // SAFETY: non-null; the module promises storage.
                unsafe {
                    out_all.write(u32::from(all));
                    out_queues.write(queues);
                }
                0
            }
            Err(e) => e,
        }
    }

    /// A ring consumer's copy of a received frame, with
    /// [`narf_netif_rx_meta`]'s skb fields, into the aggregate ring
    /// (`ring` `u32::MAX`) or queue `ring`'s own; copied before return.
    ///
    /// # Safety
    /// `frame` names `len` readable bytes.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_ring_rx(
        dev: u64,
        ifindex: u32,
        ring: u32,
        frame: *const u8,
        len: usize,
        queue: u32,
        vlan: u32,
        csum: u32,
        hash: u32,
        hash_type: u32,
        timestamp_ns: u64,
    ) -> i32 {
        if frame.is_null() || len == 0 || len > u16::MAX as usize || queue > u32::from(u16::MAX) {
            return -22;
        }
        let meta = match crate::kabi_net::rx_meta(vlan, csum, hash, hash_type, timestamp_ns) {
            Ok(m) => m,
            Err(e) => return e,
        };
        // SAFETY: the module promises `len` readable bytes for the call.
        let bytes = unsafe { core::slice::from_raw_parts(frame, len) };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data_rx::ring_rx(owner, dev, ifindex, ring, bytes, queue as u16, meta)
    }

    /// [`narf_netif_ring_rx`] without the copy: the module's coherent buffer
    /// `dma` (a `narf_dma_alloc_mapped` handle of DMA device `dma_dev`)
    /// becomes the consumer's frame, payload `offset..offset + len`. `0`
    /// and `-ENOBUFS` (ring full) took the buffer — the module must not use
    /// or free it again; any other result left it the module's.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_ring_rx_dma(
        dev: u64,
        ifindex: u32,
        ring: u32,
        dma_dev: u64,
        dma: u64,
        offset: u32,
        len: u32,
        queue: u32,
        vlan: u32,
        csum: u32,
        hash: u32,
        hash_type: u32,
        timestamp_ns: u64,
    ) -> i32 {
        if len == 0 || len > u32::from(u16::MAX) || queue > u32::from(u16::MAX) {
            return -22;
        }
        let meta = match crate::kabi_net::rx_meta(vlan, csum, hash, hash_type, timestamp_ns) {
            Ok(m) => m,
            Err(e) => return e,
        };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data_rx::ring_rx_dma(
            owner,
            dev,
            ifindex,
            ring,
            dma_dev,
            dma,
            offset,
            len,
            queue as u16,
            meta,
        )
    }

    /// Register (`callback` non-zero) or withdraw the interface's `ndo_bpf`
    /// / `ndo_xdp_xmit`: `extern "C" fn(dev, op, a, b, c) -> i64`
    /// (`kabi_data_xdp::ModuleXdpFn`) with `xdp_features`
    /// (`NETDEV_XDP_ACT_*`). A program already attached reaches the module
    /// from inside this call.
    ///
    /// # Safety
    /// `callback` has that signature and stays mapped until teardown.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_xdp(dev: u64, ifindex: u32, callback: usize, features: u64) -> i32 {
        let callback: Option<crate::kabi_data_xdp::ModuleXdpFn> = if callback == 0 {
            None
        } else {
            // SAFETY: the documented C callback address, dropped at teardown.
            Some(unsafe { core::mem::transmute::<usize, crate::kabi_data_xdp::ModuleXdpFn>(callback) })
        };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data_xdp::set_xdp(owner, dev, ifindex, callback, features)
    }

    /// The module's last reference to an attached XDP program goes.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_xdp_prog_release(prog: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data_xdp::prog_release(owner, prog)
    }

    /// `bpf_prog_run_xdp` over the module's buffer: `hard` .. `hard_len` is
    /// `data_hard_start` .. `frame_sz`, `rec` the `rec_len`-word in/out
    /// record (`data`, `data_end`, `queue_index`, frags flag and
    /// `frag_size`, `nr_frags`, `data_meta` — `data + 1` without metadata
    /// room — then address / length / size per frag; see
    /// `kabi_data_xdp::RUN_HDR_WORDS`). Returns the verdict
    /// (`kabi_data_xdp::ACT_*`, target in bits 32..63, whose top bit may be set)
    /// or `-EINVAL`: only -4095 to -1 is an errno.
    ///
    /// # Safety
    /// `hard`, `rec` and every frag address name writable, non-overlapping
    /// module memory of their lengths for the call.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_xdp_run(prog: u64, hard: *mut u8, hard_len: usize, rec: *mut u64, rec_len: usize) -> i64 {
        if hard.is_null() || hard_len == 0 || hard_len > 1 << 20 || rec.is_null() || rec_len == 0 || rec_len > 128 {
            return -22;
        }
        // SAFETY: the module promises both writable ranges for the call.
        let (hard, rec) = unsafe {
            (core::slice::from_raw_parts_mut(hard, hard_len), core::slice::from_raw_parts_mut(rec, rec_len))
        };
        let owner = crate::symbols::current_execution_id().0;
        // SAFETY: frag addresses as the caller promises.
        unsafe { crate::kabi_data_xdp::xdp_run(owner, prog, hard, rec) }
    }

    /// `take_xdp_broadcast`: up to `cap` devmap ports the last program
    /// staged on this CPU; returns their count, the exclude-ingress flag
    /// through `out_exclude`.
    ///
    /// # Safety
    /// `out` names `cap` writable `u32`s; `out_exclude` writable storage.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_xdp_take_broadcast(out: *mut u32, cap: usize, out_exclude: *mut u32) -> i32 {
        if (out.is_null() && cap != 0) || out_exclude.is_null() || cap > 1024 {
            return -22;
        }
        let mut ports = [0u32; narf_net::bypass::classifier::MAX_XDP_BROADCAST_PORTS];
        let (n, exclude) = crate::kabi_data_xdp::take_broadcast(&mut ports);
        let n = n.min(cap);
        // SAFETY: the module promises `cap >= n` slots and the flag storage.
        unsafe {
            core::ptr::copy_nonoverlapping(ports.as_ptr(), out, n);
            out_exclude.write(u32::from(exclude));
        }
        n as i32
    }

    /// `xdp_do_redirect(ifindex)` for a `len`-byte frame (`has_frags` 0/1), with a
    /// target that `narf_xdp_run` or `narf_xdp_take_broadcast` gave:
    /// the target's handle through `out_target`, or its errno.
    ///
    /// # Safety
    /// `out_target` names writable `u64` storage.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_xdp_redirect(ifindex: u32, len: usize, has_frags: u32, out_target: *mut u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        if out_target.is_null() || has_frags > 1 || owner == crate::symbols::KERNEL_MODULE_ID.0 {
            return -22;
        }
        match crate::kabi_data_xdp::redirect(owner, ifindex, len, has_frags != 0) {
            Ok(h) => {
                // SAFETY: non-null; the module promises storage.
                unsafe { out_target.write(h) };
                0
            }
            Err(e) => e,
        }
    }

    /// `xdp_do_flush` of the frames in `rec` (`rec_len` words: count, then
    /// per frame address, length, frag count, frag address / length) to
    /// redirect target `target`, borrowed for the call.
    ///
    /// # Safety
    /// `rec` and every address in it name readable memory for the call.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_xdp_flush(target: u64, rec: *const u64, rec_len: usize) -> i32 {
        if rec.is_null() || rec_len == 0 || rec_len > 1 + 1024 * (3 + 2 * 17) {
            return -22;
        }
        // SAFETY: the module promises `rec_len` readable words.
        let rec = unsafe { core::slice::from_raw_parts(rec, rec_len) };
        let owner = crate::symbols::current_execution_id().0;
        // SAFETY: the addresses in `rec` as the caller promises.
        unsafe { crate::kabi_data_xdp::flush(owner, target, rec) }
    }

    /// The module's redirect target goes.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_xdp_target_release(target: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_data_xdp::target_release(owner, target)
    }

    /// `num_online_cpus()`.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    fn narf_cpu_count() -> u32 {
        narf_lib::smp::online_count()
    }

    /// `smp_processor_id()` of the calling upcall.
    ///
    /// # Safety
    /// None beyond the ABI's blanket contract.
    fn narf_current_cpu() -> u32 {
        narf_lib::percpu::current_cpu() as u32
    }

    /// Register the module's `dev_pm_ops` for its PCI function behind the
    /// PCI bus PM layer: `callback(cookie, phase)` (1 suspend, 2 resume,
    /// 3 freeze, 4 thaw, 5 poweroff, 6 restore; 0 success, `-EBUSY` busy)
    /// runs in the module's domain from the system PM path. Named after
    /// interface `ifindex` (0: none). `-EBUSY` when already registered.
    ///
    /// # Safety
    /// `callback` is an `extern "C" fn(u64, u32) -> i32` that stays mapped
    /// until the registration is withdrawn (unload withdraws it).
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_pm_register(dev: u64, ifindex: u32, callback: usize, cookie: u64) -> i32 {
        if callback == 0 {
            return -22;
        }
        // SAFETY: the module supplies the documented C callback address; the
        // context-retirement hook withdraws it before module text goes.
        let callback: crate::kabi_net::ModulePmFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_net::pm_register(owner, dev, ifindex, callback, cookie)
    }

    /// One PCI PM operation on the registered function: `op` 1
    /// `pci_set_power_state(arg: 0 D0 .. 3 D3hot, 4 D3cold)`, 2
    /// `pci_restore_state`, 3 `pci_wake_from_d3(arg)`, 5 `pci_save_state`;
    /// and on any function the module is bound to, registered or not, 4
    /// `device_set_wakeup_enable(arg)`.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_pm_op(dev: u64, op: u32, arg: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_net::pm_op(owner, dev, op, arg)
    }

    /// Withdraw [`narf_pci_pm_register`]'s registration.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_pm_unregister(dev: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_net::pm_unregister(owner, dev)
    }

    /// Administrative state of this module's own device/interface, as one
    /// flags word: bit 0 link-up, bit 1 carrier, bit 2 radiotap link layer.
    /// A module's service pass reads it to learn admin-UP/DOWN — the
    /// trigger the built-in monitor worker reads from the netdev entry.
    ///
    /// # Safety
    /// `out_state` names writable `u32` storage.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_link_state(dev: u64, ifindex: u32, out_state: *mut u32) -> i32 {
        if out_state.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_netif_link_state(owner, dev, ifindex) {
            Ok(state) => {
                // SAFETY: non-null above; caller promises writable storage.
                unsafe { out_state.write(state) };
                0
            }
            Err(errno) => errno,
        }
    }

    /// Switch a down, carrier-free module interface's link representation:
    /// `0` Ethernet (the station default), `1` radiotap (a monitor
    /// interface). A real change bumps the packet generation and retires
    /// bound packet hooks, so an old monitor token cannot publish under
    /// the new representation. `-16` when the interface is up or has
    /// carrier; `-22` for any other layer value.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_link_layer(dev: u64, ifindex: u32, layer: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_netif_set_link_layer(owner, dev, ifindex, layer)
    }

    /// Begin AF_PACKET monitor publication on this module's own
    /// device/interface, after the module's native sniffer receipts. The
    /// kernel takes the netdev snapshot here, so the token binds the same
    /// generation / namespace / identity the built-in `begin_monitor_rx`
    /// requires; `out_token` receives an opaque, owner-scoped, never-reused
    /// handle — the only thing that crosses to the module. `-16` when the
    /// interface is not an admin-UP radiotap netdev or already has a live
    /// capture.
    ///
    /// # Safety
    /// `out_token` names writable `u64` storage.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_monitor_begin(dev: u64, ifindex: u32, out_token: *mut u64) -> i32 {
        if out_token.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_netif_monitor_begin(owner, dev, ifindex) {
            Ok(handle) => {
                // SAFETY: non-null above; caller promises writable storage.
                unsafe { out_token.write(handle) };
                0
            }
            Err(errno) => errno,
        }
    }

    /// Publish one radiotap+MPDU buffer only to AF_PACKET, under a token
    /// [`narf_netif_monitor_begin`] issued. Never enters Ethernet/IP/XDP
    /// ingress or the station RX epoch. `-19` when the device retired, the
    /// handle is unknown, owned by another module, stale after a rebind, or
    /// the frame fails the radiotap validation.
    ///
    /// # Safety
    /// `frame` names `len` readable bytes for the duration of the call.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_monitor_frame(dev: u64, token: u64, frame: *const u8, len: usize) -> i32 {
        if frame.is_null() || len == 0 || len > u16::MAX as usize {
            return -22;
        }
        // SAFETY: the module promises this readable range; the host copies
        // or publishes it only synchronously and never retains the pointer.
        let frame = unsafe { core::slice::from_raw_parts(frame, len) };
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_netif_monitor_frame(owner, dev, token, frame)
    }

    /// End the capture a token [`narf_netif_monitor_begin`] issued and drop
    /// its handle. Returns 0 whenever the handle belonged to the caller — a
    /// token already retired by a rebind has nothing left to stop. `-19`
    /// when the device retired or the handle is unknown or foreign.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_monitor_end(dev: u64, token: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_netif_monitor_end(owner, dev, token)
    }

    /// Register this module monitor injection callback for the capture
    /// generation `token` names (`ieee80211_monitor_start_xmit`): radiotap
    /// transmits on the monitor netdev reach `callback(dev, frame, len)`
    /// through the transmit call gate, which pins the live module and
    /// enters its effective domain. The hook is bound to that generation
    /// only - DOWN, mode, namespace, rebind or `narf_netif_monitor_end`
    /// retire it, and a fresh capture starts receive-only. `-19` when the
    /// device/handle/owner is unknown, `-16` when the generation is no
    /// longer current, `-22` for a null callback.
    ///
    /// # Safety
    /// `callback` is 0 or the address of an `extern "C" fn(u64, *const u8,
    /// usize) -> i32` in the calling module text, which stays mapped
    /// until the capture ends or the device context is retired.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_monitor_enable_tx(dev: u64, token: u64, callback: usize) -> i32 {
        if callback == 0 {
            return -22;
        }
        // SAFETY: the caller promises the documented C callback address.
        let callback: narf_bus::ModuleTxCtxFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_netif_monitor_enable_tx(owner, dev, token, callback)
    }

    /// Open a versioned permanent wireless host on this module's existing
    /// probe device. No Rust object, MMIO mapping or firmware pointer crosses
    /// the boundary. `out_session` receives a never-reused, owner-scoped id.
    ///
    /// # Safety
    /// `dev` is this module's probe token; `out_session` is writable/aligned.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_wireless_open(dev: u64, family: u32, version: u32, out_session: *mut u64) -> i32 {
        if out_session.is_null() { return -22; }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_wireless::open(owner, dev, family, version) {
            Ok(session) => {
                // SAFETY: the module promises writable, aligned output storage.
                unsafe { out_session.write(session) };
                0
            }
            Err(error) => error,
        }
    }

    /// Open a versioned permanent wireless host with a per-session event
    /// callback for native→module control-plane events (family `WIFI`:
    /// cfg80211 scan/connect/key requests reach the module through this
    /// callback instead of tunnelling through the netif `tx_callback`).
    /// `event_callback` is an `extern "C" fn(u64, u32, *const u8, usize)
    /// -> i32` in the calling module's text: it receives the probe device
    /// token, the event id, and kernel-owned read-only payload bytes
    /// borrowed only for the call, and runs in the module's effective
    /// domain through the bus call gate. The callback address is stored in
    /// the session and forgotten when the session closes or the device is
    /// retired; the gate refuses a retired module. A null callback is
    /// `-EINVAL` — use plain `narf_wireless_open` for no event channel.
    /// No Rust object, MMIO mapping or firmware pointer crosses the
    /// boundary. `out_session` receives a never-reused, owner-scoped id.
    ///
    /// # Safety
    /// `dev` is this module's probe token; `event_callback` is 0 or the
    /// address of an `extern "C" fn(u64, u32, *const u8, usize) -> i32` in
    /// the calling module's text, which stays mapped until the module's
    /// wireless session is closed or its device context is retired;
    /// `out_session` is writable/aligned.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_wireless_open_with_event(
        dev: u64, family: u32, version: u32, event_callback: usize, out_session: *mut u64,
    ) -> i32 {
        if event_callback == 0 || out_session.is_null() { return -22; }
        // SAFETY: the caller promises the documented C callback address.
        let event_callback: narf_bus::ModuleWirelessEventFn =
            unsafe { core::mem::transmute(event_callback) };
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_wireless::open_with_event(owner, dev, family, version, event_callback) {
            Ok(session) => {
                // SAFETY: the module promises writable, aligned output storage.
                unsafe { out_session.write(session) };
                0
            }
            Err(error) => error,
        }
    }

    /// Copy one bounded family-protocol request into retained host work.
    /// Success means accepted; only poll's terminal result completes it.
    ///
    /// # Safety
    /// Request storage is readable for `request_len` and `out_operation` is
    /// writable/aligned. Ids must come from this module's exact probe service.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_wireless_submit(
        dev: u64, session: u64, opcode: u32,
        request: *const u8, request_len: usize, out_operation: *mut u64,
    ) -> i32 {
        if out_operation.is_null() || request_len > narf_bus::module_wireless::MAX_REQUEST
            || (request_len != 0 && request.is_null()) { return -22; }
        let request = if request_len == 0 { &[] } else {
            // SAFETY: the module promises readable bytes for this bounded call;
            // the host copies them before returning. The pointer is non-null.
            unsafe { core::slice::from_raw_parts(request, request_len) }
        };
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_wireless::submit(owner, dev, session, opcode, request) {
            Ok(operation) => {
                // SAFETY: writable aligned output, per the export contract.
                unsafe { out_operation.write(operation) };
                0
            }
            Err(error) => error,
        }
    }

    /// Poll once. `-EAGAIN` is pending; `-ENOBUFS` reports required bytes
    /// without consuming the terminal reply. Zero consumes a copied result.
    /// Other negative statuses are terminal errors, except invalid handles.
    ///
    /// # Safety
    /// Reply storage is writable for `reply_len` and `out_len` is writable/
    /// aligned. The two output ranges must not overlap.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_wireless_poll(
        dev: u64, session: u64, operation: u64,
        reply: *mut u8, reply_len: usize, out_len: *mut usize,
    ) -> i32 {
        if out_len.is_null() || reply_len > narf_bus::module_wireless::MAX_REPLY
            || (reply_len != 0 && reply.is_null()) { return -22; }
        let reply = if reply_len == 0 { &mut [] } else {
            // SAFETY: bounded writable module storage, borrowed for this call;
            // the nonempty buffer has a non-null pointer.
            unsafe { core::slice::from_raw_parts_mut(reply, reply_len) }
        };
        let owner = crate::symbols::current_execution_id().0;
        let (status, required) = narf_bus::module_wireless::poll(owner, dev, session, operation, reply);
        // SAFETY: writable aligned scalar output, per the export contract.
        unsafe { out_len.write(required) };
        status
    }

    /// Request cancellation; native resources remain retained until terminal
    /// completion. Continue polling the same operation id.
    ///
    /// # Safety
    /// Ids identify an operation submitted by this module's exact service.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_wireless_cancel(dev: u64, session: u64, operation: u64) -> i32 {
        narf_bus::module_wireless::cancel(crate::symbols::current_execution_id().0,
            dev, session, operation)
    }

    /// Withdraw the service and request native teardown. Uncertain DMA and
    /// in-flight work outlive module text; close never invents a DMA receipt.
    ///
    /// # Safety
    /// Ids identify this module's service; no later use of them is permitted.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_wireless_close(dev: u64, session: u64) -> i32 {
        narf_bus::module_wireless::close(crate::symbols::current_execution_id().0, dev, session)
    }

    /// Resolve a vendor firmware blob by `name` and retain it for this module.
    /// `out_handle` receives an owner-scoped, never-reused handle and
    /// `out_size` the total blob size; read it in bounded chunks with
    /// `narf_firmware_read`, then release it with `narf_firmware_close`. No
    /// kernel memory or `Cap<FirmwareBlob>` crosses the boundary.
    ///
    /// # Safety
    /// `name` names `name_len` readable bytes; `out_handle`/`out_size` are
    /// writable/aligned and must not overlap.
    requires (narf_capabilities::CapKind::Firmware, CAP_READ);
    fn narf_firmware_open(
        name: *const u8, name_len: usize, out_handle: *mut u64, out_size: *mut usize,
    ) -> i32 {
        if name.is_null() || name_len == 0 || name_len > narf_firmware::module_fetch::MAX_NAME
            || out_handle.is_null() || out_size.is_null()
        {
            return -22;
        }
        // SAFETY: the module promises `name_len` readable bytes for this call.
        let bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(bytes) else {
            return -22;
        };
        let owner = crate::symbols::current_execution_id().0;
        match narf_firmware::module_fetch::open(owner, name) {
            Ok((handle, size)) => {
                // SAFETY: writable aligned outputs, per the export contract.
                unsafe {
                    out_handle.write(handle);
                    out_size.write(size);
                }
                0
            }
            Err(error) => error,
        }
    }

    /// Copy up to `len` bytes of firmware `handle` starting at `offset` into
    /// the module's `buf`; `out_len` receives the count copied (`0` past end).
    ///
    /// # Safety
    /// `buf` names `len` writable bytes; `out_len` is writable/aligned. The
    /// handle must come from this module's `narf_firmware_open`.
    requires (narf_capabilities::CapKind::Firmware, CAP_READ);
    fn narf_firmware_read(
        handle: u64, offset: u64, buf: *mut u8, len: usize, out_len: *mut usize,
    ) -> i32 {
        if buf.is_null() || len == 0 || len > narf_firmware::module_fetch::MAX_CHUNK
            || out_len.is_null()
        {
            return -22;
        }
        // SAFETY: the module promises `len` writable bytes; the broker copies
        // into them synchronously and never retains the pointer.
        let out = unsafe { core::slice::from_raw_parts_mut(buf, len) };
        let owner = crate::symbols::current_execution_id().0;
        match narf_firmware::module_fetch::read(owner, handle, offset, out) {
            Ok(copied) => {
                // SAFETY: writable aligned scalar output, per the contract.
                unsafe { out_len.write(copied) };
                0
            }
            Err(error) => error,
        }
    }

    /// Release a firmware handle. Module unload releases any still-open handle.
    ///
    /// # Safety
    /// The handle must come from this module's `narf_firmware_open`; no later
    /// use of it is permitted.
    requires (narf_capabilities::CapKind::Firmware, CAP_READ);
    fn narf_firmware_close(handle: u64) -> i32 {
        narf_firmware::module_fetch::close(crate::symbols::current_execution_id().0, handle)
    }

    /// Publish an HCI transport on a module-owned Bluetooth device: a PCI
    /// function of class 0x0d11, or a USB device whose probed configuration
    /// has a Bluetooth HCI interface (0xe0/0x01/0x01 or 0xff/0x01/0x01).
    /// HCI initialization runs asynchronously. Control operation 0 reports
    /// pending (`-EAGAIN`), ready (0), or failed (`-EIO`).
    ///
    /// # Safety
    /// Send and receive are C functions taking (device token, H4 packet
    /// type, buffer, length). The packet type is separate from the buffer.
    /// Send returns 0 or a negative errno. Receive returns the byte count,
    /// 0 for an empty queue, or a negative errno. The buffers are borrowed
    /// for the call only. Both addresses must refer to this module's text.
    requires (narf_capabilities::CapKind::Bluetooth, CAP_WRITE);
    fn narf_hci_register(dev: u64, send: usize, receive: usize) -> i32 {
        crate::kabi_hci::register(crate::symbols::current_execution_id().0, dev, send, receive)
    }

    /// Operate on the calling module's HCI transport: 0 status,
    /// 1 park for system suspend, 2 resume, 3 unregister.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::Bluetooth, CAP_WRITE);
    fn narf_hci_control(dev: u64, op: u32) -> i32 {
        crate::kabi_hci::control(crate::symbols::current_execution_id().0, dev, op)
    }

    // ── Device datapath: USB transfers (URB-style) ──────────────────
    //
    // `dev` is the token a USB probe (`narf_register_usb_driver`) received.
    // Every request is kernel-owned: submit returns an opaque, never-reused
    // id; the kernel optionally calls `callback(cookie)` (an `extern "C"
    // fn(u64) -> i32`, task context, module domain) once the request is
    // terminal; `narf_usb_poll` collects it. Payloads are copied: module
    // memory is never a DMA target. See `narf_bus::module_usb`.

    /// Copy the configuration descriptor the device was probed with into
    /// `buf`, storing its length through `out_len`. `-ENOBUFS` (nothing
    /// copied, required length stored) when `len` is too small, so a call
    /// with `len = 0` sizes the buffer.
    ///
    /// # Safety
    /// `buf` names `len` writable bytes (it may be null when `len` is 0) and
    /// `out_len` names writable, aligned `usize` storage.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_config_descriptor(dev: u64, buf: *mut u8, len: usize, out_len: *mut usize) -> i32 {
        if out_len.is_null() || len > narf_bus::module_usb::MAX_CONFIG_DESCRIPTOR
            || (len != 0 && buf.is_null()) { return -22; }
        let out = if len == 0 { &mut [] } else {
            // SAFETY: non-null, bounded writable module storage for this call.
            unsafe { core::slice::from_raw_parts_mut(buf, len) }
        };
        let owner = crate::symbols::current_execution_id().0;
        let (status, required) = narf_bus::module_usb::config_descriptor(owner, dev, out);
        // SAFETY: writable aligned output, per the export contract.
        unsafe { out_len.write(required) };
        status
    }

    /// Request xHCI configuration of `count` endpoints, named by address
    /// (bit 7 = IN) as they appear in the configuration descriptor; the
    /// kernel takes type, packet size and interval from that descriptor.
    /// The request id is stored through `out_urb`; poll it for the result.
    ///
    /// # Safety
    /// `endpoints` names `count` readable bytes; `out_urb` names writable
    /// `u64` storage; `callback` is 0 or stays mapped until unload.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_configure(
        dev: u64, endpoints: *const u8, count: usize,
        callback: usize, cookie: u64, out_urb: *mut u64,
    ) -> i32 {
        if endpoints.is_null() || out_urb.is_null()
            || count == 0 || count > narf_bus::module_usb::MAX_CONFIGURE_ENDPOINTS { return -22; }
        // SAFETY: the module promises `count` readable bytes; bounded above.
        let endpoints = unsafe { core::slice::from_raw_parts(endpoints, count) };
        // SAFETY: `callback` is 0 or a valid `extern "C" fn(u64) -> i32`
        // address; unload retires the context before unmapping it.
        let done = unsafe { usb_completion(callback, cookie) };
        let owner = crate::symbols::current_execution_id().0;
        // SAFETY: `out_urb` was checked non-null above.
        unsafe { usb_submitted(narf_bus::module_usb::configure(owner, dev, endpoints, done), out_urb) }
    }

    /// Submit one control transfer on EP0. `setup` names the 8-byte SETUP
    /// packet. For an OUT request `data`/`len` is the data stage and `len`
    /// must equal `wLength`; for an IN request pass `len = 0` and poll with
    /// a buffer of at least `wLength` bytes. `SET_ADDRESS` is refused.
    ///
    /// # Safety
    /// `setup` names 8 readable bytes, `data` names `len` readable bytes
    /// (null when `len` is 0), `out_urb` names writable `u64` storage, and
    /// `callback` is 0 or stays mapped until unload.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_control(
        dev: u64, setup: *const u8, data: *const u8, len: usize,
        callback: usize, cookie: u64, out_urb: *mut u64,
    ) -> i32 {
        if setup.is_null() || out_urb.is_null() || len > narf_bus::module_usb::MAX_TRANSFER
            || (len != 0 && data.is_null()) { return -22; }
        let mut packet = [0u8; 8];
        // SAFETY: the module promises eight readable bytes.
        packet.copy_from_slice(unsafe { core::slice::from_raw_parts(setup, 8) });
        let data = if len == 0 { &[] } else {
            // SAFETY: non-null, bounded readable module storage; copied
            // before this call returns.
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        // SAFETY: same callback contract as `narf_usb_configure`.
        let done = unsafe { usb_completion(callback, cookie) };
        let owner = crate::symbols::current_execution_id().0;
        // SAFETY: `out_urb` was checked non-null above.
        unsafe { usb_submitted(narf_bus::module_usb::control(owner, dev, packet, data, done), out_urb) }
    }

    /// `usb_control_msg`: [`narf_usb_control`] with a limit of its own. The
    /// request ends with `-ETIMEDOUT` if it takes longer than `timeout_ms`,
    /// the wait for the requests before it included; 0 is no limit.
    ///
    /// # Safety
    /// As `narf_usb_control`.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_control_msg(
        dev: u64, setup: *const u8, data: *const u8, len: usize, timeout_ms: u32,
        callback: usize, cookie: u64, out_urb: *mut u64,
    ) -> i32 {
        if setup.is_null() || out_urb.is_null() || len > narf_bus::module_usb::MAX_TRANSFER
            || (len != 0 && data.is_null()) { return -22; }
        let mut packet = [0u8; 8];
        // SAFETY: the module promises eight readable bytes.
        packet.copy_from_slice(unsafe { core::slice::from_raw_parts(setup, 8) });
        let data = if len == 0 { &[] } else {
            // SAFETY: non-null, bounded readable module storage; copied
            // before this call returns.
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        // SAFETY: same callback contract as `narf_usb_configure`.
        let done = unsafe { usb_completion(callback, cookie) };
        let owner = crate::symbols::current_execution_id().0;
        let submitted =
            narf_bus::module_usb::control_msg(owner, dev, packet, data, timeout_ms, done);
        // SAFETY: `out_urb` was checked non-null above.
        unsafe { usb_submitted(submitted, out_urb) }
    }

    /// Submit one bulk or interrupt transfer on a configured endpoint. For
    /// an IN endpoint pass `data = null` and `len` = receive capacity; for an
    /// OUT endpoint `data`/`len` is the payload, copied before return. An
    /// endpoint carries one transfer at a time (`-EBUSY` otherwise).
    ///
    /// # Safety
    /// For OUT, `data` names `len` readable bytes; `out_urb` names writable
    /// `u64` storage; `callback` is 0 or stays mapped until unload.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_submit(
        dev: u64, endpoint: u8, data: *const u8, len: usize,
        callback: usize, cookie: u64, out_urb: *mut u64,
    ) -> i32 {
        if out_urb.is_null() || len == 0 { return -22; }
        let is_in = endpoint & 0x80 != 0;
        if is_in != data.is_null() { return -22; }
        // `transfer` bounds a receive capacity by the kind of the endpoint.
        if !is_in && len > narf_bus::module_usb::MAX_TRANSFER { return -22; }
        let data = if is_in { &[] } else {
            // SAFETY: non-null, bounded readable module storage; copied
            // before this call returns.
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        // SAFETY: same callback contract as `narf_usb_configure`.
        let done = unsafe { usb_completion(callback, cookie) };
        let owner = crate::symbols::current_execution_id().0;
        // SAFETY: `out_urb` was checked non-null above.
        unsafe { usb_submitted(narf_bus::module_usb::transfer(owner, dev, endpoint, data, len, done), out_urb) }
    }

    /// Poll one request. `-EAGAIN` while pending. `-ENOBUFS` stores the
    /// required length and retains the result. Otherwise the request is
    /// consumed: IN data is copied to `buf`, the transferred length is stored
    /// through `out_len`, and the terminal status is returned (0, or a
    /// Linux URB errno such as `-EPIPE` for a stall or `-ECANCELED`).
    ///
    /// # Safety
    /// `buf` names `len` writable bytes (null when `len` is 0); `out_len`
    /// names writable, aligned `usize` storage not overlapping `buf`.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_poll(dev: u64, urb: u64, buf: *mut u8, len: usize, out_len: *mut usize) -> i32 {
        if out_len.is_null() || len > narf_bus::module_usb::MAX_INTERVAL
            || (len != 0 && buf.is_null()) { return -22; }
        let out = if len == 0 { &mut [] } else {
            // SAFETY: non-null, bounded writable module storage for this call.
            unsafe { core::slice::from_raw_parts_mut(buf, len) }
        };
        let owner = crate::symbols::current_execution_id().0;
        let (status, n) = narf_bus::module_usb::poll(owner, dev, urb, out);
        // SAFETY: writable aligned output, per the export contract.
        unsafe { out_len.write(n) };
        status
    }

    /// Request cancellation of a pending bulk or interrupt-IN request; keep
    /// polling it for the terminal status. Control, configure and
    /// interrupt-OUT requests run to completion (`-EBUSY`).
    ///
    /// # Safety
    /// `dev`/`urb` are this module's own token and request id.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_cancel(dev: u64, urb: u64) -> i32 {
        narf_bus::module_usb::cancel(crate::symbols::current_execution_id().0, dev, urb)
    }

    /// Wait up to `timeout_ns` (at most 1 s) for a bulk or interrupt request
    /// submitted without a completion callback, polling it inline: the wait
    /// never depends on another task running, so synchronous paths (a block
    /// request callback) can use it. 0 once terminal (collect it with
    /// `narf_usb_poll`), `-ETIMEDOUT`, `-EINVAL` for an unknown request or
    /// one with a callback, `-EOPNOTSUPP` for control/configure requests.
    ///
    /// # Safety
    /// `dev`/`urb` are this module's own token and request id.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_wait(dev: u64, urb: u64, timeout_ns: u64) -> i32 {
        narf_bus::module_usb::wait(crate::symbols::current_execution_id().0, dev, urb, timeout_ns)
    }

    /// Keep the device awake until `narf_usb_autopm_put` (Linux
    /// `usb_autopm_get_interface`), and wake it if runtime PM has suspended it.
    /// Only a driver with bit 5 in its match needs this. The request completes
    /// once the device is awake. Its length is 1 if the device had to be reset
    /// for that: its endpoints are set up, and the rest of its state is gone. A
    /// request that fails holds no reference.
    ///
    /// # Safety
    /// As `narf_usb_configure`.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_autopm_get(dev: u64, callback: usize, cookie: u64, out_urb: *mut u64) -> i32 {
        if out_urb.is_null() { return -22; }
        // SAFETY: the caller guarantees the documented callback lifetime.
        let done = unsafe { usb_completion(callback, cookie) };
        let owner = crate::symbols::current_execution_id().0;
        // SAFETY: writable aligned output, per the export contract.
        unsafe { usb_submitted(narf_bus::module_usb::autopm_get(owner, dev, done), out_urb) }
    }

    /// End one `narf_usb_autopm_get`. The device may suspend once nobody holds
    /// it and its idle time is over. `-EINVAL` if nobody does.
    ///
    /// # Safety
    /// `dev` is this module's own token.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_autopm_put(dev: u64) -> i32 {
        narf_bus::module_usb::autopm_put(crate::symbols::current_execution_id().0, dev)
    }

    /// Say whether the device has to wake the host by itself while runtime PM
    /// has suspended it (Linux `intf->needs_remote_wakeup`), `on` 0 or 1. A
    /// device that cannot do so stays awake then.
    ///
    /// # Safety
    /// `dev` is this module's own token.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_needs_remote_wakeup(dev: u64, on: u32) -> i32 {
        if on > 1 { return -22; }
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_usb::needs_remote_wakeup(owner, dev, on == 1)
    }

    /// Publish a serial node backed by this device and store its
    /// port number through `out_port`. `family` names the chip for sysfs
    /// (0 ch341, 1 ftdi_sio, 2 pl2303, 3 cp210x — `/dev/ttyUSB<N>`; 4
    /// cdc_acm — `/dev/ttyACM<N>`, termios actuation kernel-side).
    /// `kick` (0 or an `extern
    /// "C" fn(u64) -> i32`) runs with `cookie` whenever a writer queues bytes.
    ///
    /// # Safety
    /// `out_port` names writable `u32` storage; `kick` is 0 or stays mapped
    /// until unload.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_serial_register(
        dev: u64, family: u32, kick: usize, cookie: u64, out_port: *mut u32,
    ) -> i32 {
        if out_port.is_null() { return -22; }
        // SAFETY: same callback contract as `narf_usb_configure`.
        let kick = unsafe { usb_completion(kick, cookie) };
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_usb::serial_register(owner, dev, family, kick) {
            Ok(port) => {
                // SAFETY: non-null above; the module promises writable storage.
                unsafe { out_port.write(port) };
                0
            }
            Err(e) => e,
        }
    }

    /// Take up to `len` bytes writers queued on this device's serial node,
    /// storing the count through `out_len` (0 when none, or while output is
    /// stopped by `TCXONC`).
    ///
    /// # Safety
    /// `buf` names `len` writable bytes; `out_len` names writable `usize`.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_serial_tx(dev: u64, port: u32, buf: *mut u8, len: usize, out_len: *mut usize) -> i32 {
        if buf.is_null() || out_len.is_null() || len == 0
            || len > narf_bus::module_usb::MAX_TRANSFER { return -22; }
        // SAFETY: non-null, bounded writable module storage for this call.
        let out = unsafe { core::slice::from_raw_parts_mut(buf, len) };
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_usb::serial_tx(owner, dev, port, out) {
            Ok(n) => {
                // SAFETY: writable aligned output, per the export contract.
                unsafe { out_len.write(n) };
                0
            }
            Err(e) => e,
        }
    }

    /// Deliver `len` received bytes to readers of this device's serial node.
    /// Returns the number of bytes accepted (the ring may be full), or a
    /// negative errno.
    ///
    /// # Safety
    /// `data` names `len` readable bytes.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_serial_rx(dev: u64, port: u32, data: *const u8, len: usize) -> i32 {
        if data.is_null() || len == 0 || len > narf_bus::module_usb::MAX_TRANSFER { return -22; }
        // SAFETY: non-null, bounded readable module storage; copied here.
        let data = unsafe { core::slice::from_raw_parts(data, len) };
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_usb::serial_rx(owner, dev, port, data) {
            Ok(n) => n as i32,
            Err(e) => e,
        }
    }

    /// Select alternate setting `alt` of interface `iface` (Linux
    /// `usb_set_interface`): the kernel drops the endpoints the interface's
    /// previous setting configured, configures the new setting's endpoints
    /// from the configuration descriptor, then sends `SET_INTERFACE`. This is
    /// how a module reaches an isochronous IN endpoint; submit to it with
    /// `narf_usb_submit` (IN, `len` = one service interval's payload, up to
    /// the xHCI isoch pipeline depth in flight). The request id is stored
    /// through `out_urb`. `-EBUSY` while a request is pending on an endpoint
    /// being dropped.
    ///
    /// # Safety
    /// `out_urb` names writable `u64` storage; `callback` is 0 or stays
    /// mapped until unload.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_set_interface(
        dev: u64, iface: u8, alt: u8, callback: usize, cookie: u64, out_urb: *mut u64,
    ) -> i32 {
        if out_urb.is_null() { return -22; }
        // SAFETY: same callback contract as `narf_usb_configure`.
        let done = unsafe { usb_completion(callback, cookie) };
        let owner = crate::symbols::current_execution_id().0;
        // SAFETY: `out_urb` was checked non-null above.
        unsafe { usb_submitted(narf_bus::module_usb::set_interface(owner, dev, iface, alt, done), out_urb) }
    }

    /// Publish a `/dev/video<N>` node backed by this device's UVC
    /// VideoStreaming interface `vs_iface`, storing the node number through
    /// `out_node`. The kernel builds the format table from that interface's
    /// descriptors. `event` (an `extern "C" fn(u64) -> i32`, required) runs
    /// with `cookie` whenever `VIDIOC_STREAMON` or `VIDIOC_STREAMOFF` posts
    /// a request: read it with `narf_usb_video_request`, answer it with
    /// `narf_usb_video_done`. One node per streaming interface (`-EBUSY`); a
    /// device may have several, of one camera or of more.
    ///
    /// # Safety
    /// `out_node` names writable `u32` storage; `event` stays mapped until
    /// unload.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_video_register(
        dev: u64, vs_iface: u8, event: usize, cookie: u64, out_node: *mut u32,
    ) -> i32 {
        if out_node.is_null() || event == 0 { return -22; }
        // SAFETY: same callback contract as `narf_usb_configure`.
        let event = unsafe { usb_completion(event, cookie) };
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_usb::video_register(owner, dev, vs_iface, event) {
            Ok(node) => {
                // SAFETY: non-null above; the module promises writable storage.
                unsafe { out_node.write(node) };
                0
            }
            Err(e) => e,
        }
    }

    /// Read the request waiting on video node `node` into `out` as four
    /// `u32`s: sequence number, op (1 start, 2 stop), and for a start the most
    /// bytes that a payload transfer and a frame have. With a start go 0x100, if
    /// every frame has that many bytes, the `UVC_QUIRK_*` bits of the camera
    /// that its frames depend on, 0x200 for a camera at SuperSpeedPlus, and 0x400
    /// for one at high speed with a `bcdUSB` of 2.20, on which it depends what a
    /// setting carries. By then the camera is
    /// committed to the stream (see `narf_usb_video_ctrl_request`); the module
    /// selects the alternate setting that carries it. `-EAGAIN` when no
    /// request is waiting.
    ///
    /// # Safety
    /// `out` names four writable, aligned `u32`s.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_video_request(dev: u64, node: u32, out: *mut u32) -> i32 {
        if out.is_null() { return -22; }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_usb::video_request(owner, dev, node) {
            Ok(words) => {
                // SAFETY: the module promises four writable, aligned `u32`s.
                unsafe { core::slice::from_raw_parts_mut(out, 4) }.copy_from_slice(&words);
                0
            }
            Err(e) => e,
        }
    }

    /// Answer request `seq` on video node `node`: 0 lets the waiting
    /// `VIDIOC_STREAMON`/`STREAMOFF` succeed, a negative errno fails it with
    /// that error. `-EINVAL` for a stale sequence number.
    ///
    /// # Safety
    /// `dev`/`node` are this module's own token and node.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_video_done(dev: u64, node: u32, seq: u32, status: i32) -> i32 {
        narf_bus::module_usb::video_done(crate::symbols::current_execution_id().0, dev, node, seq, status)
    }

    /// Deliver one reassembled frame of `len` bytes to readers of video node
    /// `node`; it is copied before this returns. `info` names three `u64`s: how
    /// many frames the camera began before this one, when it was captured
    /// (`narf_monotonic_ns`), and flags. Bit 0 says that the frame is damaged;
    /// bit 1 that the stream has ended for good, for which there is no data.
    /// `-EINVAL` for other flags.
    ///
    /// # Safety
    /// `info` names three readable, aligned `u64`s, and `data` `len` readable
    /// bytes (it may be null when `len` is 0).
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_video_frame(
        dev: u64, node: u32, info: *const u64, data: *const u8, len: usize,
    ) -> i32 {
        if info.is_null() || (data.is_null() && len != 0) { return -22; }
        if len > narf_bus::module_usb::MAX_VIDEO_FRAME { return -22; }
        // SAFETY: non-null; the module promises three aligned `u64`s.
        let &[sequence, timestamp, flags] = unsafe { &*info.cast::<[u64; 3]>() };
        if flags & !3 != 0 { return -22; }
        let info = narf_bus::module_usb::VideoFrameInfo {
            sequence: sequence as u32,
            timestamp,
            damaged: flags & 1 != 0,
            ended: flags & 2 != 0,
        };
        let data = if len == 0 {
            &[][..]
        } else {
            // SAFETY: non-null, bounded readable module storage; copied here.
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_usb::video_frame(owner, dev, node, info, data)
    }

    /// Deliver the header of one payload, `len` bytes of it as its first byte
    /// says (3..=255), to the metadata node beside video node `node`, before the
    /// frame that it belongs to; it is copied before this returns. `info` names
    /// two `u64`s: when it came, by the clock that the frames have, and the
    /// number of the USB frame (0..=2047, `narf_usb_frame_number`). `-EINVAL`
    /// for anything else.
    ///
    /// # Safety
    /// `info` names two readable, aligned `u64`s, and `data` `len` readable
    /// bytes.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_video_header(
        dev: u64, node: u32, info: *const u64, data: *const u8, len: usize,
    ) -> i32 {
        if info.is_null() || data.is_null() || len > 255 { return -22; }
        // SAFETY: non-null; the module promises two aligned `u64`s.
        let &[when, usb_frame] = unsafe { &*info.cast::<[u64; 2]>() };
        if usb_frame > 2047 { return -22; }
        // SAFETY: non-null, bounded readable module storage; copied here.
        let data = unsafe { core::slice::from_raw_parts(data, len) };
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_usb::video_header(owner, dev, node, when, usb_frame as u16, data)
    }

    /// Tell the kernel log a line of `len` bytes (1..=512) at `line` about the camera
    /// behind video node `node`, at `KERN_DEBUG` and without a line feed, behind the name
    /// of the camera if `named` is not 0. Whether the log is to have it is the module's
    /// to say, by its own parameters. `-EINVAL` for anything but UTF-8.
    ///
    /// # Safety
    /// `line` names `len` readable bytes.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_video_log(dev: u64, node: u32, named: u32, line: *const u8, len: usize) -> i32 {
        if line.is_null() || len > narf_bus::module_usb::MAX_VIDEO_LOG { return -22; }
        // SAFETY: non-null, bounded readable module storage; copied here.
        let line = unsafe { core::slice::from_raw_parts(line, len) };
        let Ok(line) = core::str::from_utf8(line) else { return -22; };
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_usb::video_log(owner, dev, node, named != 0, line)
    }

    /// Tell what the stream of video node `node` has come to since it started, for its
    /// file `stats` in debugfs, with `len` (15) numbers at `words`: the frames, packets,
    /// empty packets, those with the error bit and those with a broken header; the frames
    /// with an early, an initial and a constant PTS; those with an SCR for each packet
    /// with data, and with another clock in each; how many USB frames the camera counted,
    /// the last, the least and the greatest of their numbers; and 1 once there was a
    /// packet.
    ///
    /// # Safety
    /// `words` names `len` readable, aligned `u32`s.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_video_stats(dev: u64, node: u32, words: *const u32, len: usize) -> i32 {
        if words.is_null() || len != narf_bus::module_usb::VIDEO_STATS { return -22; }
        // SAFETY: non-null, and the module promises so many aligned `u32`s; copied here.
        let words = unsafe { *words.cast::<[u32; narf_bus::module_usb::VIDEO_STATS]>() };
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::module_usb::video_stats(owner, dev, node, &words)
    }

    /// The number of the USB frame, of a millisecond, that the controller of
    /// `dev` is in: 0..=2047. `-EOPNOTSUPP` if the controller does not tell.
    ///
    /// # Safety
    /// `dev` is this module's own token.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_frame_number(dev: u64) -> i32 {
        narf_bus::module_usb::frame_number(crate::symbols::current_execution_id().0, dev)
    }

    /// Read the class request waiting on video node `node` into `out` as six
    /// `u32`s: sequence number, `bRequest` (0x01 SET_CUR or a GET_*
    /// 0x81..=0x87), control selector, unit id, length (1..=4096), and for
    /// SET_CUR the first four bytes of the payload, little-endian (all of it
    /// with `narf_usb_video_ctrl_data`). Send it to the camera's VideoControl
    /// interface, for that interface itself if the unit is 0x100, or to its
    /// VideoStreaming interface if the unit is 0 (`wValue = selector << 8`,
    /// `wIndex = (unit & 0xff) << 8 | interface`), and answer with
    /// `narf_usb_video_ctrl_done`. The event callback runs when one is
    /// posted. `-EAGAIN` when none is waiting.
    ///
    /// # Safety
    /// `out` names six writable, aligned `u32`s.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_video_ctrl_request(dev: u64, node: u32, out: *mut u32) -> i32 {
        if out.is_null() { return -22; }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_usb::video_ctrl_request(owner, dev, node) {
            Ok(words) => {
                // SAFETY: the module promises six writable, aligned `u32`s.
                unsafe { core::slice::from_raw_parts_mut(out, 6) }.copy_from_slice(&words);
                0
            }
            Err(e) => e,
        }
    }

    /// Copy to `out` the `len` bytes that the SET_CUR with sequence number
    /// `seq` on video node `node` sends to the camera. `-EINVAL` unless `len`
    /// is the length that the request says and it still waits.
    ///
    /// # Safety
    /// `out` names `len` writable bytes.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_video_ctrl_data(dev: u64, node: u32, seq: u32, out: *mut u8, len: usize) -> i32 {
        if out.is_null() || len == 0 || len > narf_bus::module_usb::MAX_VIDEO_CTRL { return -22; }
        let mut data = alloc::vec![0u8; len];
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::module_usb::video_ctrl_data(owner, dev, node, seq, &mut data) {
            Ok(()) => {
                // SAFETY: non-null above; the module promises `len` writable
                // bytes, and `data` has that many.
                unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), out, len) };
                0
            }
            Err(e) => e,
        }
    }

    /// Answer control request `seq` on video node `node`: 0 with the `len`
    /// bytes a GET read (at most 4096; none for SET_CUR), or a negative errno,
    /// which fails the waiting control ioctl. `-EINVAL` for a stale
    /// sequence number.
    ///
    /// # Safety
    /// `data` names `len` readable bytes (it may be null when `len` is 0).
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_video_ctrl_done(
        dev: u64, node: u32, seq: u32, status: i32, data: *const u8, len: usize,
    ) -> i32 {
        if len > narf_bus::module_usb::MAX_VIDEO_CTRL || (data.is_null() && len != 0) { return -22; }
        let data = if len == 0 {
            &[][..]
        } else {
            // SAFETY: non-null, bounded readable module storage; copied here.
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        narf_bus::module_usb::video_ctrl_done(
            crate::symbols::current_execution_id().0, dev, node, seq, status, data,
        )
    }

    /// Register a module-backed disk `name` (lowercase ASCII, digits, `_`,
    /// `-`; at most 31 bytes) for the device behind `dev`. `geometry` names
    /// four `u64`s: bytes per block (512..=65536, a power of two), capacity
    /// in blocks, the largest request in blocks (at most 1 MiB of data), and
    /// flags (bit 0 volatile write cache, bit 1 read-only). `request` is an
    /// `extern "C" fn(cookie: u64, request: u64, op: u32, lba: u64,
    /// count: u32) -> i32`: op 0 read, 1 write, 2 flush. It runs in the
    /// module's domain, finishes the whole request before returning, and
    /// moves data only with `narf_blk_copy_in`/`narf_blk_copy_out`.
    /// `-EEXIST` if the name is taken.
    ///
    /// # Safety
    /// `name` names `name_len` readable bytes and `geometry` four readable,
    /// aligned `u64`s. `request` stays valid until the module is unloaded.
    requires (narf_capabilities::CapKind::BlockDevice, CAP_WRITE);
    fn narf_blk_register(
        dev: u64, name: *const u8, name_len: usize,
        geometry: *const u64, request: usize, cookie: u64,
    ) -> i32 {
        if name.is_null() || name_len == 0 || name_len > crate::module_block::MAX_NAME
            || geometry.is_null() || request == 0 || geometry.align_offset(8) != 0 {
            return -22;
        }
        // SAFETY: non-null, bounded readable module storage; copied here.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        // SAFETY: the module promises four readable, aligned `u64`s.
        let g = unsafe { core::slice::from_raw_parts(geometry, 4) };
        let (Ok(lba_size), Ok(max_blocks), Ok(flags)) =
            (u32::try_from(g[0]), u32::try_from(g[2]), u32::try_from(g[3]))
        else {
            return -22;
        };
        // SAFETY: the address has the documented C signature, and the disk is
        // retired before the module's text is unmapped.
        let request = unsafe {
            core::mem::transmute::<usize, crate::module_block::RequestFn>(request)
        };
        let spec = crate::module_block::DiskSpec {
            lba_size, capacity: g[1], max_blocks, flags, request, cookie,
        };
        let owner = crate::symbols::current_execution_id().0;
        crate::module_block::register(owner, dev, name, spec)
    }

    /// Copy `len` bytes of a running write request, starting `req_off` bytes
    /// into it, to offset `dma_off` of DMA buffer `dma`. Valid only inside
    /// that request's callback.
    ///
    /// # Safety
    /// `dev`/`dma` are this module's handles; nothing is dereferenced in
    /// module memory.
    requires (narf_capabilities::CapKind::BlockDevice, CAP_WRITE);
    fn narf_blk_copy_in(
        dev: u64, request: u64, dma: u64, dma_off: u64, req_off: usize, len: usize,
    ) -> i32 {
        let Some(end) = req_off.checked_add(len) else { return -22; };
        let owner = crate::symbols::current_execution_id().0;
        let side = crate::module_block::Endpoint::Dma { handle: dma, offset: dma_off };
        crate::module_block::copy(owner, dev, request, side, req_off..end, false)
    }

    /// Copy `len` bytes from offset `dma_off` of DMA buffer `dma` into a
    /// running read request, starting `req_off` bytes into it. Valid only
    /// inside that request's callback.
    ///
    /// # Safety
    /// `dev`/`dma` are this module's handles; nothing is dereferenced in
    /// module memory.
    requires (narf_capabilities::CapKind::BlockDevice, CAP_WRITE);
    fn narf_blk_copy_out(
        dev: u64, request: u64, dma: u64, dma_off: u64, req_off: usize, len: usize,
    ) -> i32 {
        let Some(end) = req_off.checked_add(len) else { return -22; };
        let owner = crate::symbols::current_execution_id().0;
        let side = crate::module_block::Endpoint::Dma { handle: dma, offset: dma_off };
        crate::module_block::copy(owner, dev, request, side, req_off..end, true)
    }

    /// Copy `len` bytes of module memory at `src` into a running read
    /// request, starting `req_off` bytes into it: for drivers without bus
    /// DMA buffers (USB). Valid only inside that request's callback.
    ///
    /// # Safety
    /// `src` names `len` readable bytes of module memory.
    requires (narf_capabilities::CapKind::BlockDevice, CAP_WRITE);
    fn narf_blk_fill(dev: u64, request: u64, req_off: usize, src: *const u8, len: usize) -> i32 {
        if src.is_null() { return -22; }
        let Some(end) = req_off.checked_add(len) else { return -22; };
        let owner = crate::symbols::current_execution_id().0;
        let side = crate::module_block::Endpoint::Module(src as usize);
        crate::module_block::copy(owner, dev, request, side, req_off..end, true)
    }

    /// Copy `len` bytes of a running write request, starting `req_off` bytes
    /// into it, to module memory at `dst`. Valid only inside that request's
    /// callback.
    ///
    /// # Safety
    /// `dst` names `len` writable bytes of module memory.
    requires (narf_capabilities::CapKind::BlockDevice, CAP_WRITE);
    fn narf_blk_fetch(dev: u64, request: u64, req_off: usize, dst: *mut u8, len: usize) -> i32 {
        if dst.is_null() { return -22; }
        let Some(end) = req_off.checked_add(len) else { return -22; };
        let owner = crate::symbols::current_execution_id().0;
        let side = crate::module_block::Endpoint::Module(dst as usize);
        crate::module_block::copy(owner, dev, request, side, req_off..end, false)
    }

    // ── PCI command register read/clear (mt76.ko) ──────────────────────────

    /// Clear, then set, PCI command bits on the module's device and write the
    /// register read back through `out_cmd` (`clear = set = 0` only reads
    /// it). Only memory decode, bus mastering and INTx disable may change
    /// (`-EINVAL` otherwise). For stop/reset sequences that must prove bus
    /// mastering off (Linux `pci_clear_master`). Returns 0, `-ENODEV` or
    /// `-EIO`.
    ///
    /// # Safety
    /// `out_cmd` must point to writable `u16` storage.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_command(dev: u64, clear: u16, set: u16, out_cmd: *mut u16) -> i32 {
        if out_cmd.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::driver_match::module_pci_command(owner, dev, clear, set) {
            Ok(command) => {
                // SAFETY: non-null; the module promises writable storage.
                unsafe { out_cmd.write(command) };
                0
            }
            Err(errno) => errno,
        }
    }

    // ── Thunderbolt module: USB4 native-control grant ───────────────────

    /// Negotiate (once, cached platform-wide) native USB4 control
    /// with firmware via the ACPI `_OSC` handshake and store the
    /// granted tunnel mask through `out_mask` (bit 0 USB3, bit 1
    /// DisplayPort, bit 2 PCIe, bit 3 XDomain). A Thunderbolt module
    /// must win a non-zero grant — and stand down on firmware-managed
    /// (ICM) hosts — before starting NHI ring 0. `-ENODEV` when
    /// `dev` is not this module's live PCI device or firmware
    /// refused native control; `-EINVAL` for a null `out_mask`.
    ///
    /// # Safety
    /// `out_mask` must point to writable `u32` storage. Task context.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb4_native_control(dev: u64, out_mask: *mut u32) -> i32 {
        if out_mask.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        // Liveness/ownership probe: a read-only PCI command access
        // fails for a foreign or retired token.
        if narf_bus::driver_match::module_pci_command(owner, dev, 0, 0).is_err() {
            return -19;
        }
        match crate::usb4_control::native_control() {
            Some(mask) => {
                // SAFETY: non-null; the module promises writable storage.
                unsafe { out_mask.write(mask) };
                0
            }
            None => -19,
        }
    }

    // ── USB Wi-Fi modules: device heartbeat and regulatory domain ────────
    //
    // Additive exports whose first consumer is rtw88.ko (RTL8821CU /
    // RTL8822BU over the USB KABI). See `modules/DATAPATH_ABI_DESIGN.md`,
    // "USB device poller and the regulatory domain".

    /// Spawn one 1 ms periodic task-context callback for the USB function
    /// behind `dev` (the token a USB probe received): the USB counterpart of
    /// [`narf_spawn_poller`], which serves PCI/MMIO device contexts only. The
    /// first run is immediate. The poller stops when `callback` returns
    /// non-zero, when the USB context goes away (detach, declined probe,
    /// unload), or when a later call for the same device replaces it.
    /// `-ENODEV` without a live USB context of this module for `dev`.
    ///
    /// # Safety
    /// `callback` has the same lifetime/signature contract as
    /// [`narf_irq_set_handler`].
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_usb_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32 {
        if callback == 0 {
            return -22;
        }
        // SAFETY: same callback contract as `narf_irq_set_handler`.
        let callback: narf_bus::ModuleCallbackFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        crate::usb_wifi::spawn_poller(owner, dev, callback, cookie)
    }

    /// Register one copy-mode Wi-Fi station interface (`wlan%d`) for the USB
    /// function behind `dev`: the USB counterpart of
    /// [`narf_netif_register_with_context`], which serves PCI/MMIO device
    /// contexts only. `tx_callback` is an `extern "C" fn(dev_token, frame,
    /// len) -> i32` the stack calls (module gate, task context) with one
    /// borrowed Ethernet frame. The interface is withdrawn when the USB
    /// context goes away (detach, declined probe, unload). Stores the
    /// ifindex through `out_ifindex`. `-ENODEV` without a live USB context
    /// of this module for `dev`; `-EBUSY` if it already has one.
    ///
    /// # Safety
    /// `mac` names six readable bytes; `out_ifindex` names writable `u32`
    /// storage; `tx_callback` stays mapped until unload.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_usb_netif_register_with_context(
        dev: u64,
        mac: *const u8,
        tx_callback: usize,
        out_ifindex: *mut u32,
    ) -> i32 {
        if mac.is_null() || tx_callback == 0 || out_ifindex.is_null() {
            return -22;
        }
        let mut mac_bytes = [0u8; 6];
        // SAFETY: the module promises six readable bytes.
        mac_bytes.copy_from_slice(unsafe { core::slice::from_raw_parts(mac, 6) });
        // SAFETY: the callback address has the documented C signature and the
        // interface is withdrawn before module text is unmapped.
        let tx_callback: narf_bus::ModuleTxCtxFn = unsafe { core::mem::transmute(tx_callback) };
        let owner = crate::symbols::current_execution_id().0;
        match crate::usb_wifi::netif_register(owner, dev, mac_bytes, tx_callback) {
            Ok(ifindex) => {
                // SAFETY: non-null above; caller promises writable storage.
                unsafe { out_ifindex.write(ifindex) };
                0
            }
            Err(errno) => errno,
        }
    }

    /// Deliver one received Ethernet frame (`len` bytes at `frame`, copied
    /// before return) to the stack on the interface
    /// [`narf_usb_netif_register_with_context`] registered for `dev`.
    ///
    /// # Safety
    /// `frame` names `len` readable and writable bytes.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_usb_netif_rx(dev: u64, ifindex: u32, frame: *mut u8, len: usize) -> i32 {
        if frame.is_null() || len == 0 || len > 65_535 {
            return -22;
        }
        // SAFETY: the module promises `len` bytes for the duration of the call.
        let frame = unsafe { core::slice::from_raw_parts_mut(frame, len) };
        let owner = crate::symbols::current_execution_id().0;
        crate::usb_wifi::netif_rx(owner, dev, ifindex, frame)
    }

    /// Stamp the IPv4 address/gateway/MTU a USB bearer learned
    /// out-of-band (cdc-mbim's CID_IP_CONFIGURATION_INFO) onto the
    /// interface [`narf_usb_netif_register_with_context`] registered
    /// for `dev`, and raise carrier. `address`/`gateway` name four
    /// bytes each (gateway all-zero = none reported); `mtu` 0 leaves
    /// the MTU alone. `-ENODEV` without a live interface for `dev`,
    /// `-EINVAL` for a mismatched ifindex or null pointer.
    ///
    /// # Safety
    /// `address` and `gateway` name four readable bytes each.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_usb_netif_set_ipv4(
        dev: u64,
        ifindex: u32,
        address: *const u8,
        gateway: *const u8,
        mtu: u32,
    ) -> i32 {
        if address.is_null() || gateway.is_null() {
            return -22;
        }
        let mut addr = [0u8; 4];
        let mut gw = [0u8; 4];
        // SAFETY: the module promises four readable bytes each.
        addr.copy_from_slice(unsafe { core::slice::from_raw_parts(address, 4) });
        // SAFETY: same promise for `gateway`.
        gw.copy_from_slice(unsafe { core::slice::from_raw_parts(gateway, 4) });
        let owner = crate::symbols::current_execution_id().0;
        crate::usb_wifi::netif_set_ipv4(owner, dev, ifindex, addr, gw, mtu)
    }

    /// Copy the kernel's installed regulatory domain (the one built-in
    /// drivers read from `narf_wireless::reg::db`) into `buf` as one NRGD
    /// record — `narf_wireless::reg::parse_policy`'s layout, with the world
    /// domain's country "00" allowed; decode it with
    /// `narf_wireless::reg::parse_domain_record` — and store its length through
    /// `out_len`. `-ENOBUFS` (nothing copied, required length stored) when
    /// `len` is too small, so `len = 0` sizes it; `-ENODATA` when no domain
    /// is installed and none can be bootstrapped; `-EOVERFLOW` for a domain
    /// the record cannot carry. Read-only: a module cannot install a domain.
    ///
    /// # Safety
    /// `buf` names `len` writable bytes (null when `len` is 0); `out_len`
    /// names writable, aligned `usize` storage.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_wireless_regdomain(buf: *mut u8, len: usize, out_len: *mut usize) -> i32 {
        if out_len.is_null() || (len != 0 && buf.is_null()) {
            return -22;
        }
        let record = match crate::usb_wifi::regdomain_record() {
            Ok(record) => record,
            Err(errno) => return errno,
        };
        // SAFETY: writable aligned output, per the export contract.
        unsafe { out_len.write(record.len()) };
        if len < record.len() {
            return -105;
        }
        // SAFETY: `buf` names at least `record.len()` writable bytes.
        unsafe { core::ptr::copy_nonoverlapping(record.as_ptr(), buf, record.len()) };
        0
    }

    // ── ath9k.ko: softMAC PCIe state and config reads ────────────────────
    //
    // Additive exports for a softMAC PCIe driver (ath9k is the first
    // consumer; `modules/DATAPATH_ABI_DESIGN.md`, "softMAC PCI state and
    // config reads"). A softMAC chip has no firmware between the
    // driver and the radio: the driver picks SerDes workarounds from the
    // upstream link's ASPM policy and enforces the host regulatory domain
    // itself. (Its bus-master gating uses the shared `narf_pci_command`.)

    /// Fill `out` with the function's 20-byte PCI Express state record
    /// (Device Capabilities/Control/Status, Link Capabilities/Status and the
    /// upstream bridge's Link Control; layout in
    /// `narf_bus::driver_match::module_pcie_state`). `len` must be at least
    /// 20. Returns 0, `-EINVAL`, `-EOPNOTSUPP` (not PCI Express) or
    /// `-ENODEV`.
    ///
    /// # Safety
    /// `out` must name `len` writable bytes for the call.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pcie_state(dev: u64, out: *mut u8, len: usize) -> i32 {
        if out.is_null() || len < narf_bus::driver_match::MODULE_PCIE_STATE_LEN {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::driver_match::module_pcie_state(owner, dev) {
            Ok(record) => {
                // SAFETY: non-null and at least `record.len()` writable bytes.
                unsafe { core::ptr::copy_nonoverlapping(record.as_ptr(), out, record.len()) };
                0
            }
            Err(errno) => errno,
        }
    }

    /// Read one aligned config dword at `offset` (`0x40 ..= 0xffc`: the
    /// device-dependent region and extended space, never the standard
    /// header) of the module's device into `out`. Read only. Returns 0,
    /// `-EINVAL`, `-EIO` (beyond the function's config window) or
    /// `-ENODEV`.
    ///
    /// # Safety
    /// `out` must point to writable `u32` storage.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_config_read32(dev: u64, offset: u16, out: *mut u32) -> i32 {
        if out.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::driver_match::module_pci_config_read32(owner, dev, offset) {
            Ok(value) => {
                // SAFETY: non-null; the module promises writable storage.
                unsafe { out.write(value) };
                0
            }
            Err(errno) => errno,
        }
    }
    // ── end ath9k.ko block ───────────────────────────────────────────────

    // ── Device-specific PCI configuration window (brcmfmac.ko) ──────────
    //
    // FullMAC PCIe parts select their BAR0 backplane window and ring their
    // mailbox doorbell through vendor registers in config space. Reads use
    // `narf_pci_config_read32`; decode/bus-master parking around BAR sizing
    // and firmware download uses the shared `narf_pci_command`. See
    // `modules/DATAPATH_ABI_DESIGN.md`, "Device-specific PCI configuration
    // window". Additive: no existing export changes.

    /// Write config dword `offset` of the probed PCI function: the
    /// device-specific region 0x40..0x100, dword-aligned, outside the PM,
    /// MSI, MSI-X and PCI Express capabilities and every capability header
    /// (`-EPERM` for those). Vendor-specific capability bodies are writable.
    ///
    /// # Safety
    /// `dev` must be the live token supplied to the current module callback.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_config_write32(dev: u64, offset: u16, value: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::driver_match::module_pci_config_write32(owner, dev, offset, value) {
            Ok(()) => 0,
            Err(errno) => errno,
        }
    }

    // ── Control-BAR mapping and 8/16-bit MMIO (rtl.ko) ──────────────────
    //
    // Additive. The first consumer is rtlwifi (`rtl.ko`), whose SYS, EFUSE
    // and power-sequence registers are byte- and word-addressed: emulating
    // them with a read-modify-write of the enclosing dword would also write
    // back neighbouring write-1-to-clear and trigger bytes. Same handle,
    // owner and bounds rules as `narf_mmio_read32`/`_write32`; 16-bit
    // offsets must be 2-byte aligned. See `modules/DATAPATH_ABI_DESIGN.md`,
    // "Control BARs and 8/16-bit MMIO".

    /// Map BAR `bar_idx` like `narf_bar_map`, but with Device (uncached,
    /// unmerged) attributes even when the BAR is prefetchable — the mapping
    /// built-in drivers use for control registers. Returns a 1-based BAR
    /// handle shared with `narf_bar_map`'s, or 0 on failure.
    ///
    /// # Safety
    /// `dev` must be the token the module's probe was invoked with.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_bar_map_control(dev: u64, bar_idx: u8) -> u64 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::driver_match::module_bar_map_control(owner, dev, bar_idx)
    }

    /// Read the 8-bit device register at `off` in BAR handle `bar` into
    /// `out`. Returns 0, or `-EINVAL` for a bad handle/offset/pointer.
    ///
    /// # Safety
    /// `out` must point to a writable `u8`. `dev`/`bar` identify a mapped BAR.
    requires (narf_capabilities::CapKind::BusDevice, CAP_READ);
    fn narf_mmio_read8(dev: u64, bar: u64, off: u64, out: *mut u8) -> i32 {
        if out.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::driver_match::module_mmio_read8(owner, dev, bar, off) {
            Some(v) => {
                // SAFETY: `out` is non-null; the module promises it is writable.
                unsafe { out.write(v) };
                0
            }
            None => -22,
        }
    }

    /// Read the 2-byte-aligned 16-bit device register at `off` in BAR handle
    /// `bar` into `out`. Returns 0, or `-EINVAL` for a bad handle, offset,
    /// alignment or pointer.
    ///
    /// # Safety
    /// `out` must point to a writable, aligned `u16`. `dev`/`bar` identify a
    /// mapped BAR.
    requires (narf_capabilities::CapKind::BusDevice, CAP_READ);
    fn narf_mmio_read16(dev: u64, bar: u64, off: u64, out: *mut u16) -> i32 {
        if out.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::driver_match::module_mmio_read16(owner, dev, bar, off) {
            Some(v) => {
                // SAFETY: `out` is non-null; the module promises it is writable.
                unsafe { out.write(v) };
                0
            }
            None => -22,
        }
    }

    /// Write `val` to the 8-bit device register at `off` in BAR handle `bar`.
    /// Returns 0, or `-EINVAL` for a bad handle/offset.
    ///
    /// # Safety
    /// `dev`/`bar` identify a mapped BAR of the module's device.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_mmio_write8(dev: u64, bar: u64, off: u64, val: u8) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::driver_match::module_mmio_write8(owner, dev, bar, off, val)
    }

    /// Write `val` to the 2-byte-aligned 16-bit device register at `off` in
    /// BAR handle `bar`. Returns 0, or `-EINVAL` for a bad handle, offset or
    /// alignment.
    ///
    /// # Safety
    /// `dev`/`bar` identify a mapped BAR of the module's device.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_mmio_write16(dev: u64, bar: u64, off: u64, val: u16) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::driver_match::module_mmio_write16(owner, dev, bar, off, val)
    }

    // ── end rtl.ko block ───────────────────────────────────────────────

    // ── Firmware signer identity (iwlwifi.ko) ───────────────────────────
    //
    // Additive. `narf_firmware_signed` answers whether a blob is signed;
    // iwlwifi's Gen2 power programs also bind the signer key itself, as its
    // built-in `firmware_asset::Asset::signer` does.

    /// Copy the verified signer key of open firmware `handle` (32 bytes) into
    /// `out`. Returns 0, `-ENODATA` when the blob is unsigned, `-EINVAL` for a
    /// null or short output, or `-EBADF`.
    ///
    /// # Safety
    /// `out` must name `len` writable bytes for the call.
    requires (narf_capabilities::CapKind::Firmware, CAP_READ);
    fn narf_firmware_signer(handle: u64, out: *mut u8, len: usize) -> i32 {
        if out.is_null() || len < 32 {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_firmware::module_fetch::signer(owner, handle) {
            Ok(Some(key)) => {
                // SAFETY: non-null and at least 32 writable bytes.
                unsafe { core::ptr::copy_nonoverlapping(key.as_ptr(), out, 32) };
                0
            }
            Ok(None) => -61,
            Err(errno) => errno,
        }
    }

    // ── Platform-driver family (tracker #2448) ──────────────────────
    //
    // ACPI driver binding, AML evaluation, HID discovery, notify
    // handlers, LED + trigger registration for loadable `.ko`
    // drivers. The registries and the module-text shims live in
    // `kabi_platform.rs`; these exports are validation + delegation.
    // All arguments are flat C primitives (no `repr(C)` struct is
    // shared across the boundary — see the USB export's comment
    // above and `kabi_platform.rs`).

    /// Register an ACPI driver for this module (Linux
    /// `acpi_bus_register_driver` with an `.ids` table). `hids` is a
    /// NUL-separated list of HID strings (`"LEN0268\0IBM0068\0"`);
    /// `probe` is `extern "C" fn(cookie: u64, path_ptr: *const u8,
    /// path_len: usize) -> i32`, called through the module call
    /// gate, in task context, for each already-enumerated device
    /// matching the table — a `0` return claims the device, a
    /// negative errno declines it. `remove` is the optional
    /// (`0` = no-op) `extern "C" fn(cookie: u64, path_ptr: *const u8,
    /// path_len: usize)` unbind notification. One driver per module;
    /// returns `0`, `-EINVAL` for a null/empty/non-UTF-8 name, no
    /// HIDs, a null probe, or a malformed HID buffer, `-EBUSY` when
    /// this module already has an ACPI driver registered.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes; `hids` must name
    /// `hids_len` readable bytes; `probe` (and `remove`, when
    /// non-zero) must stay mapped for as long as the driver is
    /// registered — unload removes them before unmapping the text.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_register_acpi_driver(
        name: *const u8,
        name_len: usize,
        hids: *const u8,
        hids_len: usize,
        probe: usize,
        remove: usize,
        cookie: u64,
    ) -> i32 {
        if name.is_null() || name_len == 0 || hids.is_null() || probe == 0 {
            return -22;
        }
        // SAFETY: the module promises the byte ranges are readable.
        let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return -22;
        };
        // SAFETY: same promise for the HID buffer.
        let hid_bytes = unsafe { core::slice::from_raw_parts(hids, hids_len) };
        let Ok(hid_list) = crate::kabi_platform::parse_hid_buffer(hid_bytes) else {
            return -22;
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_platform::register_acpi_driver(owner, name, hid_list, probe, remove, cookie)
    }

    /// Unregister this module's ACPI driver, calling its `remove`
    /// callback (when one was registered) for each claimed device
    /// first. Returns `0`, or `-ENODEV` when this module has no ACPI
    /// driver registered.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is part
    /// of the module ABI surface (see the header): it mutates
    /// module-owned registration state on the caller's behalf.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_unregister_acpi_driver() -> i32 {
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_platform::unregister_acpi_driver(owner)
    }

    /// Evaluate an AML method (Linux `acpi_evaluate_object` /
    /// `acpi_evalf`), generic over the argument/result shapes — not
    /// ThinkPad-specific. The future `_PSS` module reuses this
    /// export to fetch the `_PSS` Package.
    ///
    /// Arguments arrive as a quad stream + payload region (see
    /// `kabi_platform.rs` for the 32-byte quad layout): `arg_quads`
    /// names `arg_quads_len` bytes of pre-order quads (a multiple of
    /// 32, at most 64 nodes, nesting depth at most 4),
    /// `arg_payload` names `arg_payload_len` bytes of String/Buffer
    /// payload bytes (offsets in the quads are relative to its base,
    /// at most 4096 bytes). The result is written into `out` in the
    /// same single-buffer layout (quads first, payload bytes after);
    /// `out_needed` is always written on success and on `-ENOSPC`
    /// with the total bytes the result needs, so the caller retries
    /// with the required size. Returns `0`, `-EINVAL` for bad
    /// pointers, unknown tags, over-deep/over-wide args, or a
    /// non-UTF-8 path, `-ENODEV` when the method does not exist on
    /// this machine, `-EIO` for other evaluation failures, `-ENOSPC`
    /// when `out` is too small.
    ///
    /// # Safety
    /// `path` must name `path_len` readable bytes; `arg_quads` must
    /// name `arg_quads_len` readable bytes; `arg_payload` must name
    /// `arg_payload_len` readable bytes when non-null; `out` must
    /// name `out_len` writable bytes; `out_needed` must be a writable
    /// `usize`. All pointers must stay valid for the call.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_aml_evaluate_method(
        path: *const u8,
        path_len: usize,
        arg_quads: *const u8,
        arg_quads_len: usize,
        arg_payload: *const u8,
        arg_payload_len: usize,
        out: *mut u8,
        out_len: usize,
        out_needed: *mut usize,
    ) -> i32 {
        if path.is_null() || path_len == 0 || out.is_null() || out_needed.is_null() {
            return -22;
        }
        if (arg_quads.is_null() && arg_quads_len != 0)
            || (arg_payload.is_null() && arg_payload_len != 0)
        {
            return -22;
        }
        // SAFETY: the module promises the byte ranges are readable.
        let path_bytes = unsafe { core::slice::from_raw_parts(path, path_len) };
        let Ok(path) = core::str::from_utf8(path_bytes) else {
            return -22;
        };
        let quads = if arg_quads_len == 0 {
            &[][..]
        } else {
            // SAFETY: non-null (checked) and promised readable.
            unsafe { core::slice::from_raw_parts(arg_quads, arg_quads_len) }
        };
        let payload = if arg_payload_len == 0 {
            &[][..]
        } else {
            // SAFETY: non-null (checked) and promised readable.
            unsafe { core::slice::from_raw_parts(arg_payload, arg_payload_len) }
        };
        let Ok(args) = crate::kabi_platform::decode_aml_args(quads, payload) else {
            return -22;
        };
        let value = match narf_aml::eval::evaluate_method(path, &args) {
            Ok(v) => v,
            Err(e) => return crate::kabi_platform::aml_errno(e),
        };
        let needed = crate::kabi_platform::encoded_aml_len(&value);
        // SAFETY: `out_needed` is non-null (checked).
        unsafe { *out_needed = needed };
        if out_len < needed {
            return -28; // -ENOSPC
        }
        // SAFETY: `out` names `out_len` writable bytes (checked
        // `out_len >= needed` above).
        let out_slice = unsafe { core::slice::from_raw_parts_mut(out, out_len) };
        match crate::kabi_platform::encode_aml_result(&value, out_slice) {
            Ok(_) => 0,
            Err(errno) => errno,
        }
    }

    /// Whether an AML method exists at `path` (Linux
    /// `acpi_has_method`, tracker #2448): exact per-method
    /// availability probing for module drivers, so a missing
    /// method means "do not register the LED" instead of a
    /// registered-but-dead device. Returns `1` when a Method
    /// node exists at the path, `0` when it does not (including
    /// a non-Method node at the path), `-EINVAL` for a
    /// null/empty/non-UTF-8 path.
    ///
    /// # Safety
    /// `path` must name `path_len` readable bytes, valid for the
    /// call.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_aml_method_exists(path: *const u8, path_len: usize) -> i32 {
        if path.is_null() || path_len == 0 {
            return -22;
        }
        // SAFETY: the module promises the path bytes are readable.
        let path_bytes = unsafe { core::slice::from_raw_parts(path, path_len) };
        let Ok(path) = core::str::from_utf8(path_bytes) else {
            return -22;
        };
        i32::from(narf_aml::method_exists(path))
    }

    /// Discover ACPI devices by HID (Linux `acpi_get_devices` /
    /// the namespace walk by HID). Writes the matching device paths
    /// NUL-separated into `out_buf`, in namespace order; `out_count`
    /// is the number of paths written and `out_needed` the total
    /// bytes required. `0` on success, including zero matches (an
    /// empty result is a valid answer, not an error — the driver
    /// treats "no EC" as "no LEDs on this machine"). Returns
    /// `-EINVAL` for a null/empty/non-UTF-8 HID or null out
    /// pointers, `-ENOSPC` when `out_buf` is too small (with
    /// `out_needed` set for an exact retry). A null `out_buf` with
    /// `out_buf_len == 0` is a size query.
    ///
    /// # Safety
    /// `hid` must name `hid_len` readable bytes; `out_buf` must name
    /// `out_buf_len` writable bytes when non-null; `out_count` and
    /// `out_needed` must be writable `usize`s.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_acpi_find_devices_by_hid(
        hid: *const u8,
        hid_len: usize,
        out_buf: *mut u8,
        out_buf_len: usize,
        out_count: *mut usize,
        out_needed: *mut usize,
    ) -> i32 {
        if hid.is_null() || hid_len == 0 || out_count.is_null() || out_needed.is_null() {
            return -22;
        }
        if out_buf.is_null() && out_buf_len != 0 {
            return -22;
        }
        // SAFETY: the module promises the HID bytes are readable.
        let hid_bytes = unsafe { core::slice::from_raw_parts(hid, hid_len) };
        let Ok(hid) = core::str::from_utf8(hid_bytes) else {
            return -22;
        };
        let nodes = narf_aml::find_all_devices_by_hid(hid);
        let mut needed = 0usize;
        for node in &nodes {
            needed += node.path.len() + 1;
        }
        // SAFETY: both out pointers are non-null (checked).
        unsafe {
            *out_count = 0;
            *out_needed = needed;
        }
        if out_buf_len < needed {
            return -28; // -ENOSPC
        }
        if needed == 0 {
            return 0;
        }
        // SAFETY: `out_buf` names `out_buf_len >= needed` writable
        // bytes (checked above).
        let out_slice = unsafe { core::slice::from_raw_parts_mut(out_buf, out_buf_len) };
        let mut pos = 0usize;
        for node in &nodes {
            out_slice[pos..pos + node.path.len()].copy_from_slice(node.path.as_bytes());
            pos += node.path.len();
            out_slice[pos] = 0;
            pos += 1;
        }
        // SAFETY: `out_count` is non-null (checked).
        unsafe { *out_count = nodes.len() };
        0
    }

    /// Subscribe to ACPI notifies on one device path (Linux
    /// `acpi_install_notify_handler`). `handler` is `extern "C"
    /// fn(cookie: u64, target_path: *const u8, target_path_len:
    /// usize, value: u64)`; the path pointer is core-owned and valid
    /// for the call duration only. Dispatch runs through the module
    /// call gate and holds no core lock while calling handlers.
    /// Returns `0`, `-EINVAL` for a null/empty/non-UTF-8 path or a
    /// null handler, `-ENODEV` when no device exists at the path,
    /// `-EEXIST` when the exact (path, handler, cookie) triple is
    /// already subscribed.
    ///
    /// # Safety
    /// `path` must name `path_len` readable bytes; `handler` must
    /// stay mapped while subscribed — unload removes it before
    /// unmapping the text.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_acpi_register_notify_handler(
        path: *const u8,
        path_len: usize,
        handler: usize,
        cookie: u64,
    ) -> i32 {
        if path.is_null() || path_len == 0 || handler == 0 {
            return -22;
        }
        // SAFETY: the module promises the path bytes are readable.
        let path_bytes = unsafe { core::slice::from_raw_parts(path, path_len) };
        let Ok(path) = core::str::from_utf8(path_bytes) else {
            return -22;
        };
        if narf_aml::find_node(path).is_none() {
            return -19; // -ENODEV: no such device path.
        }
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_platform::register_notify_shim(owner, path, handler, cookie)
    }

    /// Unsubscribe a notify handler registered with
    /// [`narf_acpi_register_notify_handler`]. Returns `0`, or
    /// `-ENODEV` when nothing matched (`path`, `handler`) for this
    /// module.
    ///
    /// # Safety
    /// `path` must name `path_len` readable bytes.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_acpi_unregister_notify_handler(
        path: *const u8,
        path_len: usize,
        handler: usize,
    ) -> i32 {
        if path.is_null() || path_len == 0 || handler == 0 {
            return -22;
        }
        // SAFETY: the module promises the path bytes are readable.
        let path_bytes = unsafe { core::slice::from_raw_parts(path, path_len) };
        let Ok(path) = core::str::from_utf8(path_bytes) else {
            return -22;
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_platform::unregister_notify_shim(owner, path, handler)
    }

    /// Register an LED with the LED class (Linux
    /// `led_classdev_register`). `set_brightness` is `extern "C"
    /// fn(cookie: u64, level: u32)` (infallible — the core clamps to
    /// `[0, max_brightness()]` first); `get_brightness` is
    /// `extern "C" fn(cookie: u64) -> u32` (`0` on failure);
    /// `set_trigger` is the optional (`0` = engine-owned) `extern
    /// "C" fn(cookie: u64, name_ptr: *const u8, name_len: usize)`
    /// the core calls when a trigger is installed. `default_trigger`
    /// is the trigger the LED wants by default (`"audio-mute"`,
    /// `"audio-micmute"`); an empty/absent name means none, and a
    /// not-yet-loaded trigger is applied when its module registers.
    /// Publication is dynamic (#956): a LED registered after
    /// `Stage::Device` is published immediately. Returns `0`,
    /// `-EINVAL` for a null/empty/non-UTF-8 name, `max_brightness ==
    /// 0`, a null required callback, or a bad default-trigger name,
    /// `-EBUSY` when called from inside a LED/trigger module callback.
    /// An LED whose name is taken gets the next free one of
    /// `<name>_1`, `<name>_2` and so on; `narf_led_unregister` takes
    /// the name given here.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes; `default_trigger`
    /// must name `default_trigger_len` readable bytes when non-null;
    /// the callbacks must stay mapped while registered — unload
    /// removes them before unmapping the text.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_led_register(
        name: *const u8,
        name_len: usize,
        max_brightness: u32,
        set_brightness: usize,
        get_brightness: usize,
        set_trigger: usize,
        cookie: u64,
        default_trigger: *const u8,
        default_trigger_len: usize,
    ) -> i32 {
        if name.is_null()
            || name_len == 0
            || max_brightness == 0
            || set_brightness == 0
            || get_brightness == 0
        {
            return -22;
        }
        if crate::kabi_platform::in_led_callback() {
            return -16; // -EBUSY: no re-entrant registration.
        }
        // SAFETY: the module promises the name bytes are readable.
        let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return -22;
        };
        let trigger = if default_trigger.is_null() || default_trigger_len == 0 {
            None
        } else {
            // SAFETY: non-null (checked) and promised readable.
            let trigger_bytes =
                unsafe { core::slice::from_raw_parts(default_trigger, default_trigger_len) };
            let Ok(trigger) = core::str::from_utf8(trigger_bytes) else {
                return -22;
            };
            Some(trigger)
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_platform::register_module_led(
            owner,
            name,
            max_brightness,
            set_brightness,
            get_brightness,
            set_trigger,
            cookie,
            trigger,
        )
    }

    /// Unregister an LED by name. The LED is driven to brightness
    /// `0` through the gate first (while the module is still Live on
    /// the exit path); if the gate refuses, the unregister proceeds
    /// anyway. Returns `0`, `-ENODEV` for an unknown name (to this
    /// module), `-EBUSY` when called from inside a LED/trigger
    /// module callback.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_led_unregister(name: *const u8, name_len: usize) -> i32 {
        if name.is_null() || name_len == 0 {
            return -22;
        }
        if crate::kabi_platform::in_led_callback() {
            return -16; // -EBUSY: no re-entrant registration.
        }
        // SAFETY: the module promises the name bytes are readable.
        let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return -22;
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_platform::unregister_module_led(owner, name, true)
    }

    /// Register a multicolor LED (Linux
    /// `led_classdev_multicolor_register_ext`). The LED is published
    /// at `/sys/class/leds/<name>/` with `multi_index` and
    /// `multi_intensity` beside the usual attributes; the core keeps
    /// brightness, intensities and trigger, and drives the hardware
    /// by computing each channel's level (`brightness * intensity /
    /// max_brightness`) and calling `set_channels`. `colors` points
    /// at `num_colors` `u32` `LED_COLOR_ID_*` values, one per
    /// channel (`1` red, `2` green, `3` blue, …). `set_channels` is
    /// `extern "C" fn(cookie: u64, levels: *const u32, n: usize)`:
    /// `levels` holds `n` channel levels, each in
    /// `[0, max_brightness]`, in `colors` order, readable for the
    /// call only. `default_trigger` is as for `narf_led_register`.
    /// Remove it with `narf_led_unregister`. Returns `0`, `-EINVAL`
    /// for a null/empty/non-UTF-8 name, a null `colors` or
    /// `set_channels`, no channels or more than eight, an unknown
    /// color or a `multicolor` / `rgb` channel, `max_brightness ==
    /// 0`, or a bad default-trigger name, `-EBUSY` when called from
    /// inside a LED/trigger module callback. A taken name is handled
    /// as for `narf_led_register`.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes; `colors` must name
    /// `num_colors` readable `u32`s; `default_trigger` must name
    /// `default_trigger_len` readable bytes when non-null; the
    /// callback must stay mapped while registered — unload removes it
    /// before unmapping the text.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_led_register_multicolor(
        name: *const u8,
        name_len: usize,
        colors: *const u32,
        num_colors: usize,
        max_brightness: u32,
        set_channels: usize,
        cookie: u64,
        default_trigger: *const u8,
        default_trigger_len: usize,
    ) -> i32 {
        if name.is_null()
            || name_len == 0
            || colors.is_null()
            || num_colors == 0
            || num_colors > narf_drivers_leds::multicolor::MAX_CHANNELS
            || max_brightness == 0
            || set_channels == 0
        {
            return -22;
        }
        if crate::kabi_platform::in_led_callback() {
            return -16; // -EBUSY: no re-entrant registration.
        }
        // SAFETY: the module promises the name bytes are readable.
        let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return -22;
        };
        // SAFETY: non-null (checked), bounded by MAX_CHANNELS, and
        // promised readable.
        let colors = unsafe { core::slice::from_raw_parts(colors, num_colors) };
        let trigger = if default_trigger.is_null() || default_trigger_len == 0 {
            None
        } else {
            // SAFETY: non-null (checked) and promised readable.
            let trigger_bytes =
                unsafe { core::slice::from_raw_parts(default_trigger, default_trigger_len) };
            let Ok(trigger) = core::str::from_utf8(trigger_bytes) else {
                return -22;
            };
            Some(trigger)
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_platform::register_module_multicolor_led(
            owner,
            name,
            colors,
            max_brightness,
            set_channels,
            cookie,
            trigger,
        )
    }

    /// Register an input-report sink for this module (Linux
    /// `input_register_device`, narrowed to the key/switch report
    /// surface a platform leaf needs). `name` is the sink's
    /// exclusive name; on success `generation_out` receives the
    /// generation every report and the unregister must present —
    /// the (owner, generation) pair is the sink's identity, so a
    /// previous load's generation is stale after unload/reload
    /// even when the owner id is reused. Returns `0`, `-EINVAL`
    /// for a null/empty/non-UTF-8 name or a null `generation_out`,
    /// `-EBUSY` when another module owns the name, `-EEXIST` when
    /// this module already has a sink with the name (unregister
    /// first). The registry, dedup, and synthesized-release rules
    /// live in `kabi_input.rs`.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes;
    /// `generation_out` must name a writable `u64`.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_input_register(
        name: *const u8,
        name_len: usize,
        generation_out: *mut u64,
    ) -> i32 {
        if name.is_null() || name_len == 0 || generation_out.is_null() {
            return -22;
        }
        // SAFETY: the module promises the byte range is readable.
        let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return -22;
        };
        let owner = crate::kabi_platform::calling_owner();
        match crate::kabi_input::register_input_sink(owner, name) {
            Ok(generation) => {
                // SAFETY: `generation_out` is non-null (checked).
                unsafe { *generation_out = generation };
                0
            }
            Err(errno) => errno,
        }
    }

    /// Report a key press (`pressed != 0`) or release through this
    /// module's sink `generation` (Linux `input_report_key` +
    /// `input_sync`, fused: NARF's input core has no sync frame).
    /// `code` is a Linux evdev `KEY_*` code and must decode to a
    /// real `KeyCode`. Repeat edges are filtered kernel-side.
    /// Returns `0`, `-EINVAL` for an unmapped code, `-ENODEV` when
    /// (owner, generation) names no live sink.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is part
    /// of the module ABI surface (see the header): it injects input
    /// events on the caller's behalf.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_input_report_key(generation: u64, code: u32, pressed: u32) -> i32 {
        let Ok(code) = u16::try_from(code) else {
            return -22;
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_input::report_key(owner, generation, code, pressed != 0)
    }

    /// Report a switch's new absolute state through this module's
    /// sink `generation` (Linux `input_report_switch`). `code` is
    /// a Linux evdev `SW_*` code (`SW_LID` on = lid closed).
    /// Repeat states are filtered kernel-side. Returns `0`,
    /// `-EINVAL` for a code past `SW_MAX`, `-ENODEV` when (owner,
    /// generation) names no live sink.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is part
    /// of the module ABI surface (see the header): it injects input
    /// events on the caller's behalf.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_input_report_switch(generation: u64, code: u32, on: u32) -> i32 {
        let Ok(code) = u16::try_from(code) else {
            return -22;
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_input::report_switch(owner, generation, code, on != 0)
    }

    /// Unregister this module's sink `generation` (Linux
    /// `input_unregister_device`). Keys still pressed and switches
    /// still on through the sink get synthesized releases first,
    /// so unload cannot leave a stuck key or a closed lid in the
    /// input core; the loader backstop does the same when exit
    /// never runs. Returns `0`, or `-ENODEV` when (owner,
    /// generation) names no live sink.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is part
    /// of the module ABI surface (see the header): it mutates
    /// module-owned registration state on the caller's behalf.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_input_unregister(generation: u64) -> i32 {
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_input::unregister_input_sink(owner, generation)
    }

    /// Register a LED trigger as a module (Linux
    /// `led_trigger_register`; triggers are `tristate` modules).
    /// `compute` is `extern "C" fn(cookie: u64,
    /// led_max_brightness: u32, ticks: u32) -> u32`, called from the
    /// 100 ms worker tick through the gate; the core clamps the
    /// result to `[0, max_brightness]`. The first trigger module is
    /// `audio-micmute`. Returns `0`, `-EINVAL` for a null/empty/
    /// non-UTF-8 name or a null compute callback, `-EEXIST` when a
    /// builtin trigger already has this name, `-EBUSY` when called
    /// from inside a LED/trigger module callback.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes; `compute` must
    /// stay mapped while registered — unload removes it before
    /// unmapping the text.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_led_register_trigger(
        name: *const u8,
        name_len: usize,
        compute: usize,
        cookie: u64,
    ) -> i32 {
        if name.is_null() || name_len == 0 || compute == 0 {
            return -22;
        }
        if crate::kabi_platform::in_led_callback() {
            return -16; // -EBUSY: no re-entrant registration.
        }
        // SAFETY: the module promises the name bytes are readable.
        let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return -22;
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_platform::register_module_trigger(owner, name, compute, cookie)
    }

    /// Unregister a trigger by name. Returns `0`, `-ENODEV` for an
    /// unknown name (to this module), `-EBUSY` while any LED's
    /// current trigger is this trigger (move those LEDs first — the
    /// loader backstop force-reverts them instead) or when called
    /// from inside a LED/trigger module callback.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_led_unregister_trigger(name: *const u8, name_len: usize) -> i32 {
        if name.is_null() || name_len == 0 {
            return -22;
        }
        if crate::kabi_platform::in_led_callback() {
            return -16; // -EBUSY: no re-entrant registration.
        }
        // SAFETY: the module promises the name bytes are readable.
        let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return -22;
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_platform::unregister_module_trigger(owner, name)
    }

    /// Register a LED trigger that publishes per-LED sysfs attributes
    /// (Linux `led_trigger_register` with `led_trigger.groups`, e.g.
    /// `ledtrig-pattern`'s `pattern` / `repeat`). `attrs` is a
    /// NUL- or newline-separated list of at most 8 attribute names
    /// (`[a-z0-9_]`, at most 32 bytes, none of the LED class's own
    /// names), each optionally `name=default` (e.g. `repeat=-1`);
    /// they appear under `/sys/class/leds/<led>/` while this trigger
    /// drives the LED, reading their default until written. `compute` is `extern "C" fn(cookie:
    /// u64, led: u64, led_max_brightness: u32, elapsed_ms: u32) ->
    /// u32`, called from the 100 ms engine tick through the gate;
    /// `led` is the LED's opaque id for
    /// [`narf_led_trigger_param`], and `elapsed_ms` counts from the
    /// trigger's install (or the last attribute write) on that LED,
    /// wrapping at `u32::MAX`. `validate` is optional (`0` = accept
    /// every value): `extern "C" fn(cookie: u64, attr: *const u8,
    /// attr_len: usize, value: *const u8, value_len: usize) -> i32`,
    /// returning `0` to accept a store or a negative errno to refuse
    /// it. Returns `0`, `-EINVAL` for a bad name, attribute list or
    /// null compute, `-EEXIST` for a builtin or already-registered
    /// name, `-EBUSY` when called from inside a LED/trigger module
    /// callback.
    ///
    /// # Safety
    /// `name` and `attrs` must name their readable byte lengths
    /// (`attrs` may be null with `attrs_len == 0`); the callbacks
    /// must stay mapped while registered — unload removes them
    /// before unmapping the text.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_led_register_trigger_attrs(
        name: *const u8,
        name_len: usize,
        attrs: *const u8,
        attrs_len: usize,
        compute: usize,
        validate: usize,
        cookie: u64,
    ) -> i32 {
        if name.is_null() || name_len == 0 || compute == 0 || (attrs.is_null() && attrs_len != 0)
        {
            return -22;
        }
        if crate::kabi_platform::in_led_callback() {
            return -16; // -EBUSY: no re-entrant registration.
        }
        // SAFETY: the module promises the name bytes are readable.
        let name_bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return -22;
        };
        let attr_list = if attrs_len == 0 {
            ""
        } else {
            // SAFETY: non-null (checked) and promised readable.
            let bytes = unsafe { core::slice::from_raw_parts(attrs, attrs_len) };
            let Ok(list) = core::str::from_utf8(bytes) else {
                return -22;
            };
            list
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_platform::register_module_trigger_attrs(
            owner, name, attr_list, compute, validate, cookie,
        )
    }

    /// Copy LED `led`'s value of trigger attribute `attr` into `out`
    /// and write its length through `out_len` (trailing newline
    /// already trimmed). For a trigger's `compute` callback: `led` is
    /// the id the engine passed it. Returns `0`, `-ENOENT` when the
    /// attribute has not been written since the trigger was installed
    /// on that LED (the trigger applies its default), `-ENOBUFS` with
    /// the needed length written when `cap` is too small, `-EINVAL`
    /// for bad pointers or a non-UTF-8 name. Cap-gated
    /// `PlatformDriver:Read` (#4018): a read of a value the trigger published.
    ///
    /// # Safety
    /// `attr` names `attr_len` readable bytes; `out` names `cap`
    /// writable bytes (or is null with `cap == 0`); `out_len` names a
    /// writable `usize`.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_READ);
    fn narf_led_trigger_param(
        led: u64,
        attr: *const u8,
        attr_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        if attr.is_null() || attr_len == 0 || out_len.is_null() || (out.is_null() && cap != 0) {
            return -22;
        }
        // SAFETY: the module promises `attr_len` readable bytes.
        let attr_bytes = unsafe { core::slice::from_raw_parts(attr, attr_len) };
        let Ok(attr) = core::str::from_utf8(attr_bytes) else {
            return -22;
        };
        let res = narf_drivers_leds::triggers::with_trigger_param_by_id(led, attr, |v| {
            let bytes = v.as_bytes();
            // SAFETY: `out_len` is non-null and names writable storage.
            unsafe { out_len.write(bytes.len()) };
            if bytes.len() > cap {
                return -105; // -ENOBUFS, needed length reported
            }
            if !bytes.is_empty() {
                // SAFETY: `out` is non-null (cap >= len > 0) and names
                // `cap` writable bytes.
                unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
            }
            0
        });
        res.unwrap_or(-2) // -ENOENT
    }

    /// Read the core audio mic-mute state bit (`1` muted, `0`
    /// unmuted) for the `audio-micmute` trigger module. Mirrors
    /// `triggers::audio_muted()`; the bit defaults `false` until
    /// the lane-4 sound feed lands. Cap-gated `PlatformDriver:Read`
    /// (#4018), like the other platform state reads.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is part
    /// of the module ABI surface (see the header).
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_READ);
    fn narf_led_audio_mic_muted() -> u8 {
        u8::from(narf_drivers_leds::triggers::audio_mic_muted())
    }

    /// Read one system activity counter for an LED trigger module
    /// (the state Linux's `ledtrig-activity`, `ledtrig-cpu`,
    /// `ledtrig-input-events` and `ledtrig-backlight` watch). `source`
    /// picks the counter; `index` is a CPU id where the source takes
    /// one and is ignored otherwise:
    ///
    /// - `0` possible CPUs: how many CPU ids the firmware reported.
    /// - `1` CPU online: `1` when CPU `index` is online, else `0`.
    /// - `2` CPU idle: CPU `index`'s accumulated idle time in ns
    ///   (iowait included), `0` for an unknown CPU.
    /// - `3` now: the monotonic clock in ns.
    /// - `4` input events: a counter that moves on every key and
    ///   pointer event (Linux counts `EV_KEY`, `EV_REL` and `EV_ABS`).
    /// - `5` backlight: `1` when the panel backlight is lit, `0` when
    ///   it is at zero, `2` when there is no panel.
    ///
    /// An unknown source reads `u64::MAX`. Cap-gated
    /// `PlatformDriver:Read`, like the other platform state reads.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is part
    /// of the module ABI surface (see the header).
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_READ);
    fn narf_led_activity(source: u32, index: u32) -> u64 {
        crate::kabi_platform::led_activity(source, index)
    }

    // ── Firmware LEDs (leds-gpio / leds-pwm) ─────────────────────────
    //
    // The kernel decodes `gpio-leds` / `pwm-leds` Devicetree nodes into
    // a table (`narf_drivers_leds::fw_leds`); a loadable leds-gpio /
    // leds-pwm lists it, claims an entry, registers the LED through
    // `narf_led_register`, and drives only the line or channel it
    // claimed. `kind` is `0` for a GPIO LED, `1` for a PWM LED.

    /// Number of firmware LEDs of `kind`, or `-EINVAL` for an unknown
    /// kind.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is part
    /// of the module ABI surface (see the header).
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_READ);
    fn narf_led_fw_count(kind: u32) -> i32 {
        crate::kabi_platform::fw_led_count(kind)
    }

    /// Copy firmware LED `index` of `kind` as `key=value` lines
    /// (`name`, `default-state`, optional `trigger`, `active-low`,
    /// `max-brightness`, and `period-ns` for a PWM LED) into `out`, its
    /// length into `out_len`. Returns `0`, `-EINVAL` for an unknown kind
    /// or null `out_len`, `-ENOENT` for no such entry, `-ENOBUFS`
    /// (length still written) when `cap` is too small.
    ///
    /// # Safety
    /// `out` names `cap` writable bytes; `out_len` a writable `usize`.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_READ);
    fn narf_led_fw_describe(kind: u32, index: u32, out: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
        if out_len.is_null() || (out.is_null() && cap != 0) {
            return -22;
        }
        let text = match crate::kabi_platform::fw_led_describe(kind, index) {
            Ok(t) => t,
            Err(e) => return e,
        };
        // SAFETY: non-null (checked); the module promises it is writable.
        unsafe { out_len.write(text.len()) };
        if text.len() > cap {
            return -105;
        }
        // SAFETY: `out` names `cap >= text.len()` writable bytes.
        unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), out, text.len()) };
        0
    }

    /// Claim firmware LED `index` of `kind` for the calling module.
    /// Returns `0` (also when the caller already holds it), `-EINVAL`
    /// for an unknown kind or a line/channel its controller lacks,
    /// `-ENOENT` for no such entry, `-EBUSY` when another module holds
    /// it, `-EPROBE_DEFER` when its controller is not registered yet.
    /// Module unload releases every claim.
    ///
    /// # Safety
    /// No pointers are taken.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_led_fw_claim(kind: u32, index: u32) -> i32 {
        crate::kabi_platform::fw_led_claim(kind, index)
    }

    /// Release a claim the calling module holds. Returns `0` or
    /// `-ENOENT` when it holds no such claim.
    ///
    /// # Safety
    /// No pointers are taken.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_led_fw_release(kind: u32, index: u32) -> i32 {
        crate::kabi_platform::fw_led_release(kind, index)
    }

    /// Drive a firmware LED the calling module holds: for a GPIO LED
    /// `value != 0` raises the line and `0` lowers it (the raw level);
    /// for a PWM LED `value` is the duty cycle in ns, capped at the
    /// described period, with the channel left enabled. Returns `0`,
    /// `-EINVAL` for an unknown kind, `-ENOENT` for no such entry,
    /// `-EPERM` when the caller does not hold it, `-EIO` when the
    /// controller refused or went away.
    ///
    /// # Safety
    /// No pointers are taken.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_led_fw_drive(kind: u32, index: u32, value: u64) -> i32 {
        crate::kabi_platform::fw_led_drive(kind, index, value)
    }

    /// Subscribe to the fixed-hardware power/sleep button events
    /// (Linux `acpi_install_fixed_event_handler` for
    /// `ACPI_EVENT_POWER_BUTTON` / `ACPI_EVENT_SLEEP_BUTTON`,
    /// ACPI 6.5 §4.8.3.1 PWRBTN_STS/SLPBTN_STS). `mask` is
    /// `1 << event` bits; only the two button events are
    /// subscribable — timer/global/RTC have kernel owners and are
    /// `-EINVAL`, never silently widened. `handler` is
    /// `extern "C" fn(cookie: u64, event: u32)`, called through
    /// the module call gate from the SCI drain task (never IRQ)
    /// for each drained button bit. On success the minted
    /// generation is written through `generation_out`; the
    /// (owner, generation) pair is the subscription identity and
    /// generations are never reused across loads. Returns `0`,
    /// `-EINVAL` for an empty/out-of-scope mask, a null handler
    /// or a null `generation_out`, `-ENOSPC` when the registry
    /// is full. The loader backstop drops the subscription on
    /// unload, so a press after unload cannot call into the
    /// module.
    ///
    /// # Safety
    /// `handler` must stay mapped while subscribed — unload
    /// removes it before unmapping the text. `generation_out`
    /// must name writable storage for the call.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_acpi_fixed_event_subscribe(
        mask: u32,
        handler: usize,
        cookie: u64,
        generation_out: *mut u64,
    ) -> i32 {
        if generation_out.is_null() {
            return -22;
        }
        let owner = crate::kabi_platform::calling_owner();
        // SAFETY: `generation_out` is validated inside the helper
        // (null → -EINVAL) before any dereference; the contract
        // above is the caller's.
        unsafe {
            crate::kabi_platform::subscribe_module_fixed_events(
                owner,
                mask,
                handler,
                cookie,
                generation_out,
            )
        }
    }

    /// Drop the fixed-event subscription `generation` minted by
    /// [`narf_acpi_fixed_event_subscribe`]. Returns `0`, or
    /// `-ENODEV` when this module holds no such generation
    /// (already dropped, another module's, or a previous load's
    /// stale generation).
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is
    /// part of the module ABI surface (see the header): it
    /// mutates module-owned registration state on the caller's
    /// behalf.
    requires (narf_capabilities::CapKind::PlatformDriver, CAP_WRITE);
    fn narf_acpi_fixed_event_unsubscribe(generation: u64) -> i32 {
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_platform::unsubscribe_module_fixed_events(owner, generation)
    }

    // ── CPUFreq driver family (tracker #2932, phase 1) ─────────────
    //
    // cpufreq-driver registration + the MSR/CPUID accessors a driver
    // module needs. The registry lives in `kabi_cpufreq.rs`; these
    // exports are validation + delegation. All arguments are flat C
    // primitives (no `repr(C)` struct is shared across the boundary —
    // see the USB export's comment above and `kabi_platform.rs`):
    // the six driver callbacks cross as six flat `usize` addresses,
    // so the signature CRC covers every one. This is a deliberate
    // deviation from the KABI design record's `*const
    // NarfCpufreqDriverOps` (§4.1/§4.7); see `kabi_cpufreq.rs`.
    //
    // Phase 1 proves the exports resolve and the cap gates. The core
    // does not call any driver callback yet — the tick-through-the-
    // gate path, the registration re-resolve, and the kind-vs-
    // hardware `-ENODEV` check belong to the phase-2 core refactor
    // (tracker #2932).

    /// Register a cpufreq driver for this module (Linux
    /// `cpufreq_register_driver`). `kind` is `0` Intel HWP, `1` AMD
    /// CPPC, `2` ACPI `_PSS` (the generic fallback). `init_cpu` and
    /// `program` are required `extern "C" fn` addresses (see
    /// `kabi_cpufreq.rs` for the callback contract); `current`,
    /// `suspend`, `resume` and `exit_cpu` are optional (`0` = not
    /// implemented). One driver at a time: a second registration
    /// fails `-EBUSY`, as Linux's `-EEXIST`. Returns `0`, `-EINVAL`
    /// for a null/empty/non-UTF-8 name, an unknown kind, or a null
    /// required callback, `-ENODEV` on aarch64 (no cpufreq core on
    /// this arch). The kind-vs-hardware match is phase-2 work: until
    /// then the module self-checks in `narf_module_init` (Linux's
    /// `x86_match_cpu` pattern).
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes. Every non-zero
    /// callback must be a valid `extern "C" fn` in the module's text
    /// that stays mapped for as long as the driver is registered —
    /// unload removes the registration before unmapping the text.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::CpufreqDriver, CAP_WRITE);
    fn narf_register_cpufreq_driver(
        name: *const u8,
        name_len: usize,
        kind: u32,
        init_cpu: usize,
        program: usize,
        current: usize,
        suspend: usize,
        resume: usize,
        exit_cpu: usize,
    ) -> i32 {
        if name.is_null() || name_len == 0 || init_cpu == 0 || program == 0 {
            return -22;
        }
        // SAFETY: the module promises `name` names `name_len` readable bytes.
        let bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Ok(name) = core::str::from_utf8(bytes) else {
            return -22;
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_cpufreq::register_cpufreq_driver(
            owner, name, kind, init_cpu, program, current, suspend, resume, exit_cpu,
        )
    }

    /// Unregister this module's cpufreq driver. Called from the
    /// module's `narf_module_exit`, before its text is unmapped.
    /// Returns `0`, or `-ENODEV` when this module has no driver
    /// registered.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is part
    /// of the module ABI surface (see the header): it mutates
    /// module-owned registration state on the caller's behalf.
    requires (narf_capabilities::CapKind::CpufreqDriver, CAP_WRITE);
    fn narf_unregister_cpufreq_driver() -> i32 {
        let owner = crate::kabi_platform::calling_owner();
        crate::kabi_cpufreq::unregister_cpufreq_driver(owner)
    }

    /// Read an MSR with the `#GP`-safe probe (Linux `rdmsrl_safe`).
    /// Returns `0` and writes `*out` on success, `-EIO` when the
    /// access faults (BIOS-locked MSR), `-EINVAL` for a null `out`,
    /// `-ENODEV` on aarch64 (no MSRs on this arch). The read executes
    /// on the calling CPU — callers must already be on the CPU whose
    /// MSR they mean (the core guarantees this for driver callbacks).
    ///
    /// # Safety
    /// `out` must name writable, aligned `u64` storage.
    requires (narf_capabilities::CapKind::CpufreqDriver, CAP_WRITE);
    fn narf_rdmsr_safe(msr: u32, out: *mut u64) -> i32 {
        // SAFETY: `out` is validated inside the helper (null → -EINVAL)
        // before any dereference; the contract above is the caller's.
        unsafe { crate::kabi_cpufreq::rdmsr_safe(msr, out) }
    }

    /// Write an MSR with the `#GP`-safe probe (Linux `wrmsrl_safe`).
    /// The most dangerous export in this family — a wrong MSR write
    /// can wedge the machine. Containment is threefold: the link-time
    /// cap gate, the gp-safe accessor (a locked MSR faults into an
    /// error, not a hang), and the on-CPU invariant (the driver is
    /// only ever called on the CPU it names). Returns `0`, `-EIO`
    /// when the access faults, `-ENODEV` on aarch64.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is part
    /// of the module ABI surface (see the header): it writes a
    /// privileged register on the calling CPU.
    requires (narf_capabilities::CapKind::CpufreqDriver, CAP_WRITE);
    fn narf_wrmsr_safe(msr: u32, value: u64) -> i32 {
        crate::kabi_cpufreq::wrmsr_safe(msr, value)
    }

    /// CPUID leaf read (Linux `cpuid()` / `native_cpuid()`). CPUID is
    /// unprivileged and cannot fault, so no cap gates it. The export
    /// bounds-checks the leaf (`cpuid(0,0)` /
    /// `cpuid(0x8000_0000,0)`) and returns `-EINVAL` for an
    /// out-of-range leaf; the subleaf passes through unchecked (an
    /// out-of-range subleaf returns zeros). Returns `0` and writes
    /// all four `*out` on success, `-EINVAL` for a null `out` pointer
    /// or an out-of-range leaf, `-ENODEV` on aarch64.
    ///
    /// # Safety
    /// All four `out` pointers must name writable, aligned `u32`
    /// storage.
    fn narf_cpuid(
        leaf: u32,
        subleaf: u32,
        out_eax: *mut u32,
        out_ebx: *mut u32,
        out_ecx: *mut u32,
        out_edx: *mut u32,
    ) -> i32 {
        // SAFETY: the out pointers are validated inside the helper
        // (null → -EINVAL) before any dereference.
        unsafe { crate::kabi_cpufreq::cpuid(leaf, subleaf, out_eax, out_ebx, out_ecx, out_edx) }
    }

    /// The executing CPU id (Linux `smp_processor_id()`). The driver
    /// uses it defensively: every callback takes a `cpu: u32`
    /// argument from the core, and the driver asserts
    /// `narf_cpu_current() == cpu` before touching an MSR. Infallible,
    /// no error return, no cap (it reveals only the CPU id). Works on
    /// both arches.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is part
    /// of the module ABI surface (see the header).
    fn narf_cpu_current() -> u32 {
        crate::kabi_cpufreq::cpu_current()
    }

    // ── Filesystem driver family (issue #2952, G13 phase 1) ────────
    //
    // Filesystem-type registration + block-device consumer exports
    // for non-root filesystem `.ko` modules. The registry and the
    // `FsInstance` adapter live in `module_fs.rs`; these exports are
    // validation + delegation. All arguments are flat C primitives
    // (no `repr(C)` struct is shared across the boundary — see the
    // header and `kabi_cpufreq.rs`): the five type callbacks cross
    // as five flat `usize` addresses, so the signature CRC covers
    // every one. This is a deliberate deviation from the design
    // record's `*const NarfFsTypeOps`; see `module_fs.rs`.
    //
    // Phase 1 mounts a type and serves superblock operations
    // (statfs, syncfs, remount, kill) only; its root is empty.
    // Phase 2a (`narf_fs_register2`) adds read-only path serving
    // (lookup/readdir/read over node handles); writes and
    // namespace mutation refuse until the phase-2b table.

    /// Register a filesystem type for this module (Linux
    /// `register_filesystem`). `flags` bit 0 = requires a block
    /// device, bit 1 = always read-only. `mount` and `unmount` are
    /// required `extern "C" fn` addresses (see `module_fs.rs` for
    /// the callback contract); `statfs`, `syncfs` and `remount` are
    /// optional (`0` = not implemented). The name and callbacks are
    /// copied at registration. Returns `0`, `-EINVAL` for a
    /// null/empty/malformed name, unknown flag bits, or a null
    /// required callback, `-EBUSY` when the name is already
    /// registered — a module type never replaces a built-in.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes. Every non-zero
    /// callback must be a valid `extern "C" fn` in the module's text
    /// that stays mapped for as long as the type is registered or
    /// mounted — unload refuses while a mount is live and removes
    /// the registration before unmapping the text.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::FilesystemDriver, CAP_WRITE);
    fn narf_fs_register(
        name: *const u8,
        name_len: usize,
        flags: u32,
        mount: usize,
        unmount: usize,
        statfs: usize,
        syncfs: usize,
        remount: usize,
    ) -> i32 {
        if name.is_null() || name_len == 0 || mount == 0 || unmount == 0 {
            return -22;
        }
        // SAFETY: the module promises `name` names `name_len`
        // readable bytes; the registry copies what it keeps.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        // SAFETY: each non-zero address has the documented C
        // signature, and the type is unregistered (and its mounts
        // drained) before the module's text is unmapped.
        let ops = unsafe {
            crate::module_fs::FsOps {
                mount: core::mem::transmute::<usize, crate::module_fs::MountFn>(mount),
                unmount: core::mem::transmute::<usize, crate::module_fs::UnmountFn>(unmount),
                statfs: (statfs != 0).then(|| {
                    core::mem::transmute::<usize, crate::module_fs::StatfsFn>(statfs)
                }),
                syncfs: (syncfs != 0).then(|| {
                    core::mem::transmute::<usize, crate::module_fs::SyncfsFn>(syncfs)
                }),
                remount: (remount != 0).then(|| {
                    core::mem::transmute::<usize, crate::module_fs::RemountFn>(remount)
                }),
                nodes: None,
                mut_ops: None,
            }
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::module_fs::register(owner, name, flags, ops)
    }

    /// Register a filesystem type with phase-2a node operations
    /// (issue #3978 item 1): everything [`narf_fs_register`] takes,
    /// plus `lookup`/`readdir`/`read` callbacks over opaque node
    /// handles (contract in `module_fs.rs`) and an optional
    /// `release`. The three node callbacks are required as a set —
    /// a partial set is `-EINVAL`, because a namespace that can be
    /// listed but not read is a fake datapath; a type with no node
    /// ops uses `narf_fs_register` and keeps the phase-1 empty
    /// root. Serving is read-only in this slice: writes refuse
    /// `-EROFS`/`-EOPNOTSUPP` at the VFS adapter until the phase-2b
    /// write table lands. A separate export, not extra arguments
    /// on `narf_fs_register`, so the phase-1 signature CRC (and
    /// every module built against it) is unchanged.
    ///
    /// # Safety
    /// As `narf_fs_register`; every non-zero callback must be a
    /// valid `extern "C" fn` with the `module_fs.rs` signature.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::FilesystemDriver, CAP_WRITE);
    fn narf_fs_register2(
        name: *const u8,
        name_len: usize,
        flags: u32,
        mount: usize,
        unmount: usize,
        statfs: usize,
        syncfs: usize,
        remount: usize,
        lookup: usize,
        readdir: usize,
        read: usize,
        release: usize,
    ) -> i32 {
        if name.is_null()
            || name_len == 0
            || mount == 0
            || unmount == 0
            || lookup == 0
            || readdir == 0
            || read == 0
        {
            return -22;
        }
        // SAFETY: as `narf_fs_register`.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        // SAFETY: each non-zero address has the documented C
        // signature, and the type is unregistered (and its mounts
        // drained) before the module's text is unmapped.
        let ops = unsafe {
            crate::module_fs::FsOps {
                mount: core::mem::transmute::<usize, crate::module_fs::MountFn>(mount),
                unmount: core::mem::transmute::<usize, crate::module_fs::UnmountFn>(unmount),
                statfs: (statfs != 0).then(|| {
                    core::mem::transmute::<usize, crate::module_fs::StatfsFn>(statfs)
                }),
                syncfs: (syncfs != 0).then(|| {
                    core::mem::transmute::<usize, crate::module_fs::SyncfsFn>(syncfs)
                }),
                remount: (remount != 0).then(|| {
                    core::mem::transmute::<usize, crate::module_fs::RemountFn>(remount)
                }),
                nodes: Some(crate::module_fs::NodeOps {
                    lookup: core::mem::transmute::<usize, crate::module_fs::LookupFn>(lookup),
                    readdir: core::mem::transmute::<usize, crate::module_fs::ReaddirFn>(readdir),
                    read: core::mem::transmute::<usize, crate::module_fs::NodeReadFn>(read),
                    release: (release != 0).then(|| {
                        core::mem::transmute::<usize, crate::module_fs::NodeReleaseFn>(release)
                    }),
                }),
                mut_ops: None,
            }
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::module_fs::register(owner, name, flags, ops)
    }


    /// Register a filesystem type with phase-2a node operations
    /// plus the phase-2b mutation table (issue #3978): everything
    /// [`narf_fs_register2`] takes, plus flat mutation callbacks
    /// (`write`/`truncate`/`create`/`unlink`/`rename`/`symlink`/
    /// `getattr`/`setattr`/`fsync`, contract in `module_fs.rs`;
    /// `0` = absent). The set must be coherent — write requires
    /// truncate, create requires unlink, rename requires
    /// create+unlink — and a read-only-flagged type may not
    /// register mutation ops; both are `-EINVAL` at registration.
    /// A separate export so the phase-1/2a signature CRCs are
    /// unchanged.
    ///
    /// # Safety
    /// As `narf_fs_register2`; every non-zero callback must be a
    /// valid `extern "C"` fn with the `module_fs.rs` signature.
    #[allow(clippy::too_many_arguments)]
    requires (narf_capabilities::CapKind::FilesystemDriver, CAP_WRITE);
    fn narf_fs_register3(
        name: *const u8,
        name_len: usize,
        flags: u32,
        mount: usize,
        unmount: usize,
        statfs: usize,
        syncfs: usize,
        remount: usize,
        lookup: usize,
        readdir: usize,
        read: usize,
        release: usize,
        write: usize,
        truncate: usize,
        create: usize,
        unlink: usize,
        rename: usize,
        symlink: usize,
        getattr: usize,
        setattr: usize,
        fsync: usize,
    ) -> i32 {
        if name.is_null()
            || name_len == 0
            || mount == 0
            || unmount == 0
            || lookup == 0
            || readdir == 0
            || read == 0
        {
            return -22;
        }
        // SAFETY: as `narf_fs_register`.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        // SAFETY: each non-zero address has the documented C
        // signature, and the type is unregistered (and its mounts
        // drained) before the module's text is unmapped.
        let ops = unsafe {
            crate::module_fs::FsOps {
                mount: core::mem::transmute::<usize, crate::module_fs::MountFn>(mount),
                unmount: core::mem::transmute::<usize, crate::module_fs::UnmountFn>(unmount),
                statfs: (statfs != 0).then(|| {
                    core::mem::transmute::<usize, crate::module_fs::StatfsFn>(statfs)
                }),
                syncfs: (syncfs != 0).then(|| {
                    core::mem::transmute::<usize, crate::module_fs::SyncfsFn>(syncfs)
                }),
                remount: (remount != 0).then(|| {
                    core::mem::transmute::<usize, crate::module_fs::RemountFn>(remount)
                }),
                nodes: Some(crate::module_fs::NodeOps {
                    lookup: core::mem::transmute::<usize, crate::module_fs::LookupFn>(lookup),
                    readdir: core::mem::transmute::<usize, crate::module_fs::ReaddirFn>(readdir),
                    read: core::mem::transmute::<usize, crate::module_fs::NodeReadFn>(read),
                    release: (release != 0).then(|| {
                        core::mem::transmute::<usize, crate::module_fs::NodeReleaseFn>(release)
                    }),
                }),
                mut_ops: Some(crate::module_fs::MutOps {
                    write: (write != 0).then(|| {
                        core::mem::transmute::<usize, crate::module_fs::NodeWriteFn>(write)
                    }),
                    truncate: (truncate != 0).then(|| {
                        core::mem::transmute::<usize, crate::module_fs::NodeTruncateFn>(truncate)
                    }),
                    create: (create != 0).then(|| {
                        core::mem::transmute::<usize, crate::module_fs::NodeCreateFn>(create)
                    }),
                    unlink: (unlink != 0).then(|| {
                        core::mem::transmute::<usize, crate::module_fs::NodeUnlinkFn>(unlink)
                    }),
                    rename: (rename != 0).then(|| {
                        core::mem::transmute::<usize, crate::module_fs::NodeRenameFn>(rename)
                    }),
                    symlink: (symlink != 0).then(|| {
                        core::mem::transmute::<usize, crate::module_fs::NodeSymlinkFn>(symlink)
                    }),
                    getattr: (getattr != 0).then(|| {
                        core::mem::transmute::<usize, crate::module_fs::NodeGetattrFn>(getattr)
                    }),
                    setattr: (setattr != 0).then(|| {
                        core::mem::transmute::<usize, crate::module_fs::NodeSetattrFn>(setattr)
                    }),
                    fsync: (fsync != 0).then(|| {
                        core::mem::transmute::<usize, crate::module_fs::NodeFsyncFn>(fsync)
                    }),
                }),
            }
        };
        let owner = crate::kabi_platform::calling_owner();
        crate::module_fs::register(owner, name, flags, ops)
    }

    /// Unregister this module's filesystem type `name` (Linux
    /// `unregister_filesystem`). Called from the module's
    /// `narf_module_exit`, before its text is unmapped. Live mounts
    /// keep working; new mounts of the name fail `-ENODEV`.
    /// Returns `0`, `-EINVAL` for a malformed name, `-ENODEV` when
    /// this module has no such registration.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes.
    requires (narf_capabilities::CapKind::FilesystemDriver, CAP_WRITE);
    fn narf_fs_unregister(name: *const u8, name_len: usize) -> i32 {
        if name.is_null() || name_len == 0 {
            return -22;
        }
        // SAFETY: the module promises `name` names `name_len`
        // readable bytes.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        let owner = crate::kabi_platform::calling_owner();
        crate::module_fs::unregister(owner, name)
    }

    /// Open the block device `name` for this module filesystem
    /// (Linux `blkdev_get_by_path` from `fill_super`). `flags` bit 0
    /// = writable (else read-only). Writes the opaque per-owner
    /// handle to `*out_dev`. Returns `0`, `-EINVAL` for a
    /// null/empty/malformed name, unknown flag bits, or a null
    /// `out_dev`, `-ENODEV` for an unknown device, `-EROFS` for a
    /// writable open of a policy-read-only disk.
    ///
    /// # Safety
    /// `name` must name `name_len` readable bytes; `out_dev` must
    /// name writable, aligned `u64` storage.
    requires (narf_capabilities::CapKind::FilesystemDriver, CAP_WRITE);
    fn narf_fs_blk_open(
        name: *const u8,
        name_len: usize,
        flags: u32,
        out_dev: *mut u64,
    ) -> i32 {
        if name.is_null() || name_len == 0 || out_dev.is_null() || flags & !1 != 0 {
            return -22;
        }
        // SAFETY: the module promises `name` names `name_len`
        // readable bytes; the registry copies what it keeps.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        let owner = crate::kabi_platform::calling_owner();
        match crate::module_fs::blk_open(owner, name, flags & 1 != 0) {
            Ok(handle) => {
                // SAFETY: `out_dev` is non-null (checked above) and
                // names writable, aligned storage.
                unsafe { out_dev.write(handle) };
                0
            }
            Err(rc) => rc,
        }
    }

    /// Read `count` blocks at `lba` from handle `dev` into module
    /// memory. `len` must equal `count * lba_size` and be at most
    /// 1 MiB. Returns `0`, `-EINVAL` for bad arguments or a handle
    /// this module does not own, `-ENODEV` if the device was
    /// removed, `-EIO` on a device error.
    ///
    /// # Safety
    /// `dst` must name `len` writable bytes of module memory.
    requires (narf_capabilities::CapKind::FilesystemDriver, CAP_WRITE);
    fn narf_fs_blk_read(
        dev: u64,
        lba: u64,
        count: u32,
        dst: *mut u8,
        len: usize,
    ) -> i32 {
        if dst.is_null() {
            return -22;
        }
        let owner = crate::kabi_platform::calling_owner();
        // SAFETY: `dst` is non-null and the module promises `len`
        // writable bytes there.
        unsafe { crate::module_fs::blk_read(owner, dev, lba, count, dst, len) }
    }

    /// Write `count` blocks at `lba` to handle `dev` from module
    /// memory. `len` must equal `count * lba_size` and be at most
    /// 1 MiB. Returns `0`, `-EINVAL` for bad arguments or a foreign
    /// handle, `-EROFS` through a read-only handle, `-ENODEV` if
    /// the device was removed, `-EIO` on a device error.
    ///
    /// # Safety
    /// `src` must name `len` readable bytes of module memory.
    requires (narf_capabilities::CapKind::FilesystemDriver, CAP_WRITE);
    fn narf_fs_blk_write(
        dev: u64,
        lba: u64,
        count: u32,
        src: *const u8,
        len: usize,
    ) -> i32 {
        if src.is_null() {
            return -22;
        }
        let owner = crate::kabi_platform::calling_owner();
        // SAFETY: `src` is non-null and the module promises `len`
        // readable bytes there.
        unsafe { crate::module_fs::blk_write(owner, dev, lba, count, src, len) }
    }

    /// Drain handle `dev`'s volatile write cache (Linux
    /// `blkdev_issue_flush`); a write-through device answers `0`.
    /// Returns `-EINVAL` for a handle this module does not own.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is part
    /// of the module ABI surface (see the header).
    requires (narf_capabilities::CapKind::FilesystemDriver, CAP_WRITE);
    fn narf_fs_blk_flush(dev: u64) -> i32 {
        let owner = crate::kabi_platform::calling_owner();
        crate::module_fs::blk_flush(owner, dev)
    }

    /// Close consumer handle `dev` (Linux `blkdev_put`). Closing an
    /// unknown, foreign or already-closed handle is `-EINVAL`.
    ///
    /// # Safety
    /// No pointers are taken. The call is unsafe because it is part
    /// of the module ABI surface (see the header).
    requires (narf_capabilities::CapKind::FilesystemDriver, CAP_WRITE);
    fn narf_fs_blk_close(dev: u64) -> i32 {
        let owner = crate::kabi_platform::calling_owner();
        crate::module_fs::blk_close(owner, dev)
    }

    /// Geometry of consumer handle `dev`: writes the LBA size in
    /// bytes to `*out_lba_size` and the capacity in LBAs to
    /// `*out_capacity` (Linux `bdev_logical_block_size` /
    /// `bdev_nr_bytes`). A module filesystem needs this before its
    /// first read: `narf_fs_blk_read` requires
    /// `len == count * lba_size`, and the LBA size belongs to the
    /// device. Returns `0`, or `-EINVAL` for a null out-pointer or
    /// a handle this module does not own.
    ///
    /// # Safety
    /// `out_lba_size` must name writable, aligned `u32` storage and
    /// `out_capacity` writable, aligned `u64` storage.
    requires (narf_capabilities::CapKind::FilesystemDriver, CAP_WRITE);
    fn narf_fs_blk_geometry(dev: u64, out_lba_size: *mut u32, out_capacity: *mut u64) -> i32 {
        if out_lba_size.is_null() || out_capacity.is_null() {
            return -22;
        }
        let owner = crate::kabi_platform::calling_owner();
        match crate::module_fs::blk_geometry(owner, dev) {
            Ok((lba_size, capacity)) => {
                // SAFETY: both out-pointers are non-null (checked
                // above) and name writable, aligned storage.
                unsafe {
                    out_lba_size.write(lba_size);
                    out_capacity.write(capacity);
                }
                0
            }
            Err(rc) => rc,
        }
    }

    // ── Control plane: 64-bit MMIO, ethtool, hwmon, shutdown, OF, INTx ─
    //
    // Additive (aqc1xx.ko). The ethtool and hwmon objects are op channels:
    // one `extern "C" fn(cookie, op, req, req_len, reply, reply_cap,
    // out_len) -> i32` per object, registered with the encoding's version;
    // the request / reply records are `kabi_ctl_abi.rs` (and
    // `kabi_ptp_abi.rs`, `kabi_macsec_abi.rs`; compiled by the kernel and
    // the module alike). See `MODULE_AUTHORING.md`, "Control
    // plane", and `kabi_ctl.rs`.

    /// Read the 8-byte-aligned 64-bit register at `off` of BAR handle `bar`
    /// as one access (`readq`). Returns 0, or `-EINVAL` for a bad handle,
    /// offset, alignment or pointer.
    ///
    /// # Safety
    /// `out` must point to a writable, aligned `u64`. `dev`/`bar` identify a
    /// mapped BAR.
    requires (narf_capabilities::CapKind::BusDevice, CAP_READ);
    fn narf_mmio_read64(dev: u64, bar: u64, off: u64, out: *mut u64) -> i32 {
        if out.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match narf_bus::driver_match::module_mmio_read64(owner, dev, bar, off) {
            Some(v) => {
                // SAFETY: `out` is non-null; the module promises it is writable.
                unsafe { out.write(v) };
                0
            }
            None => -22,
        }
    }

    /// Write `val` to the 8-byte-aligned 64-bit register at `off` of BAR
    /// handle `bar` as one access (`writeq`). Returns 0 or `-EINVAL`.
    ///
    /// # Safety
    /// `dev`/`bar` identify a mapped BAR of the module's device.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_mmio_write64(dev: u64, bar: u64, off: u64, val: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        narf_bus::driver_match::module_mmio_write64(owner, dev, bar, off, val)
    }

    /// Give interface `ifindex` the module's ethtool ops (`ethtool_ops`
    /// plus the ndo hooks NARF routes through `NicControl`): every op the
    /// encoding of `version` defines (`ETH_OP_*`) becomes one call of
    /// `callback(cookie, op, ..)` in the module's domain. `priv_names` /
    /// `priv_len` are its `ETH_SS_PRIV_FLAGS` strings, NUL-terminated back
    /// to back. Returns 0, `-EPROTO` for another encoding version,
    /// `-ENODEV` / `-EINVAL` for a foreign device or interface.
    ///
    /// # Safety
    /// `callback` is a `CtlFn` that stays mapped until device teardown;
    /// `priv_names` names `priv_len` readable bytes for the call.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_ethtool_callback(
        dev: u64,
        ifindex: u32,
        version: u32,
        callback: usize,
        cookie: u64,
        priv_names: *const u8,
        priv_len: usize,
    ) -> i32 {
        if callback == 0 {
            return -22;
        }
        // SAFETY: the module lends `priv_len` bytes for the call.
        let Some(names) = (unsafe { crate::kabi_ctl::arg_bytes(priv_names, priv_len) }) else {
            return -22;
        };
        // SAFETY: the module supplies the documented C callback address; the
        // context-retirement hook retires it before module text goes.
        let callback: crate::kabi_ctl::abi::CtlFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_ctl::set_ethtool_callback(owner, dev, ifindex, version, callback, cookie, names)
    }

    /// `ETHTOOL_GDRVINFO`'s driver, version and bus info for interface
    /// `ifindex`: `driver\0version\0bus_info` (an empty version is none).
    ///
    /// # Safety
    /// `info` names `len` readable bytes for the call.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_driver_info(dev: u64, ifindex: u32, info: *const u8, len: usize) -> i32 {
        // SAFETY: the module lends `len` bytes for the call.
        let Some(info) = (unsafe { crate::kabi_ctl::arg_bytes(info, len) }) else {
            return -22;
        };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_ctl::set_driver_info(owner, dev, ifindex, info)
    }

    /// `ETHTOOL_GDRVINFO`'s firmware version for interface `ifindex`.
    ///
    /// # Safety
    /// `fw` names `len` readable UTF-8 bytes for the call.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_netif_set_fw_version(dev: u64, ifindex: u32, fw: *const u8, len: usize) -> i32 {
        // SAFETY: the module lends `len` bytes for the call.
        let Some(fw) = (unsafe { crate::kabi_ctl::arg_bytes(fw, len) }) else {
            return -22;
        };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_ctl::set_fw_version(owner, dev, ifindex, fw)
    }

    /// `hwmon_device_register_with_info(dev, name, ..)`: a hwmon device
    /// whose readings (`HWMON_OP_*`) are calls of `callback(cookie, op, ..)`.
    /// `info` carries its name, description and channels (labels with their
    /// visibility, fixed at registration as in Linux), encoded as
    /// `kabi_ctl_abi::encode_hwmon_info`. Stores the hwmon id (`hwmon<N>`)
    /// in `out_id`. `-EPROTO` for another encoding version.
    ///
    /// # Safety
    /// `info` names `len` readable bytes, `out_id` a writable `u32`;
    /// `callback` is a `CtlFn` that stays mapped until device teardown.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_hwmon_register(
        dev: u64,
        info: *const u8,
        len: usize,
        version: u32,
        callback: usize,
        cookie: u64,
        out_id: *mut u32,
    ) -> i32 {
        if callback == 0 || out_id.is_null() {
            return -22;
        }
        // SAFETY: the module lends `len` bytes for the call.
        let Some(info) = (unsafe { crate::kabi_ctl::arg_bytes(info, len) }) else {
            return -22;
        };
        // SAFETY: the module supplies the documented C callback address.
        let callback: crate::kabi_ctl::abi::CtlFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        match crate::kabi_ctl::hwmon_register(owner, dev, info, version, callback, cookie) {
            Ok(id) => {
                // SAFETY: non-null (checked); the module promises it is writable.
                unsafe { out_id.write(id) };
                0
            }
            Err(e) => e,
        }
    }

    /// `hwmon_device_unregister` of [`narf_hwmon_register`]'s device `id`.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_hwmon_unregister(dev: u64, id: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_ctl::hwmon_unregister(owner, dev, id)
    }

    /// `pci_driver.shutdown` for the module's function: `callback(cookie,
    /// state)` (0 restart, 1 power-off) runs in the module's domain from
    /// `device_shutdown()`, newest probe first. A second call replaces it.
    ///
    /// # Safety
    /// `callback` is an `extern "C" fn(u64, u32) -> i32` that stays mapped
    /// until device teardown.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_register_shutdown(dev: u64, callback: usize, cookie: u64) -> i32 {
        if callback == 0 {
            return -22;
        }
        // SAFETY: the module supplies the documented C callback address.
        let callback: crate::kabi_ctl::ModuleShutdownFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_ctl::pci_register_shutdown(owner, dev, callback, cookie)
    }

    /// `pci_driver.remove` for the module's function: `callback(cookie)`
    /// runs in the module's domain when the function is unbound while the
    /// module stays loaded (Linux `pci_device_remove`: hot removal), before
    /// its device context goes. A second call replaces it.
    ///
    /// # Safety
    /// `callback` is an `extern "C" fn(u64) -> i32` that stays mapped
    /// until device teardown.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_register_remove(dev: u64, callback: usize, cookie: u64) -> i32 {
        if callback == 0 {
            return -22;
        }
        // SAFETY: the module supplies the documented C callback address.
        let callback: crate::kabi_ctl::ModuleRemoveFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_ctl::pci_register_remove(owner, dev, callback, cookie)
    }

    /// `of_get_mac_address_nvmem` for the function's Devicetree node: the
    /// node's `mac-address` NVMEM cell, 6 bytes into `out`. `-ENODEV`
    /// without a Devicetree or node, `-ENOENT` without the cell,
    /// `-EPROBE_DEFER` for a provider the kernel does not register,
    /// `-EINVAL` for a cell that is no valid unicast address.
    ///
    /// # Safety
    /// `out` names 6 writable bytes.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_of_mac_nvmem(dev: u64, out: *mut u8) -> i32 {
        if out.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match crate::kabi_ctl::pci_of_mac_nvmem(owner, dev) {
            Ok(mac) => {
                // SAFETY: non-null (checked); the module promises 6 bytes.
                unsafe { core::ptr::copy_nonoverlapping(mac.as_ptr(), out, 6) };
                0
            }
            Err(e) => e,
        }
    }

    /// The properties of the function's Devicetree node into `out`
    /// (records: `u32` name length, `u32` value length, name, value);
    /// the length in `out_len`. `-ENODEV` without a Devicetree or node,
    /// `-ENOBUFS` (length still written) when `cap` is too small.
    ///
    /// # Safety
    /// `out` names `cap` writable bytes, `out_len` a writable `usize`.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_of_node_props(dev: u64, out: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
        if out_len.is_null() || (out.is_null() && cap != 0) {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        let props = match crate::kabi_ctl::pci_of_node_props(owner, dev) {
            Ok(p) => p,
            Err(e) => return e,
        };
        // SAFETY: non-null (checked); the module promises it is writable.
        unsafe { out_len.write(props.len()) };
        if props.len() > cap {
            return -105;
        }
        // SAFETY: `out` names `cap >= props.len()` writable bytes.
        unsafe { core::ptr::copy_nonoverlapping(props.as_ptr(), out, props.len()) };
        0
    }

    /// `PCI_INTERRUPT_PIN` of the module's function (0 none, 1..=4 INTA..D).
    ///
    /// # Safety
    /// `out_pin` must point to a writable `u8`.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_intx_pin(dev: u64, out_pin: *mut u8) -> i32 {
        if out_pin.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match crate::kabi_ctl::intx_pin(owner, dev) {
            Ok(pin) => {
                // SAFETY: non-null (checked); the module promises it is writable.
                unsafe { out_pin.write(pin) };
                0
            }
            Err(e) => e,
        }
    }

    /// The function's routed INTx (`pdev->irq`): the IOAPIC GSI (x86_64,
    /// `_PRT`) or GIC SPI (aarch64, `interrupt-map`) in `out_line`, and in
    /// `out_flags` bit 0 level, bit 1 active-low, bit 2 GIC. `-ENOENT`
    /// without a pin, `-ENXIO` without a route.
    ///
    /// # Safety
    /// `out_line` / `out_flags` must point to writable `u32`s.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_intx_route(dev: u64, out_line: *mut u32, out_flags: *mut u32) -> i32 {
        if out_line.is_null() || out_flags.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        match crate::kabi_ctl::intx_route(owner, dev) {
            Ok((line, flags)) => {
                // SAFETY: non-null (checked); the module promises both are
                // writable.
                unsafe {
                    out_line.write(line);
                    out_flags.write(flags);
                }
                0
            }
            Err(e) => e,
        }
    }

    /// Bind the function's routed INTx as a masked oneshot line and run
    /// `callback(cookie)` in the module's domain after each delivery (as
    /// [`narf_irq_set_handler`] does for a claimed vector). The kernel
    /// vector goes to `out_vector`. `-EBUSY` for a shared or bound line,
    /// `-ENXIO` for no level route.
    ///
    /// # Safety
    /// `callback` is an `extern "C" fn(u64) -> i32` that stays mapped until
    /// device teardown; `out_vector` points to a writable `u16`.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_intx_bind(dev: u64, callback: usize, cookie: u64, out_vector: *mut u16) -> i32 {
        if callback == 0 || out_vector.is_null() {
            return -22;
        }
        // SAFETY: the module supplies the documented C callback address.
        let callback: narf_bus::ModuleCallbackFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        match crate::kabi_ctl::intx_bind(owner, dev, callback, cookie) {
            Ok(v) => {
                // SAFETY: non-null (checked); the module promises it is writable.
                unsafe { out_vector.write(v) };
                0
            }
            Err(e) => e,
        }
    }

    /// Unmask the bound INTx line once its handler cleared the source.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_intx_unmask(dev: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_ctl::intx_unmask(owner, dev)
    }

    /// `enable_irq_wake` / `disable_irq_wake` (`on` 1 / 0) for the bound
    /// INTx line. `-ENOENT` without one, `-ENXIO` when the interrupt
    /// controller cannot route a wake.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_intx_set_wake(dev: u64, on: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_ctl::intx_set_wake(owner, dev, on != 0)
    }

    /// Release the bound INTx line (masked, handler removed, vector freed).
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_pci_intx_release(dev: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_ctl::intx_release(owner, dev)
    }

    // ── PTP hardware clock (aqc1xx.ko) ─────────────────────────────────
    //
    // Additive. See `kabi_ptp.rs`.

    /// `ptp_clock_register`: a PHC whose ops (`PHC_OP_*`) are calls of
    /// `callback(cookie, op, ..)`; `info` is its `ptp_clock_info` static
    /// half and pin table (`kabi_ctl_abi::encode_phc_info`). The clock's
    /// index (`/dev/ptpN`) goes to `out_index`. `-EPROTO` for another
    /// encoding version.
    ///
    /// # Safety
    /// `info` names `len` readable bytes, `out_index` a writable `u32`;
    /// `callback` is a `CtlFn` that stays mapped until device teardown.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_phc_register(
        dev: u64,
        info: *const u8,
        len: usize,
        version: u32,
        callback: usize,
        cookie: u64,
        out_index: *mut u32,
    ) -> i32 {
        if callback == 0 || out_index.is_null() {
            return -22;
        }
        // SAFETY: the module lends `len` bytes for the call.
        let Some(info) = (unsafe { crate::kabi_ctl::arg_bytes(info, len) }) else {
            return -22;
        };
        // SAFETY: the module supplies the documented C callback address.
        let callback: crate::kabi_ctl::abi::CtlFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        match crate::kabi_ptp::phc_register(owner, dev, info, version, callback, cookie) {
            Ok(index) => {
                // SAFETY: non-null (checked); the module promises it is writable.
                unsafe { out_index.write(index) };
                0
            }
            Err(e) => e,
        }
    }

    /// `ptp_clock_unregister` of the module's clock `index`.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_phc_unregister(dev: u64, index: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_ptp::phc_unregister(owner, dev, index)
    }

    /// `ptp_clock_event` on the module's clock `index`: `kind` 0 EXTTS
    /// (`value` = ns), 1 EXTOFF (`value` = `i64` offset), 2 PPS, on
    /// channel `channel`.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_phc_clock_event(dev: u64, index: u32, kind: u32, channel: u32, value: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_ptp::phc_clock_event(owner, dev, index, kind, channel, value)
    }

    /// `ktime_get_real_ts64`: seconds and nanoseconds since the epoch.
    ///
    /// # Safety
    /// `out_secs` / `out_nanos` must point to a writable `i64` / `u32`.
    fn narf_wall_time(out_secs: *mut i64, out_nanos: *mut u32) -> i32 {
        if out_secs.is_null() || out_nanos.is_null() {
            return -22;
        }
        let (secs, nanos) = crate::kabi_ptp::wall_time();
        // SAFETY: non-null (checked); the module promises both are writable.
        unsafe {
            out_secs.write(secs);
            out_nanos.write(nanos);
        }
        0
    }


    // ── Sound card: PCM + mixer (hda/acp .ko platform) ──────────────
    //
    // Additive. See `kabi_sound.rs`. The kernel owns the card registry
    // and ALSA surface; the module owns the controller/codec and
    // answers `SND_OP_*` calls. Registration is generation-stamped:
    // unregister and control-changed name the generation they mean, so
    // a stale registration can never withdraw or notify a successor.

    /// `snd_card_register` + `snd_pcm_new` + `snd_ctl_add`: a sound
    /// card whose PCM/mixer ops (`SND_OP_*`) are calls of
    /// `callback(cookie, op, ..)`; `info` is its static half (identity,
    /// per-direction caps and defaults, control list;
    /// `kabi_sound_abi::encode_card`). The card index (`/dev/snd`
    /// cardN) goes to `out_card`, the registration generation to
    /// `out_generation`. `dev` is the probed device token, or 0 for a
    /// virtual card with no bus function (Linux's platform device:
    /// snd-dummy), owned by the module context and retired by the
    /// unload sweep. `-EPROTO` for another encoding version,
    /// `-EINVAL` for a defective static half, `-ENODEV` for a foreign
    /// or retired device.
    ///
    /// # Safety
    /// `info` names `len` readable bytes, `out_card` /
    /// `out_generation` writable `u32` / `u64`; `callback` is a
    /// `CtlFn` that stays mapped until device teardown.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_snd_card_register(
        dev: u64,
        info: *const u8,
        len: usize,
        version: u32,
        callback: usize,
        cookie: u64,
        out_card: *mut u32,
        out_generation: *mut u64,
    ) -> i32 {
        if callback == 0 || out_card.is_null() || out_generation.is_null() {
            return -22;
        }
        // SAFETY: the module lends `len` bytes for the call.
        let Some(info) = (unsafe { crate::kabi_ctl::arg_bytes(info, len) }) else {
            return -22;
        };
        // SAFETY: the module supplies the documented C callback address.
        let callback: crate::kabi_ctl::abi::CtlFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        match crate::kabi_sound::card_register(owner, dev, info, version, callback, cookie) {
            Ok((card, generation)) => {
                // SAFETY: non-null (checked); the module promises both
                // are writable.
                unsafe {
                    out_card.write(card);
                    out_generation.write(generation);
                }
                0
            }
            Err(e) => e,
        }
    }

    /// `snd_card_free` of the caller's `(card, generation)`. Open
    /// stream leases refuse from here on; a stale generation is
    /// `-ENOENT` and leaves any successor card alone.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_snd_card_unregister(dev: u64, card: u32, generation: u64) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_sound::card_unregister(owner, dev, card, generation)
    }

    /// `snd_ctl_notify` on the caller's `(card, generation)`: control
    /// (`control_index`, `control_kind` code) changed on its own
    /// (jack sense, ELD). `-ENOENT` for a stale generation or a
    /// control the card did not register.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::BusDevice, CAP_WRITE);
    fn narf_snd_control_changed(
        dev: u64,
        card: u32,
        generation: u64,
        control_index: u32,
        control_kind: u32,
    ) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_sound::control_changed(
            owner,
            dev,
            card,
            generation,
            crate::kabi_sound::snd_abi::CSndControl {
                index: control_index,
                kind: control_kind,
            },
        )
    }

    // ── MACsec offload (aqc1xx.ko) ─────────────────────────────────────
    //
    // Additive. See `kabi_macsec.rs`.

    /// `ndev->macsec_ops` for interface `ifindex`: every `mdo_*`
    /// (`MACSEC_OP_*`) becomes a call of `callback(cookie, op, ..)` with
    /// the encoded `macsec_context`; `ip link add .. type macsec offload
    /// mac` on the interface reaches the module. `-EPROTO` for another
    /// encoding version.
    ///
    /// # Safety
    /// `callback` is a `CtlFn` that stays mapped until device teardown.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_macsec_set_offload(dev: u64, ifindex: u32, version: u32, callback: usize, cookie: u64) -> i32 {
        if callback == 0 {
            return -22;
        }
        // SAFETY: the module supplies the documented C callback address.
        let callback: crate::kabi_ctl::abi::CtlFn = unsafe { core::mem::transmute(callback) };
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_macsec::set_offload(owner, dev, ifindex, version, callback, cookie)
    }

    /// Withdraw interface `ifindex`'s MACsec offload.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_macsec_clear_offload(dev: u64, ifindex: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_macsec::clear_offload(owner, dev, ifindex)
    }

    /// The live SecY behind `handle` (a context's `live`) now, encoded as
    /// a context's SecY part, into `out`; its length in `out_len`.
    /// `-ENOENT` for a deleted SecY, `-ENOBUFS` (length still written)
    /// when `cap` is too small.
    ///
    /// # Safety
    /// `out` names `cap` writable bytes, `out_len` a writable `usize`.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_macsec_secy_get(dev: u64, handle: u64, out: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
        if out_len.is_null() || (out.is_null() && cap != 0) {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        let bytes = match crate::kabi_macsec::secy_get(owner, dev, handle) {
            Ok(b) => b,
            Err(e) => return e,
        };
        // SAFETY: non-null (checked); the module promises it is writable.
        unsafe { out_len.write(bytes.len()) };
        if bytes.len() > cap {
            return -105;
        }
        // SAFETY: `out` names `cap >= bytes.len()` writable bytes.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
        0
    }

    /// The SecY behind `handle`: bit 0 its device runs
    /// (`netif_running`), bit 1 it was deleted (an unknown handle is).
    ///
    /// # Safety
    /// `out_flags` must point to a writable `u32`.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_macsec_secy_state(dev: u64, handle: u64, out_flags: *mut u32) -> i32 {
        if out_flags.is_null() {
            return -22;
        }
        let owner = crate::symbols::current_execution_id().0;
        let flags = crate::kabi_macsec::secy_state(owner, dev, handle);
        // SAFETY: non-null (checked); the module promises it is writable.
        unsafe { out_flags.write(flags) };
        0
    }

    /// `sa->next_pn = pn` on the live SA of `handle`'s SecY: `rx` 1 the RX
    /// SA `an` of channel `sci`, 0 the TX SA `an`, which must still be the
    /// SA object `sa_id` names (the view's `CSa::sa_id`). `-ENOENT` for
    /// none.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_macsec_sa_set_next_pn(
        dev: u64,
        handle: u64,
        rx: u32,
        sci: u64,
        an: u32,
        pn: u64,
        sa_id: u64,
    ) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_macsec::sa_set_next_pn(owner, dev, handle, rx != 0, sci, an, pn, sa_id)
    }

    /// `macsec_pn_wrapped(secy, tx_sa)` for TX SA `an` of `handle`'s SecY.
    ///
    /// # Safety
    /// The caller must use its module execution context.
    requires (narf_capabilities::CapKind::NetIface, CAP_WRITE);
    fn narf_macsec_pn_wrapped(dev: u64, handle: u64, an: u32) -> i32 {
        let owner = crate::symbols::current_execution_id().0;
        crate::kabi_macsec::pn_wrapped(owner, dev, handle, an)
    }
}

// ── In-kernel smokes ───────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// The surface must actually be in KSYMTAB. Before `kabi` existed this table
/// was empty tree-wide, so a module could be relocated and started but could
/// not call one kernel function; this is the test that keeps that from
/// silently coming back if the `modules-abi` initcall is ever dropped.
fn smoke_kabi_surface_is_registered() -> TestResult {
    for name in NAMES {
        if !crate::symbols::is_exported(name) {
            return TestResult::Fail("a kernel ABI export is missing from KSYMTAB");
        }
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_surface_is_registered);

/// DMA access is privileged at link time as well as at handle invocation.
/// A module that omits `required_caps=DmaBuffer:*` must never receive the
/// function address to call in the first place.
fn smoke_kabi_dma_exports_require_cap() -> TestResult {
    register_all();
    let denied = crate::manifest::Manifest::default();
    match crate::symbols::resolve("narf_dma_alloc", None, &denied) {
        Err(crate::symbols::ResolveError::CapMissing(narf_capabilities::CapKind::DmaBuffer)) => {}
        _ => return TestResult::Fail("DMA export resolved without DmaBuffer cap declaration"),
    }

    let mut allowed = crate::manifest::Manifest::default();
    allowed.required_caps.push(crate::manifest::RequiredCap {
        kind: narf_capabilities::CapKind::DmaBuffer,
        right: <narf_capabilities::Write as narf_capabilities::Rights>::BITS,
    });
    if crate::symbols::resolve("narf_dma_alloc", None, &allowed).is_err() {
        return TestResult::Fail("DMA export stayed hidden with DmaBuffer cap declaration");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_dma_exports_require_cap);

fn smoke_kabi_irq_exports_require_cap() -> TestResult {
    register_all();
    let denied = crate::manifest::Manifest::default();
    match crate::symbols::resolve("narf_spawn_poller", None, &denied) {
        Err(crate::symbols::ResolveError::CapMissing(narf_capabilities::CapKind::BusDevice)) => {}
        _ => return TestResult::Fail("IRQ export resolved without BusDevice cap declaration"),
    }

    let mut allowed = crate::manifest::Manifest::default();
    allowed.required_caps.push(crate::manifest::RequiredCap {
        kind: narf_capabilities::CapKind::BusDevice,
        right: <narf_capabilities::Write as narf_capabilities::Rights>::BITS,
    });
    if crate::symbols::resolve("narf_spawn_poller", None, &allowed).is_err() {
        return TestResult::Fail("IRQ export stayed hidden with BusDevice cap declaration");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_irq_exports_require_cap);

/// GPU-class exports (#1027) are BusDevice-cap-gated at link time like
/// the accel family: a module that does not declare the cap never
/// receives the bind/scanout function addresses.
fn smoke_kabi_gpu_exports_require_cap() -> TestResult {
    register_all();
    let denied = crate::manifest::Manifest::default();
    let mut allowed = crate::manifest::Manifest::default();
    allowed.required_caps.push(crate::manifest::RequiredCap {
        kind: narf_capabilities::CapKind::BusDevice,
        right: <narf_capabilities::Write as narf_capabilities::Rights>::BITS,
    });
    for name in [
        "narf_gpu_register",
        "narf_gpu_unregister",
        "narf_gpu_scanout_publish",
        "narf_gpu_scanout_unpublish",
        "narf_gpu_scanout_publish_fb",
        "narf_gpu_submit",
    ] {
        match crate::symbols::resolve(name, None, &denied) {
            Err(crate::symbols::ResolveError::CapMissing(
                narf_capabilities::CapKind::BusDevice,
            )) => {}
            _ => return TestResult::Fail("GPU export resolved without BusDevice cap declaration"),
        }
        if crate::symbols::resolve(name, None, &allowed).is_err() {
            return TestResult::Fail("GPU export stayed hidden with BusDevice cap declaration");
        }
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_gpu_exports_require_cap);

fn smoke_kabi_netif_exports_require_cap() -> TestResult {
    register_all();
    let denied = crate::manifest::Manifest::default();
    let mut allowed = crate::manifest::Manifest::default();
    allowed.required_caps.push(crate::manifest::RequiredCap {
        kind: narf_capabilities::CapKind::NetIface,
        right: <narf_capabilities::Write as narf_capabilities::Rights>::BITS,
    });
    for name in [
        "narf_netif_register",
        "narf_netif_register_with_context",
        "narf_netif_unregister",
        "narf_netif_link_state",
        "narf_netif_set_link_layer",
        "narf_netif_monitor_begin",
        "narf_netif_monitor_frame",
        "narf_netif_monitor_end",
        "narf_netif_monitor_enable_tx",
        "narf_wireless_open",
        "narf_wireless_open_with_event",
        "narf_wireless_submit",
        "narf_wireless_poll",
        "narf_wireless_cancel",
        "narf_wireless_close",
    ] {
        match crate::symbols::resolve(name, None, &denied) {
            Err(crate::symbols::ResolveError::CapMissing(narf_capabilities::CapKind::NetIface)) => {
            }
            _ => {
                return TestResult::Fail(
                    "netif/wireless export resolved without NetIface cap declaration",
                )
            }
        }
        if crate::symbols::resolve(name, None, &allowed).is_err() {
            return TestResult::Fail(
                "netif/wireless export stayed hidden with NetIface cap declaration",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_netif_exports_require_cap);

/// The softMAC exports (ath9k.ko) and the regulatory record: link-time cap
/// gated like their neighbours, bounded to their fields, and the record
/// (NRGD) parses back to the host's active domain, world domain included.
fn smoke_kabi_softmac_exports() -> TestResult {
    use narf_wireless::reg::{db, RegFlags, RegRule, RegulatoryDomain};
    register_all();
    let denied = crate::manifest::Manifest::default();
    for (name, kind) in [
        ("narf_pcie_state", narf_capabilities::CapKind::BusDevice),
        (
            "narf_pci_config_read32",
            narf_capabilities::CapKind::BusDevice,
        ),
        (
            "narf_wireless_regdomain",
            narf_capabilities::CapKind::NetIface,
        ),
    ] {
        match crate::symbols::resolve(name, None, &denied) {
            Err(crate::symbols::ResolveError::CapMissing(missing)) if missing == kind => {}
            _ => return TestResult::Fail("softMAC export resolved without its cap declaration"),
        }
    }
    let mut state = [0u8; 20];
    // SAFETY: live locals; no device context exists for this token.
    let (short, no_state) = unsafe {
        (
            narf_pcie_state(0x5eed, state.as_mut_ptr(), 19),
            narf_pcie_state(0x5eed, state.as_mut_ptr(), state.len()),
        )
    };
    if short != -22 || no_state != -19 {
        return TestResult::Fail("narf_pcie_state accepted an out-of-bounds request");
    }
    let mut word = 0u32;
    // SAFETY: live local; no device context exists for this token.
    let (header, unaligned, beyond, no_cfg) = unsafe {
        (
            narf_pci_config_read32(0x5eed, 0x04, &mut word),
            narf_pci_config_read32(0x5eed, 0x702, &mut word),
            narf_pci_config_read32(0x5eed, 0x1000, &mut word),
            narf_pci_config_read32(0x5eed, 0x70c, &mut word),
        )
    };
    if header != -22 || unaligned != -22 || beyond != -22 || no_cfg != -19 {
        return TestResult::Fail("narf_pci_config_read32 accepted an out-of-bounds read");
    }

    let saved = db::get_domain();
    let domain = RegulatoryDomain {
        country_code: *b"DE",
        rules: alloc::vec![
            RegRule {
                freq_start_mhz: 2400,
                freq_end_mhz: 2483,
                max_bandwidth_mhz: 40,
                max_power_dbm: 20,
                flags: RegFlags::empty(),
                dfs_cac_ms: 0,
            },
            RegRule {
                freq_start_mhz: 5250,
                freq_end_mhz: 5330,
                max_bandwidth_mhz: 80,
                max_power_dbm: 20,
                flags: RegFlags::NO_IR | RegFlags::AUTO_BW,
                dfs_cac_ms: 0,
            },
        ],
    };
    db::set_domain(domain.clone());
    let mut len = 0usize;
    let mut record = [0u8; 64];
    // SAFETY: live locals; a sizing call, then a copy into `record`.
    let (sizing, sized, copied) = unsafe {
        let sizing = narf_wireless_regdomain(core::ptr::null_mut(), 0, &mut len);
        let sized = len;
        (
            sizing,
            sized,
            narf_wireless_regdomain(record.as_mut_ptr(), record.len(), &mut len),
        )
    };
    match saved {
        Some(saved) => db::set_domain(saved),
        None => db::clear_domain(),
    }
    if sizing != -105 || copied != 0 || sized != 12 + 2 * 16 || len != sized {
        return TestResult::Fail("narf_wireless_regdomain sizing is wrong");
    }
    if narf_wireless::reg::parse_domain_record(&record[..len]) != Ok(domain) {
        return TestResult::Fail("narf_wireless_regdomain record differs from the domain");
    }
    // The world domain the database holds before any policy is installed
    // parses as a record, never as a deployment policy.
    let mut world = record;
    world[6..8].copy_from_slice(b"00");
    if narf_wireless::reg::parse_domain_record(&world[..len]).map(|d| d.country_code) != Ok(*b"00")
        || narf_wireless::reg::parse_policy(&world[..len]).is_ok()
    {
        return TestResult::Fail("the world domain's record is not parsed as a record only");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_softmac_exports);

/// Registration is idempotent: a second call must not duplicate entries,
/// because the ABI hash sums over the table and would change.
fn smoke_kabi_register_all_is_idempotent() -> TestResult {
    let before = crate::symbols::export_count();
    let hash_before = crate::symbols::compute_abi_hash();
    register_all();
    if crate::symbols::export_count() != before {
        return TestResult::Fail("register_all duplicated entries on a second call");
    }
    if crate::symbols::compute_abi_hash() != hash_before {
        return TestResult::Fail("ABI hash moved across an idempotent re-registration");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_register_all_is_idempotent);

/// `resolve` must honour an expected CRC: a matching one resolves,
/// a wrong one returns `CrcMismatch` carrying both values, and `None`
/// still resolves (the cap-gating smokes above keep using `None`).
/// The loader always passes `Some` — see `relocator.rs` — so this is
/// the gate a version-skewed module actually hits.
fn smoke_kabi_resolve_honours_crc() -> TestResult {
    crate::symbols::__reset_for_test();
    crate::symbols::export("narf_crc_probe", 0x1234usize, 0xABCD);
    let mf = crate::manifest::Manifest::default();

    if crate::symbols::resolve("narf_crc_probe", Some(0xABCD), &mf).is_err() {
        return TestResult::Fail("resolve with the matching CRC should succeed");
    }
    match crate::symbols::resolve("narf_crc_probe", Some(0x9999), &mf) {
        Err(crate::symbols::ResolveError::CrcMismatch { expected, got }) => {
            if expected != 0xABCD || got != 0x9999 {
                return TestResult::Fail("CrcMismatch carries the wrong CRC values");
            }
        }
        _ => return TestResult::Fail("resolve with a wrong CRC should return CrcMismatch"),
    }
    if crate::symbols::resolve("narf_crc_probe", None, &mf).is_err() {
        return TestResult::Fail("resolve with no expected CRC should succeed");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_resolve_honours_crc);

/// The CRC must track the signature. If it did not, a module built against
/// an old signature would be called with the wrong stack layout instead of
/// being refused — the exact failure MODVERSIONS exists to prevent.
fn smoke_kabi_crc_tracks_signature() -> TestResult {
    let a = crc_for_signature("narf_printk(*const u8,usize,)->i32");
    let same = crc_for_signature("narf_printk(*const u8,usize,)->i32");
    let arg_changed = crc_for_signature("narf_printk(*const u8,u32,)->i32");
    let ret_changed = crc_for_signature("narf_printk(*const u8,usize,)->i64");
    let name_changed = crc_for_signature("narf_printq(*const u8,usize,)->i32");

    if a != same {
        return TestResult::Fail("crc_for_signature is not deterministic");
    }
    if a == arg_changed || a == ret_changed || a == name_changed {
        return TestResult::Fail("crc_for_signature collided on a changed signature");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_crc_tracks_signature);

/// The ABI hash must be derived from the table, not a constant — otherwise
/// it cannot catch the "wrong kernel" case it exists for.
fn smoke_kabi_abi_hash_follows_the_table() -> TestResult {
    // Start from the boot state. Several unrelated smokes call
    // `set_kernel_abi(0)` after resetting, so whether the published hash
    // matches the table depends on what ran before this — asserting on
    // ambient global state made this smoke order-dependent, and it failed in
    // CI for that reason rather than for anything about the hash.
    crate::symbols::__reset_for_test();

    let before = crate::symbols::compute_abi_hash();
    if before == 0 {
        return TestResult::Fail("ABI hash is zero over a non-empty export table");
    }
    if crate::symbols::kernel_abi() != before {
        return TestResult::Fail("published kernel_abi does not match the current table");
    }

    // Adding a symbol must move it.
    crate::symbols::export("narf_kabi_smoke_probe", 0xDEAD_BEEF, 0x1234_5678);
    let after = crate::symbols::compute_abi_hash();

    // Restores the boot surface, dropping the probe.
    crate::symbols::__reset_for_test();
    crate::symbols::set_kernel_abi(crate::symbols::compute_abi_hash());

    if after == before {
        return TestResult::Fail("ABI hash did not change when an export was added");
    }
    if crate::symbols::compute_abi_hash() != before {
        return TestResult::Fail("reset did not restore the boot export surface");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_abi_hash_follows_the_table);

/// A reset restores the boot surface, and the stack-protector pair the frame
/// registers is part of it: every `.ko` with a protected function needs it.
fn smoke_kabi_reset_keeps_runtime_exports() -> TestResult {
    crate::symbols::__reset_for_test();
    let mf = crate::manifest::Manifest::default();
    for (name, crc) in RUNTIME_EXPORTS
        .into_iter()
        .zip([STACK_CHK_GUARD_CRC, STACK_CHK_FAIL_CRC])
    {
        if crate::symbols::resolve(name, Some(crc), &mf).is_err() {
            return TestResult::Fail("reset dropped a stack-protector export");
        }
    }
    // cargo-narf stamps the table's own hash into a `.ko` at build time.
    if crate::symbols::compute_abi_hash() != table_hash() {
        return TestResult::Fail("the kernel's ABI hash is not the export table's");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_reset_keeps_runtime_exports);

/// `narf_printk` must reject rather than dereference bad input — a module
/// passing a null pointer is a bug to report, not a kernel fault.
fn smoke_kabi_printk_rejects_bad_input() -> TestResult {
    // SAFETY: deliberately passing the arguments the function documents as
    // rejected; neither is dereferenced.
    let null = unsafe { narf_printk(core::ptr::null(), 8) };
    // SAFETY: the pointer is valid; the zero length is what is under test.
    let zero = unsafe { narf_printk(b"x".as_ptr(), 0) };
    // 0x80 is a continuation byte with no lead byte — not valid UTF-8.
    let bad: [u8; 2] = [0x80, 0x80];
    // SAFETY: `bad` names 2 readable bytes for the duration of the call.
    let invalid = unsafe { narf_printk(bad.as_ptr(), bad.len()) };

    if null == -22 && zero == -22 && invalid == -22 {
        TestResult::Pass
    } else {
        TestResult::Fail("narf_printk accepted input it documents as invalid")
    }
}
kernel_test_in!("modules/kabi", smoke_kabi_printk_rejects_bad_input);

/// Inside an export the kernel's memory is allocated, whichever module called;
/// what the module itself gets is still its own, and so is what its callback
/// allocates when the export calls back.
fn smoke_kabi_crossing_allocates_for_the_kernel() -> TestResult {
    use narf_lib::assert::current_domain;
    use narf_lib::id::DomainId;

    let scope = crate::domain::enter(DomainId::SCRATCH);
    let (inside, callback, back) = {
        let _crossing = KabiCrossing::enter();
        let inside = (current_domain(), caller_domain());
        let nested = crate::domain::enter(DomainId::SCRATCH);
        let callback = current_domain();
        crate::domain::exit(nested);
        (inside, callback, current_domain())
    };
    let after = current_domain();
    crate::domain::exit(scope);
    let frame = {
        let _crossing = KabiCrossing::enter();
        (current_domain(), caller_domain())
    };
    if inside != (DomainId::FRAME, DomainId::SCRATCH) || back != DomainId::FRAME {
        return TestResult::Fail("an export allocates from the module that called it");
    }
    if callback != DomainId::SCRATCH {
        return TestResult::Fail("a callback from an export allocates kernel memory");
    }
    if after != DomainId::SCRATCH {
        return TestResult::Fail("a module allocates kernel memory after an export");
    }
    if frame != (DomainId::FRAME, DomainId::FRAME) || current_domain() != DomainId::FRAME {
        return TestResult::Fail("an export called by the kernel left something behind");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_crossing_allocates_for_the_kernel);

/// The heap pair must round-trip, including the layouts it documents as
/// rejected. A module calls it from its domain's scope, so this does too: from
/// FRAME it is refused (`smoke_kabi_kmalloc_refuses_without_fallback`).
fn smoke_kabi_kmalloc_round_trip() -> TestResult {
    let scope = crate::domain::enter(narf_lib::id::DomainId::SCRATCH);
    let result = kmalloc_round_trip_in_scope();
    crate::domain::exit(scope);
    result
}

fn kmalloc_round_trip_in_scope() -> TestResult {
    // Zero size and a non-power-of-two alignment are both invalid layouts.
    // SAFETY: no allocation is performed for either.
    let zero = unsafe { narf_kmalloc(0, 8) };
    // SAFETY: as above.
    let bad_align = unsafe { narf_kmalloc(64, 3) };
    // SAFETY: null is documented as a no-op.
    unsafe { narf_kfree(core::ptr::null_mut(), 64, 8) };
    if !zero.is_null() || !bad_align.is_null() {
        return TestResult::Fail("narf_kmalloc accepted an invalid layout");
    }

    // SAFETY: valid layout.
    let p = unsafe { narf_kmalloc(64, 8) };
    if p.is_null() {
        return TestResult::Fail("narf_kmalloc(64, 8) returned null");
    }
    // SAFETY: `p` names 64 writable bytes just allocated.
    unsafe { core::ptr::write_bytes(p, 0xA5, 64) };
    // SAFETY: `p` came from `narf_kmalloc` with exactly this layout.
    let readback = unsafe { *p };
    // SAFETY: as above; freed exactly once.
    unsafe { narf_kfree(p, 64, 8) };
    if readback != 0xA5 {
        return TestResult::Fail("kmalloc'd memory did not hold what was written");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_kmalloc_round_trip);

/// `narf_register_pci_driver` must register a module driver's match in the
/// bus registry and wire its probe thunk through the trampoline. This is the
/// unit-level half of the e1000-as-a-`.ko` proof: the full `.ko` load path is
/// exercised by the loader e2e smoke, but the registration mechanism the
/// export funnels into is proven here without any hardware.
///
/// A unique, device-free `(vendor, device)` is used so the entry is harmless
/// if left registered (no such device exists, so the trampoline never fires
/// against a real probe walk).
extern "C" fn kabi_smoke_probe_thunk(_dev_token: u64, _reserved: u64) -> i32 {
    -38 // -ENOSYS: this synthetic match deliberately declines probing.
}

fn smoke_kabi_register_pci_driver_round_trips() -> TestResult {
    const VENDOR: u16 = 0xFEED;
    const DEVICE: u16 = 0xFACE;
    let name = b"narf-kabi-smoke-drv";

    // Outside any module init/gate context the registration would be
    // attributed to owner 0 and never swept on unload: refused (#4018).
    crate::symbols::set_init_context(crate::symbols::KERNEL_MODULE_ID);
    // SAFETY: `name` names its bytes; the thunk is a valid fn pointer.
    let unowned = unsafe {
        narf_register_pci_driver(
            name.as_ptr(),
            name.len(),
            VENDOR,
            DEVICE,
            kabi_smoke_probe_thunk as usize,
        )
    };
    if unowned != -13 {
        return TestResult::Fail("owner-0 narf_register_pci_driver was not refused");
    }
    // Register as a module would: inside its init-attribution context.
    let owner = crate::symbols::alloc_module_id();
    crate::symbols::set_init_context(owner);

    // SAFETY: `name` names its bytes for the call; the thunk pointer is a
    // valid `extern "C"` fn for the program's lifetime.
    let rc = unsafe {
        narf_register_pci_driver(
            name.as_ptr(),
            name.len(),
            VENDOR,
            DEVICE,
            kabi_smoke_probe_thunk as usize,
        )
    };
    crate::symbols::set_init_context(crate::symbols::KERNEL_MODULE_ID);
    if rc != 0 {
        return TestResult::Fail("narf_register_pci_driver rejected a valid registration");
    }

    // A null probe is -EINVAL and must NOT register anything.
    // SAFETY: documented invalid input; nothing is dereferenced.
    let bad = unsafe { narf_register_pci_driver(name.as_ptr(), name.len(), VENDOR, DEVICE, 0) };
    if bad != -22 {
        return TestResult::Fail("narf_register_pci_driver accepted a null probe");
    }

    // The match is now in the bus registry under the interned name.
    let present = narf_bus::registered_pci_drivers().into_iter().any(|m| {
        m.name == "narf-kabi-smoke-drv"
            && m.kind
                == narf_bus::MatchKind::VendorDevice {
                    vendor: VENDOR,
                    device: DEVICE,
                }
    });
    if !present {
        return TestResult::Fail("module match did not appear in the bus registry");
    }

    // The trampoline records the exact module thunk supplied above.
    match narf_bus::driver_match::__module_thunk_for_test(VENDOR, DEVICE) {
        Some(f) => {
            if f(0, 0) != -38 {
                return TestResult::Fail("registered thunk did not reach the module probe");
            }
        }
        None => return TestResult::Fail("module thunk was not recorded for dispatch"),
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_register_pci_driver_round_trips);

/// `narf_register_usb_driver` validates its C arguments itself and forwards a
/// well-formed match to the USB registry's `narf_bus::module_usb` host. The
/// registry side (dedup, `-EBUSY`, unload sweep, match selection) is proven
/// by `drivers/usb/class-registry`; this pins the export's own contract.
fn smoke_kabi_register_usb_driver_validates_and_forwards() -> TestResult {
    const VP: u16 = 1; // MATCH_VENDOR_PRODUCT
    let name = b"narf-kabi-usb-smoke";
    let probe = kabi_smoke_probe_thunk as usize;
    // SAFETY: `name` names its bytes for each call; nothing else is read.
    let call = |n: *const u8, len: usize, flags: u16, vendor: u16, p: usize| unsafe {
        narf_register_usb_driver(n, len, flags, vendor, 0xFACE, 0, 0, 0, p)
    };
    if call(core::ptr::null(), name.len(), VP, 0xFEED, probe) != -22
        || call(name.as_ptr(), 0, VP, 0xFEED, probe) != -22
        || call(name.as_ptr(), name.len(), VP, 0xFEED, 0) != -22
    {
        return TestResult::Fail("narf_register_usb_driver accepted a null name or probe");
    }
    if call(name.as_ptr(), name.len(), 0, 0xFEED, probe) != -22
        || call(name.as_ptr(), name.len(), 0x8000, 0xFEED, probe) != -22
        || call(name.as_ptr(), name.len(), VP, 0, probe) != -22
    {
        return TestResult::Fail("narf_register_usb_driver accepted bad match flags or VID 0");
    }
    let bad_utf8 = [0xFFu8, 0xFE];
    if call(bad_utf8.as_ptr(), bad_utf8.len(), VP, 0xFEED, probe) != -22 {
        return TestResult::Fail("narf_register_usb_driver accepted a non-UTF-8 name");
    }
    // Owner-0 registration is refused; register inside an init context.
    if call(name.as_ptr(), name.len(), VP, 0xFEED, probe) != -13 {
        return TestResult::Fail("owner-0 narf_register_usb_driver was not refused");
    }
    let owner_id = crate::symbols::alloc_module_id();
    crate::symbols::set_init_context(owner_id);
    let rc = call(name.as_ptr(), name.len(), VP, 0xFEED, probe);
    crate::symbols::set_init_context(crate::symbols::KERNEL_MODULE_ID);
    let owner = owner_id.0;
    narf_bus::module_usb::unregister_module_usb_drivers(owner);
    narf_bus::module_sdio::unregister_module_sdio_drivers(owner);
    narf_bus::module_dt::unregister_module_dt_drivers(owner);
    match rc {
        0 => TestResult::Pass,
        -19 => TestResult::Skip("no USB stack registered a module host in this build"),
        _ => TestResult::Fail("narf_register_usb_driver rejected a valid registration"),
    }
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_register_usb_driver_validates_and_forwards
);

/// The USB datapath exports reject malformed arguments before reaching the
/// USB stack, and a token no probe context was minted for is `-ENODEV`
/// (never another module's device). `0x55 << 56` is the USB token tag.
fn smoke_kabi_usb_datapath_validates_arguments() -> TestResult {
    const UNKNOWN: u64 = (0x55u64 << 56) | 0xFEFE;
    let mut urb = 0u64;
    let mut n = 0usize;
    let mut buf = [0u8; 64];
    let setup = [0x80u8, 0x06, 0, 1, 0, 0, 18, 0];
    let eps = [0x81u8];
    let mut port_out = 0u32;
    // What goes with a frame, with the end of a stream, and with neither.
    let (frame, ended, odd) = ([1u64, 0, 0], [1u64, 0, 2], [1u64, 0, 4]);
    // A payload header of three bytes, and a USB frame that there is none of.
    let (header, late) = ([3u8, 0x80, 0], [0u64, 2048]);
    // SAFETY: every pointer below is either null (to prove rejection) or
    // names live, correctly sized local storage; callbacks are 0.
    let rejected = unsafe {
        narf_usb_poll(UNKNOWN, 1, buf.as_mut_ptr(), buf.len(), core::ptr::null_mut()) == -22
            && narf_usb_poll(UNKNOWN, 1, core::ptr::null_mut(), 8, &mut n) == -22
            && narf_usb_wait(UNKNOWN, 1, 0) == -22
            && narf_usb_wait(UNKNOWN, 1, 2_000_000_000) == -22
            && narf_usb_autopm_get(UNKNOWN, 0, 0, core::ptr::null_mut()) == -22
            && narf_usb_needs_remote_wakeup(UNKNOWN, 2) == -22
            && narf_usb_config_descriptor(UNKNOWN, buf.as_mut_ptr(), 1 << 20, &mut n) == -22
            && narf_usb_control(UNKNOWN, core::ptr::null(), core::ptr::null(), 0, 0, 0, &mut urb) == -22
            && narf_usb_control(UNKNOWN, setup.as_ptr(), core::ptr::null(), 4, 0, 0, &mut urb) == -22
            && narf_usb_control_msg(UNKNOWN, core::ptr::null(), core::ptr::null(), 0, 9, 0, 0, &mut urb) == -22
            && narf_usb_control_msg(UNKNOWN, setup.as_ptr(), core::ptr::null(), 4, 9, 0, 0, &mut urb) == -22
            // IN endpoint with a data pointer, OUT endpoint without one.
            && narf_usb_submit(UNKNOWN, 0x81, buf.as_ptr(), 8, 0, 0, &mut urb) == -22
            && narf_usb_submit(UNKNOWN, 0x02, core::ptr::null(), 8, 0, 0, &mut urb) == -22
            && narf_usb_submit(UNKNOWN, 0x81, core::ptr::null(), 0, 0, 0, &mut urb) == -22
            && narf_usb_configure(UNKNOWN, eps.as_ptr(), 0, 0, 0, &mut urb) == -22
            && narf_usb_configure(UNKNOWN, eps.as_ptr(), 1, 0, 0, core::ptr::null_mut()) == -22
            && narf_usb_serial_register(UNKNOWN, 1, 0, 0, core::ptr::null_mut()) == -22
            && narf_usb_serial_tx(UNKNOWN, 0, buf.as_mut_ptr(), 0, &mut n) == -22
            && narf_usb_serial_rx(UNKNOWN, 0, core::ptr::null(), 4) == -22
            && narf_usb_set_interface(UNKNOWN, 1, 1, 0, 0, core::ptr::null_mut()) == -22
            && narf_usb_video_register(UNKNOWN, 1, 0, 0, &mut port_out) == -22
            && narf_usb_video_register(UNKNOWN, 1, 1, 0, core::ptr::null_mut()) == -22
            && narf_usb_video_request(UNKNOWN, 0, core::ptr::null_mut()) == -22
            && narf_usb_video_frame(UNKNOWN, 0, core::ptr::null(), buf.as_ptr(), 4) == -22
            && narf_usb_video_frame(UNKNOWN, 0, frame.as_ptr(), core::ptr::null(), 4) == -22
            && narf_usb_video_frame(UNKNOWN, 0, frame.as_ptr(), buf.as_ptr(), 0) == -22
            && narf_usb_video_frame(UNKNOWN, 0, ended.as_ptr(), buf.as_ptr(), 4) == -22
            && narf_usb_video_frame(UNKNOWN, 0, odd.as_ptr(), buf.as_ptr(), 4) == -22
            && narf_usb_video_header(UNKNOWN, 0, core::ptr::null(), header.as_ptr(), 3) == -22
            && narf_usb_video_header(UNKNOWN, 0, frame.as_ptr(), core::ptr::null(), 3) == -22
            && narf_usb_video_header(UNKNOWN, 0, frame.as_ptr(), header.as_ptr(), 2) == -22
            && narf_usb_video_header(UNKNOWN, 0, late.as_ptr(), header.as_ptr(), 3) == -22
            && narf_usb_video_log(UNKNOWN, 0, 1, core::ptr::null(), 4) == -22
            && narf_usb_video_log(UNKNOWN, 0, 1, b"line".as_ptr(), 0) == -22
            && narf_usb_video_log(UNKNOWN, 0, 1, b"\xff".as_ptr(), 1) == -22
            && narf_usb_video_stats(UNKNOWN, 0, core::ptr::null(), 15) == -22
            && narf_usb_video_stats(UNKNOWN, 0, [0; 15].as_ptr(), 14) == -22
            && narf_usb_video_ctrl_data(UNKNOWN, 0, 1, core::ptr::null_mut(), 2) == -22
            && narf_usb_video_ctrl_data(UNKNOWN, 0, 1, buf.as_mut_ptr(), 0) == -22
            && narf_usb_video_ctrl_data(UNKNOWN, 0, 1, buf.as_mut_ptr(), 4097) == -22
            && narf_usb_video_ctrl_request(UNKNOWN, 0, core::ptr::null_mut()) == -22
            && narf_usb_video_ctrl_done(UNKNOWN, 0, 1, 0, core::ptr::null(), 2) == -22
            && narf_usb_video_ctrl_done(UNKNOWN, 0, 1, 0, buf.as_ptr(), 4097) == -22
    };
    if !rejected {
        return TestResult::Fail("a USB datapath export accepted a malformed argument");
    }
    let mut port = 0u32;
    let mut request = [0u32; 4];
    let mut ctrl_request = [0u32; 6];
    // A registration event that is never called: no context exists.
    extern "C" fn event(_: u64) -> i32 {
        0
    }
    // SAFETY: as above; all arguments are well formed.
    let unknown = unsafe {
        [
            narf_usb_config_descriptor(UNKNOWN, buf.as_mut_ptr(), buf.len(), &mut n),
            narf_usb_control(
                UNKNOWN,
                setup.as_ptr(),
                core::ptr::null(),
                0,
                0,
                0,
                &mut urb,
            ),
            narf_usb_control_msg(
                UNKNOWN,
                setup.as_ptr(),
                core::ptr::null(),
                0,
                5000,
                0,
                0,
                &mut urb,
            ),
            narf_usb_submit(UNKNOWN, 0x81, core::ptr::null(), 8, 0, 0, &mut urb),
            narf_usb_configure(UNKNOWN, eps.as_ptr(), 1, 0, 0, &mut urb),
            narf_usb_poll(UNKNOWN, 1, buf.as_mut_ptr(), buf.len(), &mut n),
            narf_usb_cancel(UNKNOWN, 1),
            narf_usb_wait(UNKNOWN, 1, 1_000_000),
            narf_usb_autopm_get(UNKNOWN, 0, 0, &mut urb),
            narf_usb_autopm_put(UNKNOWN),
            narf_usb_needs_remote_wakeup(UNKNOWN, 1),
            narf_usb_serial_register(UNKNOWN, 1, 0, 0, &mut port),
            narf_usb_set_interface(UNKNOWN, 1, 1, 0, 0, &mut urb),
            narf_usb_video_register(UNKNOWN, 1, event as usize, 0, &mut port),
            narf_usb_video_request(UNKNOWN, 0, request.as_mut_ptr()),
            narf_usb_video_done(UNKNOWN, 0, 1, 0),
            narf_usb_video_frame(UNKNOWN, 0, frame.as_ptr(), buf.as_ptr(), buf.len()),
            narf_usb_video_header(UNKNOWN, 0, frame.as_ptr(), header.as_ptr(), header.len()),
            narf_usb_video_log(UNKNOWN, 0, 1, b"line".as_ptr(), 4),
            narf_usb_video_stats(UNKNOWN, 0, [0; 15].as_ptr(), 15),
            narf_usb_frame_number(UNKNOWN),
            narf_usb_video_ctrl_data(UNKNOWN, 0, 1, buf.as_mut_ptr(), 2),
            narf_usb_video_ctrl_request(UNKNOWN, 0, ctrl_request.as_mut_ptr()),
            narf_usb_video_ctrl_done(UNKNOWN, 0, 1, 0, buf.as_ptr(), 2),
        ]
    };
    if unknown.iter().any(|&rc| rc != -19) {
        return TestResult::Fail("a USB datapath export reached a device with no probe context");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_usb_datapath_validates_arguments);

/// The block exports reject malformed arguments, refuse a device the caller
/// holds no probe context for (`-ENODEV`, so no disk is published), and
/// refuse a copy outside a running request.
fn smoke_kabi_block_datapath_validates_arguments() -> TestResult {
    extern "C" fn request(_: u64, _: u64, _: u32, _: u64, _: u32) -> i32 {
        0
    }
    const UNKNOWN: u64 = 0xB10C_FEFE;
    let name = b"mblkkabi0";
    let geometry = [512u64, 64, 8, 0];
    let cb = request as usize;
    // SAFETY: every pointer is null (to prove rejection) or names live,
    // correctly sized local storage; the callback is a valid C fn.
    let rejected = unsafe {
        narf_blk_register(UNKNOWN, core::ptr::null(), 4, geometry.as_ptr(), cb, 0) == -22
            && narf_blk_register(UNKNOWN, name.as_ptr(), 0, geometry.as_ptr(), cb, 0) == -22
            && narf_blk_register(UNKNOWN, name.as_ptr(), 64, geometry.as_ptr(), cb, 0) == -22
            && narf_blk_register(UNKNOWN, name.as_ptr(), name.len(), core::ptr::null(), cb, 0)
                == -22
            && narf_blk_register(UNKNOWN, name.as_ptr(), name.len(), geometry.as_ptr(), 0, 0) == -22
            && narf_blk_copy_in(UNKNOWN, 1, 1, 0, usize::MAX, 2) == -22
            && narf_blk_copy_out(UNKNOWN, 1, 1, 0, 0, 512) == -22
            && narf_blk_copy_in(UNKNOWN, 1, 1, 0, 0, 512) == -22
            && narf_blk_fill(UNKNOWN, 1, 0, core::ptr::null(), 512) == -22
            && narf_blk_fetch(UNKNOWN, 1, 0, core::ptr::null_mut(), 512) == -22
            && narf_blk_fill(UNKNOWN, 1, usize::MAX, geometry.as_ptr().cast(), 2) == -22
            && narf_blk_fetch(UNKNOWN, 1, 0, [0u8; 8].as_mut_ptr(), 8) == -22
    };
    if !rejected {
        return TestResult::Fail("a block datapath export accepted a malformed argument");
    }
    // SAFETY: as above; all arguments are well formed.
    let unknown =
        unsafe { narf_blk_register(UNKNOWN, name.as_ptr(), name.len(), geometry.as_ptr(), cb, 0) };
    let published = narf_block::block_devices()
        .iter()
        .any(|d| d.name == "mblkkabi0");
    if unknown != -19 || published {
        return TestResult::Fail("narf_blk_register published a disk with no probe context");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_block_datapath_validates_arguments
);

/// The PCI-identity, plain-MSI, ASPM and mapped-DMA exports reject malformed
/// arguments before touching any context, and an unknown device token gets
/// `-ENODEV`, never a grant. The bus bridges' positive paths are covered
/// against a synthetic function in `bus/module-pci`.
fn smoke_kabi_pci_ext_exports_validate_arguments() -> TestResult {
    const UNKNOWN: u64 = (0x56u64 << 56) | 0xFEFE;
    let mut rec = [0u8; 16];
    let (mut count, mut base, mut prev) = (0u16, 0u16, 0u16);
    let (mut addr, mut data) = (0u64, 0u32);
    let (mut cpu, mut bus, mut len) = (0usize, 0u64, 0usize);
    // SAFETY: every pointer is null (to prove rejection) or names live,
    // correctly sized local storage.
    let ok = unsafe {
        narf_pci_identity(UNKNOWN, core::ptr::null_mut(), 16) == -22
            && narf_pci_identity(UNKNOWN, rec.as_mut_ptr(), 15) == -22
            && narf_pci_identity(UNKNOWN, rec.as_mut_ptr(), 16) == -19
            && narf_msi_enable(
                UNKNOWN,
                1,
                core::ptr::null_mut(),
                &mut base,
                &mut addr,
                &mut data,
            ) == -22
            && narf_msi_enable(UNKNOWN, 3, &mut count, &mut base, &mut addr, &mut data) == -22
            && narf_msi_enable(UNKNOWN, 1, &mut count, &mut base, &mut addr, &mut data) == -19
            && narf_msi_set_enabled(UNKNOWN, 2) == -22
            && narf_msi_set_enabled(UNKNOWN, 1) == -19
            && narf_pcie_aspm(UNKNOWN, 0, core::ptr::null_mut()) == -22
            && narf_pcie_aspm(UNKNOWN, 0, &mut prev) == -19
            && narf_dma_alloc_mapped(UNKNOWN, 4096, 32, core::ptr::null_mut(), &mut bus, &mut len)
                == 0
            && narf_dma_alloc_mapped(UNKNOWN, 4096, 32, &mut cpu, &mut bus, &mut len) == 0
    };
    if !ok || cpu != 0 || count != 0 {
        return TestResult::Fail("a PCI extension export accepted a malformed argument or token");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_pci_ext_exports_validate_arguments
);

/// `narf_bar_len` refuses a null output and a token with no device context
/// (the owned-handle cases are `bus/module-pci`'s).
fn smoke_kabi_bar_len_validates_arguments() -> TestResult {
    const UNKNOWN: u64 = (0x56u64 << 56) | 0xFEFF;
    let mut len = 0x5a5a_u64;
    // SAFETY: the pointer is null (to prove rejection) or names a live local.
    let ok = unsafe {
        narf_bar_len(UNKNOWN, 1, core::ptr::null_mut()) == -22
            && narf_bar_len(UNKNOWN, 1, &mut len) == -22
            && narf_bar_len(UNKNOWN, 0, &mut len) == -22
    };
    if !ok || len != 0x5a5a {
        return TestResult::Fail("narf_bar_len accepted a null output or an unknown token");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_bar_len_validates_arguments);

/// Device-bound additions need their manifest cap to resolve, and so do
/// entropy and the firmware's tables; the ambient services
/// ([`AMBIENT_EXPORTS`]) need none.
fn smoke_kabi_pci_ext_and_runtime_exports_cap_gating() -> TestResult {
    use narf_capabilities::CapKind;
    register_all();
    let denied = crate::manifest::Manifest::default();
    for (name, kind) in [
        ("narf_pci_identity", CapKind::BusDevice),
        ("narf_msi_enable", CapKind::BusDevice),
        ("narf_msi_set_enabled", CapKind::BusDevice),
        ("narf_pcie_aspm", CapKind::BusDevice),
        ("narf_dma_alloc_mapped", CapKind::DmaBuffer),
        ("narf_firmware_signed", CapKind::Firmware),
        ("narf_random_bytes", CapKind::Rng),
        ("narf_smbios_read", CapKind::Firmware),
    ] {
        match crate::symbols::resolve(name, None, &denied) {
            Err(crate::symbols::ResolveError::CapMissing(k)) if k == kind => {}
            _ => return TestResult::Fail("a gated export resolved without its cap"),
        }
    }
    for name in ["narf_udelay", "narf_module_param"] {
        if crate::symbols::resolve(name, None, &denied).is_err() {
            return TestResult::Fail("a runtime service export required a cap");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_pci_ext_and_runtime_exports_cap_gating
);

/// The runtime services: bounded delay, entropy that fills (or refuses and
/// zeroes), and an SMBIOS read whose pieces reassemble the table.
fn smoke_kabi_runtime_services_behave() -> TestResult {
    // SAFETY: argument-only calls.
    let delay_ok = unsafe {
        narf_udelay(0) == -22 && narf_udelay(1_000_000_001) == -22 && narf_udelay(10_000) == 0
    };
    if !delay_ok {
        return TestResult::Fail("narf_udelay bounds or short delay misbehaved");
    }

    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    // SAFETY: each buffer names its length in writable bytes; the null and
    // oversized calls are the rejected forms.
    let (rc_a, rc_b, null, big) = unsafe {
        (
            narf_random_bytes(a.as_mut_ptr(), a.len()),
            narf_random_bytes(b.as_mut_ptr(), b.len()),
            narf_random_bytes(core::ptr::null_mut(), 8),
            narf_random_bytes(a.as_mut_ptr(), 4097),
        )
    };
    if null != -22 || big != -22 {
        return TestResult::Fail("narf_random_bytes accepted a null or oversized buffer");
    }
    match (rc_a, rc_b) {
        (0, 0) if a != b && a.iter().any(|&x| x != 0) => {}
        (-11, _) | (_, -11) if a.iter().all(|&x| x == 0) || b.iter().all(|&x| x == 0) => {}
        _ => return TestResult::Fail("narf_random_bytes neither filled distinctly nor refused"),
    }

    let mut total = 0usize;
    // SAFETY: sizing call (null buffer, zero length) with live `total`.
    let rc = unsafe { narf_smbios_read(0, core::ptr::null_mut(), 0, &mut total) };
    match narf_firmware_smbios::boot_table() {
        None if rc == -61 => {}
        Some(table) if rc == 0 && total == table.bytes().len() => {
            let mut whole = alloc::vec![0u8; total];
            let split = total / 2;
            // SAFETY: `whole` names `total` writable bytes; the two reads
            // cover `[0, split)` and `[split, total)`.
            let (r1, r2, past) = unsafe {
                (
                    narf_smbios_read(0, whole.as_mut_ptr(), split, &mut total),
                    narf_smbios_read(
                        split,
                        whole[split..].as_mut_ptr(),
                        total - split,
                        &mut total,
                    ),
                    narf_smbios_read(total + 1, whole.as_mut_ptr(), 0, &mut total),
                )
            };
            if r1 != 0 || r2 != 0 || past != -22 || whole.as_slice() != table.bytes() {
                return TestResult::Fail("narf_smbios_read pieces do not reassemble the table");
            }
        }
        _ => return TestResult::Fail("narf_smbios_read disagrees with the boot SMBIOS table"),
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_runtime_services_behave);

// ── narf_pci_command (mt76.ko) ─────────────────────────────────────────

/// `narf_pci_command` refuses a null output, bits outside decode/mastering/
/// INTx, and a token with no device context, and needs `BusDevice` to link.
fn smoke_kabi_pci_command_validates_arguments() -> TestResult {
    use narf_capabilities::CapKind;
    const UNKNOWN: u64 = (0x56u64 << 56) | 0xFF00;
    let mut command = 0x5a5a_u16;
    // SAFETY: the pointer is null (to prove rejection) or names a live local.
    let ok = unsafe {
        narf_pci_command(UNKNOWN, 0, 0, core::ptr::null_mut()) == -22
            && narf_pci_command(UNKNOWN, 0x1, 0, &mut command) == -22
            && narf_pci_command(UNKNOWN, 0, 0x100, &mut command) == -22
            && narf_pci_command(UNKNOWN, 0x4, 0x2, &mut command) == -19
            && narf_pci_command(UNKNOWN, 0, 0, &mut command) == -19
    };
    if !ok || command != 0x5a5a {
        return TestResult::Fail("narf_pci_command accepted a malformed argument or token");
    }
    register_all();
    let denied = crate::manifest::Manifest::default();
    match crate::symbols::resolve("narf_pci_command", None, &denied) {
        Err(crate::symbols::ResolveError::CapMissing(CapKind::BusDevice)) => TestResult::Pass,
        _ => TestResult::Fail("narf_pci_command resolved without BusDevice"),
    }
}
kernel_test_in!("modules/kabi", smoke_kabi_pci_command_validates_arguments);

// ── Device-specific PCI configuration window (brcmfmac.ko) ─────────────

/// The config-window write and the Command export refuse a null output, an
/// out-of-window or unaligned offset, a Command bit outside
/// decode/master/INTx-disable and a token with no device context, and
/// resolve only with the BusDevice cap.
/// The owned-context write policy is `bus`'s
/// `smoke_module_pci_cfg_window_validates`.
fn smoke_kabi_pci_cfg_window_exports_validate() -> TestResult {
    use narf_capabilities::CapKind;
    const UNKNOWN: u64 = (0x58u64 << 56) | 0xFEFF;
    let mut command = 0x5a5au16;
    // SAFETY: each pointer is null (to prove rejection) or names a live local.
    let ok = unsafe {
        narf_pci_config_write32(UNKNOWN, 0x10, 0) == -22
            && narf_pci_config_write32(UNKNOWN, 0x100, 0) == -22
            && narf_pci_config_write32(UNKNOWN, 0x81, 0) == -22
            && narf_pci_config_write32(UNKNOWN, 0x80, 0) == -19
            && narf_pci_command(UNKNOWN, 0, 0, core::ptr::null_mut()) == -22
            && narf_pci_command(UNKNOWN, 0x1, 0, &mut command) == -22
            && narf_pci_command(UNKNOWN, 0, 0x4, &mut command) == -19
    };
    if !ok || command != 0x5a5a {
        return TestResult::Fail("a PCI config-window export accepted a malformed argument");
    }
    register_all();
    let denied = crate::manifest::Manifest::default();
    for name in ["narf_pci_config_write32", "narf_pci_command"] {
        match crate::symbols::resolve(name, None, &denied) {
            Err(crate::symbols::ResolveError::CapMissing(CapKind::BusDevice)) => {}
            _ => return TestResult::Fail("a PCI config-window export resolved without BusDevice"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_pci_cfg_window_exports_validate);

// ── narf_firmware_signer (iwlwifi.ko) ──────────────────────────────────

/// `narf_firmware_signer` refuses a null or short output before any lookup,
/// answers `-EBADF` for a handle the caller does not hold, and needs the
/// `Firmware` cap to link.
fn smoke_kabi_firmware_signer_validates_arguments() -> TestResult {
    use narf_capabilities::CapKind;
    let mut key = [0x5au8; 32];
    // SAFETY: the pointer is null (to prove rejection) or names 32 bytes.
    let ok = unsafe {
        narf_firmware_signer(1, core::ptr::null_mut(), 32) == -22
            && narf_firmware_signer(1, key.as_mut_ptr(), 31) == -22
            && narf_firmware_signer(u64::MAX, key.as_mut_ptr(), 32) == -9
    };
    if !ok || key != [0x5a; 32] {
        return TestResult::Fail("narf_firmware_signer accepted a malformed output or handle");
    }
    register_all();
    let denied = crate::manifest::Manifest::default();
    match crate::symbols::resolve("narf_firmware_signer", None, &denied) {
        Err(crate::symbols::ResolveError::CapMissing(CapKind::Firmware)) => TestResult::Pass,
        _ => TestResult::Fail("narf_firmware_signer resolved without the Firmware cap"),
    }
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_firmware_signer_validates_arguments
);

// ── CPUFreq driver family (tracker #2932, phase 1) ────────────────────

/// `narf_register_cpufreq_driver` refuses a null/empty/non-UTF-8
/// name, an unknown kind, and a null required callback — all
/// `-EINVAL`, before any registry state changes.
fn smoke_kabi_cpufreq_register_validates_arguments() -> TestResult {
    let name = b"amd-pstate";
    let bad_utf8 = [0xffu8, 0xfe];
    // SAFETY: each pointer names its byte length for the call (or is
    // null, to prove rejection); the callback addresses are non-zero
    // only in the arms that must not reach the registry.
    let ok = unsafe {
        narf_register_cpufreq_driver(core::ptr::null(), 0, 1, 1, 1, 0, 0, 0, 0) == -22
            && narf_register_cpufreq_driver(name.as_ptr(), 0, 1, 1, 1, 0, 0, 0, 0) == -22
            && narf_register_cpufreq_driver(bad_utf8.as_ptr(), bad_utf8.len(), 1, 1, 1, 0, 0, 0, 0)
                == -22
            && narf_register_cpufreq_driver(name.as_ptr(), name.len(), 3, 1, 1, 0, 0, 0, 0) == -22
            && narf_register_cpufreq_driver(name.as_ptr(), name.len(), 1, 0, 1, 0, 0, 0, 0) == -22
            && narf_register_cpufreq_driver(name.as_ptr(), name.len(), 1, 1, 0, 0, 0, 0, 0) == -22
    };
    if !ok {
        return TestResult::Fail("narf_register_cpufreq_driver accepted a malformed argument");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_cpufreq_register_validates_arguments
);

/// `narf_rdmsr_safe` / `narf_cpuid` refuse a null `out` pointer
/// (`-EINVAL`) before touching hardware; `narf_wrmsr_safe` has no
/// pointer to validate. The `-EIO` fault path is exercised by the
/// built-in cpufreq stack itself (BIOS-locked MSRs at bring-up),
/// not by a smoke that would deliberately fault a probe.
fn smoke_kabi_cpufreq_accessors_validate_arguments() -> TestResult {
    let mut regs = [0u32; 4];
    // SAFETY: the pointers are null (to prove rejection) or name
    // real storage.
    let ok = unsafe {
        narf_rdmsr_safe(0x771, core::ptr::null_mut()) == -22
            && narf_cpuid(
                6,
                0,
                core::ptr::null_mut(),
                regs.as_mut_ptr().add(1),
                regs.as_mut_ptr().add(2),
                regs.as_mut_ptr().add(3),
            ) == -22
            && narf_cpuid(
                6,
                0,
                regs.as_mut_ptr(),
                regs.as_mut_ptr().add(1),
                regs.as_mut_ptr().add(2),
                core::ptr::null_mut(),
            ) == -22
            && {
                // A valid leaf-0 read must succeed on x86_64 (vendor
                // string) and answer -ENODEV on aarch64 (no CPUID).
                let rc = narf_cpuid(
                    0,
                    0,
                    regs.as_mut_ptr(),
                    regs.as_mut_ptr().add(1),
                    regs.as_mut_ptr().add(2),
                    regs.as_mut_ptr().add(3),
                );
                if cfg!(target_arch = "x86_64") {
                    rc == 0
                } else {
                    rc == -19
                }
            }
            && {
                // The current-CPU read is infallible on both arches.
                let _ = narf_cpu_current();
                true
            }
    };
    if !ok {
        return TestResult::Fail("a cpufreq accessor accepted a malformed argument");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_cpufreq_accessors_validate_arguments
);

/// Registration is single-driver and owner-tracked: a second
/// registration is `-EBUSY`, unregistering twice is `-ENODEV` the
/// second time, and the slot is free again afterwards. On aarch64
/// there is no cpufreq core, so registration itself is `-ENODEV`
/// and this test asserts that instead. The test always unregisters
/// on every exit path — a leaked registration would poison the
/// single-driver slot for the rest of the boot.
fn smoke_kabi_cpufreq_register_roundtrip() -> TestResult {
    let name = b"test-cpufreq";
    // SAFETY: `name` names its byte length; the callback addresses
    // are non-zero sentinels that are never called (no core drives
    // them in phase 1), only stored.
    let rc =
        unsafe { narf_register_cpufreq_driver(name.as_ptr(), name.len(), 1, 1, 1, 0, 0, 0, 0) };
    if cfg!(target_arch = "aarch64") {
        if rc != -19 {
            return TestResult::Fail("cpufreq registration succeeded on aarch64");
        }
        return TestResult::Pass;
    }
    if rc != 0 {
        return TestResult::Fail("cpufreq registration failed on x86_64");
    }
    // SAFETY: as above.
    let busy =
        unsafe { narf_register_cpufreq_driver(name.as_ptr(), name.len(), 0, 1, 1, 0, 0, 0, 0) };
    if busy != -16 {
        // SAFETY: unregistering restores the slot before failing.
        unsafe { narf_unregister_cpufreq_driver() };
        return TestResult::Fail("second cpufreq registration was not -EBUSY");
    }
    // SAFETY: the driver was registered above, same owner.
    let unreg = unsafe { narf_unregister_cpufreq_driver() };
    if unreg != 0 {
        return TestResult::Fail("cpufreq unregister failed");
    }
    // SAFETY: no driver is registered now.
    let gone = unsafe { narf_unregister_cpufreq_driver() };
    if gone != -19 {
        return TestResult::Fail("second cpufreq unregister was not -ENODEV");
    }
    // SAFETY: as above; the slot must be free again.
    let again =
        unsafe { narf_register_cpufreq_driver(name.as_ptr(), name.len(), 1, 1, 1, 0, 0, 0, 0) };
    if again != 0 {
        return TestResult::Fail("cpufreq re-registration failed after unregister");
    }
    // SAFETY: registered just above, same owner.
    let _ = unsafe { narf_unregister_cpufreq_driver() };
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_cpufreq_register_roundtrip);

/// The four cap-gated cpufreq exports resolve only with
/// `CpufreqDriver` declared; the two plain reads (`narf_cpuid`,
/// `narf_cpu_current`) resolve with no caps at all.
fn smoke_kabi_cpufreq_exports_require_cap() -> TestResult {
    use narf_capabilities::CapKind;
    register_all();
    let denied = crate::manifest::Manifest::default();
    for name in [
        "narf_register_cpufreq_driver",
        "narf_unregister_cpufreq_driver",
        "narf_rdmsr_safe",
        "narf_wrmsr_safe",
    ] {
        match crate::symbols::resolve(name, None, &denied) {
            Err(crate::symbols::ResolveError::CapMissing(CapKind::CpufreqDriver)) => {}
            _ => {
                return TestResult::Fail(
                    "cpufreq export resolved without CpufreqDriver cap declaration",
                );
            }
        }
    }
    for name in ["narf_cpuid", "narf_cpu_current"] {
        if crate::symbols::resolve(name, None, &denied).is_err() {
            return TestResult::Fail("plain cpufreq read stayed hidden with no caps");
        }
    }

    let mut allowed = crate::manifest::Manifest::default();
    allowed.required_caps.push(crate::manifest::RequiredCap {
        kind: CapKind::CpufreqDriver,
        right: <narf_capabilities::Write as narf_capabilities::Rights>::BITS,
    });
    for name in [
        "narf_register_cpufreq_driver",
        "narf_unregister_cpufreq_driver",
        "narf_rdmsr_safe",
        "narf_wrmsr_safe",
    ] {
        if crate::symbols::resolve(name, None, &allowed).is_err() {
            return TestResult::Fail("cpufreq export stayed hidden with CpufreqDriver cap");
        }
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_cpufreq_exports_require_cap);

/// Filesystem registration is owner-tracked and never replaces: a
/// duplicate name and a built-in name are both `-EBUSY`, unregister
/// removes the type from the VFS catalog, and a second unregister is
/// `-ENODEV`. The mount path runs the module callback through the
/// gate and the adapter forwards statfs/remount/kill. The test
/// always unregisters on every exit path — a leaked type would
/// poison the catalog for the rest of the boot.
fn smoke_kabi_fs_register_roundtrip() -> TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static MOUNTS: AtomicUsize = AtomicUsize::new(0);
    static UNMOUNTS: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn mount(
        _source: *const u8,
        _source_len: usize,
        _options: *const u8,
        _options_len: usize,
        _uid: u32,
        _gid: u32,
        _umask: u16,
        _read_only: u8,
        out_instance: *mut u64,
    ) -> i32 {
        MOUNTS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the kernel passes a writable `u64` out-slot.
        unsafe { out_instance.write(42) };
        0
    }
    extern "C" fn unmount(instance: u64) -> i32 {
        if instance == 42 {
            UNMOUNTS.fetch_add(1, Ordering::Relaxed);
            0
        } else {
            -22
        }
    }
    extern "C" fn statfs(instance: u64, out: *mut u64) -> i32 {
        if instance != 42 || out.is_null() {
            return -22;
        }
        // SAFETY: the kernel passes eight writable `u64` slots.
        let slots = unsafe { core::slice::from_raw_parts_mut(out, 8) };
        slots[0] = 1024; // block size
        slots[1] = 100; // blocks
        slots[2] = 40; // blocks free
        slots[3] = 40; // blocks available
        slots[4] = 10; // files
        slots[5] = 9; // files free
        slots[6] = 255; // name len
        slots[7] = 1024; // fragment size
        0
    }
    let name = b"testfs2952";
    // SAFETY: `name` names its byte length; the callbacks are valid
    // `extern "C" fn`s in this image, registered under the kernel
    // owner, so the gate calls them directly.
    let rc = unsafe {
        narf_fs_register(
            name.as_ptr(),
            name.len(),
            0,
            mount as usize,
            unmount as usize,
            statfs as usize,
            0,
            0,
        )
    };
    if rc != 0 {
        return TestResult::Fail("narf_fs_register failed");
    }
    // SAFETY: as above; a duplicate and a built-in name must refuse.
    let (dup, builtin, malformed) = unsafe {
        (
            narf_fs_register(
                name.as_ptr(),
                name.len(),
                0,
                mount as usize,
                unmount as usize,
                0,
                0,
                0,
            ),
            narf_fs_register(
                b"tmpfs".as_ptr(),
                5,
                0,
                mount as usize,
                unmount as usize,
                0,
                0,
                0,
            ),
            narf_fs_register(
                b"Bad.Name".as_ptr(),
                8,
                0,
                mount as usize,
                unmount as usize,
                0,
                0,
                0,
            ),
        )
    };
    if dup != -16 || builtin != -16 || malformed != -22 {
        // SAFETY: unregistering restores the catalog before failing.
        unsafe { narf_fs_unregister(name.as_ptr(), name.len()) };
        return TestResult::Fail("duplicate/built-in/malformed fs registration was not refused");
    }
    // Mount through the VFS catalog, as `mount(2)` would.
    let Some(descriptor) = narf_filesystem::lookup_fstype("testfs2952") else {
        // SAFETY: as above.
        unsafe { narf_fs_unregister(name.as_ptr(), name.len()) };
        return TestResult::Fail("registered module fs type missing from the catalog");
    };
    let request = narf_filesystem::MountRequest {
        fs_type: "testfs2952",
        source: "none",
        options: "",
        uid: 0,
        gid: 0,
        umask: 0o022,
        initial_namespace: false,
        read_only: false,
    };
    let fs = match descriptor.init(&request) {
        Ok(fs) => fs,
        Err(_) => {
            // SAFETY: as above.
            unsafe { narf_fs_unregister(name.as_ptr(), name.len()) };
            return TestResult::Fail("mount via registered module fs type failed");
        }
    };
    if MOUNTS.load(Ordering::Relaxed) != 1
        || fs.name() != "testfs2952"
        || fs.owner_module() != Some(crate::symbols::KERNEL_MODULE_ID.0)
        || crate::module_fs::mounts_for_owner(crate::symbols::KERNEL_MODULE_ID.0) != 1
    {
        return TestResult::Fail("module fs instance adapter identity is wrong");
    }
    // The statfs future completes on first poll (the callback is
    // synchronous); drive it with a no-op waker.
    let mut statfs_fut = fs.statfs();
    let waker = core::task::Waker::noop();
    let mut cx = core::task::Context::from_waker(waker);
    let stat = match statfs_fut.as_mut().poll(&mut cx) {
        core::task::Poll::Ready(Ok(stat)) => stat,
        _ => return TestResult::Fail("module fs statfs did not complete"),
    };
    if stat.block_size != 1024 || stat.blocks != 100 || stat.blocks_free != 40 {
        return TestResult::Fail("module fs statfs slots were not forwarded");
    }
    if fs.reconfigure("").is_ok() {
        return TestResult::Fail("remount without a remount callback succeeded");
    }
    // Unregister while mounted: the name leaves the catalog, the
    // instance keeps working, and kill still reaches the module.
    // SAFETY: the type was registered above, same owner.
    let unreg = unsafe { narf_fs_unregister(name.as_ptr(), name.len()) };
    if unreg != 0 || narf_filesystem::lookup_fstype("testfs2952").is_some() {
        return TestResult::Fail("narf_fs_unregister left the type in the catalog");
    }
    // SAFETY: no such registration now.
    let gone = unsafe { narf_fs_unregister(name.as_ptr(), name.len()) };
    if gone != -19 {
        return TestResult::Fail("second narf_fs_unregister was not -ENODEV");
    }
    // The completed statfs future still borrows `fs`; drop it first
    // so the instance can be killed and dropped below.
    drop(statfs_fut);
    fs.kill_sb();
    drop(fs);
    if UNMOUNTS.load(Ordering::Relaxed) != 1
        || crate::module_fs::mounts_for_owner(crate::symbols::KERNEL_MODULE_ID.0) != 0
    {
        return TestResult::Fail("module fs unmount callback did not run exactly once");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_fs_register_roundtrip);

/// Phase-2a node ops serve paths read-only: lookup/readdir/read
/// (file and symlink target), absence is `NotFound` (never an
/// empty success), a write refuses `ReadOnly`, a partial node-op
/// set refuses `-EINVAL` at registration, and every lookup
/// reference — root included — is released exactly once.
fn smoke_kabi_fs_node_ops_roundtrip() -> TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static RELEASES: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn mount(
        _source: *const u8,
        _source_len: usize,
        _options: *const u8,
        _options_len: usize,
        _uid: u32,
        _gid: u32,
        _umask: u16,
        _read_only: u8,
        out_instance: *mut u64,
    ) -> i32 {
        // SAFETY: the kernel passes a writable `u64` out-slot.
        unsafe { out_instance.write(7) };
        0
    }
    extern "C" fn unmount(instance: u64) -> i32 {
        if instance == 7 {
            0
        } else {
            -22
        }
    }
    #[allow(clippy::too_many_arguments)]
    extern "C" fn lookup(
        instance: u64,
        parent: u64,
        name: *const u8,
        name_len: usize,
        out_node: *mut u64,
        out_kind: *mut u32,
        out_ino: *mut u64,
        out_size: *mut u64,
        out_perms: *mut u32,
        out_uid: *mut u32,
        out_gid: *mut u32,
    ) -> i32 {
        if instance != 7 {
            return -22;
        }
        // SAFETY: the kernel passes `name_len` readable bytes and
        // writable out-slots.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        // (node, kind, ino, size): root, hello, sub, link.
        let found = match (parent, name) {
            (0, b"") => (1, 4, 1, 0),
            (1, b"hello") => (2, 8, 2, 5),
            (1, b"sub") => (3, 4, 3, 0),
            (1, b"link") => (4, 10, 4, 5),
            _ => return -2,
        };
        // SAFETY: out-slots are writable per the contract.
        unsafe {
            out_node.write(found.0);
            out_kind.write(found.1);
            out_ino.write(found.2);
            out_size.write(found.3);
            out_perms.write(0o444);
            out_uid.write(1000);
            out_gid.write(100);
        }
        0
    }
    #[allow(clippy::too_many_arguments)]
    extern "C" fn readdir(
        instance: u64,
        dir: u64,
        cursor: u64,
        name_buf: *mut u8,
        name_cap: usize,
        out_name_len: *mut usize,
        out_kind: *mut u32,
        out_ino: *mut u64,
        out_next: *mut u64,
    ) -> i32 {
        if instance != 7 || dir != 1 {
            return -2;
        }
        let (name, kind, ino): (&[u8], u32, u64) = match cursor {
            0 => (b"hello", 8, 2),
            1 => (b"sub", 4, 3),
            2 => (b"link", 10, 4),
            _ => return -2,
        };
        if name.len() > name_cap {
            return -22;
        }
        // SAFETY: the kernel passes `name_cap` writable bytes and
        // writable out-slots.
        unsafe {
            core::ptr::copy_nonoverlapping(name.as_ptr(), name_buf, name.len());
            out_name_len.write(name.len());
            out_kind.write(kind);
            out_ino.write(ino);
            out_next.write(cursor + 1);
        }
        0
    }
    extern "C" fn read(
        instance: u64,
        node: u64,
        offset: u64,
        buf: *mut u8,
        len: usize,
        out_read: *mut usize,
    ) -> i32 {
        if instance != 7 || (node != 2 && node != 4) {
            return -22;
        }
        let data = b"hello";
        let start = (offset as usize).min(data.len());
        let n = (data.len() - start).min(len);
        // SAFETY: the kernel passes `len` writable bytes and a
        // writable out-slot.
        unsafe {
            core::ptr::copy_nonoverlapping(data[start..].as_ptr(), buf, n);
            out_read.write(n);
        }
        0
    }
    extern "C" fn release(instance: u64, _node: u64) -> i32 {
        if instance == 7 {
            RELEASES.fetch_add(1, Ordering::Relaxed);
            0
        } else {
            -22
        }
    }
    let name = b"testfs2a2952";
    let releases_before = RELEASES.load(Ordering::Relaxed);
    // SAFETY: callbacks are valid `extern "C" fn`s in this image,
    // registered under the kernel owner. A partial node set (no
    // read) must refuse before the real registration.
    let partial = unsafe {
        narf_fs_register2(
            name.as_ptr(),
            name.len(),
            2,
            mount as usize,
            unmount as usize,
            0,
            0,
            0,
            lookup as usize,
            readdir as usize,
            0,
            release as usize,
        )
    };
    if partial != -22 {
        return TestResult::Fail("partial fs node-op set was not refused");
    }
    // SAFETY: as above; flags bit 1 = always read-only.
    let rc = unsafe {
        narf_fs_register2(
            name.as_ptr(),
            name.len(),
            2,
            mount as usize,
            unmount as usize,
            0,
            0,
            0,
            lookup as usize,
            readdir as usize,
            read as usize,
            release as usize,
        )
    };
    if rc != 0 {
        return TestResult::Fail("narf_fs_register2 failed");
    }
    let cleanup = |fs: Option<narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>>| {
        if let Some(fs) = fs {
            fs.kill_sb();
            drop(fs);
        }
        // SAFETY: unregistering restores the catalog.
        unsafe { narf_fs_unregister(name.as_ptr(), name.len()) };
    };
    let Some(descriptor) = narf_filesystem::lookup_fstype("testfs2a2952") else {
        cleanup(None);
        return TestResult::Fail("node-ops fs type missing from the catalog");
    };
    let request = narf_filesystem::MountRequest {
        fs_type: "testfs2a2952",
        source: "none",
        options: "",
        uid: 0,
        gid: 0,
        umask: 0o022,
        initial_namespace: false,
        read_only: true,
    };
    let fs = match descriptor.init(&request) {
        Ok(fs) => fs,
        Err(_) => {
            cleanup(None);
            return TestResult::Fail("mount via node-ops fs type failed");
        }
    };
    let root = fs.root();
    let entries = root.enumerate(0, 16);
    let names: alloc::vec::Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
    if names != ["hello", "sub", "link"] {
        cleanup(Some(fs));
        return TestResult::Fail("module fs readdir did not list the root");
    }
    if root.try_lookup("missing").is_ok() {
        cleanup(Some(fs));
        return TestResult::Fail("module fs lookup invented a missing name");
    }
    let hello = match root.try_lookup("hello") {
        Ok(hello) => hello,
        Err(_) => {
            cleanup(Some(fs));
            return TestResult::Fail("module fs lookup of hello failed");
        }
    };
    if hello.ino() != 2 || hello.stat().size != 5 || hello.owners() != (1000, 100) {
        cleanup(Some(fs));
        return TestResult::Fail("module fs node stat/owners were not forwarded");
    }
    let mut buf = [0u8; 8];
    let mut read_fut = hello.read(0, &mut buf);
    let waker = core::task::Waker::noop();
    let mut cx = core::task::Context::from_waker(waker);
    let read_ok = matches!(
        read_fut.as_mut().poll(&mut cx),
        core::task::Poll::Ready(Ok(5))
    );
    drop(read_fut);
    let read_ok = read_ok && &buf[..5] == b"hello";
    let mut write_fut = hello.write(0, b"x");
    let write_refused = matches!(
        write_fut.as_mut().poll(&mut cx),
        core::task::Poll::Ready(Err(narf_filesystem::FsError::ReadOnly))
    );
    drop(write_fut);
    if !read_ok || !write_refused {
        cleanup(Some(fs));
        return TestResult::Fail("module fs read/write contract was not honoured");
    }
    drop(hello);
    drop(root);
    cleanup(Some(fs));
    // Root (at kill) + hello (at drop): two releases, no more.
    if RELEASES.load(Ordering::Relaxed) - releases_before != 2 {
        return TestResult::Fail("module fs node releases were not exactly root+hello");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_fs_node_ops_roundtrip);

/// The block consumer exports reject malformed arguments and
/// foreign handles, and opening an unknown device is `-ENODEV`.
fn smoke_kabi_fs_blk_validates_arguments() -> TestResult {
    let mut handle = 0u64;
    let mut lba_size = 0u32;
    let mut capacity = 0u64;
    let mut buf = [0u8; 512];
    // SAFETY: every pointer is null (to prove rejection) or names
    // live, correctly sized local storage.
    let ok = unsafe {
        narf_fs_blk_open(core::ptr::null(), 4, 0, &mut handle) == -22
            && narf_fs_blk_open(b"nope2952".as_ptr(), 8, 2, &mut handle) == -22
            && narf_fs_blk_open(b"nope2952".as_ptr(), 8, 0, core::ptr::null_mut()) == -22
            && narf_fs_blk_open(b"nope2952".as_ptr(), 8, 0, &mut handle) == -19
            && narf_fs_blk_read(0xF5F5, 0, 1, core::ptr::null_mut(), 512) == -22
            && narf_fs_blk_read(0xF5F5, 0, 1, buf.as_mut_ptr(), 512) == -22
            && narf_fs_blk_write(0xF5F5, 0, 1, buf.as_ptr(), 512) == -22
            && narf_fs_blk_flush(0xF5F5) == -22
            && narf_fs_blk_close(0xF5F5) == -22
            && narf_fs_blk_geometry(0xF5F5, core::ptr::null_mut(), &mut capacity) == -22
            && narf_fs_blk_geometry(0xF5F5, &mut lba_size, core::ptr::null_mut()) == -22
            && narf_fs_blk_geometry(0xF5F5, &mut lba_size, &mut capacity) == -22
    };
    if !ok {
        return TestResult::Fail("a filesystem block consumer export accepted a bad argument");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_fs_blk_validates_arguments);

/// The ten filesystem exports resolve only with
/// `FilesystemDriver` declared.
fn smoke_kabi_fs_exports_require_cap() -> TestResult {
    use narf_capabilities::CapKind;
    register_all();
    let denied = crate::manifest::Manifest::default();
    for name in [
        "narf_fs_register",
        "narf_fs_register2",
        "narf_fs_register3",
        "narf_fs_unregister",
        "narf_fs_blk_open",
        "narf_fs_blk_read",
        "narf_fs_blk_write",
        "narf_fs_blk_flush",
        "narf_fs_blk_close",
        "narf_fs_blk_geometry",
    ] {
        match crate::symbols::resolve(name, None, &denied) {
            Err(crate::symbols::ResolveError::CapMissing(CapKind::FilesystemDriver)) => {}
            _ => {
                return TestResult::Fail(
                    "filesystem export resolved without FilesystemDriver cap declaration",
                );
            }
        }
    }
    let mut allowed = crate::manifest::Manifest::default();
    allowed.required_caps.push(crate::manifest::RequiredCap {
        kind: CapKind::FilesystemDriver,
        right: <narf_capabilities::Write as narf_capabilities::Rights>::BITS,
    });
    for name in [
        "narf_fs_register",
        "narf_fs_register2",
        "narf_fs_register3",
        "narf_fs_unregister",
        "narf_fs_blk_open",
        "narf_fs_blk_read",
        "narf_fs_blk_write",
        "narf_fs_blk_flush",
        "narf_fs_blk_close",
        "narf_fs_blk_geometry",
    ] {
        if crate::symbols::resolve(name, None, &allowed).is_err() {
            return TestResult::Fail("filesystem export stayed hidden with FilesystemDriver cap");
        }
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_fs_exports_require_cap);
