// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source (v7.4-rc5): drivers/firmware/efi/runtime-wrappers.c
// (efi_call_virt_pointer, efi_runtime_lock), arch/x86/include/asm/efi.h.

//! EFI Runtime Services table — install, dispatch, and typed wrappers.
//!
//! ## What this module does
//!
//! After `ExitBootServices` the UEFI firmware's Runtime-Services
//! function-pointer table can remain callable if the boot path preserves
//! the runtime memory descriptors and establishes the address mapping
//! required by the firmware. This module:
//!
//! 1. **Stores** the `EFI_RUNTIME_SERVICES` table pointer passed by the
//!    bootloader (`install`).
//! 2. **Wraps** the 14 function pointers with safe-ish Rust surfaces:
//!    `get_time`, `get_variable`, `set_variable`, `reset_system`,
//!    plus `set_virtual_address_map` for the one-shot transition
//!    from physical to virtual runtime addresses.
//! 3. **Validates** the table header (signature + revision ≥ 1.0) on
//!    install so callers get a clean error if firmware is broken.
//!
//! ## Sources (public only)
//!
//! - **UEFI Specification 2.10** §8 (Runtime Services):
//!   <https://uefi.org/specs/UEFI/2.10/08_Services_Runtime_Services.html>
//! - Linux `drivers/firmware/efi/runtime-wrappers.c` and
//!   `arch/x86/platform/efi/efi.c` (GPL-2.0-or-later; adapted under
//!   NARF's GPL-2.0-or-later licence).
//!
//! ## Calling convention
//!
//! UEFI function pointers use the Microsoft x64 ABI on x86_64 (first
//! 4 args in RCX, RDX, R8, R9; caller cleans the stack; callee saves
//! RBX, RBP, RDI, RSI, R12–R15, XMM6–XMM15). Rust's default x86_64
//! ABI matches the System V AMD64 ABI which differs from MS-x64 for
//! arguments past the first four and for return values in XMM registers.
//! To be safe, all EFI calls use `extern "efiapi"` (Rust 1.70+) which
//! the compiler lowers to MS-x64 on x86_64 / aarch64-UEFI calling
//! convention on aarch64.
//!
//! ## SetVirtualAddressMap
//!
//! `SetVirtualAddressMap` is a one-shot transition owned by the OS loader
//! or kernel after `ExitBootServices`. The boot path preserves the
//! final EFI memory map (Multiboot2 tag 17 on x86_64, the
//! `linux,uefi-*` `/chosen` properties on aarch64), the frame
//! performs the call through a dedicated firmware window, and
//! `install` is then called with the table's window address —
//! after which `is_available()` is true and `get_variable` /
//! `set_variable` (hence efivarfs) work. On a non-EFI boot no map
//! is preserved and the runtime stays unavailable, exactly as
//! before this wiring.
//!
//! ## Secure Boot hook
//!
//! When the EFI runtime is available, callers can retrieve the
//! `SecureBoot` and `SetupMode` variables plus the `db`/`dbx` signature
//! databases via `read_secure_boot_state`. The return value is shaped
//! to feed directly into `frame::secure_boot::install_state`.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::reset::EfiResetType;
use crate::system_table::{signature, TableHeader, TableHeaderError};
use crate::time::EfiTime;
use crate::variable::{
    decode_name_ucs2, encode_name_ucs2, EFI_GLOBAL_VARIABLE, EFI_IMAGE_SECURITY_DATABASE_GUID,
};

// ── EFI_STATUS ─────────────────────────────────────────────────────

/// EFI_STATUS (UEFI 2.10 Appendix D). The high bit (bit 63) set
/// indicates an error; clear = success or informational.
pub type EfiStatus = u64;

/// EFI_SUCCESS.
pub const EFI_SUCCESS: EfiStatus = 0;
/// EFI_LOAD_ERROR.
pub const EFI_LOAD_ERROR: EfiStatus = (1u64 << 63) | 1;
/// EFI_INVALID_PARAMETER.
pub const EFI_INVALID_PARAMETER: EfiStatus = (1u64 << 63) | 2;
/// EFI_UNSUPPORTED.
pub const EFI_UNSUPPORTED: EfiStatus = (1u64 << 63) | 3;
/// EFI_BAD_BUFFER_SIZE.
pub const EFI_BAD_BUFFER_SIZE: EfiStatus = (1u64 << 63) | 4;
/// EFI_BUFFER_TOO_SMALL.
pub const EFI_BUFFER_TOO_SMALL: EfiStatus = (1u64 << 63) | 5;
/// EFI_NOT_READY.
pub const EFI_NOT_READY: EfiStatus = (1u64 << 63) | 6;
/// EFI_DEVICE_ERROR.
pub const EFI_DEVICE_ERROR: EfiStatus = (1u64 << 63) | 7;
/// EFI_WRITE_PROTECTED.
pub const EFI_WRITE_PROTECTED: EfiStatus = (1u64 << 63) | 8;
/// EFI_OUT_OF_RESOURCES.
pub const EFI_OUT_OF_RESOURCES: EfiStatus = (1u64 << 63) | 9;
/// EFI_VOLUME_FULL.
pub const EFI_VOLUME_FULL: EfiStatus = (1u64 << 63) | 11;
/// EFI_NOT_FOUND.
pub const EFI_NOT_FOUND: EfiStatus = (1u64 << 63) | 14;
/// EFI_ACCESS_DENIED.
pub const EFI_ACCESS_DENIED: EfiStatus = (1u64 << 63) | 15;
/// EFI_ABORTED. Also what a runtime call returns when a firmware
/// fault aborted it (Linux `efi_crash_gracefully_on_page_fault`).
pub const EFI_ABORTED: EfiStatus = (1u64 << 63) | 21;
/// EFI_SECURITY_VIOLATION.
pub const EFI_SECURITY_VIOLATION: EfiStatus = (1u64 << 63) | 26;

/// Hard upper bounds for data copied from firmware-owned size fields.
pub const MAX_VARIABLE_DATA_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_VARIABLE_NAME_BYTES: usize = 64 * 1024;

/// True iff `status` indicates an error.
#[inline]
pub fn efi_error(status: EfiStatus) -> bool {
    status & (1u64 << 63) != 0
}

// ── EFI GUID (wire alias) ──────────────────────────────────────────

/// Re-export `crate::variable::Guid` as `EfiGuid` for this module's
/// callers so they don't need to pull in `variable` directly.
pub use crate::variable::Guid as EfiGuid;

// ── EFI_RUNTIME_SERVICES wire layout ──────────────────────────────
//
// The on-wire layout from UEFI 2.10 §8:
//
//   Hdr          (24 bytes — EFI_TABLE_HEADER)
//   GetTime                fn
//   SetTime                fn
//   GetWakeupTime          fn
//   SetWakeupTime          fn
//   SetVirtualAddressMap   fn
//   ConvertPointer         fn
//   GetVariable            fn
//   GetNextVariableName    fn
//   SetVariable            fn
//   GetNextHighMonotonicCount fn
//   ResetSystem            fn
//   UpdateCapsule          fn
//   QueryCapsuleCapabilities fn
//   QueryVariableInfo      fn
//
// We represent this as a `#[repr(C)]` struct of raw function pointers.
// Each entry is a *const () in the table; we transmute on first use.
//
// Safety: this struct is **never** constructed by NARF — it is only
// accessed through a pointer received from the bootloader.

/// Raw 14-entry EFI Runtime Services function-pointer table as it
/// appears in firmware memory. UEFI 2.10 §8.
///
/// # Safety
/// This struct is `#[repr(C)]` and must only be accessed through a
/// pointer whose origin is the bootloader-provided
/// `EFI_SYSTEM_TABLE.RuntimeServices` field. Do not construct it.
#[repr(C)]
#[derive(Debug)]
pub struct EfiRuntimeServicesTable {
    pub hdr: [u8; 24], // EFI_TABLE_HEADER (decoded by `crate::system_table`)
    pub get_time: usize,
    pub set_time: usize,
    pub get_wakeup_time: usize,
    pub set_wakeup_time: usize,
    pub set_virtual_address_map: usize,
    pub convert_pointer: usize,
    pub get_variable: usize,
    pub get_next_variable_name: usize,
    pub set_variable: usize,
    pub get_next_high_monotonic_count: usize,
    pub reset_system: usize,
    pub update_capsule: usize,
    pub query_capsule_capabilities: usize,
    pub query_variable_info: usize,
}

// Function-pointer signatures (extern "efiapi" = Microsoft x64 ABI).

/// `EFI_GET_TIME` — UEFI 2.10 §8.3.1.
type EfiGetTimeFn = unsafe extern "efiapi" fn(
    time: *mut [u8; 16],         // EFI_TIME
    capabilities: *mut [u8; 12], // EFI_TIME_CAPABILITIES, may be NULL
) -> EfiStatus;

/// `EFI_SET_TIME` — UEFI 2.10 §8.3.2.
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
type EfiSetTimeFn = unsafe extern "efiapi" fn(time: *const [u8; 16]) -> EfiStatus;

/// `EFI_GET_VARIABLE` — UEFI 2.10 §8.2.1.
///
/// ```text
/// IN  CHAR16 *VariableName    — NUL-terminated UCS-2 name
/// IN  EFI_GUID *VendorGuid
/// OUT UINT32 *Attributes      — optional (may be NULL)
/// IN OUT UINTN *DataSize      — in: buffer size, out: actual data size
/// OUT VOID *Data              — caller's buffer
/// ```
type EfiGetVariableFn = unsafe extern "efiapi" fn(
    variable_name: *const u16,
    vendor_guid: *const [u8; 16],
    attributes: *mut u32,
    data_size: *mut usize,
    data: *mut u8,
) -> EfiStatus;

/// `EFI_GET_NEXT_VARIABLE_NAME` — UEFI 2.10 §8.2.2.
type EfiGetNextVariableNameFn = unsafe extern "efiapi" fn(
    variable_name_size: *mut usize,
    variable_name: *mut u16,
    vendor_guid: *mut [u8; 16],
) -> EfiStatus;

/// `EFI_SET_VARIABLE` — UEFI 2.10 §8.2.3.
type EfiSetVariableFn = unsafe extern "efiapi" fn(
    variable_name: *const u16,
    vendor_guid: *const [u8; 16],
    attributes: u32,
    data_size: usize,
    data: *const u8,
) -> EfiStatus;

/// `EFI_QUERY_VARIABLE_INFO` — UEFI 2.10 §8.2.4.
type EfiQueryVariableInfoFn = unsafe extern "efiapi" fn(
    attributes: u32,
    maximum_variable_storage_size: *mut u64,
    remaining_variable_storage_size: *mut u64,
    maximum_variable_size: *mut u64,
) -> EfiStatus;

/// `EFI_RESET_SYSTEM` — UEFI 2.10 §8.5.1.
type EfiResetSystemFn = unsafe extern "efiapi" fn(
    reset_type: u32,
    reset_status: EfiStatus,
    data_size: usize,
    reset_data: *const u8,
) -> !;

// ── EFI_MEMORY_DESCRIPTOR / SetVirtualAddressMap ───────────────────

/// `EFI_MEMORY_TYPE` values for runtime regions (UEFI 2.10 §7.2).
pub const MEMORY_TYPE_RUNTIME_SERVICES_CODE: u32 = 5;
/// `EFI_MEMORY_TYPE` values for runtime regions (UEFI 2.10 §7.2).
pub const MEMORY_TYPE_RUNTIME_SERVICES_DATA: u32 = 6;

/// `EFI_MEMORY_DESCRIPTOR` version (UEFI 2.10 §7.2).
pub const EFI_MEMORY_DESCRIPTOR_VERSION: u32 = 1;

/// A 40-byte EFI memory descriptor (version 1), as handed over by
/// the bootloader (Multiboot2 tag 17 / the UEFI memory map).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EfiMemoryDescriptor {
    pub memory_type: u32,
    pub physical_start: u64,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    pub attribute: u64,
}

impl EfiMemoryDescriptor {
    /// `EFI_MEMORY_RUNTIME` — the region must be preserved across
    /// `ExitBootServices` and is callable after
    /// `SetVirtualAddressMap`.
    pub const ATTRIBUTE_RUNTIME: u64 = 1u64 << 63;

    /// True iff this is a runtime-services region (code or data).
    pub fn is_runtime(&self) -> bool {
        self.attribute & Self::ATTRIBUTE_RUNTIME != 0
    }

    /// True iff this is runtime-services code.
    pub fn is_runtime_code(&self) -> bool {
        self.memory_type == MEMORY_TYPE_RUNTIME_SERVICES_CODE && self.is_runtime()
    }

    /// True iff this is runtime-services data.
    pub fn is_runtime_data(&self) -> bool {
        self.memory_type == MEMORY_TYPE_RUNTIME_SERVICES_DATA && self.is_runtime()
    }

    /// Byte length of the region.
    pub fn byte_len(&self) -> u64 {
        self.number_of_pages.saturating_mul(4096)
    }
}

/// `EFI_SET_VIRTUAL_ADDRESS_MAP` — UEFI 2.10 §8.4.1.
type EfiSetVirtualAddressMapFn = unsafe extern "efiapi" fn(
    memory_map_size: usize,
    descriptor_size: usize,
    descriptor_version: u32,
    virtual_map: *mut EfiMemoryDescriptor,
) -> EfiStatus;

/// Perform `SetVirtualAddressMap` on the firmware's runtime
/// services table.
///
/// `descriptors` is the final EFI memory map (mutable: the call
/// fills `virtual_start` for every runtime descriptor with
/// `virtual_base + physical_start`); `descriptor_version` must be
/// ≥ 1. The firmware is told `DescriptorSize` = 40, the stride of
/// the array actually handed over. The boot path copies only the
/// 40-byte prefix of each firmware descriptor, so passing the
/// firmware's own stride (EDK2 reports 48) would make it walk
/// the copy misaligned; it is not a parameter for that reason.
/// Linux passes `efi.memmap.desc_size` because it hands over
/// descriptors at that stride. Every runtime
/// descriptor must fit inside `[virtual_base, virtual_base +
/// virtual_window_size)` — otherwise nothing is called and
/// `EFI_INVALID_PARAMETER` is returned. A zero
/// `set_virtual_address_map` pointer in the table returns
/// `EFI_UNSUPPORTED`. This is a one-shot transition: after a
/// successful call the firmware's runtime code/data is callable
/// only through the window VAs, so `install` must be called with
/// the table's window VA afterwards.
///
/// # Safety
/// `rt` must be a valid pointer to an `EFI_RUNTIME_SERVICES`
/// struct; the caller must have mapped every runtime descriptor
/// into the window (code executable, data writable) before
/// calling.
pub unsafe fn set_virtual_address_map(
    rt: *const EfiRuntimeServicesTable,
    descriptors: &mut [EfiMemoryDescriptor],
    descriptor_version: u32,
    virtual_base: u64,
    virtual_window_size: u64,
) -> EfiStatus {
    let descriptor_size = core::mem::size_of::<EfiMemoryDescriptor>();
    if rt.is_null() {
        return EFI_INVALID_PARAMETER;
    }
    if descriptor_version < EFI_MEMORY_DESCRIPTOR_VERSION {
        return EFI_UNSUPPORTED;
    }
    if descriptors.is_empty() {
        return EFI_INVALID_PARAMETER;
    }
    // Fill VirtualStart for runtime descriptors only, and check
    // every one fits in the window before calling firmware.
    for d in descriptors.iter_mut() {
        if !d.is_runtime() {
            continue;
        }
        let fits = d
            .physical_start
            .checked_add(d.byte_len())
            .is_some_and(|end| end <= virtual_window_size);
        if !fits {
            return EFI_INVALID_PARAMETER;
        }
        let Some(va) = virtual_base.checked_add(d.physical_start) else {
            return EFI_INVALID_PARAMETER;
        };
        d.virtual_start = va;
    }
    // SAFETY: caller guarantees `rt` is valid firmware memory.
    let svam = unsafe { (*rt).set_virtual_address_map };
    if svam == 0 {
        return EFI_UNSUPPORTED;
    }
    // SAFETY: transmute from validated EFI table entry.
    let f: EfiSetVirtualAddressMapFn = unsafe { core::mem::transmute(svam) };
    // SAFETY: descriptors is a valid mutable slice; the window was
    // mapped by the caller; the call is one-shot by firmware contract.
    unsafe {
        f(
            core::mem::size_of_val(descriptors),
            descriptor_size,
            descriptor_version,
            descriptors.as_mut_ptr(),
        )
    }
}

// ── Global table pointer ───────────────────────────────────────────

/// Physical (or remapped-virtual) address of the
/// `EFI_RUNTIME_SERVICES` table, stored as an atomic usize.
/// 0 = not installed.
static RT_TABLE_PTR: AtomicUsize = AtomicUsize::new(0);

// ── Install ────────────────────────────────────────────────────────

/// Errors returned by `install`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InstallError {
    /// The pointer is null.
    NullPointer,
    /// The table header signature or CRC is wrong.
    BadHeader(TableHeaderError),
    /// The Runtime Services revision is below 1.0.
    RevisionTooOld,
}

impl From<TableHeaderError> for InstallError {
    fn from(e: TableHeaderError) -> Self {
        InstallError::BadHeader(e)
    }
}

/// Validate a Runtime Services table header (signature +
/// revision ≥ 1.0) without installing it. Shared by `install`
/// and the SetVirtualAddressMap path, which validates the table
/// before the transition (after SVAM the physical pointer is
/// stale, so validation must happen first).
///
/// # Safety
/// `rt` must be a valid pointer to an `EFI_RUNTIME_SERVICES`
/// struct in accessible memory.
pub unsafe fn validate_table(rt: *const EfiRuntimeServicesTable) -> Result<(), InstallError> {
    if rt.is_null() {
        return Err(InstallError::NullPointer);
    }
    // Validate the 24-byte table header embedded at offset 0.
    // SAFETY: caller guarantees `rt` is valid firmware memory.
    let hdr_bytes: &[u8; 24] = unsafe { &(*rt).hdr };
    let hdr = TableHeader::decode(hdr_bytes).map_err(InstallError::BadHeader)?;
    // Accept the table even if CRC verification fails on broken firmware
    // (many real UEFI implementations have mismatched CRCs). Only check
    // the signature.
    if hdr.signature != signature::RUNTIME_SERVICES {
        return Err(InstallError::BadHeader(TableHeaderError::BadSignature));
    }
    if hdr.major_revision() < 1 {
        return Err(InstallError::RevisionTooOld);
    }
    Ok(())
}

/// Register the bootloader-supplied `EFI_RUNTIME_SERVICES` table.
///
/// Validates the table header against the `RUNTIME_SERVICES`
/// signature and checks that the revision is ≥ 1.0 (i.e. high
/// word ≥ 1). Idempotent — subsequent calls are silently ignored
/// once the pointer is installed.
///
/// # Safety
/// `rt` must be a valid pointer to a `EFI_RUNTIME_SERVICES` struct
/// in accessible memory, as passed by the bootloader. The pointer
/// must remain valid for the lifetime of the kernel (firmware
/// guarantees this for runtime service memory).
pub unsafe fn install(rt: *const EfiRuntimeServicesTable) -> Result<(), InstallError> {
    // SAFETY: caller contract.
    unsafe { validate_table(rt) }?;
    RT_TABLE_PTR.store(rt as usize, Ordering::Release);
    Ok(())
}

/// True iff `install` has been called successfully and no firmware
/// fault has disabled the runtime since.
pub fn is_available() -> bool {
    table().is_some()
}

/// Return the installed table pointer, or None if not installed or
/// disabled after a firmware fault.
fn table() -> Option<*const EfiRuntimeServicesTable> {
    if DISABLED.load(Ordering::Acquire) {
        return None;
    }
    let v = RT_TABLE_PTR.load(Ordering::Acquire);
    if v == 0 {
        None
    } else {
        Some(v as *const EfiRuntimeServicesTable)
    }
}

// ── Call environment ───────────────────────────────────────────────
//
// Linux brackets every runtime call with `arch_efi_call_virt_setup` /
// `_teardown` (`arch/x86/platform/efi/efi_64.c`): calls are serialised
// (`efi_runtime_lock`), preemption is off, the interrupted context's
// FPU state is saved with the UEFI-mandated control words loaded for
// the call (`efi_fpu_begin`), and a page fault inside firmware aborts
// the call and disables the runtime instead of oopsing
// (`efi_crash_gracefully_on_page_fault`, `arch/x86/platform/efi/quirks.c`).
// This crate has no architecture or scheduler dependencies, so the
// frame registers that environment here once the runtime window is
// mapped; every wrapper below funnels its firmware call through it.

/// Runs `thunk(data)`, the actual `efiapi` call, inside the
/// architecture's runtime-call environment. With `wait` false it does
/// not wait for another CPU's call to end, as Linux's `_nonblocking`
/// calls do not: that CPU may be stopped inside firmware.
pub type CallEnv =
    unsafe fn(thunk: unsafe extern "C" fn(*mut u8), data: *mut u8, wait: bool) -> CallEnd;

/// How a [`CallEnv`] call ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CallEnd {
    /// `thunk` ran to its end.
    Completed,
    /// A firmware fault aborted the call: `thunk` did not finish, so
    /// nothing it was writing may be trusted, and the runtime must be
    /// treated as dead.
    Faulted,
    /// Another call was in progress and the caller would not wait;
    /// `thunk` did not start.
    Busy,
}

/// Registered [`CallEnv`] (0 = none: call firmware directly, as the
/// fake-table tests do).
static CALL_ENV: AtomicUsize = AtomicUsize::new(0);

/// Set once a firmware fault aborted a call. Never cleared: the
/// firmware may hold its own locks or have half-updated state, so
/// no further call is safe (Linux clears `EFI_RUNTIME_SERVICES`).
static DISABLED: AtomicBool = AtomicBool::new(false);

/// Register the architecture's runtime-call environment.
pub fn set_call_env(env: CallEnv) {
    CALL_ENV.store(env as usize, Ordering::Release);
}

/// Disable the runtime permanently after a firmware fault.
pub fn disable_after_fault() {
    DISABLED.store(true, Ordering::Release);
}

/// True once a firmware fault has disabled the runtime.
pub fn disabled_after_fault() -> bool {
    DISABLED.load(Ordering::Acquire)
}

/// Run one firmware call through the registered environment, after any
/// other that is in progress.
///
/// # Safety
/// As [`rt_call_env`].
unsafe fn rt_call<F: FnOnce() -> EfiStatus>(call: F) -> EfiStatus {
    // SAFETY: forwarded caller contract.
    unsafe { rt_call_env(call, true) }
}

/// [`rt_call`], but `EFI_NOT_READY` at once when another call is in
/// progress (Linux `down_trylock(&efi_runtime_lock)`).
///
/// # Safety
/// As [`rt_call_env`].
unsafe fn rt_try_call<F: FnOnce() -> EfiStatus>(call: F) -> EfiStatus {
    // SAFETY: forwarded caller contract.
    unsafe { rt_call_env(call, false) }
}

/// Run one firmware call through the registered environment.
///
/// `call` must perform exactly one firmware call and must not own
/// values with destructors: an aborted call abandons its stack frame
/// without unwinding, so the closure is never dropped (only captured
/// references and `Copy` values may be in it).
///
/// # Safety
/// `call` invokes firmware; the caller upholds that call's contract.
unsafe fn rt_call_env<F: FnOnce() -> EfiStatus>(call: F, wait: bool) -> EfiStatus {
    struct Slot<F> {
        call: Option<F>,
        status: EfiStatus,
    }
    unsafe extern "C" fn thunk<F: FnOnce() -> EfiStatus>(data: *mut u8) {
        // SAFETY: `data` is the `Slot<F>` owned by `rt_call_env` below,
        // alive and unaliased for the whole environment call.
        let slot = unsafe { &mut *data.cast::<Slot<F>>() };
        if let Some(call) = slot.call.take() {
            slot.status = call();
        }
    }
    if DISABLED.load(Ordering::Acquire) {
        return EFI_ABORTED;
    }
    let env = CALL_ENV.load(Ordering::Acquire);
    if env == 0 {
        return call();
    }
    // SAFETY: only `set_call_env` stores a non-zero value, and it
    // stores a `CallEnv`.
    let env: CallEnv = unsafe { core::mem::transmute::<usize, CallEnv>(env) };
    let mut slot = Slot {
        call: Some(call),
        status: EFI_ABORTED,
    };
    // SAFETY: `thunk::<F>` matches `slot`'s type; `slot` outlives
    // the call.
    let end = unsafe { env(thunk::<F>, core::ptr::addr_of_mut!(slot).cast::<u8>(), wait) };
    match end {
        CallEnd::Completed => slot.status,
        CallEnd::Faulted => {
            // `thunk` had already moved the closure into its abandoned
            // frame, so `slot` drops empty.
            disable_after_fault();
            EFI_ABORTED
        }
        CallEnd::Busy => EFI_NOT_READY,
    }
}

// ── get_time ───────────────────────────────────────────────────────

/// Call EFI `GetTime()`. Returns a decoded `EfiTime` on success.
///
/// Alternative to the CMOS RTC on UEFI systems — often slaved to a
/// battery-backed hardware RTC that the firmware maintains; may be
/// more accurate than raw CMOS access if firmware applies timezone
/// correction.
///
/// # Safety
/// Must be called after `ExitBootServices` (or pre-ExitBootServices
/// is also fine). The EFI Runtime Services must not be called from
/// an interrupt context unless the UEFI implementation sets the
/// `EFI_RT_SUPPORTED_GET_TIME` flag. On most real systems this is
/// safe from a boot-time single-threaded context.
pub unsafe fn get_time() -> Result<EfiTime, EfiStatus> {
    let rt = table().ok_or(EFI_NOT_FOUND)?;
    // SAFETY: `rt` was validated in `install`.
    let fn_ptr_addr = unsafe { (*rt).get_time };
    if fn_ptr_addr == 0 {
        return Err(EFI_UNSUPPORTED);
    }
    // SAFETY: the function pointer was read from a validated EFI table.
    let get_time_fn: EfiGetTimeFn = unsafe { core::mem::transmute(fn_ptr_addr) };
    let mut raw = [0u8; 16];
    // SAFETY: `raw` is stack-allocated and `get_time_fn` writes at most
    // 16 bytes; capabilities passed as NULL (we don't use them here).
    let status = unsafe { rt_call(|| get_time_fn(&mut raw, core::ptr::null_mut())) };
    if efi_error(status) {
        return Err(status);
    }
    crate::time::EfiTime::decode(&raw).map_err(|_| EFI_INVALID_PARAMETER)
}

// ── get_variable ───────────────────────────────────────────────────

/// A value returned by EFI `GetVariable()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EfiVariableValue {
    pub attributes: u32,
    pub data: Vec<u8>,
}

/// A name/vendor pair returned by EFI `GetNextVariableName()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EfiVariableId {
    pub name: String,
    pub vendor: EfiGuid,
}

/// Capacity information returned by EFI `QueryVariableInfo()`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EfiVariableInfo {
    pub storage_bytes: u64,
    pub remaining_bytes: u64,
    pub max_variable_bytes: u64,
}

/// Call EFI `GetVariable()`. Returns attributes and raw data bytes.
///
/// Handles the two-call pattern: first call with a zero-length
/// buffer to discover the size, then a second call with the
/// correctly-sized buffer. This avoids needing to know variable
/// sizes in advance.
///
/// # Safety
/// Same as `get_time`. Not interrupt-safe.
pub unsafe fn get_variable_with_attributes(
    name: &str,
    guid: &EfiGuid,
) -> Result<EfiVariableValue, EfiStatus> {
    let rt = table().ok_or(EFI_NOT_FOUND)?;
    // SAFETY: validated in `install`.
    let fn_ptr_addr = unsafe { (*rt).get_variable };
    if fn_ptr_addr == 0 {
        return Err(EFI_UNSUPPORTED);
    }
    // SAFETY: transmute from validated EFI table entry.
    let gv: EfiGetVariableFn = unsafe { core::mem::transmute(fn_ptr_addr) };

    let name_ucs2 = encode_name_ucs2(name);
    let name_ptr = name_ucs2.as_ptr();

    let mut size: usize = 0;
    let mut attrs: u32 = 0;

    // First call: discover the data size.
    // SAFETY: size=0 is a valid first call per UEFI 2.10 §8.2.1.
    let status = unsafe {
        rt_call(|| {
            gv(
                name_ptr,
                &guid.0,
                &mut attrs,
                &mut size,
                core::ptr::null_mut(),
            )
        })
    };
    if status != EFI_BUFFER_TOO_SMALL {
        // Some firmware returns EFI_NOT_FOUND or success with size=0
        // for absent variables.
        if status == EFI_NOT_FOUND || efi_error(status) {
            return Err(status);
        }
    }
    if size == 0 {
        return Ok(EfiVariableValue {
            attributes: attrs,
            data: Vec::new(),
        });
    }
    if size > MAX_VARIABLE_DATA_BYTES {
        return Err(EFI_BAD_BUFFER_SIZE);
    }

    // Second call: retrieve the data.
    let mut buf = alloc::vec![0u8; size];
    let buf_ptr = buf.as_mut_ptr();
    // SAFETY: `buf` is `size` bytes; `gv` writes at most `size` bytes.
    let status2 = unsafe { rt_call(|| gv(name_ptr, &guid.0, &mut attrs, &mut size, buf_ptr)) };
    if efi_error(status2) {
        return Err(status2);
    }
    if size > buf.len() {
        return Err(EFI_BAD_BUFFER_SIZE);
    }
    buf.truncate(size);
    Ok(EfiVariableValue {
        attributes: attrs,
        data: buf,
    })
}

/// Call EFI `GetVariable()` and return only the data payload.
///
/// # Safety
/// Same as [`get_variable_with_attributes`].
pub unsafe fn get_variable(name: &str, guid: &EfiGuid) -> Result<Vec<u8>, EfiStatus> {
    // SAFETY: forwarded caller contract.
    unsafe { get_variable_with_attributes(name, guid) }.map(|value| value.data)
}

/// Enumerate the variable following `current`. Pass `None` to begin.
///
/// # Safety
/// Same runtime-service lifetime and context requirements as [`get_variable`].
pub unsafe fn get_next_variable(
    current: Option<&EfiVariableId>,
) -> Result<Option<EfiVariableId>, EfiStatus> {
    let rt = table().ok_or(EFI_NOT_FOUND)?;
    // SAFETY: validated in `install`.
    let fn_ptr_addr = unsafe { (*rt).get_next_variable_name };
    if fn_ptr_addr == 0 {
        return Err(EFI_UNSUPPORTED);
    }
    // SAFETY: transmute from a validated EFI table entry.
    let next: EfiGetNextVariableNameFn = unsafe { core::mem::transmute(fn_ptr_addr) };
    let mut name = current
        .map(|id| encode_name_ucs2(&id.name))
        .unwrap_or_else(|| alloc::vec![0u16]);
    let mut vendor = current.map(|id| id.vendor.0).unwrap_or([0u8; 16]);

    loop {
        let mut size = name.len() * core::mem::size_of::<u16>();
        let name_ptr = name.as_mut_ptr();
        // SAFETY: `name` and `vendor` are writable buffers of the advertised sizes.
        let status = unsafe { rt_call(|| next(&mut size, name_ptr, &mut vendor)) };
        if status == EFI_NOT_FOUND {
            return Ok(None);
        }
        if status == EFI_BUFFER_TOO_SMALL {
            if size == 0 || size > MAX_VARIABLE_NAME_BYTES {
                return Err(EFI_BAD_BUFFER_SIZE);
            }
            let units = size.div_ceil(core::mem::size_of::<u16>());
            name.resize(units, 0);
            continue;
        }
        if efi_error(status) {
            return Err(status);
        }
        if size < 2 || size > name.len() * 2 || size % 2 != 0 {
            return Err(EFI_BAD_BUFFER_SIZE);
        }
        let units = &name[..size / 2];
        if units.last() != Some(&0) || units.first() == Some(&0) {
            return Err(EFI_DEVICE_ERROR);
        }
        return Ok(Some(EfiVariableId {
            name: decode_name_ucs2(units),
            vendor: EfiGuid(vendor),
        }));
    }
}

/// Enumerate at most `limit` firmware variables, rejecting duplicate entries
/// rather than looping forever on broken firmware.
///
/// # Safety
/// Same as [`get_next_variable`].
pub unsafe fn list_variables(limit: usize) -> Result<Vec<EfiVariableId>, EfiStatus> {
    let mut variables = Vec::new();
    let mut current = None;
    loop {
        // SAFETY: forwarded caller contract.
        let next = unsafe { get_next_variable(current.as_ref()) }?;
        let Some(next) = next else {
            return Ok(variables);
        };
        if variables.contains(&next) {
            return Err(EFI_DEVICE_ERROR);
        }
        if variables.len() >= limit {
            return Err(EFI_OUT_OF_RESOURCES);
        }
        current = Some(next.clone());
        variables.push(next);
    }
}

// ── set_variable ───────────────────────────────────────────────────

/// Call EFI `SetVariable()`.
///
/// `attrs` should be a combination of `crate::variable::attr::*`
/// constants. For SecureBoot variables this is typically
/// `NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS |
/// TIME_BASED_AUTHENTICATED_WRITE_ACCESS`.
///
/// # Safety
/// Same as `get_variable`. Writing firmware variables can brick
/// the platform if done incorrectly.
pub unsafe fn set_variable(
    name: &str,
    guid: &EfiGuid,
    attrs: u32,
    data: &[u8],
) -> Result<(), EfiStatus> {
    let name_ucs2 = encode_name_ucs2(name);
    // SAFETY: forwarded caller contract; the name is NUL-terminated.
    unsafe { set_variable_ucs2(&name_ucs2, guid, attrs, data, true) }
}

/// [`set_variable`] for the panic path: no allocation, and
/// `EFI_NOT_READY` instead of a wait when another CPU is inside firmware
/// (Linux `efi.set_variable_nonblocking`). `name` is the NUL-terminated
/// UCS-2 name; one without a NUL is refused.
///
/// # Safety
/// Same as [`set_variable`].
pub unsafe fn set_variable_nonblocking(
    name: &[u16],
    guid: &EfiGuid,
    attrs: u32,
    data: &[u8],
) -> Result<(), EfiStatus> {
    if !name.contains(&0) {
        return Err(EFI_INVALID_PARAMETER);
    }
    // SAFETY: forwarded caller contract; the name is NUL-terminated.
    unsafe { set_variable_ucs2(name, guid, attrs, data, false) }
}

/// # Safety
/// Same as [`set_variable`]; `name` holds a NUL.
unsafe fn set_variable_ucs2(
    name: &[u16],
    guid: &EfiGuid,
    attrs: u32,
    data: &[u8],
    wait: bool,
) -> Result<(), EfiStatus> {
    let rt = table().ok_or(EFI_NOT_FOUND)?;
    // SAFETY: validated in `install`.
    let fn_ptr_addr = unsafe { (*rt).set_variable };
    if fn_ptr_addr == 0 {
        return Err(EFI_UNSUPPORTED);
    }
    // SAFETY: transmute from validated EFI table entry.
    let sv: EfiSetVariableFn = unsafe { core::mem::transmute(fn_ptr_addr) };
    let name_ptr = name.as_ptr();

    // SAFETY: `data` slice is caller-supplied; `sv` reads at most
    // `data.len()` bytes from `data.as_ptr()`, and the name up to its NUL.
    let status = unsafe {
        rt_call_env(
            || sv(name_ptr, &guid.0, attrs, data.len(), data.as_ptr()),
            wait,
        )
    };
    if efi_error(status) {
        Err(status)
    } else {
        Ok(())
    }
}

/// Call EFI `QueryVariableInfo()` for one attribute combination.
///
/// # Safety
/// Same as [`get_variable`].
pub unsafe fn query_variable_info(attributes: u32) -> Result<EfiVariableInfo, EfiStatus> {
    // SAFETY: forwarded caller contract.
    unsafe { query_variable_info_env(attributes, true) }
}

/// [`query_variable_info`] for the panic path: `EFI_NOT_READY` instead of a
/// wait when another CPU is inside firmware (Linux
/// `efi.query_variable_info_nonblocking`).
///
/// # Safety
/// Same as [`get_variable`].
pub unsafe fn query_variable_info_nonblocking(
    attributes: u32,
) -> Result<EfiVariableInfo, EfiStatus> {
    // SAFETY: forwarded caller contract.
    unsafe { query_variable_info_env(attributes, false) }
}

/// # Safety
/// Same as [`get_variable`].
unsafe fn query_variable_info_env(
    attributes: u32,
    wait: bool,
) -> Result<EfiVariableInfo, EfiStatus> {
    let rt = table().ok_or(EFI_NOT_FOUND)?;
    // SAFETY: validated in `install`.
    let fn_ptr_addr = unsafe { (*rt).query_variable_info };
    if fn_ptr_addr == 0 {
        return Err(EFI_UNSUPPORTED);
    }
    // SAFETY: transmute from a validated EFI table entry.
    let query: EfiQueryVariableInfoFn = unsafe { core::mem::transmute(fn_ptr_addr) };
    let mut storage_bytes = 0;
    let mut remaining_bytes = 0;
    let mut max_variable_bytes = 0;
    // SAFETY: all output pointers refer to initialized writable u64 values.
    let status = unsafe {
        rt_call_env(
            || {
                query(
                    attributes,
                    &mut storage_bytes,
                    &mut remaining_bytes,
                    &mut max_variable_bytes,
                )
            },
            wait,
        )
    };
    if efi_error(status) {
        return Err(status);
    }
    Ok(EfiVariableInfo {
        storage_bytes,
        remaining_bytes,
        max_variable_bytes,
    })
}

// ── reset_system ───────────────────────────────────────────────────

/// Call EFI `ResetSystem()`. This function does not return.
///
/// Replaces any ad-hoc NARF reboot path. `ResetCold` is the
/// standard safe reboot; `ResetShutdown` maps to ACPI S5 (power
/// off). If the EFI runtime is unavailable, falls back to spinning
/// indefinitely (the caller can't expect a return).
///
/// # Safety
/// Must be called from a context where it is safe to lose all
/// in-progress work. Typically called only from panic / shutdown
/// paths.
pub unsafe fn reset_system(reset_type: EfiResetType) -> ! {
    // SAFETY: forwarding the caller's contract.
    unsafe { try_reset_system(reset_type) };
    // No EFI table, function pointer zero, or the firmware came back:
    // spin forever.
    loop {
        core::hint::spin_loop();
    }
}

/// Call EFI `ResetSystem()` and return if it does — Linux `efi_reboot`,
/// whose caller goes on to the next restart method when the runtime is
/// absent or the firmware call fails. It does not wait for a call another
/// CPU has in progress (`virt_efi_reset_system`): after a panic that CPU
/// is stopped.
///
/// # Safety
/// As [`reset_system`].
pub unsafe fn try_reset_system(reset_type: EfiResetType) {
    if let Some(rt) = table() {
        // SAFETY: `rt` was validated in `install`.
        let fn_ptr_addr = unsafe { (*rt).reset_system };
        if fn_ptr_addr != 0 {
            // SAFETY: transmute from validated EFI table entry.
            let rs: EfiResetSystemFn = unsafe { core::mem::transmute(fn_ptr_addr) };
            // SAFETY: `rs` is a `!`-returning EFI function; `reset_type` is
            // a valid enum value; no data payload. A firmware fault
            // aborts the call and falls through to the spin below.
            unsafe {
                rt_try_call(|| {
                    rs(
                        reset_type as u32,
                        crate::reset::status::SUCCESS,
                        0,
                        core::ptr::null(),
                    )
                });
            }
        }
    }
}

// ── Secure Boot variable helper ────────────────────────────────────

/// Read the platform's Secure Boot state from EFI variables.
///
/// Returns `(secure_boot, setup_mode, db, dbx)` as raw bytes.
/// `db` and `dbx` are `EFI_SIGNATURE_LIST` blobs parseable by
/// `crate::variable::parse_signature_list`. Returns None if the
/// EFI runtime is not available or the variables are absent.
///
/// # Safety
/// Same as `get_variable`. Must be called from a boot-time single-
/// threaded context after `install`.
pub unsafe fn read_secure_boot_state() -> Option<(u8, u8, Vec<u8>, Vec<u8>)> {
    if !is_available() {
        return None;
    }
    // SAFETY: only reads firmware-owned EFI variables through the validated runtime-services table.
    let sb_bytes = unsafe { get_variable("SecureBoot", &EFI_GLOBAL_VARIABLE).ok()? };
    // SAFETY: only reads firmware-owned EFI variables through the validated runtime-services table.
    let sm_bytes = unsafe { get_variable("SetupMode", &EFI_GLOBAL_VARIABLE).ok()? };
    let secure_boot = sb_bytes.first().copied().unwrap_or(0);
    let setup_mode = sm_bytes.first().copied().unwrap_or(0);

    // SAFETY: only reads firmware-owned EFI variables through the validated runtime-services table.
    let db = unsafe { get_variable("db", &EFI_IMAGE_SECURITY_DATABASE_GUID).unwrap_or_default() };
    // SAFETY: only reads firmware-owned EFI variables through the validated runtime-services table.
    let dbx = unsafe { get_variable("dbx", &EFI_IMAGE_SECURITY_DATABASE_GUID).unwrap_or_default() };
    Some((secure_boot, setup_mode, db, dbx))
}

// ── Smokes ─────────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    extern crate alloc;
    use alloc::vec;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use crate::reset::EfiResetType;
    use crate::system_table::signature;
    use crate::variable::Guid;

    use super::*;

    /// Tests that install a fake table overwrite (then zero) the
    /// module's global table pointer; on an EFI-booted test kernel
    /// that would tear down the real firmware runtime under every
    /// later test. They skip there instead.
    fn real_runtime_installed() -> bool {
        is_available() && CALL_ENV.load(Ordering::Acquire) != 0
    }

    const REAL_RUNTIME_SKIP: &str = "real EFI runtime installed; fake tables would replace it";

    // ── Fake EFI Runtime table for tests ──────────────────────────
    //
    // We construct a synthetic EFI_RUNTIME_SERVICES table in memory
    // to exercise the install path and dispatch logic without real
    // firmware. The function pointers in the fake table point to
    // local test stubs.

    /// Build a 24-byte valid EFI_TABLE_HEADER with the given signature.
    fn make_header(sig: u64, revision: u32) -> [u8; 24] {
        use crate::system_table::crc32_ieee;
        let mut h = [0u8; 24];
        h[0..8].copy_from_slice(&sig.to_le_bytes());
        h[8..12].copy_from_slice(&revision.to_le_bytes());
        h[12..16].copy_from_slice(&24u32.to_le_bytes());
        // Compute CRC over header with CRC field zeroed.
        let crc = crc32_ieee(&h);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        h
    }

    /// Minimal fake RT table — header only, all function pointers zero.
    #[repr(C)]
    struct FakeRtTable {
        inner: EfiRuntimeServicesTable,
    }

    impl FakeRtTable {
        fn new_valid() -> Self {
            let hdr = make_header(
                signature::RUNTIME_SERVICES,
                1u32 << 16, // revision 1.0
            );
            // SAFETY: Valid memory or trusted environment
            let mut t: EfiRuntimeServicesTable = unsafe { core::mem::zeroed() };
            t.hdr.copy_from_slice(&hdr);
            Self { inner: t }
        }
    }

    // ── EFI table version check ────────────────────────────────────

    fn smoke_efi_rt_version_check() -> TestResult {
        if real_runtime_installed() {
            return TestResult::Skip(REAL_RUNTIME_SKIP);
        }
        // A table with revision 1.0 must pass install.
        let fake = FakeRtTable::new_valid();
        // SAFETY: `fake` is valid memory for the duration of this test.
        let result = unsafe { install(&fake.inner as *const _) };
        if result.is_err() {
            // Reset so other tests see a clean state.
            RT_TABLE_PTR.store(0, Ordering::Release);
            return TestResult::Fail("revision 1.0 table rejected by install");
        }
        RT_TABLE_PTR.store(0, Ordering::Release);

        // A table with revision 0 must be rejected.
        let hdr0 = make_header(signature::RUNTIME_SERVICES, 0);
        // SAFETY: Valid memory or trusted environment
        let mut t0: EfiRuntimeServicesTable = unsafe { core::mem::zeroed() };
        t0.hdr.copy_from_slice(&hdr0);
        // SAFETY: Valid memory or trusted environment
        let result0 = unsafe { install(&t0 as *const _) };
        RT_TABLE_PTR.store(0, Ordering::Release);
        if result0 != Err(InstallError::RevisionTooOld) {
            return TestResult::Fail("revision 0 table should be rejected as RevisionTooOld");
        }

        // A table with a wrong signature must be rejected.
        let hdr_bad = make_header(0xDEAD_BEEF_DEAD_BEEFu64, 1u32 << 16);
        // SAFETY: Valid memory or trusted environment
        let mut t_bad: EfiRuntimeServicesTable = unsafe { core::mem::zeroed() };
        t_bad.hdr.copy_from_slice(&hdr_bad);
        // SAFETY: Valid memory or trusted environment
        let result_bad = unsafe { install(&t_bad as *const _) };
        RT_TABLE_PTR.store(0, Ordering::Release);
        if result_bad.is_ok() {
            return TestResult::Fail("wrong-signature table accepted");
        }

        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_rt_version_check);

    // ── reset_system enum encoding ─────────────────────────────────

    fn smoke_efi_reset_type_encoding() -> TestResult {
        // Verify that EfiResetType discriminants match UEFI 2.10 §8.5.1.
        if EfiResetType::Cold as u32 != 0 {
            return TestResult::Fail("Cold != 0");
        }
        if EfiResetType::Warm as u32 != 1 {
            return TestResult::Fail("Warm != 1");
        }
        if EfiResetType::Shutdown as u32 != 2 {
            return TestResult::Fail("Shutdown != 2");
        }
        if EfiResetType::PlatformSpecific as u32 != 3 {
            return TestResult::Fail("PlatformSpecific != 3");
        }
        // round-trip
        for v in 0u32..=3 {
            if EfiResetType::from_u32(v).map(|r| r as u32) != Some(v) {
                return TestResult::Fail("EfiResetType from_u32 round-trip failed");
            }
        }
        if EfiResetType::from_u32(4).is_some() {
            return TestResult::Fail("4 should not be a valid EfiResetType");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_reset_type_encoding);

    // ── GetVariable fake dispatch ──────────────────────────────────
    //
    // We test `get_variable` with a fake function pointer that copies
    // a known payload into the caller's buffer, simulating firmware
    // returning a 1-byte "1" (SecureBoot=enabled).

    /// Fake GetVariable implementation: always returns [0x01] with
    /// `EFI_SUCCESS` regardless of name/guid.
    unsafe extern "efiapi" fn fake_get_variable(
        _name: *const u16,
        _guid: *const [u8; 16],
        attrs_out: *mut u32,
        size: *mut usize,
        data: *mut u8,
    ) -> EfiStatus {
        // SAFETY: test context — all pointers are valid stack/heap addresses.
        let desired: usize = 1;
        // SAFETY: Valid memory or trusted environment
        if unsafe { *size } < desired {
            // SAFETY: Valid memory or trusted environment
            unsafe { *size = desired };
            return EFI_BUFFER_TOO_SMALL;
        }
        // SAFETY: Valid memory or trusted environment
        unsafe { *size = desired };
        // SAFETY: Valid memory or trusted environment
        unsafe { *data = 1 };
        if !attrs_out.is_null() {
            // SAFETY: Valid memory or trusted environment
            unsafe { *attrs_out = 7 };
        }
        EFI_SUCCESS
    }

    fn smoke_efi_get_variable_fake_rt() -> TestResult {
        if real_runtime_installed() {
            return TestResult::Skip(REAL_RUNTIME_SKIP);
        }
        // Build a fake RT table with only get_variable populated.
        let hdr = make_header(signature::RUNTIME_SERVICES, 1u32 << 16);
        // SAFETY: Valid memory or trusted environment
        let mut t: EfiRuntimeServicesTable = unsafe { core::mem::zeroed() };
        t.hdr.copy_from_slice(&hdr);
        t.get_variable = fake_get_variable as usize;

        // SAFETY: test context.
        let install_result = unsafe { install(&t as *const _) };
        if install_result.is_err() {
            RT_TABLE_PTR.store(0, Ordering::Release);
            return TestResult::Fail("install failed for fake table");
        }

        let guid = Guid::new(0, 0, 0, [0; 8]);
        // SAFETY: test context, no real hardware.
        let result = unsafe { get_variable("SecureBoot", &guid) };
        RT_TABLE_PTR.store(0, Ordering::Release);

        match result {
            Ok(v) if v == vec![1u8] => TestResult::Pass,
            Ok(v) => {
                let _ = v;
                TestResult::Fail("get_variable returned unexpected data")
            }
            Err(s) => {
                let _ = s;
                TestResult::Fail("get_variable returned error on fake RT")
            }
        }
    }
    kernel_test_in!("efi/runtime", smoke_efi_get_variable_fake_rt);

    unsafe extern "efiapi" fn fake_get_next_variable(
        size: *mut usize,
        name: *mut u16,
        guid: *mut [u8; 16],
    ) -> EfiStatus {
        let encoded = encode_name_ucs2("BootOrder");
        // SAFETY: the test wrapper always supplies a non-null name buffer.
        if unsafe { *name } != 0 {
            return EFI_NOT_FOUND;
        }
        let needed = encoded.len() * 2;
        // SAFETY: `size` is a live in/out parameter.
        if unsafe { *size } < needed {
            // SAFETY: same live in/out parameter.
            unsafe { *size = needed };
            return EFI_BUFFER_TOO_SMALL;
        }
        // SAFETY: the caller advertised at least `needed` bytes.
        unsafe { core::ptr::copy_nonoverlapping(encoded.as_ptr(), name, encoded.len()) };
        // SAFETY: `guid` points to one writable GUID.
        unsafe { *guid = EFI_GLOBAL_VARIABLE.0 };
        // SAFETY: live size output.
        unsafe { *size = needed };
        EFI_SUCCESS
    }

    unsafe extern "efiapi" fn fake_query_variable_info(
        _attributes: u32,
        storage: *mut u64,
        remaining: *mut u64,
        max_variable: *mut u64,
    ) -> EfiStatus {
        // SAFETY: the wrapper supplies three writable output pointers.
        unsafe {
            *storage = 65_536;
            *remaining = 32_768;
            *max_variable = 8_192;
        }
        EFI_SUCCESS
    }

    fn smoke_efi_variable_enumeration_and_capacity() -> TestResult {
        if real_runtime_installed() {
            return TestResult::Skip(REAL_RUNTIME_SKIP);
        }
        let hdr = make_header(signature::RUNTIME_SERVICES, 1u32 << 16);
        // SAFETY: zero is the correct absent-function encoding.
        let mut table: EfiRuntimeServicesTable = unsafe { core::mem::zeroed() };
        table.hdr.copy_from_slice(&hdr);
        table.get_next_variable_name = fake_get_next_variable as usize;
        table.query_variable_info = fake_query_variable_info as usize;
        // SAFETY: `table` remains live until the installed pointer is reset.
        if unsafe { install(&table) }.is_err() {
            RT_TABLE_PTR.store(0, Ordering::Release);
            return TestResult::Fail("fake runtime table install failed");
        }
        // SAFETY: only invokes the two local fake functions above.
        let variables = unsafe { list_variables(8) };
        // SAFETY: only invokes the local fake query function above.
        let info = unsafe { query_variable_info(7) };
        RT_TABLE_PTR.store(0, Ordering::Release);
        if variables
            != Ok(vec![EfiVariableId {
                name: String::from("BootOrder"),
                vendor: EFI_GLOBAL_VARIABLE,
            }])
        {
            return TestResult::Fail("GetNextVariableName enumeration mismatch");
        }
        if info
            != Ok(EfiVariableInfo {
                storage_bytes: 65_536,
                remaining_bytes: 32_768,
                max_variable_bytes: 8_192,
            })
        {
            return TestResult::Fail("QueryVariableInfo projection mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_variable_enumeration_and_capacity);

    // ── install with null pointer ─────────────────────────────────

    fn smoke_efi_rt_null_install_rejected() -> TestResult {
        if real_runtime_installed() {
            return TestResult::Skip(REAL_RUNTIME_SKIP);
        }
        // SAFETY: Valid memory or trusted environment
        let result = unsafe { install(core::ptr::null()) };
        RT_TABLE_PTR.store(0, Ordering::Release);
        if result == Err(InstallError::NullPointer) {
            TestResult::Pass
        } else {
            TestResult::Fail("null pointer install should return NullPointer error")
        }
    }
    kernel_test_in!("efi/runtime", smoke_efi_rt_null_install_rejected);

    // ── get_variable when no table installed ──────────────────────

    fn smoke_efi_get_variable_no_table() -> TestResult {
        if real_runtime_installed() {
            return TestResult::Skip(REAL_RUNTIME_SKIP);
        }
        // Ensure table is not installed.
        RT_TABLE_PTR.store(0, Ordering::Release);
        let guid = EFI_GLOBAL_VARIABLE;
        // SAFETY: Valid memory or trusted environment
        let result = unsafe { get_variable("SecureBoot", &guid) };
        if result == Err(EFI_NOT_FOUND) {
            TestResult::Pass
        } else {
            TestResult::Fail("get_variable without table should return EFI_NOT_FOUND")
        }
    }
    kernel_test_in!("efi/runtime", smoke_efi_get_variable_no_table);

    // ── efi_error helper ──────────────────────────────────────────

    fn smoke_efi_error_helper() -> TestResult {
        if efi_error(EFI_SUCCESS) {
            return TestResult::Fail("EFI_SUCCESS should not be an error");
        }
        if !efi_error(EFI_NOT_FOUND) {
            return TestResult::Fail("EFI_NOT_FOUND should be an error");
        }
        if !efi_error(EFI_BUFFER_TOO_SMALL) {
            return TestResult::Fail("EFI_BUFFER_TOO_SMALL should be an error");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_error_helper);

    // ── SetVirtualAddressMap fake dispatch ─────────────────────────

    /// Fake SetVirtualAddressMap: records the map size, descriptor
    /// size/version and the first descriptor's VirtualStart, then
    /// returns EFI_SUCCESS.
    static FAKE_SVAM_MAP_SIZE: AtomicUsize = AtomicUsize::new(0);
    static FAKE_SVAM_DESC_SIZE: AtomicUsize = AtomicUsize::new(0);
    static FAKE_SVAM_DESC_VERSION: AtomicUsize = AtomicUsize::new(0);
    static FAKE_SVAM_FIRST_VA: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "efiapi" fn fake_set_virtual_address_map(
        map_size: usize,
        desc_size: usize,
        desc_version: u32,
        map: *mut EfiMemoryDescriptor,
    ) -> EfiStatus {
        FAKE_SVAM_MAP_SIZE.store(map_size, Ordering::Release);
        FAKE_SVAM_DESC_SIZE.store(desc_size, Ordering::Release);
        FAKE_SVAM_DESC_VERSION.store(desc_version as usize, Ordering::Release);
        // SAFETY: test context — the caller passes a valid map.
        let first_va = unsafe { (*map).virtual_start };
        FAKE_SVAM_FIRST_VA.store(first_va as usize, Ordering::Release);
        EFI_SUCCESS
    }

    fn smoke_efi_set_virtual_address_map_fake_rt() -> TestResult {
        let hdr = make_header(signature::RUNTIME_SERVICES, 1u32 << 16);
        // SAFETY: Valid memory or trusted environment
        let mut t: EfiRuntimeServicesTable = unsafe { core::mem::zeroed() };
        t.hdr.copy_from_slice(&hdr);
        t.set_virtual_address_map = fake_set_virtual_address_map as usize;
        let mut descriptors = [
            EfiMemoryDescriptor {
                memory_type: MEMORY_TYPE_RUNTIME_SERVICES_CODE,
                physical_start: 0x1000,
                virtual_start: 0,
                number_of_pages: 1,
                attribute: EfiMemoryDescriptor::ATTRIBUTE_RUNTIME,
            },
            EfiMemoryDescriptor {
                memory_type: MEMORY_TYPE_RUNTIME_SERVICES_DATA,
                physical_start: 0x2000,
                virtual_start: 0,
                number_of_pages: 2,
                attribute: EfiMemoryDescriptor::ATTRIBUTE_RUNTIME,
            },
            EfiMemoryDescriptor {
                memory_type: 7,
                physical_start: 0x3000,
                virtual_start: 0,
                number_of_pages: 4,
                attribute: 0,
            },
        ];
        let base = 0xFFFF_BF80_0000_0000u64;
        // SAFETY: `t` is valid memory for the duration of this test.
        let status = unsafe {
            set_virtual_address_map(
                &t as *const _,
                &mut descriptors,
                1,
                base,
                512 * 1024 * 1024 * 1024,
            )
        };
        if status != EFI_SUCCESS {
            return TestResult::Fail("fake SVAM did not return EFI_SUCCESS");
        }
        if descriptors[0].virtual_start != base + 0x1000
            || descriptors[1].virtual_start != base + 0x2000
        {
            return TestResult::Fail("runtime VirtualStart not filled");
        }
        if descriptors[2].virtual_start != 0 {
            return TestResult::Fail("non-runtime VirtualStart must stay 0");
        }
        if FAKE_SVAM_MAP_SIZE.load(Ordering::Acquire) != 3 * 40
            || FAKE_SVAM_DESC_SIZE.load(Ordering::Acquire) != 40
            || FAKE_SVAM_DESC_VERSION.load(Ordering::Acquire) != 1
            || FAKE_SVAM_FIRST_VA.load(Ordering::Acquire) != (base + 0x1000) as usize
        {
            return TestResult::Fail("fake SVAM arguments mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_set_virtual_address_map_fake_rt);

    fn smoke_efi_set_virtual_address_map_rejects() -> TestResult {
        let hdr = make_header(signature::RUNTIME_SERVICES, 1u32 << 16);
        // SAFETY: Valid memory or trusted environment
        let mut t: EfiRuntimeServicesTable = unsafe { core::mem::zeroed() };
        t.hdr.copy_from_slice(&hdr);
        t.set_virtual_address_map = fake_set_virtual_address_map as usize;
        let mut descriptors = [EfiMemoryDescriptor {
            memory_type: MEMORY_TYPE_RUNTIME_SERVICES_CODE,
            physical_start: 0x1000,
            virtual_start: 0,
            number_of_pages: 1,
            attribute: EfiMemoryDescriptor::ATTRIBUTE_RUNTIME,
        }];
        // Descriptor version 0 predates the 40-byte layout.
        // SAFETY: `t` is valid memory for the duration of this test.
        let status =
            unsafe { set_virtual_address_map(&t as *const _, &mut descriptors, 0, 0, 0x1000_0000) };
        if status != EFI_UNSUPPORTED {
            return TestResult::Fail("descriptor version 0 should be EFI_UNSUPPORTED");
        }
        // Empty map.
        // SAFETY: `t` is valid memory for the duration of this test.
        let status = unsafe { set_virtual_address_map(&t as *const _, &mut [], 1, 0, 0) };
        if status != EFI_INVALID_PARAMETER {
            return TestResult::Fail("empty map should be EFI_INVALID_PARAMETER");
        }
        // Runtime region outside the window.
        // SAFETY: `t` is valid memory for the duration of this test.
        let status =
            unsafe { set_virtual_address_map(&t as *const _, &mut descriptors, 1, 0, 0x1000) };
        if status != EFI_INVALID_PARAMETER {
            return TestResult::Fail("window overflow should be EFI_INVALID_PARAMETER");
        }
        // Zero SVAM pointer in the table.
        // SAFETY: Valid memory or trusted environment
        let mut t0: EfiRuntimeServicesTable = unsafe { core::mem::zeroed() };
        t0.hdr.copy_from_slice(&hdr);
        // SAFETY: `t0` is valid memory for the duration of this test.
        let status = unsafe {
            set_virtual_address_map(&t0 as *const _, &mut descriptors, 1, 0, 0x1000_0000)
        };
        if status != EFI_UNSUPPORTED {
            return TestResult::Fail("zero SVAM pointer should be EFI_UNSUPPORTED");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_set_virtual_address_map_rejects);

    /// Firmware is told `DescriptorSize` = 40 with a 40-byte-stride
    /// array. The boot path keeps only each descriptor's 40-byte
    /// prefix while EDK2-derived firmware (OVMF, AMI) reports a
    /// 48-byte stride; forwarding that 48 made SVAM refuse every
    /// such machine (and would have made firmware walk the copy
    /// misaligned had it been sent).
    fn smoke_efi_set_virtual_address_map_passes_copied_stride() -> TestResult {
        let hdr = make_header(signature::RUNTIME_SERVICES, 1u32 << 16);
        // SAFETY: Valid memory or trusted environment
        let mut t: EfiRuntimeServicesTable = unsafe { core::mem::zeroed() };
        t.hdr.copy_from_slice(&hdr);
        t.set_virtual_address_map = fake_set_virtual_address_map as usize;
        let mut descriptors = [EfiMemoryDescriptor {
            memory_type: MEMORY_TYPE_RUNTIME_SERVICES_DATA,
            physical_start: 0x8000_0000,
            virtual_start: 0,
            number_of_pages: 3,
            attribute: EfiMemoryDescriptor::ATTRIBUTE_RUNTIME,
        }; 2];
        descriptors[1].physical_start = 0x8000_3000;
        // SAFETY: `t` is valid memory for the duration of this test.
        let status =
            unsafe { set_virtual_address_map(&t as *const _, &mut descriptors, 1, 0, 1u64 << 39) };
        if status != EFI_SUCCESS {
            return TestResult::Fail("fake SVAM did not return EFI_SUCCESS");
        }
        if core::mem::size_of::<EfiMemoryDescriptor>() != 40
            || FAKE_SVAM_DESC_SIZE.load(Ordering::Acquire) != 40
            || FAKE_SVAM_MAP_SIZE.load(Ordering::Acquire) != 2 * 40
        {
            return TestResult::Fail("SVAM must describe the 40-byte copied array");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "efi/runtime",
        smoke_efi_set_virtual_address_map_passes_copied_stride
    );

    /// A header carrying the literal firmware bytes "RUNTSERV"
    /// validates. Every other fake table in this file is built from
    /// `signature::RUNTIME_SERVICES`, which hid that constant being
    /// wrong.
    fn smoke_efi_rt_validates_firmware_signature_bytes() -> TestResult {
        // SAFETY: Valid memory or trusted environment
        let mut t: EfiRuntimeServicesTable = unsafe { core::mem::zeroed() };
        t.hdr[0..8].copy_from_slice(b"RUNTSERV");
        // Revision 2.110 (AMI firmware on the B650I AORUS ULTRA).
        t.hdr[8..12].copy_from_slice(&((2u32 << 16) | 110).to_le_bytes());
        t.hdr[12..16].copy_from_slice(&136u32.to_le_bytes());
        // SAFETY: `t` is valid memory for the duration of this test.
        if unsafe { validate_table(&t as *const _) }.is_err() {
            return TestResult::Fail("a real \"RUNTSERV\" header was rejected");
        }
        t.hdr[0..8].copy_from_slice(b"RMTNSERV");
        // SAFETY: as above.
        if unsafe { validate_table(&t as *const _) }.is_ok() {
            return TestResult::Fail("a wrong signature was accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "efi/runtime",
        smoke_efi_rt_validates_firmware_signature_bytes
    );

    // ── Call environment ──────────────────────────────────────────

    static FAKE_ENV_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe fn fake_env_completes(
        thunk: unsafe extern "C" fn(*mut u8),
        data: *mut u8,
        _wait: bool,
    ) -> CallEnd {
        FAKE_ENV_CALLS.fetch_add(1, Ordering::AcqRel);
        // SAFETY: forwarded from `rt_call_env`.
        unsafe { thunk(data) };
        CallEnd::Completed
    }

    unsafe fn fake_env_faults(
        _thunk: unsafe extern "C" fn(*mut u8),
        _data: *mut u8,
        _wait: bool,
    ) -> CallEnd {
        // Model a fault that fired inside firmware before it
        // returned: the thunk never completes.
        FAKE_ENV_CALLS.fetch_add(1, Ordering::AcqRel);
        CallEnd::Faulted
    }

    /// Another CPU is inside firmware: a caller that waits gets its turn,
    /// one that does not is told so.
    unsafe fn fake_env_busy(
        thunk: unsafe extern "C" fn(*mut u8),
        data: *mut u8,
        wait: bool,
    ) -> CallEnd {
        if !wait {
            return CallEnd::Busy;
        }
        // SAFETY: forwarded from `rt_call_env`.
        unsafe { thunk(data) };
        CallEnd::Completed
    }

    static FAKE_SET_NAME: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "efiapi" fn fake_set_variable_notes_name(
        name: *const u16,
        _guid: *const [u8; 16],
        _attributes: u32,
        data_size: usize,
        _data: *const u8,
    ) -> EfiStatus {
        // SAFETY: test context; the name is at least one unit long.
        let first = unsafe { name.read() };
        FAKE_SET_NAME.store((usize::from(first) << 16) | data_size, Ordering::Release);
        EFI_SUCCESS
    }

    /// The panic path's calls do not wait for another CPU's: they report
    /// `EFI_NOT_READY`, reach no firmware and leave the runtime usable. A
    /// name without a NUL never reaches firmware.
    fn smoke_efi_rt_nonblocking_calls() -> TestResult {
        if real_runtime_installed() {
            return TestResult::Skip(REAL_RUNTIME_SKIP);
        }
        let mut fake = FakeRtTable::new_valid();
        fake.inner.set_variable = fake_set_variable_notes_name as usize;
        // SAFETY: `fake` is valid memory for the duration of this test.
        if unsafe { install(&fake.inner as *const _) }.is_err() {
            reset_runtime_state();
            return TestResult::Fail("install rejected the fake table");
        }
        let guid = Guid([0; 16]);
        let name = [u16::from(b'n'), 0];
        FAKE_SET_NAME.store(0, Ordering::Release);
        set_call_env(fake_env_busy);
        // SAFETY: the fake table outlives the calls.
        let busy = unsafe { set_variable_nonblocking(&name, &guid, 7, b"abc") };
        let untouched = FAKE_SET_NAME.load(Ordering::Acquire) == 0;
        // SAFETY: as above.
        let waited = unsafe { set_variable("w", &guid, 7, b"abcd") };
        let waited_ran = FAKE_SET_NAME.load(Ordering::Acquire) == (usize::from(b'w') << 16) | 4;
        set_call_env(fake_env_completes);
        // SAFETY: as above.
        let free = unsafe { set_variable_nonblocking(&name, &guid, 7, b"abc") };
        let free_ran = FAKE_SET_NAME.load(Ordering::Acquire) == (usize::from(b'n') << 16) | 3;
        // SAFETY: as above.
        let no_nul = unsafe { set_variable_nonblocking(&name[..1], &guid, 7, b"abc") };
        let usable = is_available();
        reset_runtime_state();
        if busy != Err(EFI_NOT_READY) || !untouched || !usable {
            return TestResult::Fail("a busy runtime must answer EFI_NOT_READY and stay usable");
        }
        if waited != Ok(()) || !waited_ran || free != Ok(()) || !free_ran {
            return TestResult::Fail("SetVariable did not reach firmware with its name and data");
        }
        if no_nul != Err(EFI_INVALID_PARAMETER) {
            return TestResult::Fail("a name without a NUL was passed on");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_rt_nonblocking_calls);

    unsafe extern "efiapi" fn fake_get_variable_size_7(
        _name: *const u16,
        _guid: *const [u8; 16],
        attrs: *mut u32,
        size: *mut usize,
        data: *mut u8,
    ) -> EfiStatus {
        // SAFETY: test context — `get_variable_with_attributes`
        // passes valid out-pointers.
        unsafe {
            *attrs = 7;
            if data.is_null() {
                *size = 3;
                return EFI_BUFFER_TOO_SMALL;
            }
            core::ptr::copy_nonoverlapping(b"abc".as_ptr(), data, 3);
            *size = 3;
        }
        EFI_SUCCESS
    }

    /// Restore the module's global runtime state after a test.
    fn reset_runtime_state() {
        RT_TABLE_PTR.store(0, Ordering::Release);
        CALL_ENV.store(0, Ordering::Release);
        DISABLED.store(false, Ordering::Release);
    }

    /// Every firmware call goes through the registered environment,
    /// one environment call per firmware call.
    fn smoke_efi_rt_calls_go_through_env() -> TestResult {
        if real_runtime_installed() {
            return TestResult::Skip(REAL_RUNTIME_SKIP);
        }
        let mut fake = FakeRtTable::new_valid();
        fake.inner.get_variable = fake_get_variable_size_7 as usize;
        // SAFETY: `fake` is valid memory for the duration of this test.
        if unsafe { install(&fake.inner as *const _) }.is_err() {
            reset_runtime_state();
            return TestResult::Fail("install rejected the fake table");
        }
        FAKE_ENV_CALLS.store(0, Ordering::Release);
        set_call_env(fake_env_completes);
        // SAFETY: the fake table outlives the call.
        let value = unsafe { get_variable_with_attributes("X", &Guid([0; 16])) };
        let calls = FAKE_ENV_CALLS.load(Ordering::Acquire);
        reset_runtime_state();
        match value {
            Ok(v) if v.attributes == 7 && v.data == b"abc" && calls == 2 => TestResult::Pass,
            Ok(_) => TestResult::Fail("value or environment call count mismatch"),
            Err(_) => TestResult::Fail("get_variable through the environment failed"),
        }
    }
    kernel_test_in!("efi/runtime", smoke_efi_rt_calls_go_through_env);

    /// A firmware fault aborts the call with EFI_ABORTED and disables
    /// the runtime for good (Linux clears `EFI_RUNTIME_SERVICES`).
    fn smoke_efi_rt_fault_disables_runtime() -> TestResult {
        if real_runtime_installed() {
            return TestResult::Skip(REAL_RUNTIME_SKIP);
        }
        let mut fake = FakeRtTable::new_valid();
        fake.inner.get_variable = fake_get_variable_size_7 as usize;
        // SAFETY: `fake` is valid memory for the duration of this test.
        if unsafe { install(&fake.inner as *const _) }.is_err() {
            reset_runtime_state();
            return TestResult::Fail("install rejected the fake table");
        }
        set_call_env(fake_env_faults);
        // SAFETY: the fake table outlives the call.
        let first = unsafe { get_variable_with_attributes("X", &Guid([0; 16])) };
        let available = is_available();
        let disabled = disabled_after_fault();
        set_call_env(fake_env_completes);
        // SAFETY: as above.
        let second = unsafe { get_variable_with_attributes("X", &Guid([0; 16])) };
        reset_runtime_state();
        if first != Err(EFI_ABORTED) {
            return TestResult::Fail("a faulted call must return EFI_ABORTED");
        }
        if available || !disabled {
            return TestResult::Fail("a fault must disable the runtime");
        }
        if second.is_ok() {
            return TestResult::Fail("calls after a fault must not reach firmware");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/runtime", smoke_efi_rt_fault_disables_runtime);
}
