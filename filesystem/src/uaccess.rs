// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! User-memory copies for character devices whose ioctls are handled below
//! the syscall layer.
//!
//! `sys_ioctl` hands a driver the caller's `arg` untouched: only the driver
//! knows whether it is an integer or a pointer, and to how many bytes. So the
//! range check belongs to the copy, as in Linux, where every
//! `copy_from_user` / `copy_to_user` / `get_user` / `put_user` runs
//! `access_ok` itself. Drivers that take an [`crate::IoctlContext`] have the
//! same guarantee from its `read` / `write`.

use crate::FsError;

/// Highest `addr + len` [`access_ok`] admits: Linux `__access_ok`'s
/// `TASK_SIZE_MAX`, `(1 << 47) - 4096` on x86_64 (4-level paging;
/// `arch/x86/include/asm/page_64.h::task_size_max`) and `1 << 48` on aarch64
/// (`arch/arm64/include/asm/processor.h::TASK_SIZE_MAX`, 48-bit VA).
#[cfg(not(target_arch = "aarch64"))]
const USER_VA_LIMIT: u64 = (1 << 47) - 4096;
#[cfg(target_arch = "aarch64")]
const USER_VA_LIMIT: u64 = 1 << 48;

/// Linux `__access_ok`: `addr + len` must not wrap and must stay inside the
/// user half.
fn access_ok(addr: u64, len: usize) -> bool {
    let Some(end) = addr.checked_add(len as u64) else {
        return false;
    };
    if end <= USER_VA_LIMIT {
        return true;
    }
    #[cfg(feature = "kernel-test")]
    if kernel_test_buffers::allowed(addr, end) {
        return true;
    }
    false
}

/// Linux `copy_from_user`: fill `dst` from the caller's memory at `uptr`.
/// A null pointer, a range outside the user half and a fault during the copy
/// are all [`FsError::BadAddress`] (`EFAULT`).
///
/// # Safety
/// Syscall context: not in an interrupt, with the calling task's address
/// space active and no spin lock held, because a fault in the copy may sleep.
/// `uptr` itself may be anything.
#[cfg_attr(debug_assertions, track_caller)]
pub unsafe fn copy_in(uptr: usize, dst: &mut [u8]) -> Result<(), FsError> {
    if uptr == 0 || !access_ok(uptr as u64, dst.len()) {
        return Err(FsError::BadAddress);
    }
    // SAFETY: `dst` is a live kernel buffer; the user side is range-checked
    // above and the guarded copy survives a fault on it.
    unsafe { guarded_copy(dst.as_mut_ptr(), uptr as *const u8, dst.len()) }
}

/// Linux `copy_to_user`: write `src` to the caller's memory at `uptr`, with
/// the same checks and errors as [`copy_in`].
///
/// # Safety
/// As [`copy_in`].
#[cfg_attr(debug_assertions, track_caller)]
pub unsafe fn copy_out(uptr: usize, src: &[u8]) -> Result<(), FsError> {
    if uptr == 0 || !access_ok(uptr as u64, src.len()) {
        return Err(FsError::BadAddress);
    }
    // SAFETY: `src` is a live kernel slice; the user side is range-checked
    // above and the guarded copy survives a fault on it.
    unsafe { guarded_copy(uptr as *mut u8, src.as_ptr(), src.len()) }
}

/// Fault-guarded copy; a caught fault is `EFAULT`.
///
/// # Safety
/// The kernel side must be valid for `len` bytes; the user side must have
/// passed [`access_ok`].
#[cfg_attr(debug_assertions, track_caller)]
unsafe fn guarded_copy(dst: *mut u8, src: *const u8, len: usize) -> Result<(), FsError> {
    if len == 0 {
        return Ok(());
    }
    narf_lib::context::might_fault();
    // SAFETY: forwarded from the caller; the arch helper arms the per-CPU
    // recovery probe and opens the user-access window itself.
    #[cfg(target_arch = "x86_64")]
    let copied = unsafe { narf_arch::x86_64::smap::copy_user_guarded(dst, src, len) };
    // SAFETY: as above.
    #[cfg(target_arch = "aarch64")]
    let copied = unsafe { narf_arch::aarch64::uaccess::copy_user_guarded(dst, src, len) };
    copied.map_err(|_| FsError::BadAddress)
}

/// Test-build-only relaxation of the range check, for the in-kernel smokes
/// that drive ioctl handlers with a kernel buffer standing in for user
/// memory. Compiled only with `kernel-test`: a production build has no path
/// that accepts a kernel address. The DRM bridge has the same arrangement.
///
/// Even here only a range wholly inside the canonical kernel half passes, and
/// a [`StrictUserCopies`](kernel_test_buffers::StrictUserCopies) guard turns
/// the relaxation off on the calling CPU so a test can assert the production
/// check.
#[cfg(feature = "kernel-test")]
pub mod kernel_test_buffers {
    use core::sync::atomic::{AtomicU32, Ordering};

    use narf_lib::percpu::{current_cpu, MAX_CPUS};

    /// Start of the canonical kernel half.
    const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;

    /// Nesting depth of the strict scope, per CPU: a smoke runs its block
    /// straight through on one CPU.
    static STRICT: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

    /// While alive, the copies apply the production check on the CPU that
    /// created it.
    #[derive(Debug)]
    pub struct StrictUserCopies {
        cpu: usize,
    }

    impl StrictUserCopies {
        /// Open the scope on the calling CPU.
        #[allow(clippy::new_without_default)]
        pub fn new() -> Self {
            let cpu = current_cpu();
            STRICT[cpu].fetch_add(1, Ordering::AcqRel);
            Self { cpu }
        }
    }

    impl Drop for StrictUserCopies {
        fn drop(&mut self) {
            STRICT[self.cpu].fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Whether `addr` is a kernel address. A test of the check needs one that
    /// is mapped: on an unmapped one a missing check would still end in
    /// `EFAULT`, through the fault.
    pub fn is_kernel_address(addr: usize) -> bool {
        addr as u64 >= KERNEL_HALF
    }

    pub(super) fn allowed(addr: u64, end: u64) -> bool {
        addr >= KERNEL_HALF && end > addr && STRICT[current_cpu()].load(Ordering::Acquire) == 0
    }
}

/// The range check at Linux's per-arch boundary. The limit is spelled out
/// rather than taken from `USER_VA_LIMIT`, so the test cannot agree with the
/// implementation by construction.
#[cfg(feature = "kernel-test")]
fn smoke_uaccess_range_check_limits() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    #[cfg(not(target_arch = "aarch64"))]
    const LIMIT: u64 = (1 << 47) - 4096;
    #[cfg(target_arch = "aarch64")]
    const LIMIT: u64 = 1 << 48;
    let _strict = kernel_test_buffers::StrictUserCopies::new();
    if !access_ok(LIMIT - 36, 36) || !access_ok(LIMIT, 0) {
        return TestResult::Fail("a range ending on the user limit was refused");
    }
    if access_ok(LIMIT - 35, 36) || access_ok(LIMIT + 1, 0) {
        return TestResult::Fail("a range past the user limit was admitted");
    }
    if access_ok(u64::MAX - 3, 8) || access_ok(0xffff_c000_0000_0000, 8) {
        return TestResult::Fail("a wrapping or kernel range was admitted");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("filesystem/uaccess", smoke_uaccess_range_check_limits);
