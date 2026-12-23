// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Access to a signal frame, for the trap code that lays one out and takes it
//! back (Linux `setup_rt_frame` and `rt_sigreturn`, which ask `access_ok`
//! first and then copy).
//!
//! The frame's address comes from the program: its stack pointer, or its
//! alternate stack. The range is checked and the copy is guarded, as for any
//! other user pointer.

use core::mem::{size_of, MaybeUninit};

use crate::handlers::{copy_from_user, copy_raw_to_user, copy_to_user, kernel_buffers_guard};

/// Copy `value` to the user address `at`. `false` if the program cannot write
/// all of it there; a part may have been written then. A `T` with padding shows
/// the program what is in it.
///
/// # Safety
/// The program's address space is active. The copy may fault and wait: no
/// spinlock is held, and this is not an interrupt handler, though it may be the
/// return from one to the program.
pub unsafe fn write<T: Copy>(at: u64, value: &T) -> bool {
    let from = (value as *const T).cast::<u8>();
    // SAFETY: `value` is live for its whole size; the rest is the caller's part.
    unsafe { copy_raw_to_user(at, from, size_of::<T>()) }.is_ok()
}

/// [`write()`] for bytes.
///
/// # Safety
/// As for [`write()`].
pub unsafe fn write_bytes(at: u64, bytes: &[u8]) -> bool {
    // SAFETY: forwarded.
    unsafe { copy_to_user(at, bytes) }.is_ok()
}

/// The `T` at the user address `at`, or `None` if the program cannot read all
/// of it.
///
/// # Safety
/// As for [`write()`], and any bytes are a valid `T`.
pub unsafe fn read<T: Copy>(at: u64) -> Option<T> {
    let mut value = MaybeUninit::<T>::zeroed();
    // SAFETY: zeroed above, so these are initialised bytes, and nothing else
    // uses `value` while the slice is there.
    let bytes =
        unsafe { core::slice::from_raw_parts_mut(value.as_mut_ptr().cast::<u8>(), size_of::<T>()) };
    // SAFETY: forwarded.
    if !unsafe { read_bytes(at, bytes) } {
        return None;
    }
    // SAFETY: any bytes are a `T`, by the contract.
    Some(unsafe { value.assume_init() })
}

/// [`read()`] into `bytes`.
///
/// # Safety
/// As for [`write()`].
pub unsafe fn read_bytes(at: u64, bytes: &mut [u8]) -> bool {
    // SAFETY: forwarded.
    unsafe { copy_from_user(bytes, at) }.is_ok()
}

/// For a test whose "user stack" is a buffer of its own: until the result is
/// dropped, a frame may be there. It does nothing in a kernel that is not
/// built for tests.
#[must_use]
pub fn allow_kernel_stack() -> impl Sized {
    kernel_buffers_guard()
}
