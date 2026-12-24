// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `kzalloc`: a value that starts as all zero bytes, made in the heap.

use alloc::alloc::{alloc_zeroed, handle_alloc_error, Layout};
use alloc::boxed::Box;

/// A `T` of all zero bytes, zeroed where it will live.
///
/// `Box::new(T::default())` and `Box::<T>::default()` may build the value on
/// the stack and copy it over: whether the compiler elides the copy changes
/// with inlining, so a large `T` can cost its whole size in stack.
///
/// Panics on a zero-sized `T`.
///
/// # Safety
///
/// All zero bytes must be a valid value of `T`.
pub unsafe fn zeroed_box<T>() -> Box<T> {
    let layout = Layout::new::<T>();
    assert!(layout.size() != 0, "zeroed_box of a zero-sized type");
    // SAFETY: the layout is not of size zero, checked above.
    let p = unsafe { alloc_zeroed(layout) }.cast::<T>();
    if p.is_null() {
        handle_alloc_error(layout);
    }
    // SAFETY: `p` came from the global allocator with the layout of `T`, and
    // the caller vouches that zero bytes are a valid `T`.
    unsafe { Box::from_raw(p) }
}
