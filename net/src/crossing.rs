// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The step from a driver into the stack.
//!
//! A receive pump, a transmit completion, a device's watchdog or a frame that
//! a tunnel hands back runs in the protection domain of its driver. The heap
//! follows the domain, so what the stack allocates there would be that
//! driver's own memory. But the stack keeps it: a frame on a socket's queue is
//! read by a syscall, a neighbour or connection entry by a timer, a routing
//! message by a daemon, none of which may touch a driver's memory. (Linux has
//! one kernel heap and no such step.)
//!
//! Every way into the stack therefore starts with [`into_stack`]. Until the
//! guard is dropped, what is allocated is shared. The rights stay those of the
//! driver, which the stack needs to read the frame that it is handed, and a
//! callback into a module or a BPF program is a domain scope of its own, which
//! allocates for its own domain again.
//!
//! A registry of objects that others call (a device's operations, a protocol's
//! handler) also checks with `narf_memory::debug_assert_shared` that the
//! object it is given can be reached by all of them.

/// The stack takes over: what it allocates until the guard is dropped is
/// shared memory, whichever domain's code calls.
#[inline]
pub(crate) fn into_stack() -> narf_lib::shared_alloc::SharedAllocScope {
    narf_lib::shared_alloc::SharedAllocScope::enter()
}
