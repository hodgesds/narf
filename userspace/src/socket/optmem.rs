// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/core/sock.c (sock_kmalloc), net/core/filter.c
// (sk_filter_charge), net/ipv4/igmp.c (__ip_mc_join_group), net/ipv6/mcast.c
// (__ipv6_sock_mc_join)
// Linux kernel credits: see LICENSES.md.

//! Option memory of a socket (`sk_omem_alloc`): the filter attached to it, the
//! groups it joined, and the control messages and keys of the calls being
//! served. All of it together stays below `net.core.optmem_max`.

use super::{SockOptions, SocketFile};
use core::sync::atomic::{AtomicUsize, Ordering};

/// `sizeof(struct ip_mc_socklist)`.
pub(super) const IP_MC_SOCKLIST: usize = 48;
/// `sizeof(struct ipv6_mc_socklist)`.
pub(super) const IPV6_MC_SOCKLIST: usize = 56;
/// `sizeof(struct ipv6_ac_socklist)`.
pub(super) const IPV6_AC_SOCKLIST: usize = 32;

/// `unsigned char ctl[sizeof(struct cmsghdr) + 20]` of `____sys_sendmsg`.
const STACK_CONTROL: usize = 36;

/// `bpf_prog_size`: the header of a program and eight bytes for each of its
/// `len` instructions. A classic filter counts as it is, since it also runs as
/// it is.
pub(super) fn filter_size(len: usize) -> usize {
    const HEADER: usize = 72;
    HEADER + len * 8
}

/// Option memory that a call takes while it is served.
#[derive(Debug)]
pub(crate) struct CallMemory<'a> {
    in_calls: &'a AtomicUsize,
    len: usize,
}

impl Drop for CallMemory<'_> {
    /// `sock_kfree_s`.
    fn drop(&mut self) {
        if self.len != 0 {
            self.in_calls.fetch_sub(self.len, Ordering::Relaxed);
        }
    }
}

impl SockOptions {
    /// What the options hold of it.
    fn optmem(&self) -> usize {
        let filter = match (&self.bpf_filter, &self.classic_filter) {
            (Some(prog), _) => filter_size(prog.len()),
            (None, Some(program)) => filter_size(program.insns().len()),
            (None, None) => 0,
        };
        filter
            + self
                .ext
                .ip_mc_list
                .iter()
                .map(|membership| membership.optmem())
                .sum::<usize>()
            + self
                .ext
                .ipv6_mc_list
                .iter()
                .map(|membership| membership.optmem())
                .sum::<usize>()
            + self.ext.ipv6_ac_list.len() * IPV6_AC_SOCKLIST
    }
}

impl SocketFile {
    /// `sk_omem_alloc`.
    pub(crate) fn optmem_held(&self) -> usize {
        self.optmem_with(&self.options.lock())
    }

    /// `sk_omem_alloc` of this socket with `options`, which are its own.
    pub(super) fn optmem_with(&self, options: &SockOptions) -> usize {
        options.optmem() + self.optmem_in_calls.load(Ordering::Relaxed)
    }

    /// `sock_kmalloc`: what the limit of the socket's network namespace leaves beside
    /// `held` bytes. More has to be less than that.
    fn optmem_room_beside(&self, held: usize) -> usize {
        narf_filesystem::procfs::sys_net::optmem_max(self.net_ns_id()).saturating_sub(held)
    }

    /// The room that the socket has left.
    pub(crate) fn optmem_room(&self) -> usize {
        self.optmem_room_beside(self.optmem_held())
    }

    /// Whether `options`, which are this socket's, may hold `len` bytes more.
    pub(super) fn optmem_has_room(&self, options: &SockOptions, len: usize) -> bool {
        len < self.optmem_room_beside(self.optmem_with(options))
    }

    fn take_for_call(&self, len: usize) -> CallMemory<'_> {
        if len != 0 {
            self.optmem_in_calls.fetch_add(len, Ordering::Relaxed);
        }
        CallMemory {
            in_calls: &self.optmem_in_calls,
            len,
        }
    }

    /// `sock_kmalloc` of `len` bytes until the result is dropped.
    pub(super) fn optmem_for_call(&self, len: usize) -> Option<CallMemory<'_>> {
        (len < self.optmem_room()).then(|| self.take_for_call(len))
    }

    /// May a send whose socket has `room` for option memory left carry `len`
    /// bytes of control messages (`____sys_sendmsg`)? Up to `sizeof(ctl)`
    /// bytes stay on the stack there; more come from `sock_kmalloc`.
    pub(crate) fn control_fits(room: usize, len: usize) -> bool {
        len <= STACK_CONTROL || len < room
    }

    /// The memory for `len` bytes of control messages of a send.
    pub(crate) fn optmem_for_control(&self, len: usize) -> Option<CallMemory<'_>> {
        let allocated = if len <= STACK_CONTROL { 0 } else { len };
        // The options are not looked at for what stays on the stack.
        let room = if allocated == 0 {
            0
        } else {
            self.optmem_room()
        };
        Self::control_fits(room, len).then(|| self.take_for_call(allocated))
    }
}
