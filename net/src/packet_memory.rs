// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/skbuff.c (skb_cow, alloc_skb) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! Memory for packets, which there may be none of. Whoever asks counts the packet that is lost
//! then, as the version of IP that it belongs to wants it.

use alloc::vec::Vec;

/// A copy of `packet` to change (`skb_cow`), or `None` without memory for it.
pub(crate) fn copy_of(packet: &[u8]) -> Option<Vec<u8>> {
    let mut copy = with_room(packet.len())?;
    copy.extend_from_slice(packet);
    Some(copy)
}

/// `len` bytes of zeroes for a packet of this host, or `None` without memory for them.
pub(crate) fn zeroed(len: usize) -> Option<Vec<u8>> {
    let mut packet = with_room(len)?;
    packet.resize(len, 0);
    Some(packet)
}

fn with_room(len: usize) -> Option<Vec<u8>> {
    #[cfg(any(test, feature = "kernel-test"))]
    if len != 0 && REFUSED.load(core::sync::atomic::Ordering::Relaxed) == len {
        return None;
    }
    let mut packet = Vec::new();
    packet.try_reserve_exact(len).ok()?;
    Some(packet)
}

/// There is no memory for a packet of just this length, so that those of others go on.
#[cfg(any(test, feature = "kernel-test"))]
static REFUSED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Run `f` while there is no memory for a packet of `len` bytes.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn without_memory_for<T>(len: usize, f: impl FnOnce() -> T) -> T {
    REFUSED.store(len, core::sync::atomic::Ordering::Relaxed);
    let answer = f();
    REFUSED.store(0, core::sync::atomic::Ordering::Relaxed);
    answer
}
