// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `net.ipv4.route.*` (`ipv4_route_table`, net/ipv4/route.c of Linux v7.4), as far as there
//! is something here that they are for: how long a learned gateway lasts, and how often this
//! host tells others of a better one. They hold for the machine, as on Linux, and are files
//! of the initial network namespace alone.

use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// `ip_rt_gc_timeout`: how many milliseconds a learned gateway lasts.
    GcTimeout,
    /// `ip_rt_redirect_load`: so many milliseconds are between the first two redirects to a
    /// host, and with every one twice as many.
    RedirectLoad,
    /// `ip_rt_redirect_number`: how many a host gets.
    RedirectNumber,
    /// `ip_rt_redirect_silence`: how many milliseconds later it gets them again.
    RedirectSilence,
}

const LINUX: [i32; 4] = [300_000, 20, 9, 20 << 10];

static VALUES: [AtomicI32; 4] = [
    AtomicI32::new(LINUX[0]),
    AtomicI32::new(LINUX[1]),
    AtomicI32::new(LINUX[2]),
    AtomicI32::new(LINUX[3]),
];

/// The files below `net/ipv4/route`.
pub static FILES: [(&str, Key); 4] = [
    ("gc_timeout", Key::GcTimeout),
    ("redirect_load", Key::RedirectLoad),
    ("redirect_number", Key::RedirectNumber),
    ("redirect_silence", Key::RedirectSilence),
];

pub fn get(key: Key) -> i32 {
    VALUES[key as usize].load(Ordering::Relaxed)
}

pub fn set(key: Key, v: i32) {
    VALUES[key as usize].store(v, Ordering::Relaxed);
}

/// What the file of `key` shows: `gc_timeout` is in seconds (`proc_dointvec_jiffies`).
pub fn read(key: Key) -> i32 {
    match key {
        Key::GcTimeout => get(key) / 1000,
        _ => get(key),
    }
}

/// Take a written value; `None` (EINVAL) for one that is out of bounds.
pub fn write(key: Key, v: i64) -> Option<()> {
    let v = i32::try_from(v).ok()?;
    let v = match key {
        Key::GcTimeout => v.checked_mul(1000)?,
        _ => v,
    };
    set(key, v);
    Some(())
}

/// `ipv4_sysctl_rtcache_flush`: forgets what namespace `net_ns_id` has learned.
type Flush = fn(net_ns_id: u64);
static FLUSH: AtomicUsize = AtomicUsize::new(0);

pub fn install_flush(flush: Flush) {
    FLUSH.store(flush as usize, Ordering::Release);
}

/// `net.ipv4.route.flush` was written in namespace `net_ns_id`.
pub fn flush(net_ns_id: u64) {
    let flush = FLUSH.load(Ordering::Acquire);
    if flush != 0 {
        // SAFETY: only `install_flush` stores there, a `Flush`, and it is not 0.
        let flush = unsafe { core::mem::transmute::<usize, Flush>(flush) };
        flush(net_ns_id);
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    for (value, linux) in VALUES.iter().zip(LINUX) {
        value.store(linux, Ordering::Relaxed);
    }
}
