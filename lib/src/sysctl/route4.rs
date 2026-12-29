// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `net.ipv4.route.*` (`ipv4_route_table`, net/ipv4/route.c of Linux v7.4): how long a
//! learned gateway lasts, how often this host tells others of a better one, and how often a
//! host hears that there is no route for its packets. They hold for the machine, as on Linux,
//! and are files of the initial network namespace alone. Nothing reads the others there since
//! the cache of routes has gone.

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
    /// `ip_rt_error_cost`: how many milliseconds of its time an error costs the sender of
    /// packets without a route.
    ErrorCost,
    /// `ip_rt_error_burst`: how many it saves at most.
    ErrorBurst,
    GcThresh,
    MaxSize,
    GcInterval,
    GcElasticity,
    GcMinIntervalMs,
    /// The same in seconds.
    GcMinInterval,
}

const COUNT: usize = Key::GcMinIntervalMs as usize + 1;
const LINUX: [i32; COUNT] = [
    300_000,
    20,
    9,
    20 << 10,
    1000,
    5000,
    -1,
    i32::MAX,
    60_000,
    8,
    500,
];

static VALUES: [AtomicI32; COUNT] = {
    let mut values = [const { AtomicI32::new(0) }; COUNT];
    let mut at = 0;
    while at < COUNT {
        values[at] = AtomicI32::new(LINUX[at]);
        at += 1;
    }
    values
};

/// The files below `net/ipv4/route`.
pub static FILES: [(&str, Key); 12] = [
    ("gc_thresh", Key::GcThresh),
    ("max_size", Key::MaxSize),
    ("gc_min_interval", Key::GcMinInterval),
    ("gc_min_interval_ms", Key::GcMinIntervalMs),
    ("gc_interval", Key::GcInterval),
    ("error_cost", Key::ErrorCost),
    ("error_burst", Key::ErrorBurst),
    ("gc_elasticity", Key::GcElasticity),
    ("gc_timeout", Key::GcTimeout),
    ("redirect_load", Key::RedirectLoad),
    ("redirect_number", Key::RedirectNumber),
    ("redirect_silence", Key::RedirectSilence),
];

fn value(key: Key) -> &'static AtomicI32 {
    let key = match key {
        Key::GcMinInterval => Key::GcMinIntervalMs,
        key => key,
    };
    &VALUES[key as usize]
}

pub fn get(key: Key) -> i32 {
    value(key).load(Ordering::Relaxed)
}

pub fn set(key: Key, v: i32) {
    value(key).store(v, Ordering::Relaxed);
}

/// Whether the file of `key` is in seconds (`proc_dointvec_jiffies`).
fn in_seconds(key: Key) -> bool {
    matches!(key, Key::GcTimeout | Key::GcInterval | Key::GcMinInterval)
}

/// What the file of `key` shows.
pub fn read(key: Key) -> i32 {
    if in_seconds(key) {
        get(key) / 1000
    } else {
        get(key)
    }
}

/// Take a written value; `None` (EINVAL) for one that is out of bounds.
pub fn write(key: Key, v: i64) -> Option<()> {
    let v = i32::try_from(v).ok()?;
    let v = if in_seconds(key) {
        v.checked_mul(1000)?
    } else {
        v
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
