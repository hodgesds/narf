// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-lib — shared no_std primitives.
//!
//! Spec: `lib/specification/spec.md`. Stage 1 lands typed IDs, the spinlock
//! family, `Once`/`OnceLock`, `Bitmap`, `IntrusiveList`, and base assertion
//! macros. Later stages add `SeqLock`, `RbTree`, `Mutex`/`RwLock`, and the
//! domain-aware diagnostic wiring (that one waits on `tracing/` and `frame/`).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]
#![feature(allocator_api)]
#![feature(btreemap_alloc)]
#![feature(generic_const_exprs)]
#![feature(negative_impls)]
#![feature(coerce_unsized)]
#![feature(unsize)]
#![allow(incomplete_features)]

extern crate alloc;

pub mod assert;
pub mod bitmap;
pub mod boundary;
pub mod byte_queue;
pub mod clockevent_scale;
pub mod context;
pub mod cpumask;
pub mod cputime;
pub mod crc32;
pub mod crc32c;
pub mod crc64;
#[cfg(all(target_arch = "aarch64", not(test)))]
mod crc_arm64;
#[cfg_attr(not(any(test, target_arch = "aarch64")), allow(dead_code))]
mod crc_fold;
#[cfg(all(target_arch = "aarch64", not(test)))]
mod crc_pmull_arm64;
pub mod crc_t10dif;
pub mod deferred_wake;
pub mod directmap;
pub mod errno;
pub mod hung_task;
pub mod id;
pub mod intrusive;
pub mod kstat;
pub mod lockdep;
pub mod mutex;
pub mod panic_cpu;
pub mod percpu;
pub mod perf;
pub mod perf_limits;
pub mod perf_pmu;
pub mod readiness;
pub mod shared_alloc;
pub mod siphash;
pub mod smp;
pub mod smp_call;
pub mod sync;
pub mod sysctl;
pub mod tcb_arena;
pub mod tcb_map;
pub mod tracepoint;
pub mod waker_list;
pub mod zeroed;
pub mod zstd;

mod tests;
