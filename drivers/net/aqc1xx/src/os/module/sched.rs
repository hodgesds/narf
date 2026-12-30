// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! `narf_scheduler`, `narf_time` and `narf_lib` for the module build.

/// `narf_scheduler`: tasks on the module executor, responsive waits.
pub mod narf_scheduler {
    use core::future::Future;

    use super::super::ffi;
    use super::super::rt;
    use super::narf_time::Deadline;

    /// What `spawn` returns (the module executor has no task ids).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct TaskId;

    /// `spawn`: queue `f` on the module executor; every upcall polls it. A
    /// stopped executor (module exit) drops it.
    pub fn spawn<F: Future<Output = ()> + Send + 'static>(f: F) -> TaskId {
        let _ = rt::EXEC.spawn(f);
        TaskId
    }

    /// `TaskSpec`: the module executor has no placement or class.
    #[derive(Copy, Clone, Debug, Default)]
    pub struct TaskSpec;

    /// `spawn_with_spec`: [`spawn`], the spec ignored.
    pub fn spawn_with_spec<F: Future<Output = ()> + Send + 'static>(
        f: F,
        _spec: TaskSpec,
    ) -> TaskId {
        spawn(f)
    }

    /// `yield_now`.
    pub fn yield_now() -> narf_module_rt::time::YieldNow {
        narf_module_rt::time::yield_now()
    }

    /// `responsive_spin_until`: poll `done` until it holds or `deadline`
    /// passes (re-checked once then), keeping the kernel's sleep pumps
    /// ticking through `narf_udelay` between polls.
    pub fn responsive_spin_until<F: FnMut() -> bool>(mut done: F, deadline: Deadline) -> bool {
        loop {
            if done() {
                return true;
            }
            if deadline.expired() {
                return done();
            }
            let step = deadline.remaining_ns().clamp(1, 1_000);
            // SAFETY: bounded busy-wait (1 ns ..= 1 µs) on the kernel clock.
            let _ = unsafe { ffi::narf_udelay(step) };
        }
    }

    /// `device_lock`: the lock for control paths that wait for the hardware.
    pub mod device_lock {
        use super::super::narf_time::Deadline;
        use narf_module_rt::sync as rt;

        /// [`SleepingLock`]'s guard.
        pub type SleepingGuard<'a, T> = rt::SleepingGuard<'a, T>;

        /// `SleepingLock`, with the deadline the module runtime has no clock
        /// type for.
        #[derive(Debug)]
        pub struct SleepingLock<T>(rt::SleepingLock<T>);

        impl<T> SleepingLock<T> {
            pub const fn new(data: T) -> Self {
                Self(rt::SleepingLock::new(data))
            }

            pub fn lock(&self) -> SleepingGuard<'_, T> {
                self.0.lock()
            }

            pub fn lock_until(&self, deadline: Deadline) -> Option<SleepingGuard<'_, T>> {
                loop {
                    let late = deadline.expired();
                    let guard = self.0.try_lock();
                    if guard.is_some() || late {
                        return guard;
                    }
                    rt::wait_for_holder();
                }
            }
        }
    }

    /// `sleep_pumps`: the kernel pumps its own sleep hooks inside every
    /// KABI wait (`narf_udelay`), and a module has no nested executor step
    /// to suppress, so both are no-ops here.
    pub mod sleep_pumps {
        /// `sleep_pumps::run`.
        pub fn run() {}

        /// The `block_nested` window. `!Send`, as built in, so a guard
        /// holding one cannot cross an `.await` in a `Send` task.
        #[derive(Debug)]
        pub struct NestedBlock(core::marker::PhantomData<*const ()>);

        /// `sleep_pumps::block_nested`.
        pub fn block_nested() -> NestedBlock {
            NestedBlock(core::marker::PhantomData)
        }
    }
}

/// `narf_time`: the kernel's monotonic clock, deadlines and sleeps.
pub mod narf_time {
    use super::super::ffi;

    pub use super::super::ctl_ptp::{now_wall, phc};

    /// Nanoseconds on the kernel's monotonic clock.
    pub fn monotonic_ns() -> u64 {
        // SAFETY: argument-free clock read.
        unsafe { ffi::narf_monotonic_ns() }
    }

    /// `now_cycles`. A module has no cycle counter export; the monotonic
    /// clock in nanoseconds stands in (the driver uses it as a seed and
    /// for elapsed-time comparisons only).
    pub fn now_cycles() -> u64 {
        monotonic_ns()
    }

    /// `Deadline`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Deadline(narf_module_rt::time::Deadline);

    impl Deadline {
        pub fn after_ns(ns: u64) -> Self {
            Self(narf_module_rt::time::Deadline::after_ns(ns))
        }
        pub fn after_us(us: u64) -> Self {
            Self::after_ns(us.saturating_mul(1_000))
        }
        pub fn after_ms(ms: u64) -> Self {
            Self::after_ns(ms.saturating_mul(1_000_000))
        }
        pub fn expired(&self) -> bool {
            self.0.expired()
        }
        pub fn remaining_ns(&self) -> u64 {
            self.0.remaining_ns()
        }
    }

    /// `schedule_hrtimeout_range`: completes once `deadline` has passed.
    pub fn schedule_hrtimeout_range(
        deadline: Deadline,
        _delta_ns: u64,
    ) -> narf_module_rt::time::SleepUntil {
        narf_module_rt::time::sleep_until(deadline.0)
    }

    /// `sleep_ms`: completes once `ms` have passed (re-polled by the
    /// executor's 1 ms heartbeat).
    pub fn sleep_ms(ms: u64) -> narf_module_rt::time::SleepUntil {
        narf_module_rt::time::sleep_ms(ms)
    }
}

/// `narf_lib`: locks, once-cells and the CPU queries.
pub mod narf_lib {
    /// `narf_lib::cpumask`: the module never programs affinity (the KABI
    /// delivers every vector to the probing CPU and the hint is dropped),
    /// so its CPU set records nothing.
    pub mod cpumask {
        #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
        pub struct CpuMask;

        impl CpuMask {
            pub const fn single(_cpu: usize) -> Self {
                CpuMask
            }

            pub fn set(&mut self, _cpu: usize) {}
        }
    }

    /// `narf_lib::tcb_arena`: a module has no arena, and what it boxes stays
    /// with its own domain, so this box and `TcbArc` are on the module's heap.
    pub mod tcb_arena {
        use alloc::boxed::Box;
        pub use alloc::sync::{Arc as TcbArc, Weak as TcbWeak};

        #[derive(Debug)]
        pub struct TcbBox<T>(Box<T>);

        #[allow(dead_code)]
        impl<T> TcbBox<T> {
            pub fn new(value: T) -> Self {
                Self(Box::new(value))
            }

            pub fn into_inner(self) -> T {
                *self.0
            }
        }

        impl<T> core::ops::Deref for TcbBox<T> {
            type Target = T;
            fn deref(&self) -> &T {
                &self.0
            }
        }

        impl<T> core::ops::DerefMut for TcbBox<T> {
            fn deref_mut(&mut self) -> &mut T {
                &mut self.0
            }
        }
    }

    pub mod sync {
        use core::cell::UnsafeCell;
        use core::mem::MaybeUninit;
        use core::sync::atomic::{AtomicU8, Ordering};

        /// The module's spin lock. It never masks interrupts: module code
        /// runs only in task context (probe, pollers, vector callbacks).
        #[allow(unused_imports)]
        pub use narf_module_rt::sync::{
            SpinLock as IrqSafeSpinLock, SpinLockGuard as IrqSafeSpinLockGuard,
        };

        /// `shared_arc`: what a module gives the kernel goes through the C
        /// KABI, whose side of it the kernel allocates, so its own `Arc` stays
        /// its own memory.
        pub fn shared_arc<T>(value: T) -> alloc::sync::Arc<T> {
            alloc::sync::Arc::new(value)
        }

        /// `with_shared_alloc`, for the same reason: `f` as it is.
        pub fn with_shared_alloc<R>(f: impl FnOnce() -> R) -> R {
            f()
        }

        const EMPTY: u8 = 0;
        const BUSY: u8 = 1;
        const READY: u8 = 2;

        /// `OnceLock`: initialised at most once, then shared.
        pub struct OnceLock<T> {
            state: AtomicU8,
            value: UnsafeCell<MaybeUninit<T>>,
        }

        // SAFETY: the value is written once, before `READY` is published
        // with release ordering, and only read after an acquire of `READY`.
        unsafe impl<T: Send + Sync> Sync for OnceLock<T> {}
        // SAFETY: as above; moving the cell moves the value.
        unsafe impl<T: Send> Send for OnceLock<T> {}

        impl<T> OnceLock<T> {
            pub const fn new() -> Self {
                Self {
                    state: AtomicU8::new(EMPTY),
                    value: UnsafeCell::new(MaybeUninit::uninit()),
                }
            }

            pub fn get(&self) -> Option<&T> {
                if self.state.load(Ordering::Acquire) == READY {
                    // SAFETY: READY is published after the write.
                    Some(unsafe { (*self.value.get()).assume_init_ref() })
                } else {
                    None
                }
            }

            pub fn get_or_init(&self, init: impl FnOnce() -> T) -> &T {
                let mut init = Some(init);
                loop {
                    if let Some(v) = self.get() {
                        return v;
                    }
                    if self
                        .state
                        .compare_exchange(EMPTY, BUSY, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        let f = init.take().expect("OnceLock initialised once");
                        // SAFETY: BUSY gives this caller exclusive access.
                        unsafe { (*self.value.get()).write(f()) };
                        self.state.store(READY, Ordering::Release);
                    } else {
                        core::hint::spin_loop();
                    }
                }
            }
        }

        impl<T> Default for OnceLock<T> {
            fn default() -> Self {
                Self::new()
            }
        }

        impl<T> Drop for OnceLock<T> {
            fn drop(&mut self) {
                if *self.state.get_mut() == READY {
                    // SAFETY: initialised, and dropped exactly once here.
                    unsafe { self.value.get_mut().assume_init_drop() };
                }
            }
        }

        impl<T: core::fmt::Debug> core::fmt::Debug for OnceLock<T> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_tuple("OnceLock").field(&self.get()).finish()
            }
        }
    }

    pub mod smp {
        /// `num_online_cpus` (`narf_cpu_count`).
        pub fn online_count() -> u32 {
            // SAFETY: argument-free query.
            unsafe { super::super::super::ffi::narf_cpu_count() }
        }
    }

    pub mod percpu {
        /// `smp_processor_id` of the running upcall (`narf_current_cpu`).
        pub fn current_cpu() -> usize {
            // SAFETY: argument-free query.
            unsafe { super::super::super::ffi::narf_current_cpu() as usize }
        }
    }

    pub mod id {
        /// The allocation domain. A module allocates in its own effective
        /// domain whatever the driver names; the type keeps the signatures.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct DomainId;

        impl DomainId {
            pub const DRIVER_0: DomainId = DomainId;
        }
    }
}
