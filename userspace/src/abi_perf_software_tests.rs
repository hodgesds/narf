// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Timer-driven samples use the interrupted context, never the callback IP.
use super::*;
use narf_linux_perf_uapi::{
    PERF_ATTR_FLAG_DISABLED, PERF_COUNT_SW_CPU_CLOCK, PERF_COUNT_SW_TASK_CLOCK, PERF_RECORD_LOST,
    PERF_RECORD_MISC_USER, PERF_RECORD_SAMPLE, PERF_SAMPLE_CPU, PERF_SAMPLE_IP, PERF_SAMPLE_PERIOD,
    PERF_SAMPLE_TID, PERF_SAMPLE_TIME, PERF_TYPE_SOFTWARE,
};

struct TestIrq(u8);

/// Exercise the actual architecture timer entry, not a registered test handler.
/// Before the ordering fix, the hard callback ran with interrupted_ip == 0.
#[cfg(target_arch = "x86_64")]
fn smoke_perf_software_clock_lapic_trap_context() -> TestResult {
    let tick_vector =
        narf_time::clockevent::TICK_VECTOR.load(core::sync::atomic::Ordering::Acquire);
    if tick_vector != 0 && tick_vector != narf_interrupts::VECTOR_TIMER {
        return TestResult::Skip("LAPIC is not the selected clockevent");
    }
    with_setup(|| {
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_CPU_CLOCK,
            sample_period_or_freq: 1_000_000_000,
            sample_type: PERF_SAMPLE_IP | narf_linux_perf_uapi::PERF_SAMPLE_CALLCHAIN,
            flags: PERF_ATTR_FLAG_DISABLED | PERF_ATTR_FLAG_EXCLUDE_USER,
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("local timer perf open failed"),
        };
        let ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("local timer perf fd missing")?;
        let ring = ops
            .mmap_backing(0, 2 * 4096)
            .map_err(|_| "local timer mmap failed")?;
        let frames = ring.frames.clone();
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
        ) != Some(0)
        {
            return Err("local timer perf enable failed");
        }
        narf_lib::sync::without_interrupts(|| {
            assert!(crate::perf_event::expire_software_clock_for_test(fd));
            // SAFETY: kernel-test boot installed the IDT and LAPIC. A software
            // timer interrupt takes the real trap/IRQ-stack/EOI path with a
            // kernel interrupted PC, without waiting for physical timer delivery.
            unsafe { core::arch::asm!("int 0x20") };
        });
        crate::perf_event::drain_irq_samples();
        let header = read_word(frames[1], 0);
        let ip = read_word(frames[1], 8);
        // PERF_CONTEXT_KERNEL, the interrupted instruction and its callers,
        // found through the real trap frame. A kernel thread has no user part.
        let chain = read_word(frames[1], 16);
        let size = 24 + 8 * chain;
        let valid = (4..=128).contains(&chain)
            && read_word(frames[1], 24) == narf_linux_perf_uapi::PERF_CONTEXT_KERNEL
            && read_word(frames[1], 32) == ip
            && (2..chain).all(|at| {
                let address = read_word(frames[1], 24 + 8 * at);
                (0xffff_8000_0000_0000..u64::MAX - 4095).contains(&address)
            })
            && read_word(frames[0], 1024) == size
            && header as u32 == PERF_RECORD_SAMPLE
            && (header >> 32) as u16 == narf_linux_perf_uapi::PERF_RECORD_MISC_KERNEL
            && header >> 48 == size
            && ip >= 0xffff_8000_0000_0000
            && narf_interrupts::interrupted_ip() == 0
            && narf_interrupts::interrupted_user_state().is_none();
        let _ = call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_DISABLE, 0),
        );
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        if !valid {
            return Err("LAPIC expiry did not record and clear the interrupted kernel context");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi/perf_software_clock",
    smoke_perf_software_clock_lapic_trap_context
);

impl TestIrq {
    fn new() -> Result<Self, &'static str> {
        let vector =
            narf_interrupts::vector::alloc().map_err(|_| "no software-perf test vector")?;
        narf_interrupts::install_handler_named(vector, "perf-clock-test", 0, |_| {
            narf_time::hrtimer::hrtimer_interrupt();
            narf_interrupts::IrqStatus::Handled
        });
        Ok(Self(vector))
    }

    fn fire(&self, fd: u32, user: bool) {
        self.fire_state(fd, Self::state(user));
    }

    fn state(user: bool) -> narf_interrupts::InterruptedUserState {
        narf_interrupts::InterruptedUserState {
            user,
            abi: 1,
            ip: 0x1234_5678,
            sp: 0,
            regs: [0; 34],
        }
    }

    /// [`Self::fire`] on an idle CPU: no task is current when the timer
    /// expires.
    fn fire_idle(&self, fd: u32) {
        narf_lib::sync::without_interrupts(|| {
            // The test task owns `fd`, so this comes before it stops being
            // current.
            assert!(crate::perf_event::expire_software_clock_for_test(fd));
            set_task(0);
            narf_interrupts::on_irq_with_user_state(self.0, 0x1234_5678, None);
            set_task(FAKE_TASK);
        });
    }

    fn fire_state(&self, fd: u32, state: narf_interrupts::InterruptedUserState) {
        narf_lib::sync::without_interrupts(|| {
            assert!(crate::perf_event::expire_software_clock_for_test(fd));
            narf_interrupts::on_irq_with_user_state(self.0, state.ip, Some(&state));
        });
    }

    /// [`Self::fire`] from a waker, where no descriptor table may be locked.
    fn fire_file(
        &self,
        file: &narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FileOps>,
        user: bool,
    ) {
        let state = Self::state(user);
        narf_lib::sync::without_interrupts(|| {
            assert!(crate::perf_event::expire_clock_of_for_test(file));
            narf_interrupts::on_irq_with_user_state(self.0, state.ip, Some(&state));
        });
    }
}

impl Drop for TestIrq {
    fn drop(&mut self) {
        narf_interrupts::remove_handler(self.0, "perf-clock-test", 0);
        let _ = narf_interrupts::vector::free(self.0);
    }
}

fn read_word(phys: u64, offset: u64) -> u64 {
    // SAFETY: callers retain the perf file owning the aligned metadata/data
    // page and pass naturally aligned offsets wholly within that page.
    unsafe { core::ptr::read_volatile(narf_memory::PhysAddr::new(phys + offset).kernel_ptr()) }
}

fn smoke_perf_software_clock_irq_records_and_lifecycle() -> TestResult {
    with_setup(|| {
        #[cfg(target_arch = "x86_64")]
        {
            use crate::perf_event::pmu_open_errno;
            use narf_arch::x86_64::pmu::PmuError;
            if pmu_open_errno(PmuError::NoPmu) != crate::errno::ENOENT
                || pmu_open_errno(PmuError::UnsupportedEvent) != crate::errno::EOPNOTSUPP
                || pmu_open_errno(PmuError::NoFreeCounter) != crate::errno::EBUSY
            {
                return Err("PMU absence no longer permits upstream perf's software fallback");
            }
        }
        let irq = TestIrq::new()?;
        for config in [PERF_COUNT_SW_CPU_CLOCK, PERF_COUNT_SW_TASK_CLOCK] {
            let attr = PerfEventAttr {
                type_: PERF_TYPE_SOFTWARE,
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                config,
                sample_period_or_freq: 99,
                sample_type: PERF_SAMPLE_IP
                    | PERF_SAMPLE_TID
                    | PERF_SAMPLE_TIME
                    | PERF_SAMPLE_CPU
                    | PERF_SAMPLE_PERIOD,
                flags: PERF_ATTR_FLAG_DISABLED
                    | PERF_ATTR_FLAG_FREQ
                    | PERF_ATTR_FLAG_EXCLUDE_KERNEL,
                wakeup_events_or_watermark: 1,
                ..PerfEventAttr::default()
            };
            let fd = match call(
                Syscall::PerfEventOpen.raw(),
                a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
            ) {
                Some(fd) if fd >= 0 => fd as u32,
                _ => return Err("software clock sampling was rejected without a PMU"),
            };
            let ops = crate::fd::with_table(FAKE_TASK, |table| {
                table.get(fd).map(|entry| entry.ops.clone())
            })
            .flatten()
            .ok_or("software clock fd missing")?;
            let ring = ops
                .mmap_backing(0, 2 * 4096)
                .map_err(|_| "software clock mmap failed")?;
            let frames = ring.frames.clone();
            if call(
                Syscall::Ioctl.raw(),
                a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
            ) != Some(0)
            {
                return Err("software clock enable failed");
            }
            irq.fire(fd, false);
            crate::perf_event::drain_irq_samples();
            if read_word(frames[0], 1024) != 0 {
                return Err("exclude_kernel admitted a kernel timer sample");
            }
            irq.fire(fd, true);
            crate::perf_event::drain_irq_samples();
            let header = read_word(frames[1], 0);
            if read_word(frames[0], 1024) != 48
                || header as u32 != PERF_RECORD_SAMPLE
                || (header >> 32) as u16 != PERF_RECORD_MISC_USER
                || header >> 48 != 48
                || read_word(frames[1], 8) != 0x1234_5678
                || read_word(frames[1], 32) != narf_lib::percpu::current_cpu() as u64
                || read_word(frames[1], 40) != 1_000_000_000 / 99
            {
                return Err("software sample lost interrupted IP, mode, CPU or fixed ns period");
            }
            if ops.poll_readiness() & narf_filesystem::POLL_IN == 0 {
                return Err("software sample failed to publish POLLIN");
            }
            crate::perf_event::on_task_switch(FAKE_TASK, true);
            crate::perf_event::on_task_switch(FAKE_TASK, false);
            irq.fire(fd, true);
            crate::perf_event::drain_irq_samples();
            if read_word(frames[0], 1024) != 48 {
                return Err("off-CPU software clock continued sampling");
            }
            if call(
                Syscall::Ioctl.raw(),
                a2(fd as u64, PERF_EVENT_IOC_DISABLE, 0),
            ) != Some(0)
            {
                return Err("software clock disable failed");
            }
            irq.fire(fd, true);
            crate::perf_event::drain_irq_samples();
            if read_word(frames[0], 1024) != 48 {
                return Err("disabled software clock emitted another record");
            }
            // A clock opened with a frequency has a fixed period from then on
            // (`perf_swevent_init_hrtimer`), so the ioctl takes ns, and takes
            // them while the event runs. Its samples go on reporting the
            // period of the open.
            if call(
                Syscall::Ioctl.raw(),
                a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
            ) != Some(0)
            {
                return Err("software clock did not enable again");
            }
            for (period, want) in [(0u64, EINVAL), (1 << 63, EINVAL), (4_000_000_000, 0)] {
                if call(
                    Syscall::Ioctl.raw(),
                    a2(fd as u64, PERF_EVENT_IOC_PERIOD, &period as *const _ as u64),
                ) != Some(want)
                {
                    return Err("wrong result of a software clock period ioctl");
                }
            }
            if crate::perf_event::software_clock_left_for_test(fd)
                .is_none_or(|left| !(1_000_000_000..=4_000_000_000).contains(&left))
            {
                return Err("a running software clock did not take its new period in ns");
            }
            irq.fire(fd, true);
            crate::perf_event::drain_irq_samples();
            if read_word(frames[0], 1024) != 96
                || read_word(frames[1], 48 + 40) != 1_000_000_000 / 99
            {
                return Err("software clock lost its sample or its period after the ioctl");
            }
            let _ = call(
                Syscall::Ioctl.raw(),
                a2(fd as u64, PERF_EVENT_IOC_DISABLE, 0),
            );
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf_software_clock",
    smoke_perf_software_clock_irq_records_and_lifecycle
);

fn smoke_perf_software_clock_irq_queue_reports_loss() -> TestResult {
    with_setup(|| {
        let irq = TestIrq::new()?;
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_CPU_CLOCK,
            sample_period_or_freq: 1_000_000_000,
            sample_type: PERF_SAMPLE_IP,
            flags: PERF_ATTR_FLAG_DISABLED,
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &attr as *const _ as u64,
                -1i32 as u64,
                narf_lib::percpu::current_cpu() as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("software clock loss event open failed"),
        };
        let ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("software clock loss fd missing")?;
        let ring = ops
            .mmap_backing(0, 2 * 4096)
            .map_err(|_| "software loss mmap failed")?;
        let frames = ring.frames.clone();
        // What earlier tests left in this CPU's ring. A drain does nothing
        // while no event is open, so it comes after the open.
        crate::perf_event::drain_irq_samples();
        let _ = call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
        );
        for _ in 0..70 {
            irq.fire(fd, true);
        }
        crate::perf_event::drain_irq_samples();
        let header = read_word(frames[1], 0);
        if header as u32 != PERF_RECORD_LOST
            || header >> 48 != 24
            || read_word(frames[1], 16) != 6
            || read_word(frames[0], 1024) != 24 + 64 * 16
        {
            let msg = alloc::format!(
                "software timer ring overflow lost attribution or record count \
                 (first record {header:#x}, {} lost, {} bytes)",
                read_word(frames[1], 16),
                read_word(frames[0], 1024)
            );
            return Err(alloc::boxed::Box::leak(msg.into_boxed_str()));
        }
        let _ = call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_DISABLE, 0),
        );
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf_software_clock",
    smoke_perf_software_clock_irq_queue_reports_loss
);

fn smoke_perf_records_use_linux_thread_ids() -> TestResult {
    with_setup(|| {
        use narf_linux_perf_uapi::{
            PERF_ATTR_FLAG_COMM, PERF_ATTR_FLAG_INHERIT, PERF_ATTR_FLAG_MMAP, PERF_ATTR_FLAG_TASK,
            PERF_COUNT_SW_DUMMY, PERF_RECORD_COMM, PERF_RECORD_FORK, PERF_RECORD_MMAP,
        };
        const CHILD_TASK: u64 = FAKE_TASK + 60;
        const CHILD_PID: u64 = FAKE_TASK + 58;
        const CHILD_TID: u64 = FAKE_TASK + 59;
        struct Identity;
        impl Drop for Identity {
            fn drop(&mut self) {
                crate::handlers::__test_forget_thread(CHILD_TASK);
            }
        }
        crate::handlers::__test_register_thread(CHILD_TID, CHILD_TASK, CHILD_PID);
        let _identity = Identity;
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_DUMMY,
            sample_period_or_freq: 1,
            sample_type: PERF_SAMPLE_IP | PERF_SAMPLE_TID,
            flags: PERF_ATTR_FLAG_INHERIT
                | PERF_ATTR_FLAG_COMM
                | PERF_ATTR_FLAG_MMAP
                | PERF_ATTR_FLAG_TASK,
            ..PerfEventAttr::default()
        };
        // Bound to this CPU: `perf_mmap` refuses the ring of a per-task
        // event its children inherit.
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &attr as *const _ as u64,
                0,
                narf_lib::percpu::current_cpu() as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("perf identity event open failed"),
        };
        let ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("perf identity fd missing")?;
        let ring = ops
            .mmap_backing(0, 2 * 4096)
            .map_err(|_| "perf identity mmap failed")?;
        let frames = ring.frames.clone();
        crate::perf_event::on_fork(FAKE_TASK, CHILD_PID, FAKE_TASK, CHILD_TASK);
        crate::perf_event::on_comm(CHILD_TASK, "perf-thread");
        crate::perf_event::on_mmap(CHILD_TASK, None, 0x4000, 4096, 0, 5, 2);
        if !crate::perf_event::sample_fd_for_test(fd, CHILD_TASK, 0x4000) {
            return Err("perf identity conversion broke raw task membership");
        }
        let end = read_word(frames[0], 1024);
        let mut offset = 0;
        for kind in [
            PERF_RECORD_FORK,
            PERF_RECORD_COMM,
            PERF_RECORD_MMAP,
            PERF_RECORD_SAMPLE,
        ] {
            if offset >= end {
                return Err("perf identity sideband or sample record missing");
            }
            let header = read_word(frames[1], offset);
            if header as u32 != kind {
                return Err("perf identity record order changed");
            }
            let identity = read_word(
                frames[1],
                offset + if kind == PERF_RECORD_SAMPLE { 16 } else { 8 },
            );
            if identity as u32 != CHILD_PID as u32 {
                return Err("perf record exposed a scheduler task as Linux PID");
            }
            let tid = if kind == PERF_RECORD_FORK {
                read_word(frames[1], offset + 16) as u32
            } else {
                (identity >> 32) as u32
            };
            if tid != CHILD_TID as u32 {
                return Err("perf record exposed a scheduler task as Linux TID");
            }
            offset += header >> 48;
        }
        if offset != end {
            return Err("unexpected trailing perf identity records");
        }
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_records_use_linux_thread_ids);

// Unlike the direct mmap_frames fixtures, this crosses sys_mmap's actual
// open-file access checks used by perf record/top.
fn smoke_perf_software_clock_writable_mmap_syscall() -> TestResult {
    with_setup(|| {
        install_test_address_space()?;
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_CPU_CLOCK,
            sample_period_or_freq: 10_000_000,
            sample_type: PERF_SAMPLE_IP,
            flags: PERF_ATTR_FLAG_DISABLED,
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("perf clock open failed"),
        };
        let mapping = call(
            Syscall::Mmap.raw(),
            SyscallArgs {
                arg0: 0,
                arg1: 8192,
                arg2: 3, // PROT_READ | PROT_WRITE
                arg3: 1, // MAP_SHARED
                arg4: fd,
                arg5: 0,
            },
        );
        let result = match mapping {
            Some(addr) if addr > 0 => {
                if call(Syscall::Munmap.raw(), a1(addr as u64, 8192)) == Some(0) {
                    Ok(())
                } else {
                    Err("perf sample ring munmap failed")
                }
            }
            _ => Err("perf sample ring writable mmap was rejected"),
        };
        let _ = call(Syscall::Close.raw(), a0(fd));
        result
    })
}
kernel_test_in!(
    "syscall_abi/perf_software_clock",
    smoke_perf_software_clock_writable_mmap_syscall
);

// Use the real IRQ producer and a poll callback: the callback must be able to
// acquire the registry, and another IRQ arriving there must survive the drain.
#[cfg(feature = "kernel-test")]
fn smoke_perf_deferred_drain_liveness() -> TestResult {
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use narf_filesystem::FileOps;
    use narf_lib::tcb_arena::{TcbArc, TcbWeak};

    struct WakeProbe {
        irq: Arc<TestIrq>,
        // The event's readiness cell keeps the waker.
        file: TcbWeak<dyn FileOps>,
        calls: AtomicUsize,
        registry_free: AtomicBool,
    }
    impl Wake for WakeProbe {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            if !crate::perf_event::sample_registry_unlocked_for_test() {
                self.registry_free.store(false, Ordering::Relaxed);
            }
            if self.calls.fetch_add(1, Ordering::Relaxed) == 0 {
                if let Some(file) = self.file.upgrade() {
                    self.irq.fire_file(&file, true);
                }
            }
        }
    }

    with_setup(|| {
        let irq = Arc::new(TestIrq::new()?);
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_CPU_CLOCK,
            sample_period_or_freq: 1_000_000_000,
            sample_type: PERF_SAMPLE_IP,
            flags: PERF_ATTR_FLAG_DISABLED,
            // Wake at each sample. With zero, readers are woken only when
            // half the data area is in (`rb->watermark`).
            wakeup_events_or_watermark: 1,
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("deferred clock open failed"),
        };
        let ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("deferred clock fd missing")?;
        let ring = ops.mmap_backing(0, 8192).map_err(|_| "clock mmap failed")?;
        let frames = ring.frames.clone();
        let probe = Arc::new(WakeProbe {
            irq: irq.clone(),
            file: TcbArc::downgrade(&ops),
            calls: AtomicUsize::new(0),
            registry_free: AtomicBool::new(true),
        });
        let waker = core::task::Waker::from(probe.clone());
        if ops.arm_readiness(FAKE_TASK, narf_filesystem::POLL_IN, &waker)
            != Some(core::task::Poll::Pending)
        {
            return Err("empty clock ring was already readable");
        }
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
        ) != Some(0)
        {
            return Err("deferred clock enable failed");
        }
        irq.fire(fd, true);
        let _ = call(Syscall::GetPid.raw(), SyscallArgs::default());
        if read_word(frames[0], 1024) != 0 {
            return Err("unrelated syscall drained perf work in the caller");
        }
        crate::perf_event::drain_irq_samples();
        if probe.calls.load(Ordering::Relaxed) == 0 || !probe.registry_free.load(Ordering::Relaxed)
        {
            return Err("sample wake ran under the event registry lock");
        }
        if !crate::perf_event::sample_drain_pending_for_test() {
            return Err("IRQ publication during drain lost its next-pass notification");
        }
        crate::perf_event::drain_irq_samples();
        if read_word(frames[0], 1024) != 32 {
            return Err("racing IRQ sample was lost or duplicated");
        }
        ops.disarm_readiness(FAKE_TASK);
        // Closing the fd must also work while a consumer still retains the
        // event. The sample it took before it was disabled is in the ring by
        // the time the ioctl returns.
        irq.fire(fd, true);
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_DISABLE, 0),
        ) != Some(0)
            || call(Syscall::Close.raw(), a0(fd as u64)) != Some(0)
        {
            return Err("closing a sampled event failed");
        }
        if read_word(frames[0], 1024) != 48 {
            return Err("disabling an event lost the sample it had taken");
        }
        crate::perf_event::drain_irq_samples();
        if read_word(frames[0], 1024) != 48 {
            return Err("a closed event emitted another record");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/perf_software_clock",
    smoke_perf_deferred_drain_liveness
);

/// `kernel.perf_event_max_sample_rate` bounds the frequency an event may ask
/// for, and how many overflows it has in a tick: then its group is throttled
/// until the next one, with a record of both, and an event that starts again is
/// not throttled any more.
#[cfg(feature = "kernel-test")]
fn smoke_perf_throttle_records_and_refresh() -> TestResult {
    use narf_lib::perf_limits::LIMITS;
    use narf_linux_perf_uapi::{PERF_RECORD_THROTTLE, PERF_RECORD_UNTHROTTLE};

    struct Rate(i32);
    impl Drop for Rate {
        fn drop(&mut self) {
            let _ = LIMITS.set_max_sample_rate(self.0);
        }
    }

    /// The types of the records in a ring, whose words are all checked.
    fn records(frames: &[u64], id: u64) -> Result<alloc::vec::Vec<u32>, &'static str> {
        let head = read_word(frames[0], 1024);
        if head > 4096 {
            return Err("more records than the test makes");
        }
        let mut types = alloc::vec::Vec::new();
        let mut at = 0;
        while at < head {
            let header = read_word(frames[1], at);
            let kind = header as u32;
            let size = header >> 48;
            let valid = if kind == PERF_RECORD_SAMPLE {
                size == 16 && read_word(frames[1], at + 8) == 0x1234_5678
            } else {
                size == 32
                    && (header >> 32) as u16 == 0
                    && read_word(frames[1], at + 8) != 0
                    && read_word(frames[1], at + 16) == id
                    && read_word(frames[1], at + 24) == id
            };
            if !valid {
                return Err("wrong layout of a sample or throttle record");
            }
            types.push(kind);
            at += size;
        }
        Ok(types)
    }

    with_setup(|| {
        let irq = TestIrq::new()?;
        let _restore = Rate(LIMITS.max_sample_rate());
        let mut attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_CPU_CLOCK,
            sample_period_or_freq: 2_001,
            sample_type: PERF_SAMPLE_IP,
            flags: PERF_ATTR_FLAG_DISABLED | PERF_ATTR_FLAG_FREQ,
            ..PerfEventAttr::default()
        };
        let open = |attr: &PerfEventAttr| {
            call(
                Syscall::PerfEventOpen.raw(),
                a3(attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
            )
        };
        if LIMITS.set_max_sample_rate(2_000).is_err() {
            return Err("kernel.perf_event_max_sample_rate took no new value");
        }
        if open(&attr) != Some(EINVAL) {
            return Err("a frequency above kernel.perf_event_max_sample_rate was admitted");
        }
        // One overflow a tick.
        if LIMITS.set_max_sample_rate(1_000).is_err() {
            return Err("kernel.perf_event_max_sample_rate took no new value");
        }
        attr.flags = PERF_ATTR_FLAG_DISABLED;
        attr.sample_period_or_freq = 4_000_000_000;
        let fd = match open(&attr) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("clock open failed"),
        };
        let ioctl = |cmd: u64, arg: u64| call(Syscall::Ioctl.raw(), a2(fd as u64, cmd, arg));
        let mut id = 0u64;
        if ioctl(PERF_EVENT_IOC_ID, &mut id as *mut _ as u64) != Some(0) {
            return Err("PERF_EVENT_IOC_ID failed");
        }
        let ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("clock fd missing")?;
        let ring = ops
            .mmap_backing(0, 2 * 4096)
            .map_err(|_| "clock mmap failed")?;
        let frames = ring.frames.clone();
        if ioctl(PERF_EVENT_IOC_ENABLE, 0) != Some(0) {
            return Err("clock enable failed");
        }
        for _ in 0..4 {
            irq.fire(fd, true);
        }
        crate::perf_event::drain_irq_samples();
        let types = records(&frames, id)?;
        // A slow run can have a tick between two expiries, which ends the
        // throttle and lets the next one overflow.
        let mut throttled = false;
        let mut previous = PERF_RECORD_UNTHROTTLE;
        for &kind in &types {
            let expected = match previous {
                PERF_RECORD_UNTHROTTLE => PERF_RECORD_THROTTLE,
                PERF_RECORD_THROTTLE => PERF_RECORD_SAMPLE,
                _ => PERF_RECORD_UNTHROTTLE,
            };
            if kind != expected {
                return Err("an overflow, its throttle and the tick are out of order");
            }
            throttled |= kind == PERF_RECORD_THROTTLE;
            previous = kind;
        }
        if !throttled {
            return Err("an event with all its overflows of a tick was not throttled");
        }
        crate::perf_event::end_tick_for_test();
        crate::perf_event::drain_irq_samples();
        if records(&frames, id)?.last() != Some(&PERF_RECORD_UNTHROTTLE) {
            return Err("the tick did not end the throttle");
        }
        irq.fire(fd, true);
        if ioctl(PERF_EVENT_IOC_DISABLE, 0) != Some(0) {
            return Err("clock disable failed");
        }
        let stopped = records(&frames, id)?;
        // Whether the throttle was still on is up to the ticks since.
        if ioctl(PERF_EVENT_IOC_ENABLE, 0) != Some(0) {
            return Err("clock enable failed");
        }
        crate::perf_event::drain_irq_samples();
        let started = records(&frames, id)?;
        if stopped.last() == Some(&PERF_RECORD_SAMPLE)
            && started.last() != Some(&PERF_RECORD_UNTHROTTLE)
        {
            return Err("a throttled event that started again was not unthrottled");
        }

        // PERF_EVENT_IOC_REFRESH: the overflow that ends the budget disables
        // the event.
        if LIMITS.set_max_sample_rate(100_000).is_err()
            || ioctl(PERF_EVENT_IOC_DISABLE, 0) != Some(0)
            || ioctl(PERF_EVENT_IOC_REFRESH, 2) != Some(0)
            || crate::perf_event::event_refresh_state_for_test(fd) != Some((true, 2, false))
        {
            return Err("PERF_EVENT_IOC_REFRESH did not give the clock a budget");
        }
        irq.fire(fd, true);
        crate::perf_event::drain_irq_samples();
        if crate::perf_event::event_refresh_state_for_test(fd) != Some((true, 1, false)) {
            return Err("an overflow did not take one off the budget");
        }
        irq.fire(fd, true);
        crate::perf_event::drain_irq_samples();
        if crate::perf_event::event_refresh_state_for_test(fd) != Some((false, 0, true)) {
            return Err("the last overflow of the budget did not disable the event");
        }
        // The same, with an enable right after the overflow: the event is on
        // again, without a budget.
        if ioctl(PERF_EVENT_IOC_REFRESH, 1) != Some(0) {
            return Err("PERF_EVENT_IOC_REFRESH did not start the event again");
        }
        irq.fire(fd, true);
        if ioctl(PERF_EVENT_IOC_ENABLE, 0) != Some(0) {
            return Err("clock enable failed");
        }
        crate::perf_event::drain_irq_samples();
        if !matches!(
            crate::perf_event::event_refresh_state_for_test(fd),
            Some((true, 0, _))
        ) {
            return Err("an enable after the end of a budget did not last");
        }
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/perf_software_clock",
    smoke_perf_throttle_records_and_refresh
);

/// The samples an event took are in its ring once its descriptor is closed, as
/// Linux's overflow handler has put them there, and a counter that the event
/// leaves while it gets a new period keeps nothing of the old one.
#[cfg(feature = "kernel-test")]
fn smoke_perf_close_delivers_staged_samples() -> TestResult {
    with_setup(|| {
        let irq = TestIrq::new()?;
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_CPU_CLOCK,
            // An hour: it must not expire on its own during the test.
            sample_period_or_freq: 3_600_000_000_000,
            sample_type: PERF_SAMPLE_IP,
            flags: PERF_ATTR_FLAG_DISABLED,
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("clock open failed"),
        };
        let ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("clock fd missing")?;
        let ring = ops
            .mmap_backing(0, 2 * 4096)
            .map_err(|_| "clock mmap failed")?;
        let frames = ring.frames.clone();
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
        ) != Some(0)
        {
            return Err("clock enable failed");
        }
        irq.fire(fd, true);
        if call(Syscall::Close.raw(), a0(fd as u64)) != Some(0) {
            return Err("closing a sampled event failed");
        }
        if read_word(frames[0], 1024) != 16 || read_word(frames[1], 8) != 0x1234_5678 {
            return Err("closing an event lost the sample it had taken");
        }
        if crate::perf_event::period_left_kept_for_test(&ops, false) != Some(77)
            || crate::perf_event::period_left_kept_for_test(&ops, true) != Some(0)
            || crate::perf_event::period_left_kept_for_test(&ops, false) != Some(77)
        {
            return Err("a new period began with what was left of the old one");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/perf_software_clock",
    smoke_perf_close_delivers_staged_samples
);

#[cfg(target_arch = "x86_64")]
fn smoke_perf_x86_dwarf_register_record() -> TestResult {
    use narf_linux_perf_uapi::{
        PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL, PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER,
        PERF_SAMPLE_CALLCHAIN, PERF_SAMPLE_ID, PERF_SAMPLE_READ, PERF_SAMPLE_REGS_USER,
        PERF_SAMPLE_STACK_USER, PERF_SAMPLE_WEIGHT,
    };

    with_setup(|| {
        let irq = TestIrq::new()?;
        // Upstream perf --call-graph dwarf,4096 requests this exact register
        // mask and excludes only its redundant frame-pointer user callchain.
        let mut attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_CPU_CLOCK,
            sample_period_or_freq: 99,
            sample_type: PERF_SAMPLE_IP
                | PERF_SAMPLE_PERIOD
                | PERF_SAMPLE_CALLCHAIN
                | PERF_SAMPLE_REGS_USER
                | PERF_SAMPLE_STACK_USER
                | PERF_SAMPLE_WEIGHT,
            sample_regs_user: 0xff0fff,
            sample_stack_user: 4096,
            flags: PERF_ATTR_FLAG_DISABLED
                | PERF_ATTR_FLAG_FREQ
                | PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER,
            ..PerfEventAttr::default()
        };
        let open = |attr: &PerfEventAttr| {
            call(
                Syscall::PerfEventOpen.raw(),
                a3(attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
            )
        };
        // `perf_reg_validate` has neither the segment registers nor what lies
        // between R15 and XMM0; XMM0 takes a PMU with PERF_PMU_CAP_EXTENDED_REGS.
        for (register, errno) in [
            (12, crate::errno::EINVAL),
            (13, crate::errno::EINVAL),
            (14, crate::errno::EINVAL),
            (15, crate::errno::EINVAL),
            (24, crate::errno::EINVAL),
            (32, crate::errno::EOPNOTSUPP),
        ] {
            attr.sample_regs_user = 1u64 << register;
            if open(&attr) != Some(-errno) {
                return Err("perf refused a register that is never sampled with another errno");
            }
        }
        attr.sample_regs_user = 0xff0fff;
        let fd = match open(&attr) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("upstream perf DWARF register mask/flags rejected"),
        };
        let ops = crate::fd::with_table(FAKE_TASK, |table| table.get(fd).map(|e| e.ops.clone()))
            .flatten()
            .ok_or("DWARF event fd missing")?;
        let ring = ops.mmap_backing(0, 8192).map_err(|_| "DWARF mmap failed")?;
        let frames = ring.frames.clone();
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
        ) != Some(0)
        {
            return Err("DWARF enable failed");
        }
        let mut regs = [0; 34];
        // The real x86 trap packs these twenty values consecutively. On the
        // wire the last eight correspond to Linux indices 16..23, not 12..19.
        let expected = [
            0xa0,
            0xb0,
            0xc0,
            0xd0,
            0x51,
            0xd1,
            0,
            0,
            0x1234_5678,
            0x202,
            0x33, // __USER_CS: 64-bit
            0x2b,
            0x8888,
            0x9999,
            0xaaaa,
            0xbbbb,
            0xcccc,
            0xdddd,
            0xeeee,
            0xffff,
        ];
        regs[..20].copy_from_slice(&expected);
        irq.fire_state(
            fd,
            narf_interrupts::InterruptedUserState {
                user: true,
                abi: 1,
                ip: 0x1234_5678,
                sp: 0,
                regs,
            },
        );
        crate::perf_event::drain_irq_samples();
        // PERIOD precedes CALLCHAIN. An empty stack has no dyn_size word;
        // WEIGHT follows it immediately.
        if read_word(frames[0], 1024) != 216
            || read_word(frames[1], 0) >> 48 != 216
            || read_word(frames[1], 16) != 1_000_000_000 / 99
            || read_word(frames[1], 24) != 0 // excluded user callchain
            || read_word(frames[1], 32) != 2 // Linux ABI_64, not ABI_32
            || read_word(frames[1], 200) != 0
            || read_word(frames[1], 208) != 0
        {
            return Err("DWARF user record has wrong ABI tag/shape");
        }
        for (index, value) in expected.iter().enumerate() {
            if read_word(frames[1], 40 + index as u64 * 8) != *value {
                return Err("DWARF register values do not follow Linux x86 numbering");
            }
        }
        irq.fire(fd, false);
        crate::perf_event::drain_irq_samples();
        // `get_perf_callchain` stores PERF_CONTEXT_KERNEL ahead of the kernel
        // frames, and counts it in the chain's length.
        if read_word(frames[0], 1024) != 288
            || read_word(frames[1], 216) >> 48 != 72
            || read_word(frames[1], 232) != 1_000_000_000 / 99
            || read_word(frames[1], 240) != 2
            || read_word(frames[1], 248) != -128i64 as u64 // PERF_CONTEXT_KERNEL
            || read_word(frames[1], 256) != 0x1234_5678 // kernel IP retained
            || read_word(frames[1], 264) != 0 // ABI_NONE, no register words
            || read_word(frames[1], 272) != 0 // empty stack
            || read_word(frames[1], 280) != 0
        // weight
        {
            return Err("DWARF dropped or malformed a kernel-context sample");
        }
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        drop(ops);

        attr.flags =
            PERF_ATTR_FLAG_DISABLED | PERF_ATTR_FLAG_FREQ | PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL;
        attr.sample_type = PERF_SAMPLE_IP
            | PERF_SAMPLE_ID
            | PERF_SAMPLE_PERIOD
            | PERF_SAMPLE_READ
            | PERF_SAMPLE_CALLCHAIN;
        attr.sample_regs_user = 0;
        attr.sample_stack_user = 0;
        let fd = match open(&attr) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("kernel callchain exclusion rejected"),
        };
        let ops = crate::fd::with_table(FAKE_TASK, |table| table.get(fd).map(|e| e.ops.clone()))
            .flatten()
            .ok_or("callchain event fd missing")?;
        let ring = ops
            .mmap_backing(0, 8192)
            .map_err(|_| "callchain mmap failed")?;
        let frames = ring.frames.clone();
        let mut event_id = 0u64;
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_ID, &mut event_id as *mut _ as u64),
        ) != Some(0)
        {
            return Err("callchain event ID query failed");
        }
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
        ) != Some(0)
        {
            return Err("callchain enable failed");
        }
        irq.fire(fd, true);
        crate::perf_event::drain_irq_samples();
        irq.fire(fd, false);
        crate::perf_event::drain_irq_samples();
        // ID/PERIOD must precede both the counter READ and CALLCHAIN blocks.
        // The user's part has its mark, as the kernel's has.
        if read_word(frames[0], 1024) != 112
            || read_word(frames[1], 0) >> 48 != 64
            || read_word(frames[1], 16) != event_id
            || read_word(frames[1], 24) != 1_000_000_000 / 99
            || read_word(frames[1], 40) != 2
            || read_word(frames[1], 48) != -512i64 as u64 // PERF_CONTEXT_USER
            || read_word(frames[1], 56) != 0x1234_5678
            || read_word(frames[1], 64) >> 48 != 48
            || read_word(frames[1], 80) != event_id
            || read_word(frames[1], 88) != 1_000_000_000 / 99
            || read_word(frames[1], 104) != 0
        {
            return Err("kernel callchain exclusion suppressed user samples or kept kernel frames");
        }
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi/perf_software_clock",
    smoke_perf_x86_dwarf_register_record
);

/// #4100: exclude_idle on a CPU-wide software clock drops samples
/// captured with no current task (the idle executor), admits on-task
/// samples. The x86 PMU takes no notice of it, and Arm's refuses it.
fn smoke_perf_exclude_idle_software_clock() -> TestResult {
    with_setup(|| {
        use narf_linux_perf_uapi::{PERF_ATTR_FLAG_EXCLUDE_IDLE, PERF_TYPE_HARDWARE};
        let irq = TestIrq::new()?;
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_CPU_CLOCK,
            // An hour: it must not expire on its own during the test.
            sample_period_or_freq: 3_600_000_000_000,
            sample_type: PERF_SAMPLE_IP,
            flags: PERF_ATTR_FLAG_DISABLED | PERF_ATTR_FLAG_EXCLUDE_IDLE,
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &attr as *const _ as u64,
                -1i32 as u64,
                narf_lib::percpu::current_cpu() as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("exclude_idle cpu-clock open failed"),
        };
        let ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("exclude_idle fd missing")?;
        let ring = ops
            .mmap_backing(0, 2 * 4096)
            .map_err(|_| "exclude_idle mmap failed")?;
        let frames = ring.frames.clone();
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
        ) != Some(0)
        {
            return Err("exclude_idle enable failed");
        }
        irq.fire_idle(fd);
        crate::perf_event::drain_irq_samples();
        if read_word(frames[0], 1024) != 0 {
            return Err("exclude_idle admitted an idle-context sample");
        }
        irq.fire(fd, false);
        crate::perf_event::drain_irq_samples();
        if read_word(frames[0], 1024) != 16 || read_word(frames[1], 0) as u32 != PERF_RECORD_SAMPLE
        {
            return Err("exclude_idle dropped an on-task sample");
        }
        let _ = call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_DISABLE, 0),
        );
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        // armv8pmu_set_event_filter refuses it, and x86_pmu_hw_config takes it.
        let hw = PerfEventAttr {
            type_: PERF_TYPE_HARDWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: 0,
            flags: PERF_ATTR_FLAG_DISABLED | PERF_ATTR_FLAG_EXCLUDE_IDLE,
            ..PerfEventAttr::default()
        };
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &hw as *const _ as u64,
                -1i32 as u64,
                narf_lib::percpu::current_cpu() as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if cfg!(target_arch = "x86_64") && fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            // No PMU.
            Some(error) if error == -crate::errno::ENOENT => {}
            Some(error) if cfg!(target_arch = "aarch64") && error == -crate::errno::EOPNOTSUPP => {}
            _ => return Err("exclude_idle of a hardware event is not as in Linux"),
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf_software_clock",
    smoke_perf_exclude_idle_software_clock
);
