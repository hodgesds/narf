// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `/dev/kvm` keeps for a vCPU between runs, driven through the same
//! dispatch as the ioctls. No guest is entered: a scripted backend stands in
//! for the CPU.

use core::future::Future;
use core::pin::pin;
use core::sync::atomic::{AtomicU8, Ordering::SeqCst};
use core::task::{Context, Poll, Waker};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_virt::abi::{
    put_u32, put_u64, Errno, KvmResult, KVM_CREATE_VCPU, KVM_HC_SEND_IPI, KVM_INTERRUPT, KVM_NMI,
    KVM_RUN, KVM_SET_MSRS,
};
use narf_virt::host::{Vm, KVM_RUN_AGAIN};
use narf_virt::memslot::{MemslotRegistry, NoPinValidator};
use narf_virt::vcpu::{linear_address_bits, Exit, NoBackend, Vcpu, VcpuBackend};

use crate::devfs_kvm::{has_to_leave_kernel, host_wants_cpu, run_until_exit};
use crate::killable::{replace_kill_hooks, KillHooks};

/// A guest that sends `vector` to vCPU 1 `left` times and then exits.
struct SendsIpis {
    vector: u64,
    left: usize,
}

impl VcpuBackend for SendsIpis {
    fn run(&mut self, _vcpu: &mut Vcpu, _memslots: &MemslotRegistry) -> KvmResult<Exit> {
        if self.left == 0 {
            return Ok(Exit::Shutdown);
        }
        self.left -= 1;
        Ok(Exit::Hypercall {
            nr: KVM_HC_SEND_IPI,
            args: [0b10, 0, 0, self.vector, 0, 0],
            longmode: true,
        })
    }
}

fn vm_with_two_vcpus() -> KvmResult<Vm> {
    let mut vm = Vm::new(0);
    for id in 0..2 {
        vm.dispatch(KVM_CREATE_VCPU, id, None, &NoPinValidator)?;
    }
    Ok(vm)
}

/// However often a vCPU is signalled, what waits for it is one of each
/// vector and two NMIs, as in a local APIC, and the last `KVM_INTERRUPT`.
/// Of the vectors that interrupt is first and then the highest.
fn smoke_kvm_waiting_interrupts_merge() -> TestResult {
    let Ok(mut vm) = vm_with_two_vcpus() else {
        return TestResult::Fail("cannot create two vCPUs");
    };
    for vector in [0x41, 0x42] {
        let mut guest = SendsIpis { vector, left: 300 };
        if vm.dispatch_vcpu(0, KVM_RUN, 0, None, &mut guest, 0) != Ok(0) {
            return TestResult::Fail("KVM_RUN failed");
        }
        if guest.left != 0 {
            return TestResult::Fail("an IPI hypercall was not serviced in the kernel");
        }
    }
    if vm.vcpus[1].pending.len() != 2 {
        return TestResult::Fail("IPIs with the same vector did not merge");
    }
    let mut vector = [0u8; 4];
    for number in 0..300 {
        put_u32(&mut vector, 0, if number == 299 { 0x31 } else { 0x50 });
        if vm.dispatch_vcpu(1, KVM_INTERRUPT, 0, Some(&mut vector), &mut NoBackend, 0) != Ok(0)
            || vm.dispatch_vcpu(1, KVM_NMI, 0, None, &mut NoBackend, 0) != Ok(0)
        {
            return TestResult::Fail("an interrupt or NMI was refused");
        }
    }
    // An exception's vector is not an interrupt: the guest never sees it.
    let mut guest = SendsIpis {
        vector: 14,
        left: 1,
    };
    if vm.dispatch_vcpu(0, KVM_RUN, 0, None, &mut guest, 0) != Ok(0) {
        return TestResult::Fail("KVM_RUN failed");
    }

    let pending = &mut vm.vcpus[1].pending;
    if pending.len() != 5 {
        return TestResult::Fail("what waits is not three vectors and two NMIs");
    }
    for _ in 0..2 {
        if !pending.nmi() {
            return TestResult::Fail("an NMI was lost");
        }
        pending.take_nmi();
    }
    for want in [0x31, 0x42, 0x41] {
        if pending.vector() != Some(want) {
            return TestResult::Fail("a vector was lost or is out of order");
        }
        pending.take_vector(want);
    }
    if !pending.is_empty() {
        return TestResult::Fail("something waits after everything was delivered");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_kvm_waiting_interrupts_merge);

/// `KVM_SET_MSRS` stops at the first value the CPU would not take in that
/// register, and answers how many it stored before it.
fn smoke_kvm_set_msrs_checks_syscall_msrs() -> TestResult {
    const STAR: u32 = 0xc000_0081;
    const LSTAR: u32 = 0xc000_0082;
    const CSTAR: u32 = 0xc000_0083;
    const FMASK: u32 = 0xc000_0084;
    const FS_BASE: u32 = 0xc000_0100;
    const GS_BASE: u32 = 0xc000_0101;
    const KERNEL_GS_BASE: u32 = 0xc000_0102;
    // The first address beyond the lower half, whatever this CPU's width.
    let beyond = 1u64 << (linear_address_bits() - 1);
    let Ok(mut vm) = vm_with_two_vcpus() else {
        return TestResult::Fail("cannot create two vCPUs");
    };
    for (index, value, stored) in [
        (LSTAR, 0xffff_ffff_8100_0000, true),
        (LSTAR, beyond, false),
        (CSTAR, beyond - 1, true),
        (CSTAR, 0xfeff_ffff_8100_0000, false),
        (FS_BASE, 0x0000_7fff_ffff_f000, true),
        (FS_BASE, beyond, false),
        (GS_BASE, 0xffff_8000_0000_0000, true),
        (GS_BASE, 1 << 63, false),
        (KERNEL_GS_BASE, 0, true),
        (KERNEL_GS_BASE, 1 << 63, false),
        (FMASK, 0x4_7700, true),
        (FMASK, 1 << 32, false),
    ] {
        // struct kvm_msrs: nmsrs, pad, then index, reserved, data.
        let mut msrs = [0u8; 8 + 2 * 16];
        put_u32(&mut msrs, 0, 2);
        put_u32(&mut msrs, 8, STAR);
        put_u64(&mut msrs, 16, 0x23_0010_0000_0000);
        put_u32(&mut msrs, 24, index);
        put_u64(&mut msrs, 32, value);
        let before = vm.vcpus[0].msrs.get(index);
        let count = vm.dispatch_vcpu(0, KVM_SET_MSRS, 0, Some(&mut msrs), &mut NoBackend, 0);
        if count != Ok(if stored { 2 } else { 1 }) {
            return TestResult::Fail("KVM_SET_MSRS judged a SYSCALL MSR value wrongly");
        }
        let want = if stored { Ok(value) } else { before };
        if vm.vcpus[0].msrs.get(index) != want {
            return TestResult::Fail("a refused SYSCALL MSR value was stored");
        }
    }
    if vm.vcpus[0].msrs.set(LSTAR, beyond) != Err(Errno::Einval) {
        return TestResult::Fail("a non-canonical LSTAR is EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_kvm_set_msrs_checks_syscall_msrs);

/// A guest that a host interrupt stops before it halts.
struct Interrupted {
    turns: usize,
}

impl VcpuBackend for Interrupted {
    fn run(&mut self, _vcpu: &mut Vcpu, _memslots: &MemslotRegistry) -> KvmResult<Exit> {
        self.turns += 1;
        Ok(if self.turns <= 3 {
            Exit::Intr
        } else {
            Exit::Hlt
        })
    }
}

/// `KVM_RUN` goes on after a host interrupt, once other tasks had their
/// chance to run, and the VMM sees neither the interrupt nor an error. A
/// signal ends it with `EINTR`, and one that waits already before the guest
/// is entered at all.
fn smoke_kvm_run_goes_on_after_a_host_interrupt() -> TestResult {
    let mut cx = Context::from_waker(Waker::noop());
    for (turns_before_signal, want, want_turns) in [
        (usize::MAX, Ok(0), 4),
        (2, Err(Errno::Eintr), 2),
        (0, Err(Errno::Eintr), 0),
    ] {
        let Ok(mut vm) = vm_with_two_vcpus() else {
            return TestResult::Fail("cannot create two vCPUs");
        };
        let mut guest = Interrupted { turns: 0 };
        let mut asked = 0usize;
        let mut yields = 0;
        let result = {
            let mut run = pin!(run_until_exit(
                |stop| {
                    vm.vcpus[0].forced_exit = stop;
                    vm.dispatch_vcpu(0, KVM_RUN, 0, None, &mut guest, 0)
                },
                || {
                    asked += 1;
                    asked > turns_before_signal
                },
            ));
            loop {
                match run.as_mut().poll(&mut cx) {
                    Poll::Ready(result) => break result,
                    Poll::Pending => yields += 1,
                }
            }
        };
        if result != want {
            return TestResult::Fail("KVM_RUN ended with the wrong answer");
        }
        // Each turn but the one that ends the run lets others run.
        if guest.turns != want_turns || yields != asked - 1 {
            return TestResult::Fail("a turn was skipped, or did not let others run");
        }
    }
    // One turn on its own says that it wants another.
    let Ok(mut vm) = vm_with_two_vcpus() else {
        return TestResult::Fail("cannot create two vCPUs");
    };
    if vm.dispatch_vcpu(0, KVM_RUN, 0, None, &mut Interrupted { turns: 0 }, 0) != Ok(KVM_RUN_AGAIN)
    {
        return TestResult::Fail("a host interrupt looks like an exit for the VMM");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs",
    smoke_kvm_run_goes_on_after_a_host_interrupt
);

/// A signal or a freeze that arrives after a turn of `KVM_RUN` has begun keeps
/// the guest from being entered: it is seen with interrupts masked right before
/// the entry, and it ends the run as one that was there before does.
fn smoke_kvm_no_entry_over_a_signal() -> TestResult {
    const TASK: u64 = 0x6b76;
    /// 1: a signal, 2: a fatal one, 3: the system freezes its tasks.
    static WAITS: AtomicU8 = AtomicU8::new(0);
    static HOOKS: KillHooks = KillHooks {
        current: || TASK,
        pending: |task| task == TASK && WAITS.load(SeqCst) == 2,
        interrupted: |task| task == TASK && matches!(WAITS.load(SeqCst), 1 | 2),
        freezing: || WAITS.load(SeqCst) == 3,
        interruptible: |_| {},
        arm: |_, _| {},
        disarm: |_| {},
        owner: || 0,
    };

    WAITS.store(0, SeqCst);
    let previous = replace_kill_hooks(Some(&HOOKS));
    let quiet = !has_to_leave_kernel();
    let seen = [1, 2, 3].map(|waits| {
        WAITS.store(waits, SeqCst);
        has_to_leave_kernel() && narf_lib::sync::without_interrupts(host_wants_cpu)
    });
    WAITS.store(0, SeqCst);
    replace_kill_hooks(previous);
    if !quiet {
        return TestResult::Fail("KVM_RUN would end without a signal");
    }
    if seen != [true; 3] {
        return TestResult::Fail("a guest would be entered over a signal or a freeze");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_kvm_no_entry_over_a_signal);
