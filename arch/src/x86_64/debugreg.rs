// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! User hardware breakpoints and block stepping: DR0..DR3, DR6, DR7 and
//! `IA32_DEBUGCTL.BTF`.
//!
//! A task's ptrace breakpoints are its own: Linux installs them when it runs
//! (`arch_install_hw_breakpoint`, from the perf context switch) and takes them
//! out when it stops, and switches `DEBUGCTL.BTF` with `TIF_BLOCKSTEP`
//! (`__switch_to_xtra`). [`TaskDebug::switch_in`] and [`switch_out`] are that
//! for the scheduler. A #DB reads DR6 and resets it
//! (`debug_read_reset_dr6`). While a CPU has breakpoints armed, an NMI and a
//! kernel-mode #DB run with DR7 clear ([`NmiGuard`],
//! `local_db_save`/`local_db_restore`): a data breakpoint the NMI hit would
//! raise a #DB whose IRET unmasks NMIs on the NMI stack, and one the #DB
//! handler hit would reuse the stack it runs on.
//!
//! The perf core's breakpoints ([`PerfBreakpoint`]) share the four registers. A
//! ptrace breakpoint has the register of its number, and those of the perf core
//! take what is left ([`compose`]); what a task may have in all is counted where
//! they are made (`reserve_bp_slot`).
//!
//! Breakpoints only cover user addresses (ptrace's are `exclude_kernel`), so
//! the kernel takes a #DB ([`kernel_trap`]) only when it touches a watched
//! user address itself, or when user code did just before it entered the
//! kernel. It is recorded in the task's virtual DR6 or counted for the perf
//! event ([`perf_hits`]), and otherwise ignored.
//! Every DR and MSR access is bracketed by `compiler_fence(SeqCst)`.

use core::sync::atomic::{compiler_fence, AtomicBool, AtomicU64, AtomicU8, Ordering};

use narf_lib::percpu::MAX_CPUS;

/// DR6's bits that read as 1 when nothing is reported (`DR6_RESERVED`): its
/// value at reset, and the XOR that turns DR6 into "a set bit is a reason".
pub const DR6_RESERVED: u64 = 0xFFFF_0FF0;
/// `DR_TRAP0..DR_TRAP3`: breakpoint n's condition was met.
pub const DR_TRAP_BITS: u64 = 0xF;
/// `DR_STEP`: a single step (TF) trapped.
pub const DR_STEP: u64 = 0x4000;
/// DR7 bit 10, which reads as 1.
const DR7_FIXED_1: u64 = 0x400;
const MSR_IA32_DEBUGCTL: u32 = 0x1D9;
/// `DEBUGCTLMSR_BTF`: TF traps on branches, not on every instruction.
const DEBUGCTL_BTF: u64 = 1 << 1;

/// The DR7 armed on each CPU; 0 when none is.
static ARMED: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// The breakpoints that each CPU is to have. Only the CPU itself uses its entry,
/// with interrupts masked or from its #DB handler.
static WANTED: [Wanted; MAX_CPUS] = [const { Wanted::new() }; MAX_CPUS];
/// Whether each CPU has `DEBUGCTL.BTF` set for the user task it runs.
static BLOCKSTEP: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// `DR_GLOBAL_SLOWDOWN`: DR7's GE bit.
const DR_GLOBAL_SLOWDOWN: u64 = 0x200;

/// A breakpoint of the perf core (`arch_hw_breakpoint`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerfBreakpoint {
    pub addr: u64,
    /// The register's R/W and LEN fields as DR7 has them, R/W in the low two
    /// bits.
    pub control: u8,
    /// The low bits of the address that do not matter, for a range that is
    /// longer than eight bytes (`info->mask`), or 0. Needs [`bpext`].
    pub mask: u64,
}

impl PerfBreakpoint {
    /// The first byte that is watched: `attr.bp_addr`.
    pub fn first_byte(self) -> u64 {
        self.addr
    }
}

/// See [`WANTED`].
#[derive(Debug)]
struct Wanted {
    /// DR0..DR3 and DR7 of the user task that the CPU runs.
    task_addr: [AtomicU64; 4],
    task_dr7: AtomicU64,
    /// The perf core's, `perf_len` of them.
    perf_addr: [AtomicU64; 4],
    perf_control: [AtomicU8; 4],
    perf_mask: [AtomicU64; 4],
    perf_len: AtomicU8,
    /// Which of the perf core's each register has: its number and 1 more.
    held: [AtomicU8; 4],
    /// The address mask that each register has.
    mask: [AtomicU64; 4],
}

impl Wanted {
    const fn new() -> Self {
        Self {
            task_addr: [const { AtomicU64::new(0) }; 4],
            task_dr7: AtomicU64::new(0),
            perf_addr: [const { AtomicU64::new(0) }; 4],
            perf_control: [const { AtomicU8::new(0) }; 4],
            perf_mask: [const { AtomicU64::new(0) }; 4],
            perf_len: AtomicU8::new(0),
            held: [const { AtomicU8::new(0) }; 4],
            mask: [const { AtomicU64::new(0) }; 4],
        }
    }
}

/// `X86_FEATURE_BPEXT`: whether a breakpoint can have an address mask.
pub fn bpext() -> bool {
    const ECX_BPEXT: u32 = 1 << 26;
    // SAFETY: the extended leaf 0 is defined on every x86_64 processor, and
    // leaf 1 where it says so.
    unsafe {
        super::microcode::vendor() == super::microcode::Vendor::Amd
            && super::cpuid::cpuid(0x8000_0000, 0).0 >= 0x8000_0001
            && super::cpuid::cpuid(0x8000_0001, 0).2 & ECX_BPEXT != 0
    }
}

/// `amd_set_dr_addr_mask` for register `n` of this CPU.
fn set_address_mask(n: usize, mask: u64) {
    /// `MSR_F16H_DR0_ADDR_MASK` to `MSR_F16H_DR3_ADDR_MASK`.
    const MASKS: [u32; 4] = [0xc001_1027, 0xc001_1019, 0xc001_101a, 0xc001_101b];
    // From an interrupt or a call of another CPU as well.
    let _ = super::msr::wrmsr_or_gp_nested(MASKS[n], mask);
}

/// DR0..DR3 and DR7 for the user task's `task_addr` and `task_dr7` with the perf
/// core's breakpoints `perf` in the registers that the task leaves free, and
/// which of those each register has: its number and 1 more, or 0.
pub fn compose(
    task_addr: [u64; 4],
    task_dr7: u64,
    perf: &[PerfBreakpoint],
) -> ([u64; 4], u64, [u8; 4]) {
    let mut addr = task_addr;
    let mut dr7 = task_dr7;
    let mut held = [0; 4];
    let taken = enabled(task_dr7);
    let mut rest = (1u8..).zip(perf);
    for n in (0..4).filter(|n| taken & (1 << n) == 0) {
        let Some((number, bp)) = rest.next() else {
            break;
        };
        addr[n] = bp.addr;
        dr7 &= !(0xf << (16 + 4 * n));
        dr7 |= (u64::from(bp.control & 0xf) << (16 + 4 * n)) | (2 << (2 * n)) | DR_GLOBAL_SLOWDOWN;
        held[n] = number;
    }
    (addr, dr7, held)
}

/// Load the registers of CPU `cpu` with what [`WANTED`] has for it. DR7 is clear
/// while the others change.
///
/// # Safety
/// CPL0, on CPU `cpu`, with interrupts masked.
unsafe fn reload(cpu: usize) {
    let wanted = &WANTED[cpu];
    // SAFETY: the caller's contract.
    unsafe { disarm(cpu) };
    let load = |cells: &[AtomicU64; 4]| {
        [
            cells[0].load(Ordering::Relaxed),
            cells[1].load(Ordering::Relaxed),
            cells[2].load(Ordering::Relaxed),
            cells[3].load(Ordering::Relaxed),
        ]
    };
    let mut perf = [PerfBreakpoint::default(); 4];
    for (n, bp) in perf.iter_mut().enumerate() {
        bp.addr = wanted.perf_addr[n].load(Ordering::Relaxed);
        bp.control = wanted.perf_control[n].load(Ordering::Relaxed);
        bp.mask = wanted.perf_mask[n].load(Ordering::Relaxed);
    }
    let len = usize::from(wanted.perf_len.load(Ordering::Relaxed)).min(4);
    let (addr, dr7, held) = compose(
        load(&wanted.task_addr),
        wanted.task_dr7.load(Ordering::Relaxed),
        &perf[..len],
    );
    for (n, number) in held.into_iter().enumerate() {
        wanted.held[n].store(number, Ordering::Relaxed);
        let mask = match number {
            0 => 0,
            number => perf[usize::from(number) - 1].mask,
        };
        if wanted.mask[n].swap(mask, Ordering::Relaxed) != mask {
            set_address_mask(n, mask);
        }
    }
    if dr7 == 0 {
        return;
    }
    // DR7 last, and the per-CPU word before it: an NMI between the two finds
    // DR7 still clear.
    for (n, value) in addr.into_iter().enumerate() {
        // SAFETY: CPL0 (the caller's contract).
        unsafe { write_dr(n, value) };
    }
    ARMED[cpu].store(dr7, Ordering::Relaxed);
    // SAFETY: as above.
    unsafe { write_dr(7, dr7) };
}

/// Make `perf` the perf core's breakpoints on CPU `cpu`: at most four, all on
/// user addresses.
///
/// # Safety
/// CPL0, on CPU `cpu`, with interrupts masked.
pub unsafe fn set_perf_breakpoints(cpu: usize, perf: &[PerfBreakpoint]) {
    let wanted = &WANTED[cpu];
    let len = perf.len().min(4);
    if len == 0 && wanted.perf_len.load(Ordering::Relaxed) == 0 {
        return;
    }
    // The #DB handler finds the numbers of what is armed.
    // SAFETY: the caller's contract.
    unsafe { disarm(cpu) };
    for (n, bp) in perf[..len].iter().enumerate() {
        wanted.perf_addr[n].store(bp.addr, Ordering::Relaxed);
        wanted.perf_control[n].store(bp.control, Ordering::Relaxed);
        wanted.perf_mask[n].store(bp.mask, Ordering::Relaxed);
    }
    wanted.perf_len.store(len as u8, Ordering::Relaxed);
    // SAFETY: the caller's contract.
    unsafe { reload(cpu) };
}

/// Which of the perf core's breakpoints ([`set_perf_breakpoints`]) the
/// `DR_TRAPn` bits in `dr6` say this CPU hit: a set of their numbers, and the
/// bits that were for them.
pub fn perf_hits(dr6: u64) -> (u8, u64) {
    let wanted = &WANTED[narf_lib::percpu::current_cpu()];
    let mut numbers = 0;
    let mut bits = 0;
    for (n, held) in wanted.held.iter().enumerate() {
        let number = held.load(Ordering::Relaxed);
        if dr6 & (1 << n) != 0 && number != 0 {
            numbers |= 1 << (number - 1);
            bits |= 1 << n;
        }
    }
    (numbers, bits)
}

/// The DR7 of the user task that this CPU runs, without the perf core's
/// breakpoints.
pub fn task_dr7() -> u64 {
    WANTED[narf_lib::percpu::current_cpu()]
        .task_dr7
        .load(Ordering::Relaxed)
}

/// A task's user debug state: the breakpoints its ptrace breakpoints arm
/// (`thread.ptrace_bps` as `arch_install_hw_breakpoint` loads them), its
/// virtual DR6 and `TIF_BLOCKSTEP`. Its owner changes it from the task's own
/// context and calls [`TaskDebug::switch_in`] to make it live.
#[derive(Debug, Default)]
pub struct TaskDebug {
    addr: [AtomicU64; 4],
    dr7: AtomicU64,
    virtual_dr6: AtomicU64,
    blockstep: AtomicBool,
}

impl TaskDebug {
    pub const fn new() -> Self {
        Self {
            addr: [const { AtomicU64::new(0) }; 4],
            dr7: AtomicU64::new(0),
            virtual_dr6: AtomicU64::new(0),
            blockstep: AtomicBool::new(false),
        }
    }

    /// Make DR0..DR3 `addr` and DR7 `dr7` the task's; DR7 0 arms none.
    pub fn set_breakpoints(&self, addr: [u64; 4], dr7: u64) {
        for (cell, a) in self.addr.iter().zip(addr) {
            cell.store(a, Ordering::Relaxed);
        }
        self.dr7.store(dr7 & !DR7_FIXED_1, Ordering::Relaxed);
    }

    /// The DR7 the task's breakpoints arm.
    pub fn dr7(&self) -> u64 {
        self.dr7.load(Ordering::Relaxed)
    }

    /// `thread.virtual_dr6`, positive polarity.
    pub fn virtual_dr6(&self) -> u64 {
        self.virtual_dr6.load(Ordering::Relaxed)
    }

    pub fn set_virtual_dr6(&self, dr6: u64) {
        self.virtual_dr6.store(dr6, Ordering::Relaxed);
    }

    /// `ptrace_triggered`: breakpoints the kernel hit for the task.
    pub fn note_triggered(&self, bits: u64) {
        self.virtual_dr6
            .fetch_or(bits & DR_TRAP_BITS, Ordering::Relaxed);
    }

    /// `TIF_BLOCKSTEP`.
    pub fn blockstep(&self) -> bool {
        self.blockstep.load(Ordering::Relaxed)
    }

    pub fn set_blockstep(&self, on: bool) {
        self.blockstep.store(on, Ordering::Relaxed);
    }

    /// Make the task's breakpoints and block stepping the ones of CPU `cpu`,
    /// which is about to run it, or runs it. One check of four words when
    /// neither has any.
    ///
    /// # Safety
    /// CPL0, on CPU `cpu`, which the caller does not leave meanwhile.
    pub unsafe fn switch_in(&self, cpu: usize) {
        let dr7 = self.dr7();
        let block = self.blockstep();
        if dr7 == 0
            && !block
            && WANTED[cpu].task_dr7.load(Ordering::Relaxed) == 0
            && !BLOCKSTEP[cpu].load(Ordering::Relaxed)
        {
            return;
        }
        // SAFETY: the caller's contract; masked, so no interrupt handler
        // sees the per-CPU words and the registers apart.
        narf_lib::sync::without_interrupts(|| unsafe { self.load(cpu, dr7, block) });
    }

    /// # Safety
    /// As [`TaskDebug::switch_in`], with interrupts masked.
    unsafe fn load(&self, cpu: usize, dr7: u64, block: bool) {
        let wanted = &WANTED[cpu];
        if dr7 != 0 || wanted.task_dr7.load(Ordering::Relaxed) != 0 {
            for (cell, own) in wanted.task_addr.iter().zip(&self.addr) {
                cell.store(own.load(Ordering::Relaxed), Ordering::Relaxed);
            }
            wanted.task_dr7.store(dr7, Ordering::Relaxed);
            // SAFETY: as above.
            unsafe { reload(cpu) };
        }
        if BLOCKSTEP[cpu].load(Ordering::Relaxed) != block {
            // SAFETY: as above.
            unsafe { set_btf(cpu, block) };
        }
    }
}

/// Take the breakpoints and block stepping of the user task CPU `cpu` stops
/// running off it. One check of two words when it has none.
///
/// # Safety
/// CPL0, on CPU `cpu`, which the caller does not leave meanwhile.
pub unsafe fn switch_out(cpu: usize) {
    let task_dr7 = &WANTED[cpu].task_dr7;
    if task_dr7.load(Ordering::Relaxed) == 0 && !BLOCKSTEP[cpu].load(Ordering::Relaxed) {
        return;
    }
    // SAFETY: the caller's contract, with interrupts masked.
    narf_lib::sync::without_interrupts(|| unsafe {
        if task_dr7.swap(0, Ordering::Relaxed) != 0 {
            reload(cpu);
        }
        if BLOCKSTEP[cpu].load(Ordering::Relaxed) {
            set_btf(cpu, false);
        }
    });
}

/// The DR7 this CPU has armed.
pub fn armed() -> u64 {
    ARMED[narf_lib::percpu::current_cpu()].load(Ordering::Relaxed)
}

/// Arm this CPU's breakpoints again after a guest ran on it
/// (`hw_breakpoint_restore`): #VMEXIT leaves DR7 with none enabled, and DR6 as
/// the guest had it. DR0..DR3 are still the host's.
///
/// # Safety
/// CPL0, where no interrupt comes in.
pub unsafe fn rearm() {
    let dr7 = armed();
    if dr7 != 0 {
        // SAFETY: the caller's contract; `dr7` is what `reload` loaded, for the
        // addresses that DR0..DR3 have.
        unsafe {
            let _ = read_reset_dr6();
            write_dr(7, dr7);
        }
    }
}

/// Load the debug registers of CPU `cpu` again (`hw_breakpoint_restore`), which a
/// reset may have cleared since: all of DR0..DR3, DR7 and the address masks.
///
/// # Safety
/// CPL0, on CPU `cpu`, with interrupts masked, and not from the #DB handler.
pub unsafe fn restore(cpu: usize) {
    for (n, mask) in WANTED[cpu].mask.iter().enumerate() {
        // The registers have this one or, after a reset, none.
        if mask.swap(0, Ordering::Relaxed) != 0 {
            set_address_mask(n, 0);
        }
    }
    // SAFETY: the caller's contract.
    unsafe {
        let _ = read_reset_dr6();
        reload(cpu);
    }
}

/// The processor cleared `DEBUGCTL.BTF` for a #DB from user mode (SDM:
/// "The processor clears the BTF flag when it generates a debug
/// exception"); make sure, and record it.
///
/// # Safety
/// CPL0, with interrupts masked.
pub unsafe fn user_trap_cleared_btf() {
    let cpu = narf_lib::percpu::current_cpu();
    if BLOCKSTEP[cpu].load(Ordering::Relaxed) {
        // SAFETY: the caller's contract.
        unsafe { set_btf(cpu, false) };
    }
}

/// DR7 0 on CPU `cpu`, if it had breakpoints armed. DR7 before the per-CPU
/// word: an NMI between the two finds DR7 clear already.
///
/// # Safety
/// CPL0, on CPU `cpu`.
unsafe fn disarm(cpu: usize) {
    if ARMED[cpu].load(Ordering::Relaxed) != 0 {
        // SAFETY: the caller's contract.
        unsafe { write_dr(7, 0) };
        ARMED[cpu].store(0, Ordering::Relaxed);
    }
}

/// Set or clear `DEBUGCTL.BTF` on CPU `cpu` (`update_debugctlmsr`), keeping
/// its other bits (LBR, bus-lock detection).
///
/// # Safety
/// CPL0, with interrupts masked, on CPU `cpu`.
unsafe fn set_btf(cpu: usize, on: bool) {
    // SAFETY: IA32_DEBUGCTL is architectural on every x86_64 processor; the
    // caller's contract.
    unsafe {
        let ctl = super::msr::rdmsr(MSR_IA32_DEBUGCTL);
        let new = if on {
            ctl | DEBUGCTL_BTF
        } else {
            ctl & !DEBUGCTL_BTF
        };
        if new != ctl {
            super::msr::wrmsr(MSR_IA32_DEBUGCTL, new);
        }
    }
    BLOCKSTEP[cpu].store(on, Ordering::Relaxed);
}

/// DR6 as reasons (positive polarity), reset to its value at rest
/// (`debug_read_reset_dr6`). The SDM asks a #DB handler to leave DR6 so,
/// since some conditions only ever set its bits.
///
/// # Safety
/// CPL0.
pub unsafe fn read_reset_dr6() -> u64 {
    let dr6: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: MOV from and to DR6 is defined at CPL0 (the caller's contract).
    unsafe {
        core::arch::asm!(
            "mov {v}, dr6",
            "mov dr6, {r}",
            v = out(reg) dr6,
            r = in(reg) DR6_RESERVED,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    dr6 ^ DR6_RESERVED
}

/// A #DB the kernel took: its reasons, DR6 read and reset, with only the
/// `DR_TRAPn` bits of user breakpoints armed on this CPU. A data breakpoint
/// traps after the access, so the kernel carries on (`exc_debug_kernel` →
/// `hw_breakpoint_handler`).
///
/// # Safety
/// CPL0, from the #DB handler of a kernel-mode trap.
pub unsafe fn kernel_trap() -> u64 {
    // SAFETY: the caller's contract.
    let dr6 = unsafe { read_reset_dr6() };
    // "The SDM says ... the processor clears the BTF flag when it generates a
    // debug exception": `exc_debug_kernel` sets it again for TIF_BLOCKSTEP.
    let cpu = narf_lib::percpu::current_cpu();
    if BLOCKSTEP[cpu].load(Ordering::Relaxed) {
        // SAFETY: the caller's contract; the #DB gate masks interrupts.
        unsafe { set_btf(cpu, true) };
    }
    dr6 & (!DR_TRAP_BITS | enabled(armed()))
}

/// The `DR_TRAPn` bits of the breakpoints `dr7` enables.
pub const fn enabled(dr7: u64) -> u64 {
    let mut bits = 0;
    let mut n = 0;
    while n < 4 {
        if (dr7 >> (2 * n)) & 3 != 0 {
            bits |= 1 << n;
        }
        n += 1;
    }
    bits
}

/// DR7 clear for an NMI or a kernel-mode #DB while this CPU has user
/// breakpoints armed, and put back when it drops (`local_db_save` /
/// `local_db_restore`). Costs one per-CPU load when none are.
#[derive(Debug)]
pub struct NmiGuard(u64);

impl NmiGuard {
    #[inline]
    pub fn enter() -> Self {
        if armed() == 0 {
            return Self(0);
        }
        let dr7: u64;
        compiler_fence(Ordering::SeqCst);
        // SAFETY: the NMI and #DB handlers run at CPL0.
        unsafe {
            core::arch::asm!("mov {v}, dr7", v = out(reg) dr7,
                options(nomem, nostack, preserves_flags));
        }
        compiler_fence(Ordering::SeqCst);
        let dr7 = dr7 & !DR7_FIXED_1;
        if dr7 != 0 {
            // SAFETY: as above.
            unsafe { write_dr(7, 0) };
        }
        Self(dr7)
    }
}

impl Drop for NmiGuard {
    #[inline]
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: the handler that made the guard, at CPL0.
            unsafe { write_dr(7, self.0) };
        }
    }
}

/// Write DR0..DR3 or DR7.
///
/// # Safety
/// CPL0. A DR7 that enables a breakpoint on an address the kernel uses
/// makes the kernel trap there.
unsafe fn write_dr(n: usize, v: u64) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: MOV to a debug register is defined at CPL0 (the caller's
    // contract); DR4 and DR5 are never named.
    unsafe {
        match n {
            0 => {
                core::arch::asm!("mov dr0, {v}", v = in(reg) v, options(nomem, nostack, preserves_flags))
            }
            1 => {
                core::arch::asm!("mov dr1, {v}", v = in(reg) v, options(nomem, nostack, preserves_flags))
            }
            2 => {
                core::arch::asm!("mov dr2, {v}", v = in(reg) v, options(nomem, nostack, preserves_flags))
            }
            3 => {
                core::arch::asm!("mov dr3, {v}", v = in(reg) v, options(nomem, nostack, preserves_flags))
            }
            _ => {
                core::arch::asm!("mov dr7, {v}", v = in(reg) v, options(nomem, nostack, preserves_flags))
            }
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Read DR0..DR3 or DR7, for tests.
#[doc(hidden)]
pub fn __test_read_dr(n: usize) -> u64 {
    let v: u64;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: MOV from a debug register is defined at CPL0, where kernel
    // tests run.
    unsafe {
        match n {
            0 => {
                core::arch::asm!("mov {v}, dr0", v = out(reg) v, options(nomem, nostack, preserves_flags))
            }
            1 => {
                core::arch::asm!("mov {v}, dr1", v = out(reg) v, options(nomem, nostack, preserves_flags))
            }
            2 => {
                core::arch::asm!("mov {v}, dr2", v = out(reg) v, options(nomem, nostack, preserves_flags))
            }
            3 => {
                core::arch::asm!("mov {v}, dr3", v = out(reg) v, options(nomem, nostack, preserves_flags))
            }
            _ => {
                core::arch::asm!("mov {v}, dr7", v = out(reg) v, options(nomem, nostack, preserves_flags))
            }
        }
    }
    compiler_fence(Ordering::SeqCst);
    v
}

/// Hardware breakpoint DR7 programming decision (#4101; Intel SDM
/// Vol.3 §17.2 debug registers + Linux `hw_breakpoint` arch code):
/// four debug address registers, each with enable (local/global),
/// type (execute/write/read-write/IO), and length (1/2/4/8) fields
/// in DR7. Execute breakpoints must have length 1; IO breakpoints
/// need CR4.DE; the perf breakpoint path and ptrace share this.
pub const DR7_LOCAL_ENABLE_SHIFT: u32 = 0;
pub const DR7_GLOBAL_ENABLE_SHIFT: u32 = 1;
pub const DR7_TYPE_SHIFT_BASE: u32 = 16;
pub const DR7_LEN_SHIFT_BASE: u32 = 18;
pub const DR6_B0: u64 = 1 << 0;
pub const DR6_B1: u64 = 1 << 1;
pub const DR6_B2: u64 = 1 << 2;
pub const DR6_B3: u64 = 1 << 3;
pub const DR6_BD: u64 = 1 << 13;
pub const DR6_BS: u64 = 1 << 14;
pub const DR6_BT: u64 = 1 << 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HwBreakpointType {
    Execute,
    Write,
    Io,
    ReadWrite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HwBreakpoint {
    pub slot: u32,
    pub address: u64,
    pub bp_type: HwBreakpointType,
    pub len: u32,
    pub global: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HwBreakpointVerdict {
    Admit,
    RefuseBadSlot,
    RefuseBadLength,
    RefuseExecuteLength,
    RefuseUnaligned,
    RefuseIoWithoutCr4De,
}

pub fn hw_breakpoint_verdict(bp: HwBreakpoint, cr4_de: bool) -> HwBreakpointVerdict {
    if bp.slot >= 4 {
        return HwBreakpointVerdict::RefuseBadSlot;
    }
    if !matches!(bp.len, 1 | 2 | 4 | 8) {
        return HwBreakpointVerdict::RefuseBadLength;
    }
    if bp.bp_type == HwBreakpointType::Execute && bp.len != 1 {
        return HwBreakpointVerdict::RefuseExecuteLength;
    }
    if bp.bp_type == HwBreakpointType::Io && !cr4_de {
        return HwBreakpointVerdict::RefuseIoWithoutCr4De;
    }
    if bp.address % u64::from(bp.len) != 0 {
        return HwBreakpointVerdict::RefuseUnaligned;
    }
    HwBreakpointVerdict::Admit
}

/// DR7 field encoding for one slot: type bits and len bits at
/// 16+4*slot, enable bit at 2*slot (local) or 2*slot+1 (global).
pub fn dr7_encode_slot(bp: HwBreakpoint) -> u64 {
    let type_bits: u64 = match bp.bp_type {
        HwBreakpointType::Execute => 0,
        HwBreakpointType::Write => 1,
        HwBreakpointType::Io => 2,
        HwBreakpointType::ReadWrite => 3,
    };
    let len_bits: u64 = match bp.len {
        1 => 0,
        2 => 1,
        8 => 2,
        _ => 3,
    };
    let enable_shift = bp.slot * 2 + u32::from(bp.global);
    (1u64 << enable_shift)
        | (type_bits << (DR7_TYPE_SHIFT_BASE + bp.slot * 4))
        | (len_bits << (DR7_LEN_SHIFT_BASE + bp.slot * 4))
}

/// DR7 reserved bits that must be written as 1 (bit 10) and bits
/// that must stay 0; a crafted DR7 restore masking these is how
/// debug state escapes.
pub const DR7_RESERVED_ONE: u64 = 1 << 10;
pub const DR7_RESERVED_ZERO_MASK: u64 = 0xFFFF_0000_0000_0000 | (0x3 << 11);

pub const fn dr7_sanitise(dr7: u64) -> u64 {
    (dr7 & !DR7_RESERVED_ZERO_MASK) | DR7_RESERVED_ONE
}

/// DR6 decode: which slot fired, single-step, task-switch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dr6Status {
    pub fired_mask: u32,
    pub debug_register_access: bool,
    pub single_step: bool,
    pub task_switch: bool,
}

pub const fn dr6_decode(dr6: u64) -> Dr6Status {
    Dr6Status {
        fired_mask: (dr6 & 0xF) as u32,
        debug_register_access: dr6 & DR6_BD != 0,
        single_step: dr6 & DR6_BS != 0,
        task_switch: dr6 & DR6_BT != 0,
    }
}

/// Slot allocation: first free slot wins; all four busy is
/// `-ENOSPC` for perf (the event fails to open, not silently
/// unarmed).
pub fn hw_breakpoint_alloc_slot(used_mask: u32) -> Option<u32> {
    (0..4).find(|slot| used_mask & (1 << slot) == 0)
}

/// Breakpoints of the perf core take the registers that a task's ptrace
/// breakpoints leave free, and leave those as they are.
fn smoke_debugreg_perf_shares_registers() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let bp = |addr, control| PerfBreakpoint {
        addr,
        control,
        mask: 0,
    };
    // The task has registers 0 (a write of 4 bytes) and 2 (an instruction).
    let task_addr = [0x1000, 0, 0x2000, 0];
    let task_dr7 = 2 | (0xd << 16) | (2 << 4) | DR_GLOBAL_SLOWDOWN;
    let perf = [bp(0x3000, 0b1011), bp(0x4000, 0), bp(0x5000, 1)];
    let (addr, dr7, held) = compose(task_addr, task_dr7, &perf);
    if addr != [0x1000, 0x3000, 0x2000, 0x4000] || held != [0, 1, 0, 2] {
        return TestResult::Fail("a perf breakpoint got the wrong register");
    }
    if dr7 != task_dr7 | (2 << 2) | (0b1011 << 20) | (2 << 6) {
        return TestResult::Fail("DR7 does not say what the registers hold");
    }
    if compose(task_addr, task_dr7, &[]) != (task_addr, task_dr7, [0; 4]) {
        return TestResult::Fail("a task's own breakpoints were changed");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("arch/debugreg", smoke_debugreg_perf_shares_registers);

#[cfg(test)]
mod wave3_perf_breakpoint_dr_tests {
    use super::*;

    fn bp(slot: u32) -> HwBreakpoint {
        HwBreakpoint {
            slot,
            address: 0x1000,
            bp_type: HwBreakpointType::Write,
            len: 4,
            global: false,
        }
    }

    #[test]
    fn verdict_matrix() {
        assert_eq!(
            hw_breakpoint_verdict(bp(0), false),
            HwBreakpointVerdict::Admit
        );
        assert_eq!(
            hw_breakpoint_verdict(bp(4), false),
            HwBreakpointVerdict::RefuseBadSlot
        );
        let mut exec = bp(0);
        exec.bp_type = HwBreakpointType::Execute;
        exec.len = 4;
        assert_eq!(
            hw_breakpoint_verdict(exec, false),
            HwBreakpointVerdict::RefuseExecuteLength
        );
        let mut unaligned = bp(0);
        unaligned.address = 0x1002;
        assert_eq!(
            hw_breakpoint_verdict(unaligned, false),
            HwBreakpointVerdict::RefuseUnaligned
        );
    }

    #[test]
    fn dr7_encoding() {
        let encoded = dr7_encode_slot(bp(1));
        // Local enable bit 2, type=1 at 20, len=3 (4 bytes) at 22.
        assert_ne!(encoded & (1 << 2), 0);
        assert_eq!((encoded >> 20) & 0x3, 1);
        assert_eq!((encoded >> 22) & 0x3, 3);
        assert_eq!(dr7_sanitise(0) & DR7_RESERVED_ONE, DR7_RESERVED_ONE);
    }

    #[test]
    fn dr6_and_allocation() {
        let status = dr6_decode(DR6_B2 | DR6_BS);
        assert_eq!(status.fired_mask, 0b0100);
        assert!(status.single_step);
        assert_eq!(hw_breakpoint_alloc_slot(0b0101), Some(1));
        assert_eq!(hw_breakpoint_alloc_slot(0b1111), None);
    }
}
