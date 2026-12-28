// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! An aarch64 program that moves between two CPUs keeps its registers
//! (`verification/migrate_user`).
//!
//! The program fills the FP/SIMD registers, `FPCR`, `FPSR` and `TPIDR_EL0`, which
//! the C library's vector code, its rounding mode and its thread pointer live in,
//! and then binds itself to one CPU after the other with `sched_setaffinity`. On
//! each it checks with `getcpu` where it is, and that every register is as it left
//! it.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_userspace::Syscall;

use crate::cputime_user::{a64, run_program_with, STACK_VADDR};

/// Round trips between the two CPUs.
const TRIPS: u16 = 16;
/// How often the program looks again and yields before it gives up on a move.
const TRIES: u16 = 1000;
/// `Vn.2D` holds this plus `n` in both halves. It and `n` fit an immediate.
const VECTOR: u32 = 0x400;
/// `FPCR.RMode`: round towards minus infinity.
const FPCR: u64 = 0b10 << 22;
/// `FPSR.QC` and all cumulative exceptions but the denormal one.
const FPSR: u64 = (1 << 27) | 0x1f;
const TLS: u64 = 0x0000_5a5a_1234_5678;
/// The affinity mask, and behind it the CPU that `getcpu` answers.
const SCRATCH: u64 = STACK_VADDR + 0x100;

// Exit codes: what went wrong.
const BAD_AFFINITY: u16 = 1;
const BAD_GETCPU: u16 = 2;
const NOT_THERE: u16 = 3;
const BAD_VECTOR: u16 = 4;
const BAD_FPCR: u16 = 5;
const BAD_FPSR: u16 = 6;
const BAD_TLS: u16 = 7;

/// The registers that the program keeps across system calls.
const TRIP: u32 = 19;
const DATA: u32 = 20;
const TRY: u32 = 21;
const CODE: u32 = 23;

/// `MRS Xt, reg` and `MSR reg, Xt` for the three system registers.
const MRS: u32 = 0xd520_0000;
const MSR: u32 = 0xd500_0000;
const REG_FPCR: u32 = 0x1b_4400;
const REG_FPSR: u32 = 0x1b_4420;
const REG_TPIDR: u32 = 0x1b_d040;

/// A program under construction whose failing branches all go to its end.
struct Program {
    code: Vec<u32>,
    fails: Vec<usize>,
}

impl Program {
    fn put(&mut self, insn: u32) {
        self.code.push(insn);
    }

    /// `svc 0` with the number in `x8`; the arguments are in place.
    fn syscall(&mut self, nr: Syscall) {
        a64::load_u64(&mut self.code, 8, u64::from(nr.raw()));
        self.put(a64::SVC0);
    }

    /// Leave with the code in [`CODE`] unless the flags say equal.
    fn fail_unless_equal(&mut self) {
        self.fails.push(self.code.len());
        self.put(a64::b_ne(0));
    }

    /// `cmp Xn, #imm`.
    fn compare(&mut self, rn: u32, imm: u32) {
        self.put(0xf100_001f | (imm << 10) | (rn << 5));
    }

    /// Compare `x0` with a value of any width.
    fn expect(&mut self, value: u64) {
        a64::load_u64(&mut self.code, 1, value);
        // cmp x0, x1
        self.put(0xeb01_001f);
        self.fail_unless_equal();
    }

    fn set_code(&mut self, code: u16) {
        self.put(a64::movz(CODE, code, 0));
    }

    /// Bind to `cpu` and check everything there.
    fn visit(&mut self, cpu: u32) {
        // str x0, [DATA]
        a64::load_u64(&mut self.code, 0, 1 << cpu);
        self.put(0xf900_0000 | (DATA << 5));
        self.set_code(BAD_AFFINITY);
        self.put(a64::movz(0, 0, 0));
        self.put(a64::movz(1, 8, 0));
        // mov x2, DATA
        self.put(0xaa00_03e2 | (DATA << 16));
        self.syscall(Syscall::SchedSetaffinity);
        self.compare(0, 0);
        self.fail_unless_equal();

        self.put(a64::movz(TRY, TRIES, 0));
        let look = self.code.len();
        self.set_code(BAD_GETCPU);
        // add x0, DATA, #8
        self.put(0x9100_2000 | (DATA << 5));
        self.put(a64::movz(1, 0, 0));
        self.put(a64::movz(2, 0, 0));
        self.syscall(Syscall::Getcpu);
        self.compare(0, 0);
        self.fail_unless_equal();
        // ldr w0, [DATA, #8]
        self.put(0xb940_0800 | (DATA << 5));
        self.compare(0, cpu);
        // b.eq over the retry
        let skip = self.code.len();
        self.put(0);
        self.syscall(Syscall::Yield);
        self.put(a64::subs_one(TRY));
        let here = self.code.len();
        self.put(a64::b_ne(look as i32 - here as i32));
        self.set_code(NOT_THERE);
        // The flags say equal here, so make them say otherwise.
        self.compare(CODE, 0);
        self.fail_unless_equal();
        let there = self.code.len();
        self.code[skip] = 0x5400_0000 | (((there - skip) as u32) << 5);

        self.set_code(BAD_VECTOR);
        for v in 0..32 {
            // umov x0, Vv.d[0] and d[1]
            for half in [0x4e08_3c00, 0x4e18_3c00] {
                self.put(half | (v << 5));
                self.compare(0, VECTOR + v);
                self.fail_unless_equal();
            }
        }
        for (code, reg, value) in [
            (BAD_FPCR, REG_FPCR, FPCR),
            (BAD_FPSR, REG_FPSR, FPSR),
            (BAD_TLS, REG_TPIDR, TLS),
        ] {
            self.set_code(code);
            self.put(MRS | reg);
            self.expect(value);
        }
    }

    /// Exit with the code in [`CODE`], and send every failure here.
    fn finish(mut self) -> Vec<u8> {
        self.set_code(0);
        let exit = self.code.len();
        // mov x0, CODE
        self.put(0xaa00_03e0 | (CODE << 16));
        self.syscall(Syscall::ExitTask);
        self.put(a64::B_SELF);
        for at in core::mem::take(&mut self.fails) {
            self.code[at] = a64::b_ne((exit - at) as i32);
        }
        a64::bytes(&self.code)
    }
}

fn migrating_program(first: u32, second: u32) -> Vec<u8> {
    let mut p = Program {
        code: Vec::new(),
        fails: Vec::new(),
    };
    a64::load_u64(&mut p.code, DATA, SCRATCH);
    for v in 0..32 {
        p.put(a64::movz(0, (VECTOR + v) as u16, 0));
        // dup Vv.2d, x0
        p.put(0x4e08_0c00 | v);
    }
    for (reg, value) in [(REG_FPCR, FPCR), (REG_FPSR, FPSR), (REG_TPIDR, TLS)] {
        a64::load_u64(&mut p.code, 0, value);
        p.put(MSR | reg);
    }
    p.put(a64::movz(TRIP, TRIPS, 0));
    let top = p.code.len();
    p.visit(first);
    p.visit(second);
    p.put(a64::subs_one(TRIP));
    let here = p.code.len();
    p.put(a64::b_ne(top as i32 - here as i32));
    p.finish()
}

fn smoke_program_keeps_its_registers_across_cpus() -> TestResult {
    const PARENT_TID: u64 = 0x5450_4152_0021;
    const PARENT_PID: u64 = 0x5450_4152_0022;
    let me = narf_lib::percpu::current_cpu();
    let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
    let other = live.without(me).iter().find(|&cpu| {
        cpu < 64
            && matches!(
                narf_scheduler::cpu_state(narf_scheduler::CpuId(cpu as u32)),
                narf_scheduler::CpuState::Active | narf_scheduler::CpuState::Idle
            )
    });
    let (Some(other), true) = (other, me < 64) else {
        return TestResult::Skip("needs a second CPU that runs tasks");
    };
    let code = migrating_program(other as u32, me as u32);
    let parent = narf_userspace::task::Task::new_registered(PARENT_TID, PARENT_PID);
    let user_smp = narf_scheduler::__test_set_user_task_smp(true);
    let run = run_program_with(&code, false, Some(PARENT_TID), |_| {});
    narf_scheduler::__test_set_user_task_smp(user_smp);
    if let Ok(run) = &run {
        narf_userspace::task::release_task(run.tid);
    }
    narf_userspace::task::release_task(PARENT_TID);
    drop(parent);
    let status = match run {
        Ok(run) => run.wait_status,
        Err(why) => return TestResult::Fail(why),
    };
    // `WEXITSTATUS`.
    match status.map(|status| (status >> 8) as u16) {
        Some(0) if status == Some(0) => TestResult::Pass,
        Some(BAD_AFFINITY) => TestResult::Fail("sched_setaffinity failed"),
        Some(BAD_GETCPU) => TestResult::Fail("getcpu failed"),
        Some(NOT_THERE) => TestResult::Fail("the program did not get to the CPU it asked for"),
        Some(BAD_VECTOR) => TestResult::Fail("a move changed a vector register"),
        Some(BAD_FPCR) => TestResult::Fail("a move changed FPCR"),
        Some(BAD_FPSR) => TestResult::Fail("a move changed FPSR"),
        Some(BAD_TLS) => TestResult::Fail("a move changed TPIDR_EL0"),
        _ => TestResult::Fail("the program was killed"),
    }
}
kernel_test_in!(
    "verification/migrate_user",
    smoke_program_keeps_its_registers_across_cpus
);
