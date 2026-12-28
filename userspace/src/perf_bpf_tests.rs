// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors

//! Kernel tests of what `bpf(2)` and an ioctl cannot reach without a PMU. The
//! rest of `perf_bpf.rs` is tested in `abi_bpf_perf_tests.rs`.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// `perf_event_set_bpf_handler`: a program that walks the stack of an exact event
/// needs the chain of its samples, whole.
fn smoke_perf_bpf_exact_event_needs_chain() -> TestResult {
    let exact = PERF_ATTR_FLAG_PRECISE_IP_MASK;
    for (flags, sample_type, wanted) in [
        (0, 0, true),
        (PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER, 0, true),
        (exact, 0, false),
        (exact, PERF_SAMPLE_CALLCHAIN, true),
        (
            exact | PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL,
            PERF_SAMPLE_CALLCHAIN,
            false,
        ),
        (
            exact | PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER,
            PERF_SAMPLE_CALLCHAIN,
            false,
        ),
    ] {
        let attr = PerfEventAttr {
            flags,
            sample_type,
            ..PerfEventAttr::default()
        };
        if has_chain_for_stacks(&attr) != wanted {
            return TestResult::Fail("an event's program may walk stacks when it should not");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "syscall_abi/bpf_perf",
    smoke_perf_bpf_exact_event_needs_chain
);

/// `struct bpf_perf_event_data` ends with the period and the address, and an
/// exact address takes the place of the interrupted one.
fn smoke_perf_bpf_context() -> TestResult {
    use narf_bpf::prog::PERF_REGS_WORDS;
    let words = program_context(Some(0x1234), 7, 9);
    let ip = if cfg!(target_arch = "x86_64") { 16 } else { 32 };
    if words[ip] != 0x1234 || words[PERF_REGS_WORDS..] != [7, 9] {
        return TestResult::Fail("a perf event program has another context");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/bpf_perf", smoke_perf_bpf_context);

/// `perf_prepare_sample`: what the record of an output takes, for which there is
/// none longer than its header can say.
fn smoke_perf_bpf_output_record_size() -> TestResult {
    use callchain::Share;
    let user = narf_interrupts::InterruptedUserState {
        user: true,
        abi: PERF_SAMPLE_REGS_ABI_64,
        ip: 0,
        sp: 0,
        regs: [0; 34],
    };
    let share = Share {
        kernel_frames: &[1, 2, 3],
        user_frames: &[4],
        ..Share::EMPTY
    };
    let with_regs = Share {
        user: Some(&user),
        ..share
    };
    for (sample_type, share, reads, raw, wanted) in [
        (PERF_SAMPLE_IP | PERF_SAMPLE_RAW, share, 0, 4, Some(24)),
        (PERF_SAMPLE_RAW, share, 0, 0, Some(16)),
        (PERF_SAMPLE_RAW, share, 0, 65_516, Some(65_528)),
        (PERF_SAMPLE_RAW, share, 0, 65_517, None),
        (PERF_SAMPLE_IP | PERF_SAMPLE_RAW, share, 0, 65_516, None),
        // Without the sample bit the data is not in the record.
        (PERF_SAMPLE_IP, share, 0, 70_000, Some(16)),
        // The length, a mark and three addresses, and the same for the user's one.
        (PERF_SAMPLE_CALLCHAIN, share, 0, 0, Some(48)),
        (PERF_SAMPLE_CALLCHAIN, with_regs, 0, 0, Some(64)),
        (PERF_SAMPLE_REGS_USER, share, 0, 0, Some(16)),
        (PERF_SAMPLE_REGS_USER, with_regs, 0, 0, Some(40)),
        (
            PERF_SAMPLE_READ | PERF_SAMPLE_STACK_USER,
            with_regs,
            24,
            0,
            Some(40),
        ),
    ] {
        let attr = PerfEventAttr {
            sample_type,
            sample_max_stack: 127,
            sample_regs_user: 0b1011,
            ..PerfEventAttr::default()
        };
        let context = SampledContext::of_share(0, share);
        if trace::output::record_bytes(&attr, &context, 8, reads, raw) != wanted {
            return TestResult::Fail("the record of an output has another size");
        }
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi/bpf_perf", smoke_perf_bpf_output_record_size);
