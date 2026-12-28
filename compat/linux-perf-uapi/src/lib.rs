// SPDX-License-Identifier: GPL-2.0-only WITH Linux-syscall-note
// Copyright (C) 2008-2009, Linutronix GmbH, Thomas Gleixner <tglx@kernel.org>
// Copyright (C) 2008-2011, Red Hat, Inc., Ingo Molnar
// Copyright (C) 2008-2011, Red Hat, Inc., Peter Zijlstra
// Linux UAPI source:
// - include/uapi/linux/perf_event.h (GPL-2.0-only WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/include/uapi/linux/perf_event.h
//   Original authors: Linutronix GmbH, Thomas Gleixner, Red Hat, Inc., Ingo Molnar, Red Hat, Inc., Peter Zijlstra
// Modified for NARF, 2026-12-24: PERF_CONTEXT_* and the defer_callchain and
// defer_output attribute flags, the exclude_host, context_switch, namespaces
// and text_poke flags, PERF_SAMPLE_BRANCH_*, PERF_MEM_NA, the remaining record
// types and misc bits and PERF_BR_* limits added; the breakpoint checks follow
// hw_breakpoint_parse. 2026-12-11: PERF_SAMPLE_MAX and
// PERF_ATTR_FLAG_INHERIT_THREAD added. Attribution updated 2026-12-04.
// License texts are in the repository LICENSES directory.

//! Linux perf-event userspace ABI.
//!
//! Transcribed from Linux `include/uapi/linux/perf_event.h`
//! (GPL-2.0-only WITH Linux-syscall-note). This crate defines the wire format.

#![no_std]

pub const PERF_TYPE_HARDWARE: u32 = 0;
pub const PERF_TYPE_SOFTWARE: u32 = 1;
pub const PERF_TYPE_TRACEPOINT: u32 = 2;
pub const PERF_TYPE_HW_CACHE: u32 = 3;
pub const PERF_TYPE_RAW: u32 = 4;
pub const PERF_TYPE_BREAKPOINT: u32 = 5;

/// `HW_BREAKPOINT_*` (`include/uapi/linux/hw_breakpoint.h`):
/// `perf_event_attr::bp_type` values for PERF_TYPE_BREAKPOINT.
pub const HW_BREAKPOINT_EMPTY: u32 = 0;
pub const HW_BREAKPOINT_R: u32 = 1;
pub const HW_BREAKPOINT_W: u32 = 2;
pub const HW_BREAKPOINT_RW: u32 = HW_BREAKPOINT_R | HW_BREAKPOINT_W;
pub const HW_BREAKPOINT_X: u32 = 4;
/// `HW_BREAKPOINT_LEN_*`: `bp_len` values (bytes).
pub const HW_BREAKPOINT_LEN_1: u64 = 1;
pub const HW_BREAKPOINT_LEN_2: u64 = 2;
pub const HW_BREAKPOINT_LEN_4: u64 = 4;
pub const HW_BREAKPOINT_LEN_8: u64 = 8;

/// How a hardware breakpoint can be refused before a debug register is looked
/// for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BreakpointRefusal {
    /// EINVAL: a type, length or address that no debug register can watch, or
    /// a kernel address of an event that excludes the kernel.
    Invalid,
    /// EPERM: a kernel address without CAP_SYS_ADMIN.
    Permission,
    /// EOPNOTSUPP: a range longer than eight bytes, which takes a processor
    /// with `X86_FEATURE_BPEXT`.
    Unsupported,
}

/// `hw_breakpoint_parse` of x86_64: `arch_build_bp_info`,
/// `hw_breakpoint_arch_parse` and the rule for kernel addresses, for a
/// breakpoint of `bp_type` on the `bp_len` bytes at `bp_addr`. An address from
/// `task_size` up is the kernel's. `bpext` is `X86_FEATURE_BPEXT`.
pub fn validate_breakpoint(
    bp_type: u32,
    bp_addr: u64,
    bp_len: u64,
    task_size: u64,
    exclude_kernel: bool,
    cap_sys_admin: bool,
    bpext: bool,
) -> Result<(), BreakpointRefusal> {
    // "bp_end = attr->bp_addr + attr->bp_len - 1; if (bp_end < attr->bp_addr)"
    if bp_addr.wrapping_add(bp_len).wrapping_sub(1) < bp_addr {
        return Err(BreakpointRefusal::Invalid);
    }
    // The bytes that the debug register watches.
    let watched = match bp_type {
        // "x86 inst breakpoints need to have a specific undefined len": that
        // is sizeof(long) here and one byte to the processor.
        HW_BREAKPOINT_X if bp_len == HW_BREAKPOINT_LEN_8 => 1,
        HW_BREAKPOINT_W | HW_BREAKPOINT_RW => bp_len,
        _ => return Err(BreakpointRefusal::Invalid),
    };
    if !watched.is_power_of_two() || bp_addr & (watched - 1) != 0 {
        return Err(BreakpointRefusal::Invalid);
    }
    if watched > HW_BREAKPOINT_LEN_8 && !bpext {
        return Err(BreakpointRefusal::Unsupported);
    }
    // arch_check_bp_in_kernelspace
    if bp_addr >= task_size || bp_addr + (watched - 1) >= task_size {
        if exclude_kernel {
            return Err(BreakpointRefusal::Invalid);
        }
        if !cap_sys_admin {
            return Err(BreakpointRefusal::Permission);
        }
    }
    Ok(())
}

pub const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;
pub const PERF_COUNT_HW_INSTRUCTIONS: u64 = 1;
pub const PERF_COUNT_HW_CACHE_REFERENCES: u64 = 2;
pub const PERF_COUNT_HW_CACHE_MISSES: u64 = 3;
pub const PERF_COUNT_HW_BRANCH_INSTRUCTIONS: u64 = 4;
pub const PERF_COUNT_HW_BRANCH_MISSES: u64 = 5;
pub const PERF_COUNT_HW_BUS_CYCLES: u64 = 6;
pub const PERF_COUNT_HW_STALLED_CYCLES_FRONTEND: u64 = 7;
pub const PERF_COUNT_HW_STALLED_CYCLES_BACKEND: u64 = 8;
pub const PERF_COUNT_HW_REF_CPU_CYCLES: u64 = 9;

pub const PERF_COUNT_HW_CACHE_L1D: u64 = 0;
pub const PERF_COUNT_HW_CACHE_L1I: u64 = 1;
pub const PERF_COUNT_HW_CACHE_LL: u64 = 2;
pub const PERF_COUNT_HW_CACHE_DTLB: u64 = 3;
pub const PERF_COUNT_HW_CACHE_ITLB: u64 = 4;
pub const PERF_COUNT_HW_CACHE_BPU: u64 = 5;
pub const PERF_COUNT_HW_CACHE_NODE: u64 = 6;
pub const PERF_COUNT_HW_CACHE_OP_READ: u64 = 0;
pub const PERF_COUNT_HW_CACHE_OP_WRITE: u64 = 1;
pub const PERF_COUNT_HW_CACHE_OP_PREFETCH: u64 = 2;
pub const PERF_COUNT_HW_CACHE_RESULT_ACCESS: u64 = 0;
pub const PERF_COUNT_HW_CACHE_RESULT_MISS: u64 = 1;

pub const PERF_COUNT_SW_CPU_CLOCK: u64 = 0;
pub const PERF_COUNT_SW_TASK_CLOCK: u64 = 1;
pub const PERF_COUNT_SW_PAGE_FAULTS: u64 = 2;
pub const PERF_COUNT_SW_CONTEXT_SWITCHES: u64 = 3;
pub const PERF_COUNT_SW_CPU_MIGRATIONS: u64 = 4;
pub const PERF_COUNT_SW_PAGE_FAULTS_MIN: u64 = 5;
pub const PERF_COUNT_SW_PAGE_FAULTS_MAJ: u64 = 6;
pub const PERF_COUNT_SW_ALIGNMENT_FAULTS: u64 = 7;
pub const PERF_COUNT_SW_EMULATION_FAULTS: u64 = 8;
pub const PERF_COUNT_SW_DUMMY: u64 = 9;
pub const PERF_COUNT_SW_BPF_OUTPUT: u64 = 10;
pub const PERF_COUNT_SW_CGROUP_SWITCHES: u64 = 11;

pub const PERF_SAMPLE_IP: u64 = 1 << 0;
pub const PERF_SAMPLE_TID: u64 = 1 << 1;
pub const PERF_SAMPLE_TIME: u64 = 1 << 2;
pub const PERF_SAMPLE_ADDR: u64 = 1 << 3;
pub const PERF_SAMPLE_READ: u64 = 1 << 4;
pub const PERF_SAMPLE_CALLCHAIN: u64 = 1 << 5;
pub const PERF_SAMPLE_ID: u64 = 1 << 6;
pub const PERF_SAMPLE_CPU: u64 = 1 << 7;
pub const PERF_SAMPLE_PERIOD: u64 = 1 << 8;
pub const PERF_SAMPLE_STREAM_ID: u64 = 1 << 9;
pub const PERF_SAMPLE_RAW: u64 = 1 << 10;
pub const PERF_SAMPLE_BRANCH_STACK: u64 = 1 << 11;
pub const PERF_SAMPLE_REGS_USER: u64 = 1 << 12;
pub const PERF_SAMPLE_STACK_USER: u64 = 1 << 13;
pub const PERF_SAMPLE_WEIGHT: u64 = 1 << 14;
pub const PERF_SAMPLE_DATA_SRC: u64 = 1 << 15;
pub const PERF_SAMPLE_IDENTIFIER: u64 = 1 << 16;
pub const PERF_SAMPLE_TRANSACTION: u64 = 1 << 17;
pub const PERF_SAMPLE_REGS_INTR: u64 = 1 << 18;
pub const PERF_SAMPLE_PHYS_ADDR: u64 = 1 << 19;
pub const PERF_SAMPLE_AUX: u64 = 1 << 20;
pub const PERF_SAMPLE_CGROUP: u64 = 1 << 21;
pub const PERF_SAMPLE_DATA_PAGE_SIZE: u64 = 1 << 22;
pub const PERF_SAMPLE_CODE_PAGE_SIZE: u64 = 1 << 23;
pub const PERF_SAMPLE_WEIGHT_STRUCT: u64 = 1 << 24;
/// `PERF_SAMPLE_MAX`: one past the last sample bit (non-ABI; `perf_copy_attr`
/// refuses any bit from here up).
pub const PERF_SAMPLE_MAX: u64 = 1 << 25;

pub const PERF_SAMPLE_BRANCH_USER: u64 = 1 << 0;
pub const PERF_SAMPLE_BRANCH_KERNEL: u64 = 1 << 1;
pub const PERF_SAMPLE_BRANCH_HV: u64 = 1 << 2;
pub const PERF_SAMPLE_BRANCH_ANY: u64 = 1 << 3;
/// `PERF_SAMPLE_BRANCH_PLM_ALL`: the privilege levels of
/// `branch_sample_type`.
pub const PERF_SAMPLE_BRANCH_PLM_ALL: u64 =
    PERF_SAMPLE_BRANCH_USER | PERF_SAMPLE_BRANCH_KERNEL | PERF_SAMPLE_BRANCH_HV;
/// `PERF_SAMPLE_BRANCH_MAX`: one past the last bit of `branch_sample_type`.
pub const PERF_SAMPLE_BRANCH_MAX: u64 = 1 << 20;

/// `PERF_MEM_NA`: the data source of a sample without one: `NA` for the
/// operation, level, snoop, lock, TLB and level number.
pub const PERF_MEM_NA: u64 =
    0x01 | (0x01 << 5) | (0x01 << 19) | (0x01 << 24) | (0x01 << 26) | (0x0f << 33);

pub const PERF_FORMAT_TOTAL_TIME_ENABLED: u64 = 1 << 0;
pub const PERF_FORMAT_TOTAL_TIME_RUNNING: u64 = 1 << 1;
pub const PERF_FORMAT_ID: u64 = 1 << 2;
pub const PERF_FORMAT_GROUP: u64 = 1 << 3;
pub const PERF_FORMAT_LOST: u64 = 1 << 4;

pub const PERF_ATTR_FLAG_DISABLED: u64 = 1 << 0;
pub const PERF_ATTR_FLAG_INHERIT: u64 = 1 << 1;
pub const PERF_ATTR_FLAG_PINNED: u64 = 1 << 2;
pub const PERF_ATTR_FLAG_EXCLUSIVE: u64 = 1 << 3;
pub const PERF_ATTR_FLAG_EXCLUDE_USER: u64 = 1 << 4;
pub const PERF_ATTR_FLAG_EXCLUDE_KERNEL: u64 = 1 << 5;
pub const PERF_ATTR_FLAG_EXCLUDE_HV: u64 = 1 << 6;
pub const PERF_ATTR_FLAG_EXCLUDE_IDLE: u64 = 1 << 7;
pub const PERF_ATTR_FLAG_MMAP: u64 = 1 << 8;
pub const PERF_ATTR_FLAG_COMM: u64 = 1 << 9;
pub const PERF_ATTR_FLAG_FREQ: u64 = 1 << 10;
pub const PERF_ATTR_FLAG_INHERIT_STAT: u64 = 1 << 11;
pub const PERF_ATTR_FLAG_ENABLE_ON_EXEC: u64 = 1 << 12;
pub const PERF_ATTR_FLAG_TASK: u64 = 1 << 13;
pub const PERF_ATTR_FLAG_WATERMARK: u64 = 1 << 14;
pub const PERF_ATTR_FLAG_PRECISE_IP_MASK: u64 = 3 << 15;
pub const PERF_ATTR_FLAG_MMAP_DATA: u64 = 1 << 17;
pub const PERF_ATTR_FLAG_SAMPLE_ID_ALL: u64 = 1 << 18;
pub const PERF_ATTR_FLAG_EXCLUDE_HOST: u64 = 1 << 19;
pub const PERF_ATTR_FLAG_EXCLUDE_GUEST: u64 = 1 << 20;
pub const PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL: u64 = 1 << 21;
pub const PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER: u64 = 1 << 22;
pub const PERF_ATTR_FLAG_MMAP2: u64 = 1 << 23;
pub const PERF_ATTR_FLAG_COMM_EXEC: u64 = 1 << 24;
pub const PERF_ATTR_FLAG_USE_CLOCKID: u64 = 1 << 25;
pub const PERF_ATTR_FLAG_CONTEXT_SWITCH: u64 = 1 << 26;
pub const PERF_ATTR_FLAG_WRITE_BACKWARD: u64 = 1 << 27;
pub const PERF_ATTR_FLAG_NAMESPACES: u64 = 1 << 28;
pub const PERF_ATTR_FLAG_KSYMBOL: u64 = 1 << 29;
pub const PERF_ATTR_FLAG_BPF_EVENT: u64 = 1 << 30;
pub const PERF_ATTR_FLAG_AUX_OUTPUT: u64 = 1 << 31;
pub const PERF_ATTR_FLAG_CGROUP: u64 = 1 << 32;
pub const PERF_ATTR_FLAG_TEXT_POKE: u64 = 1 << 33;
pub const PERF_ATTR_FLAG_BUILD_ID: u64 = 1 << 34;
pub const PERF_ATTR_FLAG_INHERIT_THREAD: u64 = 1 << 35;
pub const PERF_ATTR_FLAG_REMOVE_ON_EXEC: u64 = 1 << 36;
pub const PERF_ATTR_FLAG_SIGTRAP: u64 = 1 << 37;
pub const PERF_ATTR_FLAG_DEFER_CALLCHAIN: u64 = 1 << 38;
pub const PERF_ATTR_FLAG_DEFER_OUTPUT: u64 = 1 << 39;
/// `__reserved_1`: the attribute bits that have no meaning yet.
pub const PERF_ATTR_RESERVED_1: u64 = !((1 << 40) - 1);

/// `perf_event_attr::aux_action` (the word Linux unions with
/// `aux_start_paused`, `aux_pause`, `aux_resume` and `__reserved_3`).
pub const PERF_AUX_ACTION_START_PAUSED: u32 = 1 << 0;
pub const PERF_AUX_ACTION_PAUSE: u32 = 1 << 1;
pub const PERF_AUX_ACTION_RESUME: u32 = 1 << 2;

/// `perf_event_open` flags (`include/uapi/linux/perf_event.h`).
pub const PERF_FLAG_FD_NO_GROUP: u64 = 1 << 0;
pub const PERF_FLAG_FD_OUTPUT: u64 = 1 << 1;
pub const PERF_FLAG_PID_CGROUP: u64 = 1 << 2;
pub const PERF_FLAG_FD_CLOEXEC: u64 = 1 << 3;

pub const PERF_ATTR_SIZE_VER0: u32 = 64;
pub const PERF_ATTR_SIZE_VER1: u32 = 72;
pub const PERF_ATTR_SIZE_VER2: u32 = 80;
pub const PERF_ATTR_SIZE_VER3: u32 = 96;
pub const PERF_ATTR_SIZE_VER4: u32 = 104;
pub const PERF_ATTR_SIZE_VER5: u32 = 112;
pub const PERF_ATTR_SIZE_VER6: u32 = 120;
pub const PERF_ATTR_SIZE_VER7: u32 = 128;
pub const PERF_ATTR_SIZE_VER8: u32 = 136;
pub const PERF_ATTR_SIZE_VER9: u32 = 144;

pub const PERF_RECORD_MMAP: u32 = 1;
pub const PERF_RECORD_LOST: u32 = 2;
pub const PERF_RECORD_COMM: u32 = 3;
pub const PERF_RECORD_EXIT: u32 = 4;
pub const PERF_RECORD_THROTTLE: u32 = 5;
pub const PERF_RECORD_UNTHROTTLE: u32 = 6;
pub const PERF_RECORD_FORK: u32 = 7;
pub const PERF_RECORD_READ: u32 = 8;
pub const PERF_RECORD_SAMPLE: u32 = 9;
pub const PERF_RECORD_MMAP2: u32 = 10;
pub const PERF_RECORD_LOST_SAMPLES: u32 = 13;
pub const PERF_RECORD_SWITCH: u32 = 14;
pub const PERF_RECORD_SWITCH_CPU_WIDE: u32 = 15;
pub const PERF_RECORD_NAMESPACES: u32 = 16;
pub const PERF_RECORD_KSYMBOL: u32 = 17;
pub const PERF_RECORD_BPF_EVENT: u32 = 18;
pub const PERF_RECORD_CGROUP: u32 = 19;
pub const PERF_RECORD_TEXT_POKE: u32 = 20;
pub const PERF_RECORD_CALLCHAIN_DEFERRED: u32 = 22;

/// `PERF_RECORD_KSYMBOL_TYPE_BPF` and `PERF_RECORD_KSYMBOL_FLAGS_UNREGISTER`.
pub const PERF_RECORD_KSYMBOL_TYPE_BPF: u16 = 1;
pub const PERF_RECORD_KSYMBOL_FLAGS_UNREGISTER: u16 = 1 << 0;

/// `enum perf_bpf_event_type`.
pub const PERF_BPF_EVENT_PROG_LOAD: u16 = 1;
pub const PERF_BPF_EVENT_PROG_UNLOAD: u16 = 2;

pub const PERF_RECORD_MISC_CPUMODE_MASK: u16 = 7;
pub const PERF_RECORD_MISC_KERNEL: u16 = 1;
pub const PERF_RECORD_MISC_USER: u16 = 2;
pub const PERF_RECORD_MISC_MMAP_DATA: u16 = 1 << 13;
pub const PERF_RECORD_MISC_COMM_EXEC: u16 = 1 << 13;
pub const PERF_RECORD_MISC_SWITCH_OUT: u16 = 1 << 13;
pub const PERF_RECORD_MISC_EXACT_IP: u16 = 1 << 14;
pub const PERF_RECORD_MISC_SWITCH_OUT_PREEMPT: u16 = 1 << 14;
pub const PERF_RECORD_MISC_MMAP_BUILD_ID: u16 = 1 << 14;

pub const PERF_SAMPLE_REGS_ABI_NONE: u64 = 0;
pub const PERF_SAMPLE_REGS_ABI_32: u64 = 1;
pub const PERF_SAMPLE_REGS_ABI_64: u64 = 2;

/// `enum perf_callchain_context`: the entries of a call chain that say whose
/// addresses follow.
pub const PERF_CONTEXT_KERNEL: u64 = -128i64 as u64;
pub const PERF_CONTEXT_USER: u64 = -512i64 as u64;
/// The next entry is the cookie of the `PERF_RECORD_CALLCHAIN_DEFERRED` that
/// has the user's part.
pub const PERF_CONTEXT_USER_DEFERRED: u64 = -640i64 as u64;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct PerfEventHeader {
    pub type_: u32,
    pub misc: u16,
    pub size: u16,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PerfEventAttr {
    pub type_: u32,
    pub size: u32,
    pub config: u64,
    pub sample_period_or_freq: u64,
    pub sample_type: u64,
    pub read_format: u64,
    pub flags: u64,
    pub wakeup_events_or_watermark: u32,
    pub bp_type: u32,
    pub bp_addr_or_config1: u64,
    pub bp_len_or_config2: u64,
    pub branch_sample_type: u64,
    pub sample_regs_user: u64,
    pub sample_stack_user: u32,
    pub clockid: i32,
    pub sample_regs_intr: u64,
    pub aux_watermark: u32,
    pub sample_max_stack: u16,
    pub __reserved_2: u16,
    pub aux_sample_size: u32,
    pub __reserved_3: u32,
    pub sig_data: u64,
    pub config3: u64,
    pub config4: u64,
}

const _: () = {
    assert!(core::mem::size_of::<PerfEventHeader>() == 8);
    assert!(core::mem::size_of::<PerfEventAttr>() == PERF_ATTR_SIZE_VER9 as usize);
    assert!(core::mem::offset_of!(PerfEventAttr, config) == 8);
    assert!(core::mem::offset_of!(PerfEventAttr, flags) == 40);
    assert!(core::mem::offset_of!(PerfEventAttr, sig_data) == 120);
    assert!(core::mem::offset_of!(PerfEventAttr, config3) == 128);
    assert!(core::mem::offset_of!(PerfEventAttr, config4) == 136);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_perf_uapi_layout_and_values() {
        assert_eq!(core::mem::size_of::<PerfEventHeader>(), 8);
        assert_eq!(
            core::mem::size_of::<PerfEventAttr>(),
            PERF_ATTR_SIZE_VER9 as usize
        );
        assert_eq!(core::mem::offset_of!(PerfEventAttr, flags), 40);
        assert_eq!(core::mem::offset_of!(PerfEventAttr, config4), 136);
        assert_eq!(PERF_SAMPLE_IDENTIFIER, 1 << 16);
        assert_eq!(PERF_RECORD_SAMPLE, 9);
        assert_eq!(PERF_RECORD_MMAP2, 10);
        assert_eq!(HW_BREAKPOINT_RW, 3);
        assert_eq!(PERF_MEM_NA, 0x1e_0508_0021);
        let kernel = 1 << 47;
        let user = |ty, addr, len| validate_breakpoint(ty, addr, len, kernel, false, false, false);
        assert_eq!(user(HW_BREAKPOINT_W, 0x1000, 8), Ok(()));
        assert_eq!(user(HW_BREAKPOINT_RW, 0x1001, 1), Ok(()));
        assert_eq!(user(HW_BREAKPOINT_X, 0x1003, 8), Ok(()));
        for (ty, addr, len) in [
            (HW_BREAKPOINT_EMPTY, 0x1000, 8),
            (HW_BREAKPOINT_R, 0x1000, 8),
            (HW_BREAKPOINT_W, 0x1000, 3),
            (HW_BREAKPOINT_W, 0x1000, 0),
            (HW_BREAKPOINT_W, 0, 0),
            (HW_BREAKPOINT_W, 0x1004, 8),
            (HW_BREAKPOINT_W, 0x1008, 16),
            (HW_BREAKPOINT_X, 0x1000, 1),
            (HW_BREAKPOINT_X, 0x1000, 4),
            (HW_BREAKPOINT_W, u64::MAX, 8),
        ] {
            assert_eq!(user(ty, addr, len), Err(BreakpointRefusal::Invalid));
        }
        assert_eq!(
            user(HW_BREAKPOINT_W, 0x1000, 16),
            Err(BreakpointRefusal::Unsupported)
        );
        let at_kernel = |exclude_kernel, capable| {
            validate_breakpoint(
                HW_BREAKPOINT_W,
                0xffff_8000_0000_1000,
                8,
                kernel,
                exclude_kernel,
                capable,
                false,
            )
        };
        assert_eq!(at_kernel(true, true), Err(BreakpointRefusal::Invalid));
        assert_eq!(at_kernel(false, false), Err(BreakpointRefusal::Permission));
        assert_eq!(at_kernel(false, true), Ok(()));
    }
}

/// perf sample record sizing (#4100; Linux `perf_output_sample` /
/// PERF_SAMPLE_* layout, kernel/events/core.c + perf_event.h): the
/// fields of a PERF_RECORD_SAMPLE appear in a fixed order regardless
/// of attr bit order, each 8-byte aligned, and the header size must
/// cover them exactly or `perf report` desynchronises. This planner
/// computes the record size and field offsets from sample_type so
/// capture and rendering agree.
pub const PERF_SAMPLE_KNOWN_MASK: u64 = (1 << 25) - 1;
pub const PERF_RECORD_HEADER_BYTES: usize = 8;

/// Fixed-size field bytes per sample bit, in record order. Variable
/// fields (callchain, raw, branch stack, regs, stack user, aux,
/// read-format groups) are sized by the caller.
pub const PERF_SAMPLE_FIXED_FIELDS: &[(u64, usize)] = &[
    (PERF_SAMPLE_IDENTIFIER, 8),
    (PERF_SAMPLE_IP, 8),
    (PERF_SAMPLE_TID, 8),
    (PERF_SAMPLE_TIME, 8),
    (PERF_SAMPLE_ADDR, 8),
    (PERF_SAMPLE_ID, 8),
    (PERF_SAMPLE_STREAM_ID, 8),
    (PERF_SAMPLE_CPU, 8),
    (PERF_SAMPLE_PERIOD, 8),
    (PERF_SAMPLE_WEIGHT, 8),
    (PERF_SAMPLE_WEIGHT_STRUCT, 8),
    (PERF_SAMPLE_DATA_SRC, 8),
    (PERF_SAMPLE_TRANSACTION, 8),
    (PERF_SAMPLE_PHYS_ADDR, 8),
    (PERF_SAMPLE_CGROUP, 8),
    (PERF_SAMPLE_DATA_PAGE_SIZE, 8),
    (PERF_SAMPLE_CODE_PAGE_SIZE, 8),
];

/// Bytes of the fixed part of a sample record (excluding header).
pub fn perf_sample_fixed_bytes(sample_type: u64) -> usize {
    PERF_SAMPLE_FIXED_FIELDS
        .iter()
        .filter(|(bit, _)| sample_type & bit != 0)
        .map(|(_, bytes)| bytes)
        .sum()
}

/// Offset of a fixed field within the record (after the 8-byte
/// header), or `None` if the field is not in sample_type or is a
/// variable field. IDENTIFIER is always first when present.
pub fn perf_sample_field_offset(sample_type: u64, field: u64) -> Option<usize> {
    if sample_type & field == 0 {
        return None;
    }
    let mut offset = PERF_RECORD_HEADER_BYTES;
    for (bit, bytes) in PERF_SAMPLE_FIXED_FIELDS {
        if *bit == field {
            return Some(offset);
        }
        if sample_type & bit != 0 {
            offset += bytes;
        }
    }
    None
}

/// Total record size given variable-field byte counts. Returns
/// `None` on unknown sample bits (Linux refuses them at open with
/// `-EINVAL`) or size overflow past the u16 header field.
pub fn perf_sample_record_bytes(sample_type: u64, variable_bytes: usize) -> Option<usize> {
    if sample_type & !PERF_SAMPLE_KNOWN_MASK != 0 {
        return None;
    }
    let total = PERF_RECORD_HEADER_BYTES
        .checked_add(perf_sample_fixed_bytes(sample_type))?
        .checked_add(variable_bytes)?;
    if total > u16::MAX as usize {
        return None;
    }
    Some(total)
}

/// Callchain field bytes: nr (u64) + nr addresses (u64 each),
/// including PERF_CONTEXT markers.
pub fn perf_callchain_bytes(nr: u64) -> Option<usize> {
    usize::try_from(nr.checked_add(1)?.checked_mul(8)?).ok()
}

/// Branch-stack field bytes: nr (u64) + nr entries of
/// {from, to, flags} (24 bytes each), plus hw_idx (u64) when
/// PERF_SAMPLE_BRANCH_HW_INDEX is set.
pub fn perf_branch_stack_bytes(nr: u64, hw_index: bool) -> Option<usize> {
    let entries = usize::try_from(nr.checked_mul(24)?).ok()?;
    Some(8 + entries + if hw_index { 8 } else { 0 })
}

/// Raw field bytes: the size word (u32) and the payload, padded together to 8
/// bytes (`perf_sample_save_raw_data`: `round_up(sum + sizeof(u32), 8)`).
pub fn perf_raw_bytes(payload: usize) -> usize {
    (4 + payload).next_multiple_of(8)
}

#[cfg(test)]
mod wave3_perf_record_sizing_tests {
    use super::*;

    #[test]
    fn fixed_bytes_and_offsets() {
        let sample = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_TIME;
        assert_eq!(perf_sample_fixed_bytes(sample), 24);
        assert_eq!(perf_sample_field_offset(sample, PERF_SAMPLE_IP), Some(8));
        assert_eq!(perf_sample_field_offset(sample, PERF_SAMPLE_TID), Some(16));
        assert_eq!(perf_sample_field_offset(sample, PERF_SAMPLE_CPU), None);
    }

    #[test]
    fn identifier_is_first() {
        let sample = PERF_SAMPLE_IDENTIFIER | PERF_SAMPLE_IP;
        assert_eq!(
            perf_sample_field_offset(sample, PERF_SAMPLE_IDENTIFIER),
            Some(8)
        );
        assert_eq!(perf_sample_field_offset(sample, PERF_SAMPLE_IP), Some(16));
    }

    #[test]
    fn record_bytes_bounds() {
        assert_eq!(
            perf_sample_record_bytes(PERF_SAMPLE_IP, 0),
            Some(PERF_RECORD_HEADER_BYTES + 8)
        );
        assert_eq!(perf_sample_record_bytes(1 << 40, 0), None);
        assert_eq!(
            perf_sample_record_bytes(PERF_SAMPLE_IP, u16::MAX as usize),
            None
        );
    }

    #[test]
    fn variable_field_sizes() {
        assert_eq!(perf_callchain_bytes(10), Some(88));
        assert_eq!(perf_branch_stack_bytes(32, false), Some(8 + 32 * 24));
        assert_eq!(perf_branch_stack_bytes(32, true), Some(16 + 32 * 24));
        assert_eq!(perf_raw_bytes(4), 8);
        assert_eq!(perf_raw_bytes(5), 16);
        assert_eq!(perf_raw_bytes(12), 16);
    }
}
