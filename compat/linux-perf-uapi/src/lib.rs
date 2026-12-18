// SPDX-License-Identifier: GPL-2.0-only WITH Linux-syscall-note
// Copyright (C) 2008-2009, Linutronix GmbH, Thomas Gleixner <tglx@kernel.org>
// Copyright (C) 2008-2011, Red Hat, Inc., Ingo Molnar
// Copyright (C) 2008-2011, Red Hat, Inc., Peter Zijlstra
// Linux UAPI source:
// - include/uapi/linux/perf_event.h (GPL-2.0-only WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/include/uapi/linux/perf_event.h
//   Original authors: Linutronix GmbH, Thomas Gleixner, Red Hat, Inc., Ingo Molnar, Red Hat, Inc., Peter Zijlstra
// Modified for NARF, 2026-12-11: PERF_SAMPLE_MAX and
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

/// Why a PERF_TYPE_BREAKPOINT attr is refused before any PMU
/// is consulted, in Linux's errno terms: malformed
/// bp_type/bp_len/alignment is EINVAL, a kernel breakpoint
/// without CAP_SYS_ADMIN is EACCES. A well-formed, permitted
/// breakpoint is `Ok` here and still EOPNOTSUPP at open until
/// the DR/DBGBVR data path lands (#4101) — validation is not
/// a claim the hardware path works.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BreakpointRefusal {
    /// EINVAL: unknown bp_type, bad bp_len, or bp_addr not
    /// aligned to bp_len (x86 DR7 LEN encoding requires it).
    Invalid,
    /// EACCES: kernel-address breakpoint without CAP_SYS_ADMIN.
    Permission,
}

/// Validate `bp_type`/`bp_addr`/`bp_len` (Linux
/// `arch_validate_hwbkpt_settings` + the perf breakpoint
/// CAP_SYS_ADMIN rule). `kernel_addr` is the caller's
/// arch judgement that `bp_addr` names kernel space;
/// `cap_sys_admin` is the caller's capability check. Pure.
pub fn validate_breakpoint(
    bp_type: u32,
    bp_addr: u64,
    bp_len: u64,
    kernel_addr: bool,
    cap_sys_admin: bool,
) -> Result<(), BreakpointRefusal> {
    if !matches!(
        bp_type,
        HW_BREAKPOINT_R | HW_BREAKPOINT_W | HW_BREAKPOINT_RW | HW_BREAKPOINT_X
    ) {
        return Err(BreakpointRefusal::Invalid);
    }
    if !matches!(
        bp_len,
        HW_BREAKPOINT_LEN_1 | HW_BREAKPOINT_LEN_2 | HW_BREAKPOINT_LEN_4 | HW_BREAKPOINT_LEN_8
    ) {
        return Err(BreakpointRefusal::Invalid);
    }
    // An execute breakpoint is instruction-length only.
    if bp_type == HW_BREAKPOINT_X && bp_len != HW_BREAKPOINT_LEN_1 {
        return Err(BreakpointRefusal::Invalid);
    }
    if bp_addr % bp_len != 0 {
        return Err(BreakpointRefusal::Invalid);
    }
    if kernel_addr && !cap_sys_admin {
        return Err(BreakpointRefusal::Permission);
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
pub const PERF_ATTR_FLAG_EXCLUDE_GUEST: u64 = 1 << 20;
pub const PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL: u64 = 1 << 21;
pub const PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER: u64 = 1 << 22;
pub const PERF_ATTR_FLAG_MMAP2: u64 = 1 << 23;
pub const PERF_ATTR_FLAG_COMM_EXEC: u64 = 1 << 24;
pub const PERF_ATTR_FLAG_USE_CLOCKID: u64 = 1 << 25;
pub const PERF_ATTR_FLAG_WRITE_BACKWARD: u64 = 1 << 27;
pub const PERF_ATTR_FLAG_KSYMBOL: u64 = 1 << 29;
pub const PERF_ATTR_FLAG_BPF_EVENT: u64 = 1 << 30;
pub const PERF_ATTR_FLAG_AUX_OUTPUT: u64 = 1 << 31;
pub const PERF_ATTR_FLAG_BUILD_ID: u64 = 1 << 34;
pub const PERF_ATTR_FLAG_INHERIT_THREAD: u64 = 1 << 35;
pub const PERF_ATTR_FLAG_REMOVE_ON_EXEC: u64 = 1 << 36;
pub const PERF_ATTR_FLAG_SIGTRAP: u64 = 1 << 37;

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

pub const PERF_RECORD_MISC_CPUMODE_MASK: u16 = 7;
pub const PERF_RECORD_MISC_KERNEL: u16 = 1;
pub const PERF_RECORD_MISC_USER: u16 = 2;
pub const PERF_RECORD_MISC_MMAP_DATA: u16 = 1 << 13;
pub const PERF_RECORD_MISC_COMM_EXEC: u16 = 1 << 13;
pub const PERF_RECORD_MISC_EXACT_IP: u16 = 1 << 14;

pub const PERF_SAMPLE_REGS_ABI_NONE: u64 = 0;
pub const PERF_SAMPLE_REGS_ABI_32: u64 = 1;
pub const PERF_SAMPLE_REGS_ABI_64: u64 = 2;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct PerfEventHeader {
    pub type_: u32,
    pub misc: u16,
    pub size: u16,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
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
        assert!(validate_breakpoint(HW_BREAKPOINT_W, 0x1000, 8, false, false).is_ok());
        assert!(validate_breakpoint(HW_BREAKPOINT_X, 0x1000, 1, false, false).is_ok());
        assert_eq!(
            validate_breakpoint(HW_BREAKPOINT_EMPTY, 0x1000, 8, false, false),
            Err(BreakpointRefusal::Invalid)
        );
        assert_eq!(
            validate_breakpoint(HW_BREAKPOINT_R, 0x1000, 3, false, false),
            Err(BreakpointRefusal::Invalid)
        );
        assert_eq!(
            validate_breakpoint(HW_BREAKPOINT_X, 0x1000, 4, false, false),
            Err(BreakpointRefusal::Invalid)
        );
        assert_eq!(
            validate_breakpoint(HW_BREAKPOINT_W, 0x1004, 8, false, false),
            Err(BreakpointRefusal::Invalid)
        );
        assert_eq!(
            validate_breakpoint(HW_BREAKPOINT_W, 0xffff_8000_0000_1000, 8, true, false),
            Err(BreakpointRefusal::Permission)
        );
        assert!(validate_breakpoint(HW_BREAKPOINT_W, 0xffff_8000_0000_1000, 8, true, true).is_ok());
    }
}
