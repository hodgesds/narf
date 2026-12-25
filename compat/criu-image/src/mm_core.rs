// SPDX-License-Identifier: MIT OR Apache-2.0
//! CRIU `mm-<pid>.img` / `core-<tid>.img` decode + validation — the
//! executor-input sub-slice of #4157 (slice 1 of #4054), on top of the
//! slice-0 parser and the slice-1 plan gate ([`crate::restore`]).
//!
//! This module decodes only; [`crate::production`] consumes it. It decodes exactly the pinned
//! subset the single-static-process executor will consume, and refuses
//! everything else *by name* before any tree is built:
//!
//! - `mm_entry` (VMAs, auxv, exe id, brk/arg/env ranges) with VMA
//!   geometry validated (page-aligned, sorted, non-overlapping,
//!   prot/flags/status inside the known Linux/CRIU bit sets);
//! - `core_entry` for x86_64 only (`march` other than X86_64, and
//!   32-bit compat register mode, refuse by name): GPRs, FXSAVE/XSAVE
//!   state, TLS descriptors, task/thread core (signal mask, sigactions,
//!   creds, futex robust-list head);
//! - cross-checks the executor relies on: saved RIP inside an
//!   executable VMA, saved SP inside a writable VMA, XSAVE state no
//!   wider than the CPU the caller says it will resume on, and creds
//!   no wider than the caller's own (slice 1 restores with the
//!   caller's creds; an image claiming another uid/gid or capability
//!   words beyond the caller's is a cred-escalation image and refuses).
//!
//! Named refusals, not silent drops: AIO rings, seccomp (mode or
//! filter), rseq, pending-signal queues, CET/shadow-stack state, LSM
//! cred profiles, and special VMAs the executor cannot recreate
//! (sysv IPC, socket, AIO ring, memfd, shadow stack, uprobes, plugin,
//! unsupported). `[vdso]`/`[vvar]`/`[vsyscall]` VMAs are *carried*
//! marked special — a real static process has them, the kernel
//! provides them, and the executor must skip mapping them rather than
//! refuse the whole image; that skip is the executor's job, recorded
//! here as [`VmaEntry::is_kernel_provided`].
//!
//! Field numbers: upstream CRIU `images/{mm,vma,core,core-x86,creds,
//! sa}.proto` and VMA status bits from `criu/include/image.h`
//! (checkpoint-restore/criu @ b4ebcc721708, the slice-0 pin). Nothing
//! is guessed; unknown fields refuse (refuse-unknown, lean 1).

use alloc::string::String;
use alloc::vec::Vec;

use crate::{
    as_bool, as_str, as_u32, as_u64, expect_kind, ImageKind, Refusal, Result, Value, Wire,
};

/// Caps for untrusted mm/core input (see crate-level caps).
pub const MAX_VMAS: usize = 65_536;
pub const MAX_AUXV_WORDS: usize = 512;
pub const MAX_TLS_ENTRIES: usize = 64;
pub const MAX_SIG_ACTIONS: usize = 64;
pub const MAX_CAP_WORDS: usize = 8;
pub const MAX_GROUPS: usize = 65_536;
/// FXSAVE register spaces, in `uint32` words (x86 `fxsave` area):
/// 8 x87 regs and 16 XMM regs, 16 bytes each.
pub const FXSAVE_ST_WORDS: usize = 32;
pub const FXSAVE_XMM_WORDS: usize = 64;

fn unsupported(what: String) -> Refusal {
    Refusal::UnsupportedImage { what }
}

fn invalid(what: String) -> Refusal {
    Refusal::InvalidImage { what }
}

fn submessage<'a>(message: &'static str, field: u32, value: Value<'a>) -> Result<&'a [u8]> {
    match value {
        Value::Bytes(b) => Ok(b),
        _ => Err(Refusal::UnknownField { message, field }),
    }
}

/// proto2 repeated numeric field: packed or unpacked varints.
fn repeated_u64(
    message: &'static str,
    field: u32,
    value: Value<'_>,
    out: &mut Vec<u64>,
) -> Result<()> {
    match value {
        Value::Varint(v) => out.push(v),
        Value::Bytes(packed) => {
            let mut inner = Wire::new(packed);
            while inner.at < packed.len() {
                out.push(inner.varint()?);
            }
        }
        _ => return Err(Refusal::UnknownField { message, field }),
    }
    Ok(())
}

fn repeated_u32(
    message: &'static str,
    field: u32,
    value: Value<'_>,
    out: &mut Vec<u32>,
) -> Result<()> {
    let mut words = Vec::new();
    repeated_u64(message, field, value, &mut words)?;
    for w in words {
        out.push(u32::try_from(w).map_err(|_| Refusal::BadWire {
            reason: "repeated uint32 element overflows",
        })?);
    }
    Ok(())
}

/// sint64/sint32 zigzag decode.
fn as_sint(message: &'static str, field: u32, value: Value<'_>) -> Result<i64> {
    let v = as_u64(message, field, value)?;
    Ok(((v >> 1) as i64) ^ -((v & 1) as i64))
}

/// int32: sign-extended varint.
fn as_i32(message: &'static str, field: u32, value: Value<'_>) -> Result<i32> {
    Ok(as_u64(message, field, value)? as i64 as i32)
}

fn required<T>(v: Option<T>, message: &'static str, field: u32) -> Result<T> {
    v.ok_or(Refusal::MissingField { message, field })
}

// ---------------------------------------------------------------- mm

/// Linux `PROT_*` bits the slice-1 executor can install.
pub const PROT_READ: u32 = 0x1;
pub const PROT_WRITE: u32 = 0x2;
pub const PROT_EXEC: u32 = 0x4;
const PROT_KNOWN: u32 = PROT_READ | PROT_WRITE | PROT_EXEC;

/// Linux `MAP_*` bits (x86_64) understood here. Anything outside this
/// set refuses rather than being dropped on the floor at map time.
pub const MAP_SHARED: u32 = 0x01;
pub const MAP_PRIVATE: u32 = 0x02;
pub const MAP_ANONYMOUS: u32 = 0x20;
const MAP_KNOWN: u32 = MAP_SHARED
    | MAP_PRIVATE
    | 0x10 // MAP_FIXED (recorded; executor maps at the saved address anyway)
    | MAP_ANONYMOUS
    | 0x100 // MAP_GROWSDOWN
    | 0x800 // MAP_DENYWRITE
    | 0x1000 // MAP_EXECUTABLE
    | 0x2000 // MAP_LOCKED
    | 0x4000 // MAP_NORESERVE
    | 0x8000 // MAP_POPULATE
    | 0x1_0000 // MAP_NONBLOCK
    | 0x2_0000 // MAP_STACK
    | 0x4_0000; // MAP_HUGETLB — known bit; refused below by name

/// CRIU VMA `status` bits (`criu/include/image.h` @ pin).
pub mod vma_status {
    pub const REGULAR: u32 = 1 << 0;
    pub const STACK: u32 = 1 << 1;
    pub const VSYSCALL: u32 = 1 << 2;
    pub const VDSO: u32 = 1 << 3;
    pub const HEAP: u32 = 1 << 5;
    pub const FILE_PRIVATE: u32 = 1 << 6;
    pub const FILE_SHARED: u32 = 1 << 7;
    pub const ANON_SHARED: u32 = 1 << 8;
    pub const ANON_PRIVATE: u32 = 1 << 9;
    pub const SYSVIPC: u32 = 1 << 10;
    pub const SOCKET: u32 = 1 << 11;
    pub const VVAR: u32 = 1 << 12;
    pub const AIORING: u32 = 1 << 13;
    pub const MEMFD: u32 = 1 << 14;
    pub const SHSTK: u32 = 1 << 15;
    pub const GUARD: u32 = 1 << 16;
    pub const UPROBES: u32 = 1 << 17;
    pub const NOT_ACCOUNTABLE: u32 = 1 << 18;
    pub const EXT_PLUGIN: u32 = 1 << 27;
    pub const CLOSE: u32 = 1 << 28;
    pub const NO_PROT_WRITE: u32 = 1 << 29;
    pub const PREMMAPED: u32 = 1 << 30;
    pub const UNSUPP: u32 = 1 << 31;
    pub const KNOWN: u32 = REGULAR
        | STACK
        | VSYSCALL
        | VDSO
        | HEAP
        | FILE_PRIVATE
        | FILE_SHARED
        | ANON_SHARED
        | ANON_PRIVATE
        | SYSVIPC
        | SOCKET
        | VVAR
        | AIORING
        | MEMFD
        | SHSTK
        | GUARD
        | UPROBES
        | NOT_ACCOUNTABLE
        | EXT_PLUGIN
        | CLOSE
        | NO_PROT_WRITE
        | PREMMAPED
        | UNSUPP;
    /// VMAs the kernel provides at the saved address; the executor
    /// must not try to map over them.
    pub const KERNEL_PROVIDED: u32 = VSYSCALL | VDSO | VVAR;
    /// Special VMAs slice 1 cannot recreate; refuse by name.
    pub const REFUSE: u32 =
        SYSVIPC | SOCKET | AIORING | MEMFD | SHSTK | UPROBES | EXT_PLUGIN | UNSUPP;
}

/// One decoded `vma_entry` (`vma.proto`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmaEntry {
    pub start: u64,
    pub end: u64,
    pub pgoff: u64,
    /// File id for file-backed VMAs, shmem id for anon-shared, else 0
    /// (CRIU reuses this field; interpretation is by `status`).
    pub shmid: u64,
    pub prot: u32,
    pub flags: u32,
    pub status: u32,
    /// Unused in the image per `vma.proto` (-1 by default); carried.
    pub fd: i64,
    pub madv: Option<u64>,
    pub fdflags: Option<u32>,
}

impl VmaEntry {
    pub fn byte_len(&self) -> u64 {
        self.end - self.start
    }
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
    }
    pub fn is_kernel_provided(&self) -> bool {
        self.status & vma_status::KERNEL_PROVIDED != 0
    }
    pub fn is_anonymous(&self) -> bool {
        self.flags & MAP_ANONYMOUS != 0
    }
}

fn parse_vma(bytes: &[u8]) -> Result<VmaEntry> {
    let mut wire = Wire::new(bytes);
    let (mut start, mut end, mut pgoff, mut shmid) = (None, None, None, None);
    let (mut prot, mut flags, mut status, mut fd) = (None, None, None, None);
    let (mut madv, mut fdflags) = (None, None);
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => start = Some(as_u64("vma_entry", field, value)?),
            2 => end = Some(as_u64("vma_entry", field, value)?),
            3 => pgoff = Some(as_u64("vma_entry", field, value)?),
            4 => shmid = Some(as_u64("vma_entry", field, value)?),
            5 => prot = Some(as_u32("vma_entry", field, value)?),
            6 => flags = Some(as_u32("vma_entry", field, value)?),
            7 => status = Some(as_u32("vma_entry", field, value)?),
            8 => fd = Some(as_sint("vma_entry", field, value)?),
            9 => madv = Some(as_u64("vma_entry", field, value)?),
            10 => fdflags = Some(as_u32("vma_entry", field, value)?),
            _ => {
                return Err(Refusal::UnknownField {
                    message: "vma_entry",
                    field,
                })
            }
        }
    }
    let vma = VmaEntry {
        start: required(start, "vma_entry", 1)?,
        end: required(end, "vma_entry", 2)?,
        pgoff: required(pgoff, "vma_entry", 3)?,
        shmid: required(shmid, "vma_entry", 4)?,
        prot: required(prot, "vma_entry", 5)?,
        flags: required(flags, "vma_entry", 6)?,
        status: required(status, "vma_entry", 7)?,
        fd: required(fd, "vma_entry", 8)?,
        madv,
        fdflags,
    };
    validate_vma(&vma)?;
    Ok(vma)
}

fn validate_vma(vma: &VmaEntry) -> Result<()> {
    if vma.end <= vma.start {
        return Err(invalid(alloc::format!(
            "VMA [{:#x}, {:#x}) is empty or inverted",
            vma.start,
            vma.end
        )));
    }
    // Kernel-provided VMAs ([vsyscall] at a fixed high address) are
    // not required to be page-aligned in the image; everything the
    // executor maps must be.
    if !vma.is_kernel_provided() && (vma.start % 4096 != 0 || vma.end % 4096 != 0) {
        return Err(invalid(alloc::format!(
            "VMA [{:#x}, {:#x}) is not page-aligned",
            vma.start,
            vma.end
        )));
    }
    if vma.prot & !PROT_KNOWN != 0 {
        return Err(unsupported(alloc::format!(
            "VMA [{:#x}, {:#x}) with prot {:#x} outside PROT_READ/WRITE/EXEC",
            vma.start,
            vma.end,
            vma.prot
        )));
    }
    if vma.flags & !MAP_KNOWN != 0 {
        return Err(unsupported(alloc::format!(
            "VMA [{:#x}, {:#x}) with MAP flags {:#x} outside the known set",
            vma.start,
            vma.end,
            vma.flags
        )));
    }
    if vma.flags & 0x4_0000 != 0 {
        return Err(unsupported(alloc::format!(
            "hugetlb VMA [{:#x}, {:#x}) (MAP_HUGETLB); slice 1 maps base pages only",
            vma.start,
            vma.end
        )));
    }
    match vma.flags & (MAP_SHARED | MAP_PRIVATE) {
        both if both == MAP_SHARED | MAP_PRIVATE => {
            return Err(invalid(alloc::format!(
                "VMA [{:#x}, {:#x}) is both MAP_SHARED and MAP_PRIVATE",
                vma.start,
                vma.end
            )))
        }
        0 if !vma.is_kernel_provided() => {
            return Err(invalid(alloc::format!(
                "VMA [{:#x}, {:#x}) is neither MAP_SHARED nor MAP_PRIVATE",
                vma.start,
                vma.end
            )))
        }
        _ => {}
    }
    if vma.status & !vma_status::KNOWN != 0 {
        return Err(unsupported(alloc::format!(
            "VMA [{:#x}, {:#x}) with unknown status bits {:#x}",
            vma.start,
            vma.end,
            vma.status & !vma_status::KNOWN
        )));
    }
    if vma.status & vma_status::REFUSE != 0 {
        let what = if vma.status & vma_status::SYSVIPC != 0 {
            "SysV IPC shared-memory VMA"
        } else if vma.status & vma_status::SOCKET != 0 {
            "socket VMA"
        } else if vma.status & vma_status::AIORING != 0 {
            "AIO ring VMA"
        } else if vma.status & vma_status::MEMFD != 0 {
            "memfd VMA"
        } else if vma.status & vma_status::SHSTK != 0 {
            "shadow-stack VMA (CET)"
        } else if vma.status & vma_status::UPROBES != 0 {
            "uprobes VMA"
        } else if vma.status & vma_status::EXT_PLUGIN != 0 {
            "plugin VMA (VMA_EXT_PLUGIN; GPU/device state is not in the image)"
        } else {
            "VMA marked VMA_UNSUPP by the dumper"
        };
        return Err(unsupported(alloc::format!(
            "{what} [{:#x}, {:#x})",
            vma.start,
            vma.end
        )));
    }
    // Anon/file status must agree with MAP_ANONYMOUS, or the executor
    // would map the wrong backing.
    let anon_status = vma.status & (vma_status::ANON_PRIVATE | vma_status::ANON_SHARED) != 0;
    let file_status = vma.status & (vma_status::FILE_PRIVATE | vma_status::FILE_SHARED) != 0;
    if anon_status && file_status {
        return Err(invalid(alloc::format!(
            "VMA [{:#x}, {:#x}) claims both anon and file backing",
            vma.start,
            vma.end
        )));
    }
    if !vma.is_kernel_provided() {
        if anon_status && !vma.is_anonymous() {
            return Err(invalid(alloc::format!(
                "anon VMA [{:#x}, {:#x}) without MAP_ANONYMOUS",
                vma.start,
                vma.end
            )));
        }
        if file_status && vma.is_anonymous() {
            return Err(invalid(alloc::format!(
                "file VMA [{:#x}, {:#x}) with MAP_ANONYMOUS",
                vma.start,
                vma.end
            )));
        }
    }
    Ok(())
}

/// Decoded `mm_entry` (`mm.proto`): address-space layout of one task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmEntry {
    pub start_code: u64,
    pub end_code: u64,
    pub start_data: u64,
    pub end_data: u64,
    pub start_stack: u64,
    pub start_brk: u64,
    pub brk: u64,
    pub arg_start: u64,
    pub arg_end: u64,
    pub env_start: u64,
    pub env_end: u64,
    pub exe_file_id: u32,
    /// Saved auxv as (type, value) pairs; AT_NULL-terminated in a
    /// real image. Carried for the executor, not interpreted here.
    pub saved_auxv: Vec<(u64, u64)>,
    pub vmas: Vec<VmaEntry>,
    pub dumpable: Option<i32>,
    pub thp_disabled: Option<bool>,
}

pub fn parse_mm(bytes: &[u8]) -> Result<MmEntry> {
    let image = expect_kind(bytes, ImageKind::Mm)?;
    let [entry] = image.entries.as_slice() else {
        return Err(Refusal::EntryCount {
            message: "mm_entry",
            got: image.entries.len(),
        });
    };
    let mut wire = Wire::new(entry);
    let mut range = [None; 11];
    let mut exe_file_id = None;
    let mut auxv_words: Vec<u64> = Vec::new();
    let mut vmas = Vec::new();
    let (mut dumpable, mut thp_disabled) = (None, None);
    while let Some((field, value)) = wire.next()? {
        match field {
            1..=11 => range[(field - 1) as usize] = Some(as_u64("mm_entry", field, value)?),
            12 => exe_file_id = Some(as_u32("mm_entry", field, value)?),
            13 => {
                repeated_u64("mm_entry", field, value, &mut auxv_words)?;
                if auxv_words.len() > MAX_AUXV_WORDS {
                    return Err(Refusal::TooManyEntries);
                }
            }
            14 => {
                vmas.push(parse_vma(submessage("mm_entry", field, value)?)?);
                if vmas.len() > MAX_VMAS {
                    return Err(Refusal::TooManyEntries);
                }
            }
            15 => dumpable = Some(as_i32("mm_entry", field, value)?),
            16 => {
                return Err(unsupported(String::from(
                    "AIO ring in mm_entry (aios); slice 1 restores no AIO state",
                )))
            }
            17 => thp_disabled = Some(as_bool("mm_entry", field, value)?),
            _ => {
                return Err(Refusal::UnknownField {
                    message: "mm_entry",
                    field,
                })
            }
        }
    }
    let mut r = [0u64; 11];
    for (i, slot) in range.iter().enumerate() {
        r[i] = required(*slot, "mm_entry", (i + 1) as u32)?;
    }
    if auxv_words.len() % 2 != 0 {
        return Err(invalid(alloc::format!(
            "mm_saved_auxv has {} words, not (type, value) pairs",
            auxv_words.len()
        )));
    }
    let mm = MmEntry {
        start_code: r[0],
        end_code: r[1],
        start_data: r[2],
        end_data: r[3],
        start_stack: r[4],
        start_brk: r[5],
        brk: r[6],
        arg_start: r[7],
        arg_end: r[8],
        env_start: r[9],
        env_end: r[10],
        exe_file_id: required(exe_file_id, "mm_entry", 12)?,
        saved_auxv: auxv_words.chunks_exact(2).map(|p| (p[0], p[1])).collect(),
        vmas,
        dumpable,
        thp_disabled,
    };
    validate_mm(&mm)?;
    Ok(mm)
}

fn validate_mm(mm: &MmEntry) -> Result<()> {
    // The exe is restored from its reg-file id; id 0 resolves
    // to nothing and would leave the executor guessing which
    // file to exec/map as the program text.
    if mm.exe_file_id == 0 {
        return Err(invalid(String::from(
            "mm_entry exe_file_id is 0; no executable file to restore",
        )));
    }
    // Saved auxv is AT_NULL-terminated in a real image. Entries
    // after AT_NULL, or no terminator at all, are corrupt: the
    // executor installs this vector on the restored stack, and
    // a missing terminator walks it into whatever follows.
    // An empty auxv is the synthetic-fixture shape and stays
    // allowed; a present one must terminate exactly at its end.
    if !mm.saved_auxv.is_empty() {
        match mm.saved_auxv.iter().position(|(ty, _)| *ty == 0) {
            Some(at) if at + 1 == mm.saved_auxv.len() => {}
            _ => {
                return Err(invalid(String::from(
                    "mm_saved_auxv is not AT_NULL-terminated at its end",
                )))
            }
        }
    }
    for (name, start, end) in [
        ("code", mm.start_code, mm.end_code),
        ("data", mm.start_data, mm.end_data),
        ("arg", mm.arg_start, mm.arg_end),
        ("env", mm.env_start, mm.env_end),
    ] {
        if end < start {
            return Err(invalid(alloc::format!(
                "mm {name} range [{start:#x}, {end:#x}) is inverted"
            )));
        }
    }
    if mm.brk < mm.start_brk {
        return Err(invalid(alloc::format!(
            "mm brk {:#x} is below start_brk {:#x}",
            mm.brk,
            mm.start_brk
        )));
    }
    if mm.vmas.is_empty() {
        return Err(invalid(String::from("mm_entry carries no VMAs")));
    }
    // Sorted + non-overlapping: the executor maps in image order and
    // pagemap population assumes it.
    for pair in mm.vmas.windows(2) {
        if pair[1].start < pair[0].end {
            return Err(invalid(alloc::format!(
                "VMAs [{:#x}, {:#x}) and [{:#x}, {:#x}) overlap or are out of order",
                pair[0].start,
                pair[0].end,
                pair[1].start,
                pair[1].end
            )));
        }
    }
    Ok(())
}

// -------------------------------------------------------------- core

/// `core_entry.march` values (`core.proto`); only X86_64 is pinned.
pub const MARCH_X86_64: u32 = 1;

/// Decoded `user_x86_regs_entry` (`core-x86.proto`), native mode only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpRegs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub bp: u64,
    pub bx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub ax: u64,
    pub cx: u64,
    pub dx: u64,
    pub si: u64,
    pub di: u64,
    pub orig_ax: u64,
    pub ip: u64,
    pub cs: u64,
    pub flags: u64,
    pub sp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
}

fn parse_gpregs(bytes: &[u8]) -> Result<GpRegs> {
    let mut wire = Wire::new(bytes);
    let mut r = [None; 27];
    while let Some((field, value)) = wire.next()? {
        match field {
            1..=27 => r[(field - 1) as usize] = Some(as_u64("user_x86_regs_entry", field, value)?),
            28 => {
                let mode = as_u32("user_x86_regs_entry", field, value)?;
                if mode != 1 {
                    return Err(unsupported(alloc::format!(
                        "32-bit compat register mode (mode={mode}); slice 1 is native x86_64 only"
                    )));
                }
            }
            _ => {
                return Err(Refusal::UnknownField {
                    message: "user_x86_regs_entry",
                    field,
                })
            }
        }
    }
    let mut v = [0u64; 27];
    for (i, slot) in r.iter().enumerate() {
        v[i] = required(*slot, "user_x86_regs_entry", (i + 1) as u32)?;
    }
    Ok(GpRegs {
        r15: v[0],
        r14: v[1],
        r13: v[2],
        r12: v[3],
        bp: v[4],
        bx: v[5],
        r11: v[6],
        r10: v[7],
        r9: v[8],
        r8: v[9],
        ax: v[10],
        cx: v[11],
        dx: v[12],
        si: v[13],
        di: v[14],
        orig_ax: v[15],
        ip: v[16],
        cs: v[17],
        flags: v[18],
        sp: v[19],
        ss: v[20],
        fs_base: v[21],
        gs_base: v[22],
        ds: v[23],
        es: v[24],
        fs: v[25],
        gs: v[26],
    })
}

/// Decoded `user_x86_xsave_entry`: which XSAVE components carry state
/// (`xstate_bv`) plus the component words CRIU stores. Lengths are
/// capped at the architectural sizes; a component present in
/// `xstate_bv` but absent here (or vice versa) is the executor's
/// cross-check against the CPU — see [`validate_xsave_width`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XsaveEntry {
    pub xstate_bv: u64,
    pub ymmh_space: Vec<u32>,
    pub bndreg_state: Vec<u64>,
    pub bndcsr_state: Vec<u64>,
    pub opmask_reg: Vec<u64>,
    pub zmm_upper: Vec<u64>,
    pub hi16_zmm: Vec<u64>,
    pub pkru: Vec<u32>,
}

fn cap_len<T>(v: &[T], cap: usize, what: &str) -> Result<()> {
    if v.len() > cap {
        return Err(invalid(alloc::format!(
            "{what} has {} words, architectural cap is {cap}",
            v.len()
        )));
    }
    Ok(())
}

fn parse_xsave(bytes: &[u8]) -> Result<XsaveEntry> {
    let mut wire = Wire::new(bytes);
    let mut x = XsaveEntry::default();
    let mut seen_bv = false;
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => {
                x.xstate_bv = as_u64("user_x86_xsave_entry", field, value)?;
                seen_bv = true;
            }
            2 => repeated_u32("user_x86_xsave_entry", field, value, &mut x.ymmh_space)?,
            3 => repeated_u64("user_x86_xsave_entry", field, value, &mut x.bndreg_state)?,
            4 => repeated_u64("user_x86_xsave_entry", field, value, &mut x.bndcsr_state)?,
            5 => repeated_u64("user_x86_xsave_entry", field, value, &mut x.opmask_reg)?,
            6 => repeated_u64("user_x86_xsave_entry", field, value, &mut x.zmm_upper)?,
            7 => repeated_u64("user_x86_xsave_entry", field, value, &mut x.hi16_zmm)?,
            8 => repeated_u32("user_x86_xsave_entry", field, value, &mut x.pkru)?,
            9 => {
                return Err(unsupported(String::from(
                    "CET/shadow-stack state in XSAVE entry; slice 1 installs no CET state",
                )))
            }
            _ => {
                return Err(Refusal::UnknownField {
                    message: "user_x86_xsave_entry",
                    field,
                })
            }
        }
    }
    if !seen_bv {
        return Err(Refusal::MissingField {
            message: "user_x86_xsave_entry",
            field: 1,
        });
    }
    cap_len(&x.ymmh_space, 64, "ymmh_space")?;
    cap_len(&x.bndreg_state, 8, "bndreg_state")?;
    cap_len(&x.bndcsr_state, 8, "bndcsr_state")?;
    cap_len(&x.opmask_reg, 8, "opmask_reg")?;
    cap_len(&x.zmm_upper, 32, "zmm_upper")?;
    cap_len(&x.hi16_zmm, 64, "hi16_zmm")?;
    cap_len(&x.pkru, 1, "pkru")?;
    Ok(x)
}

/// Decoded `user_x86_fpregs_entry` (FXSAVE area + optional XSAVE).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpRegs {
    pub cwd: u32,
    pub swd: u32,
    pub twd: u32,
    pub fop: u32,
    pub rip: u64,
    pub rdp: u64,
    pub mxcsr: u32,
    pub mxcsr_mask: u32,
    pub st_space: Vec<u32>,
    pub xmm_space: Vec<u32>,
    pub xsave: Option<XsaveEntry>,
}

fn parse_fpregs(bytes: &[u8]) -> Result<FpRegs> {
    let mut wire = Wire::new(bytes);
    let (mut cwd, mut swd, mut twd, mut fop) = (None, None, None, None);
    let (mut rip, mut rdp, mut mxcsr, mut mxcsr_mask) = (None, None, None, None);
    let (mut st_space, mut xmm_space, mut padding) = (Vec::new(), Vec::new(), Vec::new());
    let mut xsave = None;
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => cwd = Some(as_u32("user_x86_fpregs_entry", field, value)?),
            2 => swd = Some(as_u32("user_x86_fpregs_entry", field, value)?),
            3 => twd = Some(as_u32("user_x86_fpregs_entry", field, value)?),
            4 => fop = Some(as_u32("user_x86_fpregs_entry", field, value)?),
            5 => rip = Some(as_u64("user_x86_fpregs_entry", field, value)?),
            6 => rdp = Some(as_u64("user_x86_fpregs_entry", field, value)?),
            7 => mxcsr = Some(as_u32("user_x86_fpregs_entry", field, value)?),
            8 => mxcsr_mask = Some(as_u32("user_x86_fpregs_entry", field, value)?),
            9 => repeated_u32("user_x86_fpregs_entry", field, value, &mut st_space)?,
            10 => repeated_u32("user_x86_fpregs_entry", field, value, &mut xmm_space)?,
            // 11 padding: "unused, but present for backward compat".
            11 => repeated_u32("user_x86_fpregs_entry", field, value, &mut padding)?,
            13 => {
                xsave = Some(parse_xsave(submessage(
                    "user_x86_fpregs_entry",
                    field,
                    value,
                )?)?)
            }
            _ => {
                return Err(Refusal::UnknownField {
                    message: "user_x86_fpregs_entry",
                    field,
                })
            }
        }
    }
    cap_len(&st_space, FXSAVE_ST_WORDS, "st_space")?;
    cap_len(&xmm_space, FXSAVE_XMM_WORDS, "xmm_space")?;
    cap_len(&padding, FXSAVE_XMM_WORDS, "fpregs padding")?;
    Ok(FpRegs {
        cwd: required(cwd, "user_x86_fpregs_entry", 1)?,
        swd: required(swd, "user_x86_fpregs_entry", 2)?,
        twd: required(twd, "user_x86_fpregs_entry", 3)?,
        fop: required(fop, "user_x86_fpregs_entry", 4)?,
        rip: required(rip, "user_x86_fpregs_entry", 5)?,
        rdp: required(rdp, "user_x86_fpregs_entry", 6)?,
        mxcsr: required(mxcsr, "user_x86_fpregs_entry", 7)?,
        mxcsr_mask: required(mxcsr_mask, "user_x86_fpregs_entry", 8)?,
        st_space,
        xmm_space,
        xsave,
    })
}

/// One `user_desc_t` TLS descriptor (`core-x86.proto`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsDesc {
    pub entry_number: u32,
    pub base_addr: u32,
    pub limit: u32,
    pub seg_32bit: bool,
    pub contents_h: bool,
    pub contents_l: bool,
    pub read_exec_only: bool,
    pub limit_in_pages: bool,
    pub seg_not_present: bool,
    pub usable: bool,
}

fn parse_tls_desc(bytes: &[u8]) -> Result<TlsDesc> {
    let mut wire = Wire::new(bytes);
    let mut v: [Option<u64>; 10] = [None; 10];
    while let Some((field, value)) = wire.next()? {
        match field {
            1..=3 => {
                v[(field - 1) as usize] = Some(u64::from(as_u32("user_desc_t", field, value)?));
            }
            4..=10 => {
                v[(field - 1) as usize] = Some(u64::from(as_bool("user_desc_t", field, value)?));
            }
            _ => {
                return Err(Refusal::UnknownField {
                    message: "user_desc_t",
                    field,
                })
            }
        }
    }
    let mut w = [0u64; 10];
    for (i, slot) in v.iter().enumerate() {
        w[i] = required(*slot, "user_desc_t", (i + 1) as u32)?;
    }
    Ok(TlsDesc {
        entry_number: w[0] as u32,
        base_addr: w[1] as u32,
        limit: w[2] as u32,
        seg_32bit: w[3] != 0,
        contents_h: w[4] != 0,
        contents_l: w[5] != 0,
        read_exec_only: w[6] != 0,
        limit_in_pages: w[7] != 0,
        seg_not_present: w[8] != 0,
        usable: w[9] != 0,
    })
}

/// Decoded `thread_info_x86`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadInfoX86 {
    pub clear_tid_addr: u64,
    pub gpregs: GpRegs,
    pub fpregs: FpRegs,
    pub tls: Vec<TlsDesc>,
}

fn parse_thread_info(bytes: &[u8]) -> Result<ThreadInfoX86> {
    let mut wire = Wire::new(bytes);
    let (mut clear_tid_addr, mut gpregs, mut fpregs) = (None, None, None);
    let mut tls = Vec::new();
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => clear_tid_addr = Some(as_u64("thread_info_x86", field, value)?),
            2 => gpregs = Some(parse_gpregs(submessage("thread_info_x86", field, value)?)?),
            3 => fpregs = Some(parse_fpregs(submessage("thread_info_x86", field, value)?)?),
            4 => {
                tls.push(parse_tls_desc(submessage(
                    "thread_info_x86",
                    field,
                    value,
                )?)?);
                if tls.len() > MAX_TLS_ENTRIES {
                    return Err(Refusal::TooManyEntries);
                }
            }
            _ => {
                return Err(Refusal::UnknownField {
                    message: "thread_info_x86",
                    field,
                })
            }
        }
    }
    Ok(ThreadInfoX86 {
        clear_tid_addr: required(clear_tid_addr, "thread_info_x86", 1)?,
        gpregs: required(gpregs, "thread_info_x86", 2)?,
        fpregs: required(fpregs, "thread_info_x86", 3)?,
        tls,
    })
}

/// One `sa_entry` signal action (`sa.proto`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
    pub mask_extended: Option<u64>,
}

fn parse_sa(bytes: &[u8]) -> Result<SigAction> {
    let mut wire = Wire::new(bytes);
    let (mut handler, mut flags, mut restorer, mut mask) = (None, None, None, None);
    let mut mask_extended = None;
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => handler = Some(as_u64("sa_entry", field, value)?),
            2 => flags = Some(as_u64("sa_entry", field, value)?),
            3 => restorer = Some(as_u64("sa_entry", field, value)?),
            4 => mask = Some(as_u64("sa_entry", field, value)?),
            5 => {
                if as_bool("sa_entry", field, value)? {
                    return Err(unsupported(String::from(
                        "32-bit compat sigaction (compat_sigaction); slice 1 is native x86_64 only",
                    )));
                }
            }
            6 => mask_extended = Some(as_u64("sa_entry", field, value)?),
            _ => {
                return Err(Refusal::UnknownField {
                    message: "sa_entry",
                    field,
                })
            }
        }
    }
    Ok(SigAction {
        handler: required(handler, "sa_entry", 1)?,
        flags: required(flags, "sa_entry", 2)?,
        restorer: required(restorer, "sa_entry", 3)?,
        mask: required(mask, "sa_entry", 4)?,
        mask_extended,
    })
}

/// Decoded `task_core_entry`, slice-1 subset. Timers/rlimits/pending
/// signals/seccomp refuse by name when present with state; inert
/// bookkeeping fields are carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskCore {
    pub task_state: u32,
    pub exit_code: u32,
    pub personality: u32,
    pub flags: u32,
    pub blk_sigset: u64,
    pub comm: String,
    pub sigactions: Vec<SigAction>,
    pub blk_sigset_extended: Option<u64>,
    pub child_subreaper: Option<bool>,
    pub stop_signo: Option<u32>,
}

fn parse_task_core(bytes: &[u8]) -> Result<TaskCore> {
    let mut wire = Wire::new(bytes);
    let (mut task_state, mut exit_code, mut personality, mut flags) = (None, None, None, None);
    let (mut blk_sigset, mut comm) = (None, None);
    let mut sigactions = Vec::new();
    let (mut blk_sigset_extended, mut child_subreaper, mut stop_signo) = (None, None, None);
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => task_state = Some(as_u32("task_core_entry", field, value)?),
            2 => exit_code = Some(as_u32("task_core_entry", field, value)?),
            3 => personality = Some(as_u32("task_core_entry", field, value)?),
            4 => flags = Some(as_u32("task_core_entry", field, value)?),
            5 => blk_sigset = Some(as_u64("task_core_entry", field, value)?),
            6 => comm = Some(String::from(as_str("task_core_entry", field, value)?)),
            7 => {
                return Err(unsupported(String::from(
                    "interval timers in task_core_entry (timers); slice 1 installs no timers",
                )))
            }
            8 => {
                return Err(unsupported(String::from(
                    "rlimits in task_core_entry (rlimits); slice 1 keeps the caller's limits",
                )))
            }
            // 9 cg_set (deprecated per-thread), 13 loginuid,
            // 14 oom_score_adj, 22 membarrier mask, 23 fdsize,
            // 24 coredump_filter: known bookkeeping, inert here.
            9 | 13 | 22 | 23 | 24 => {
                as_u32("task_core_entry", field, value)?;
            }
            14 => {
                as_i32("task_core_entry", field, value)?;
            }
            10 => {
                return Err(unsupported(String::from(
                    "pending shared signals in task_core_entry (signals_s); slice 1 restores no signal queue",
                )))
            }
            11 => {
                let mode = as_u32("task_core_entry", field, value)?;
                if mode != 0 {
                    return Err(unsupported(alloc::format!(
                        "seccomp mode {mode} in task_core_entry; slice 1 installs no seccomp filter"
                    )));
                }
            }
            12 => {
                return Err(unsupported(String::from(
                    "seccomp filter in task_core_entry (old_seccomp_filter); slice 1 installs no seccomp filter",
                )))
            }
            15 => {
                sigactions.push(parse_sa(submessage("task_core_entry", field, value)?)?);
                if sigactions.len() > MAX_SIG_ACTIONS {
                    return Err(Refusal::TooManyEntries);
                }
            }
            18 => child_subreaper = Some(as_bool("task_core_entry", field, value)?),
            20 => blk_sigset_extended = Some(as_u64("task_core_entry", field, value)?),
            21 => stop_signo = Some(as_u32("task_core_entry", field, value)?),
            _ => {
                return Err(Refusal::UnknownField {
                    message: "task_core_entry",
                    field,
                })
            }
        }
    }
    Ok(TaskCore {
        task_state: required(task_state, "task_core_entry", 1)?,
        exit_code: required(exit_code, "task_core_entry", 2)?,
        personality: required(personality, "task_core_entry", 3)?,
        flags: required(flags, "task_core_entry", 4)?,
        blk_sigset: required(blk_sigset, "task_core_entry", 5)?,
        comm: required(comm, "task_core_entry", 6)?,
        sigactions,
        blk_sigset_extended,
        child_subreaper,
        stop_signo,
    })
}

/// Decoded `creds_entry` (`creds.proto`). Slice 1 restores with the
/// caller's own creds; this is carried only so
/// [`validate_creds_caller_own`] can refuse an image claiming more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Creds {
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub suid: u32,
    pub sgid: u32,
    pub fsuid: u32,
    pub fsgid: u32,
    pub cap_inh: Vec<u32>,
    pub cap_prm: Vec<u32>,
    pub cap_eff: Vec<u32>,
    pub cap_bnd: Vec<u32>,
    pub cap_amb: Vec<u32>,
    pub secbits: u32,
    pub groups: Vec<u32>,
    pub no_new_privs: Option<u32>,
}

fn parse_creds(bytes: &[u8]) -> Result<Creds> {
    let mut wire = Wire::new(bytes);
    let mut ids: [Option<u32>; 8] = [None; 8];
    let (mut cap_inh, mut cap_prm, mut cap_eff, mut cap_bnd, mut cap_amb) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut secbits, mut groups, mut no_new_privs) = (None, Vec::new(), None);
    while let Some((field, value)) = wire.next()? {
        match field {
            1..=8 => ids[(field - 1) as usize] = Some(as_u32("creds_entry", field, value)?),
            9 => repeated_u32("creds_entry", field, value, &mut cap_inh)?,
            10 => repeated_u32("creds_entry", field, value, &mut cap_prm)?,
            11 => repeated_u32("creds_entry", field, value, &mut cap_eff)?,
            12 => repeated_u32("creds_entry", field, value, &mut cap_bnd)?,
            13 => secbits = Some(as_u32("creds_entry", field, value)?),
            14 => {
                repeated_u32("creds_entry", field, value, &mut groups)?;
                if groups.len() > MAX_GROUPS {
                    return Err(Refusal::TooManyEntries);
                }
            }
            15 | 16 => {
                let profile = as_str("creds_entry", field, value)?;
                if !profile.is_empty() {
                    return Err(unsupported(alloc::format!(
                        "LSM cred profile {profile:?} in creds_entry; no label-restore seam, refusing rather than restoring less confined"
                    )));
                }
            }
            17 => {
                let data = submessage("creds_entry", field, value)?;
                if !data.is_empty() {
                    return Err(unsupported(String::from(
                        "AppArmor data in creds_entry; no label-restore seam, refusing rather than restoring less confined",
                    )));
                }
            }
            18 => no_new_privs = Some(as_u32("creds_entry", field, value)?),
            19 => repeated_u32("creds_entry", field, value, &mut cap_amb)?,
            _ => {
                return Err(Refusal::UnknownField {
                    message: "creds_entry",
                    field,
                })
            }
        }
    }
    for (name, caps) in [
        ("cap_inh", &cap_inh),
        ("cap_prm", &cap_prm),
        ("cap_eff", &cap_eff),
        ("cap_bnd", &cap_bnd),
        ("cap_amb", &cap_amb),
    ] {
        cap_len(caps, MAX_CAP_WORDS, name)?;
    }
    let mut v = [0u32; 8];
    for (i, slot) in ids.iter().enumerate() {
        v[i] = required(*slot, "creds_entry", (i + 1) as u32)?;
    }
    Ok(Creds {
        uid: v[0],
        gid: v[1],
        euid: v[2],
        egid: v[3],
        suid: v[4],
        sgid: v[5],
        fsuid: v[6],
        fsgid: v[7],
        cap_inh,
        cap_prm,
        cap_eff,
        cap_bnd,
        cap_amb,
        secbits: required(secbits, "creds_entry", 13)?,
        groups,
        no_new_privs,
    })
}

/// The caller's own creds, for the slice-1 caller-own check.
/// Capability words are the caller's effective set in CRIU's
/// `uint32`-word layout; missing words read as zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerCreds {
    pub uid: u32,
    pub gid: u32,
    pub cap_eff: Vec<u32>,
}

/// Refuse a creds image that claims anything beyond the caller's own:
/// any uid/gid flavour different from the caller's, or effective /
/// permitted / ambient capability bits the caller does not hold.
/// (Inheritable/bounding sets are not installed by slice 1 and cannot
/// widen the restored task beyond the caller, so they are carried,
/// not checked; the executor must not install them.)
pub fn validate_creds_caller_own(creds: &Creds, caller: &CallerCreds) -> Result<()> {
    for (name, got, want) in [
        ("uid", creds.uid, caller.uid),
        ("euid", creds.euid, caller.uid),
        ("suid", creds.suid, caller.uid),
        ("fsuid", creds.fsuid, caller.uid),
        ("gid", creds.gid, caller.gid),
        ("egid", creds.egid, caller.gid),
        ("sgid", creds.sgid, caller.gid),
        ("fsgid", creds.fsgid, caller.gid),
    ] {
        if got != want {
            return Err(invalid(alloc::format!(
                "creds {name}={got} but caller is {}; slice 1 restores with the caller's own creds only",
                want
            )));
        }
    }
    for (name, caps) in [
        ("cap_eff", &creds.cap_eff),
        ("cap_prm", &creds.cap_prm),
        ("cap_amb", &creds.cap_amb),
    ] {
        for (i, word) in caps.iter().enumerate() {
            let held = caller.cap_eff.get(i).copied().unwrap_or(0);
            if word & !held != 0 {
                return Err(invalid(alloc::format!(
                    "creds {name}[{i}]={word:#x} claims capability bits {:#x} the caller does not hold",
                    word & !held
                )));
            }
        }
    }
    Ok(())
}

/// Decoded `thread_core_entry`, slice-1 subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadCore {
    pub futex_rla: u64,
    pub futex_rla_len: u32,
    pub sched_nice: Option<i64>,
    pub sched_policy: Option<u32>,
    pub sched_prio: Option<u32>,
    pub blk_sigset: Option<u64>,
    pub blk_sigset_extended: Option<u64>,
    /// (ss_sp, ss_size, ss_flags) alternate signal stack.
    pub sas: Option<(u64, u64, u32)>,
    pub pdeath_sig: Option<u32>,
    pub creds: Option<Creds>,
    pub comm: Option<String>,
    pub timerslack_ns: Option<u64>,
    pub personality: Option<u32>,
}

fn parse_sas(bytes: &[u8]) -> Result<(u64, u64, u32)> {
    let mut wire = Wire::new(bytes);
    let (mut sp, mut size, mut flags) = (None, None, None);
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => sp = Some(as_u64("thread_sas_entry", field, value)?),
            2 => size = Some(as_u64("thread_sas_entry", field, value)?),
            3 => flags = Some(as_u32("thread_sas_entry", field, value)?),
            _ => {
                return Err(Refusal::UnknownField {
                    message: "thread_sas_entry",
                    field,
                })
            }
        }
    }
    Ok((
        required(sp, "thread_sas_entry", 1)?,
        required(size, "thread_sas_entry", 2)?,
        required(flags, "thread_sas_entry", 3)?,
    ))
}

fn parse_thread_core(bytes: &[u8]) -> Result<ThreadCore> {
    let mut wire = Wire::new(bytes);
    let (mut futex_rla, mut futex_rla_len) = (None, None);
    let mut tc = ThreadCore {
        futex_rla: 0,
        futex_rla_len: 0,
        sched_nice: None,
        sched_policy: None,
        sched_prio: None,
        blk_sigset: None,
        blk_sigset_extended: None,
        sas: None,
        pdeath_sig: None,
        creds: None,
        comm: None,
        timerslack_ns: None,
        personality: None,
    };
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => futex_rla = Some(as_u64("thread_core_entry", field, value)?),
            2 => futex_rla_len = Some(as_u32("thread_core_entry", field, value)?),
            3 => tc.sched_nice = Some(as_sint("thread_core_entry", field, value)?),
            4 => tc.sched_policy = Some(as_u32("thread_core_entry", field, value)?),
            5 => tc.sched_prio = Some(as_u32("thread_core_entry", field, value)?),
            6 => tc.blk_sigset = Some(as_u64("thread_core_entry", field, value)?),
            7 => tc.sas = Some(parse_sas(submessage("thread_core_entry", field, value)?)?),
            8 => tc.pdeath_sig = Some(as_u32("thread_core_entry", field, value)?),
            9 => {
                return Err(unsupported(String::from(
                    "pending private signals in thread_core_entry (signals_p); slice 1 restores no signal queue",
                )))
            }
            10 => tc.creds = Some(parse_creds(submessage("thread_core_entry", field, value)?)?),
            11 => {
                let mode = as_u32("thread_core_entry", field, value)?;
                if mode != 0 {
                    return Err(unsupported(alloc::format!(
                        "seccomp mode {mode} in thread_core_entry; slice 1 installs no seccomp filter"
                    )));
                }
            }
            12 => {
                return Err(unsupported(String::from(
                    "seccomp filter in thread_core_entry (seccomp_filter); slice 1 installs no seccomp filter",
                )))
            }
            13 => tc.comm = Some(String::from(as_str("thread_core_entry", field, value)?)),
            14 => tc.blk_sigset_extended = Some(as_u64("thread_core_entry", field, value)?),
            15 => {
                return Err(unsupported(String::from(
                    "rseq registration in thread_core_entry (rseq_entry); slice 1 does not re-register rseq",
                )))
            }
            // 16 cg_set: bookkeeping, inert here.
            16 => {
                as_u32("thread_core_entry", field, value)?;
            }
            17 => tc.timerslack_ns = Some(as_u64("thread_core_entry", field, value)?),
            18 => tc.personality = Some(as_u32("thread_core_entry", field, value)?),
            _ => {
                return Err(Refusal::UnknownField {
                    message: "thread_core_entry",
                    field,
                })
            }
        }
    }
    tc.futex_rla = required(futex_rla, "thread_core_entry", 1)?;
    tc.futex_rla_len = required(futex_rla_len, "thread_core_entry", 2)?;
    Ok(tc)
}

/// Decoded `task_kobj_ids_entry`: object ids the executor resolves
/// against the other images; namespace ids are carried (namespace
/// restore is a later slice, and slice 1 runs in the caller's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KobjIds {
    pub vm_id: u32,
    pub files_id: u32,
    pub fs_id: u32,
    pub sighand_id: u32,
    pub ns_ids: [Option<u32>; 8],
}

fn parse_kobj_ids(bytes: &[u8]) -> Result<KobjIds> {
    let mut wire = Wire::new(bytes);
    let mut v: [Option<u32>; 12] = [None; 12];
    while let Some((field, value)) = wire.next()? {
        match field {
            1..=12 => v[(field - 1) as usize] = Some(as_u32("task_kobj_ids_entry", field, value)?),
            _ => {
                return Err(Refusal::UnknownField {
                    message: "task_kobj_ids_entry",
                    field,
                })
            }
        }
    }
    Ok(KobjIds {
        vm_id: required(v[0], "task_kobj_ids_entry", 1)?,
        files_id: required(v[1], "task_kobj_ids_entry", 2)?,
        fs_id: required(v[2], "task_kobj_ids_entry", 3)?,
        sighand_id: required(v[3], "task_kobj_ids_entry", 4)?,
        ns_ids: [v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11]],
    })
}

/// Decoded `core_entry` for one thread, x86_64 pinned subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreEntry {
    pub thread_info: ThreadInfoX86,
    pub task_core: Option<TaskCore>,
    pub ids: Option<KobjIds>,
    pub thread_core: Option<ThreadCore>,
}

pub fn parse_core(bytes: &[u8]) -> Result<CoreEntry> {
    let image = expect_kind(bytes, ImageKind::Core)?;
    let [entry] = image.entries.as_slice() else {
        return Err(Refusal::EntryCount {
            message: "core_entry",
            got: image.entries.len(),
        });
    };
    let mut wire = Wire::new(entry);
    let (mut march, mut thread_info, mut task_core, mut ids, mut thread_core) =
        (None, None, None, None, None);
    while let Some((field, value)) = wire.next()? {
        match field {
            1 => march = Some(as_u32("core_entry", field, value)?),
            2 => thread_info = Some(parse_thread_info(submessage("core_entry", field, value)?)?),
            3 => task_core = Some(parse_task_core(submessage("core_entry", field, value)?)?),
            4 => ids = Some(parse_kobj_ids(submessage("core_entry", field, value)?)?),
            5 => thread_core = Some(parse_thread_core(submessage("core_entry", field, value)?)?),
            6 | 8..=13 => {
                return Err(unsupported(alloc::format!(
                "non-x86_64 thread_info (core_entry field {field}); pinned subset is x86_64-first"
            )))
            }
            _ => {
                return Err(Refusal::UnknownField {
                    message: "core_entry",
                    field,
                })
            }
        }
    }
    let march = required(march, "core_entry", 1)?;
    if march != MARCH_X86_64 {
        return Err(unsupported(alloc::format!(
            "core_entry march={march}; pinned subset is x86_64 (march={MARCH_X86_64}) only"
        )));
    }
    Ok(CoreEntry {
        thread_info: required(thread_info, "core_entry", 2)?,
        task_core,
        ids,
        thread_core,
    })
}

/// Refuse XSAVE state wider than the CPU the executor will resume on.
/// `supported_xstate_bv` is the caller's XCR0-valid component mask;
/// state bits outside it cannot be installed and must not be dropped
/// silently (the resumed task would compute with zeroed registers).
pub fn validate_xsave_width(core: &CoreEntry, supported_xstate_bv: u64) -> Result<()> {
    if let Some(xsave) = &core.thread_info.fpregs.xsave {
        let too_wide = xsave.xstate_bv & !supported_xstate_bv;
        if too_wide != 0 {
            return Err(invalid(alloc::format!(
                "XSAVE xstate_bv {:#x} carries components {:#x} this CPU does not support ({supported_xstate_bv:#x})",
                xsave.xstate_bv, too_wide
            )));
        }
    }
    Ok(())
}

/// Cross-validate a decoded mm+core pair the way the slice-1 executor
/// will consume them: saved RIP in an executable VMA, saved SP in a
/// writable VMA (SP may sit exactly at the stack VMA top — a fresh
/// stack — but not above it), clear_tid/futex addresses either null
/// or inside a writable VMA, creds caller-own when present, XSAVE no
/// wider than `supported_xstate_bv`. All-or-nothing: first refusal
/// wins and nothing has been built yet.
pub fn validate_mm_core(
    mm: &MmEntry,
    core: &CoreEntry,
    caller: &CallerCreds,
    supported_xstate_bv: u64,
) -> Result<()> {
    let regs = &core.thread_info.gpregs;
    let in_vma = |addr: u64, prot: u32| {
        mm.vmas
            .iter()
            .any(|v| !v.is_kernel_provided() && v.contains(addr) && v.prot & prot == prot)
    };
    if !in_vma(regs.ip, PROT_EXEC) {
        return Err(invalid(alloc::format!(
            "saved RIP {:#x} is not inside any executable VMA",
            regs.ip
        )));
    }
    let sp_ok = in_vma(regs.sp, PROT_WRITE)
        || mm
            .vmas
            .iter()
            .any(|v| !v.is_kernel_provided() && regs.sp == v.end && v.prot & PROT_WRITE != 0);
    if !sp_ok {
        return Err(invalid(alloc::format!(
            "saved SP {:#x} is not inside any writable VMA",
            regs.sp
        )));
    }
    for (name, addr) in [
        ("clear_tid_addr", core.thread_info.clear_tid_addr),
        (
            "futex_rla",
            core.thread_core.as_ref().map_or(0, |t| t.futex_rla),
        ),
    ] {
        if addr != 0 && !in_vma(addr, PROT_WRITE) {
            return Err(invalid(alloc::format!(
                "{name} {addr:#x} is not inside any writable VMA"
            )));
        }
    }
    if let Some(creds) = core.thread_core.as_ref().and_then(|t| t.creds.as_ref()) {
        validate_creds_caller_own(creds, caller)?;
    }
    validate_xsave_width(core, supported_xstate_bv)
}
