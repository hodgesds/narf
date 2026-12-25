// SPDX-License-Identifier: MIT OR Apache-2.0
//! CRIU slice-1 restorer blob frame builder (#4157).
//!
//! The executor core ([`crate::executor`]) sequences the
//! restore; its last step hands the stopped child to a PIE
//! restorer blob, which installs regs/TLS/FPU and
//! `rt_sigreturn`s into the checkpointed RIP. This module is
//! the pure half of that blob: it builds and validates the
//! x86_64 `rt_sigframe` bytes the blob will point `%rsp` at,
//! plus the stub instruction bytes that issue the syscall.
//! Mapping the blob into the child, `arch_prctl` for
//! FS/GS base, and the FXSAVE/XSAVE area the frame points
//! at are the production backend's job
//! ([`crate::production`]); nothing here executes, maps,
//! or resumes anything by itself.
//!
//! Layout grounding: Linux `arch/x86/include/uapi/asm/
//! sigcontext.h` (`struct sigcontext_64`, field order
//! transcribed below) inside the `ucontext` of
//! `struct rt_sigframe` (`arch/x86/include/asm/signal.h`:
//! `pretcode`, then `uc`). `rt_sigreturn` reads the
//! ucontext at `%rsp` (the kernel subtracts
//! `sizeof(pretcode)` to find the frame), so the blob sets
//! `%rsp = frame_addr + PRETCODE_LEN` before the syscall.
//! The `siginfo` tail of a delivered signal frame is not
//! read by sigreturn and is not built here.
//!
//! Validation is refuse-by-name, before any byte is
//! trusted: the image is untrusted input to a privileged
//! restorer, and a frame that sigreturns into kernel
//! selectors, a non-canonical RIP/RSP, or IOPL/VM flags
//! must never reach the blob. SIGKILL/SIGSTOP mask bits
//! are cleared structurally (the kernel would clear them
//! anyway; the frame must not claim otherwise).

use core::fmt;

use crate::mm_core::GpRegs;

/// `pretcode` slot at the frame base: address of the
/// restorer stub (the return address a signal handler
/// would have used).
pub const PRETCODE_LEN: usize = 8;
/// Offset of `uc_mcontext` (`sigcontext_64`) in the frame:
/// pretcode + uc_flags + uc_link + uc_stack (24 bytes).
pub const MCONTEXT_OFFSET: usize = PRETCODE_LEN + 8 + 8 + 24;
/// `sizeof(struct sigcontext_64)`: 21 u64 slots, the
/// cs/gs/fs/ss u16 group, err/trapno/oldmask/cr2/fpstate,
/// and reserved1[8].
pub const SIGCONTEXT_LEN: usize = 256;
/// Offset of `uc_sigmask` (128-byte kernel sigset).
pub const SIGMASK_OFFSET: usize = MCONTEXT_OFFSET + SIGCONTEXT_LEN;
/// Total frame bytes the blob must map writable.
pub const FRAME_LEN: usize = SIGMASK_OFFSET + 128;
/// Frames are placed 16-byte aligned (the sigreturn path
/// and any XSAVE area beside it assume at least that).
pub const FRAME_ALIGN: usize = 16;

/// `__NR_rt_sigreturn` on x86_64.
pub const NR_RT_SIGRETURN: u32 = 15;
/// Restorer stub: `mov $15, %rax; syscall`. Position
/// independent, no relocations, touches no memory — the
/// blob's only job after `%rsp` is set. If sigreturn
/// refuses, execution falls past the stub; the production
/// seam maps a trap page after it, never a fallthrough
/// into restored code.
pub const RESTORER_STUB: [u8; 9] = [
    0x48, 0xc7, 0xc0, 0x0f, 0x00, 0x00, 0x00, // mov $15, %rax
    0x0f, 0x05, // syscall
];

/// EFLAGS bits a checkpointed user task may legitimately
/// carry into sigreturn: CF, PF, AF, ZF, SF, TF, IF, DF,
/// OF, NT, AC, ID. IOPL (bits 12-13) and VM (bit 17) are
/// privilege state, not task state, and refuse by name
/// below rather than being silently cleared — an image
/// claiming them is not a slice-1 image.
const FLAGS_ALLOWED: u64 = 0x1 // CF
    | 0x2 // reserved, always reads 1
    | 0x4 // PF
    | 0x10 // AF
    | 0x40 // ZF
    | 0x80 // SF
    | 0x100 // TF
    | 0x200 // IF
    | 0x400 // DF
    | 0x800 // OF
    | 0x4000 // NT
    | 0x4_0000 // AC
    | 0x20_0000; // ID
const FLAGS_IOPL: u64 = 0x3000;
const FLAGS_VM: u64 = 0x2_0000;

/// User canonical-address ceiling (47-bit VA; LA57 images
/// are outside slice 1 and refuse as non-canonical here).
const USER_ADDR_MAX: u64 = 1 << 47;

/// Inputs to the frame builder, all already decoded and
/// cross-validated upstream (mm/core, pagemap, creds).
#[derive(Debug)]
pub struct RestorerInput<'a> {
    pub regs: &'a GpRegs,
    /// Blocked-signal mask from core (`blk_sigset`).
    pub blk_sigset: u64,
    /// Address of the FXSAVE/XSAVE area in the child, or 0
    /// for no FPU state. The area's contents are the
    /// production seam's job; only its address is framed.
    pub fpstate_addr: u64,
    /// Address the restorer stub is mapped at in the child.
    pub restorer_addr: u64,
}

/// Why a frame was refused. Every variant is decidable
/// before the child is touched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameRefusal {
    /// RIP/RSP/FS/GS/fpstate/restorer address is zero
    /// where that is meaningless, or not a user canonical
    /// address (named field).
    BadAddress { field: &'static str, addr: u64 },
    /// CS/SS is not a ring-3 selector (named field).
    BadSelector { field: &'static str, selector: u64 },
    /// EFLAGS carries IOPL, VM, or bits outside the user
    /// set.
    BadFlags { flags: u64 },
    /// fpstate area is not 64-byte aligned (XSAVE
    /// requirement).
    FpstateUnaligned { addr: u64 },
}

impl fmt::Display for FrameRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadAddress { field, addr } => {
                write!(f, "{field} {addr:#x} is not a nonzero user address")
            }
            Self::BadSelector { field, selector } => {
                write!(f, "{field} selector {selector:#x} is not ring 3")
            }
            Self::BadFlags { flags } => {
                write!(f, "eflags {flags:#x} carries IOPL/VM or non-user bits")
            }
            Self::FpstateUnaligned { addr } => {
                write!(f, "fpstate {addr:#x} is not 64-byte aligned")
            }
        }
    }
}

fn user_addr(field: &'static str, addr: u64, allow_zero: bool) -> Result<(), FrameRefusal> {
    if (addr == 0 && !allow_zero) || addr >= USER_ADDR_MAX {
        return Err(FrameRefusal::BadAddress { field, addr });
    }
    Ok(())
}

fn put_u64(frame: &mut [u8; FRAME_LEN], offset: usize, value: u64) {
    frame[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_u16(frame: &mut [u8; FRAME_LEN], offset: usize, value: u64) {
    frame[offset..offset + 2].copy_from_slice(&(value as u16).to_le_bytes());
}

/// Build the sigreturn frame, or refuse naming why not.
///
/// `orig_ax` is deliberately not framed: sigreturn
/// restores `%rax` from the frame's `ax`, and a
/// checkpointed syscall-restart value is slice-1-external
/// state the plan gate already refuses upstream.
pub fn build_sigreturn_frame(input: &RestorerInput<'_>) -> Result<[u8; FRAME_LEN], FrameRefusal> {
    let r = input.regs;
    user_addr("rip", r.ip, false)?;
    user_addr("rsp", r.sp, false)?;
    user_addr("fs_base", r.fs_base, true)?;
    user_addr("gs_base", r.gs_base, true)?;
    user_addr("restorer", input.restorer_addr, false)?;
    if input.fpstate_addr != 0 {
        user_addr("fpstate", input.fpstate_addr, false)?;
        if input.fpstate_addr % 64 != 0 {
            return Err(FrameRefusal::FpstateUnaligned {
                addr: input.fpstate_addr,
            });
        }
    }
    for (field, selector) in [("cs", r.cs), ("ss", r.ss)] {
        if selector == 0 || selector & 0x3 != 0x3 || selector > u64::from(u16::MAX) {
            return Err(FrameRefusal::BadSelector { field, selector });
        }
    }
    // ds/es/fs/gs ride in the same sigcontext selector group.
    // A null selector is legitimate for a 64-bit task; a
    // non-null one must be a ring-3 selector that fits the
    // u16 slot — truncating a wider or ring-0 value into the
    // frame would silently restore different segment state
    // than the image recorded.
    for (field, selector) in [("ds", r.ds), ("es", r.es), ("fs", r.fs), ("gs", r.gs)] {
        if selector != 0 && (selector & 0x3 != 0x3 || selector > u64::from(u16::MAX)) {
            return Err(FrameRefusal::BadSelector { field, selector });
        }
    }
    if r.flags & (FLAGS_IOPL | FLAGS_VM) != 0 || r.flags & !FLAGS_ALLOWED != 0 {
        return Err(FrameRefusal::BadFlags { flags: r.flags });
    }

    let mut frame = [0u8; FRAME_LEN];
    put_u64(&mut frame, 0, input.restorer_addr);
    // uc_flags, uc_link, uc_stack stay zero: no alt-stack
    // claim, no chained context.
    let m = MCONTEXT_OFFSET;
    // sigcontext_64 field order (asm/sigcontext.h).
    let gprs = [
        r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15, r.di, r.si, r.bp, r.bx, r.dx, r.ax,
        r.cx, r.sp, r.ip, r.flags,
    ];
    for (i, value) in gprs.iter().enumerate() {
        put_u64(&mut frame, m + i * 8, *value);
    }
    let seg = m + 18 * 8;
    put_u16(&mut frame, seg, r.cs);
    put_u16(&mut frame, seg + 2, r.gs);
    put_u16(&mut frame, seg + 4, r.fs);
    put_u16(&mut frame, seg + 6, r.ss);
    // err, trapno, oldmask, cr2 stay zero: no fault state
    // is being restored, and claiming any would be a lie.
    put_u64(&mut frame, m + 23 * 8, input.fpstate_addr);
    // reserved1[8] stays zero.
    // SIGKILL (9) and SIGSTOP (19) can never be blocked;
    // clear their mask bits structurally.
    let mask = input.blk_sigset & !((1u64 << 8) | (1u64 << 18));
    put_u64(&mut frame, SIGMASK_OFFSET, mask);
    Ok(frame)
}

/// Validate where the executor will place the frame and stub
/// in the child, before either is mapped: the frame is
/// [`FRAME_ALIGN`]-aligned, wholly inside user addresses, and
/// the stub does not overlap the frame (sigreturn reads the
/// frame at `%rsp`; a stub inside it would be overwritten by
/// the frame bytes, and a frame over the stub would execute
/// frame data after a refused sigreturn).
pub fn validate_frame_placement(frame_addr: u64, restorer_addr: u64) -> Result<(), FrameRefusal> {
    user_addr("frame", frame_addr, false)?;
    user_addr("restorer", restorer_addr, false)?;
    if frame_addr % FRAME_ALIGN as u64 != 0 {
        return Err(FrameRefusal::BadAddress {
            field: "frame",
            addr: frame_addr,
        });
    }
    let frame_end = frame_addr
        .checked_add(FRAME_LEN as u64)
        .filter(|end| *end <= USER_ADDR_MAX)
        .ok_or(FrameRefusal::BadAddress {
            field: "frame",
            addr: frame_addr,
        })?;
    let stub_end = restorer_addr + RESTORER_STUB.len() as u64;
    if restorer_addr < frame_end && frame_addr < stub_end {
        return Err(FrameRefusal::BadAddress {
            field: "restorer",
            addr: restorer_addr,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regs() -> GpRegs {
        GpRegs {
            r15: 15,
            r14: 14,
            r13: 13,
            r12: 12,
            bp: 0x7fff_0000,
            bx: 3,
            r11: 11,
            r10: 10,
            r9: 9,
            r8: 8,
            ax: 42,
            cx: 1,
            dx: 2,
            si: 6,
            di: 7,
            orig_ax: 999,
            ip: 0x5555_0000,
            cs: 0x33,
            flags: 0x202,
            sp: 0x7fff_f000,
            ss: 0x2b,
            fs_base: 0x7f00_0000,
            gs_base: 0,
            ds: 0,
            es: 0,
            fs: 0,
            gs: 0,
        }
    }

    fn input<'a>(regs: &'a GpRegs) -> RestorerInput<'a> {
        RestorerInput {
            regs,
            blk_sigset: (1 << 8) | (1 << 18) | (1 << 1),
            fpstate_addr: 0x7f00_1000,
            restorer_addr: 0x7f00_2000,
        }
    }

    fn get_u64(frame: &[u8; FRAME_LEN], offset: usize) -> u64 {
        u64::from_le_bytes(frame[offset..offset + 8].try_into().unwrap())
    }

    #[test]
    fn frame_layout_matches_sigcontext_64() {
        let r = regs();
        let frame = build_sigreturn_frame(&input(&r)).unwrap();
        assert_eq!(get_u64(&frame, 0), 0x7f00_2000); // pretcode
        let m = MCONTEXT_OFFSET;
        assert_eq!(get_u64(&frame, m), 8); // r8 first
        assert_eq!(get_u64(&frame, m + 13 * 8), 42); // ax
        assert_eq!(get_u64(&frame, m + 15 * 8), r.sp);
        assert_eq!(get_u64(&frame, m + 16 * 8), r.ip);
        assert_eq!(get_u64(&frame, m + 17 * 8), 0x202); // flags
        let seg = m + 18 * 8;
        assert_eq!(&frame[seg..seg + 8], &[0x33, 0, 0, 0, 0, 0, 0x2b, 0]);
        assert_eq!(get_u64(&frame, m + 23 * 8), 0x7f00_1000);
        // KILL/STOP mask bits cleared, SIGINT bit kept.
        assert_eq!(get_u64(&frame, SIGMASK_OFFSET), 1 << 1);
        assert_eq!(FRAME_LEN, 432);
        assert_eq!(RESTORER_STUB[3], NR_RT_SIGRETURN as u8);
        assert_eq!(&RESTORER_STUB[7..], &[0x0f, 0x05]); // syscall
    }

    #[test]
    fn frame_placement_refuses_overlap_and_misalignment() {
        assert!(validate_frame_placement(0x7f00_0000, 0x7f00_1000).is_ok());
        // Stub inside the frame.
        assert!(validate_frame_placement(0x7f00_0000, 0x7f00_0010).is_err());
        // Frame over the stub.
        assert!(validate_frame_placement(0x7f00_1000, 0x7f00_1000).is_err());
        // Misaligned frame.
        assert!(validate_frame_placement(0x7f00_0008, 0x7f00_1000).is_err());
        // Frame crossing the user ceiling.
        assert!(validate_frame_placement(USER_ADDR_MAX - 16, 0x7f00_1000).is_err());
    }

    #[test]
    fn privilege_claims_refuse_by_name() {
        let mut r = regs();
        r.cs = 0x10; // kernel CS
        assert!(matches!(
            build_sigreturn_frame(&input(&r)),
            Err(FrameRefusal::BadSelector { field: "cs", .. })
        ));
        let mut r = regs();
        r.flags |= FLAGS_IOPL;
        assert!(matches!(
            build_sigreturn_frame(&input(&r)),
            Err(FrameRefusal::BadFlags { .. })
        ));
        let mut r = regs();
        r.ip = 0xffff_8000_0000_0000; // kernel RIP
        assert!(matches!(
            build_sigreturn_frame(&input(&r)),
            Err(FrameRefusal::BadAddress { field: "rip", .. })
        ));
        let mut r = regs();
        r.fs = 0x10; // ring-0 selector in the sigcontext group
        assert!(matches!(
            build_sigreturn_frame(&input(&r)),
            Err(FrameRefusal::BadSelector { field: "fs", .. })
        ));
        let mut r = regs();
        r.gs = 0x1_0003; // would truncate into the u16 slot
        assert!(matches!(
            build_sigreturn_frame(&input(&r)),
            Err(FrameRefusal::BadSelector { field: "gs", .. })
        ));
        let r = regs();
        let mut bad = input(&r);
        bad.fpstate_addr = 0x7f00_1008;
        assert!(matches!(
            build_sigreturn_frame(&bad),
            Err(FrameRefusal::FpstateUnaligned { .. })
        ));
    }
}
