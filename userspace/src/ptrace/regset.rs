// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//! The regsets of PTRACE_GETREGSET and PTRACE_SETREGSET, and the requests
//! that read or write one of them whole.
//!
//! Follows Linux v7.1 `kernel/ptrace.c` (`ptrace_regset`), the x86 views of
//! `arch/x86/kernel/ptrace.c` (`x86_64_regsets`, `x86_32_regsets`,
//! `task_user_regset_view`), `arch/x86/kernel/fpu/regset.c`,
//! `arch/x86/kernel/fpu/xstate.c` (`__copy_xstate_to_uabi_buf`,
//! `copy_uabi_to_xstate`), `arch/x86/kernel/tls.c`, and the arm64 view of
//! `arch/arm64/kernel/ptrace.c` (`aarch64_regsets`).
//!
//! A thread's view is the one of the mode it trapped in: an i386 thread has
//! `user_regs_struct32`, the i387 `NT_PRFPREG` and its TLS descriptors. A
//! regset the view does not have is EINVAL, as is a length that is not a whole
//! number of its elements; a longer one is cut to the regset.

use super::*;

/// A regset of a thread's view: `n` elements of `size` bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct Regset {
    pub(super) note: u32,
    pub(super) size: usize,
    pub(super) n: usize,
}

impl Regset {
    pub(super) fn bytes(&self) -> usize {
        self.size * self.n
    }
}

/// `NT_PRSTATUS`.
pub(super) const NT_PRSTATUS_NOTE: u32 = 1;
/// `NT_PRFPREG`.
pub(super) const NT_PRFPREG_NOTE: u32 = 2;

fn get_u32(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn get_u64(b: &[u8], at: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[at..at + 8]);
    u64::from_ne_bytes(w)
}

/// `ptrace_regset`'s checks, then the regset read and cut to what the
/// caller's `len` asks for, which the caller then copies out.
pub(super) fn get(pid: u64, note: u32, len: u64) -> Result<Vec<u8>, i64> {
    let rs = find(pid, note).ok_or(EINVAL)?;
    if len % rs.size as u64 != 0 {
        return Err(EINVAL);
    }
    let len = core::cmp::min(len, rs.bytes() as u64) as usize;
    let mut bytes = read(pid, rs)?;
    bytes.resize(rs.bytes(), 0);
    bytes.truncate(len);
    Ok(bytes)
}

/// `ptrace_regset` for PTRACE_SETREGSET: the checks, then the write of the
/// `len` bytes at `uptr` (cut to the regset). Returns the length used.
pub(super) fn set(pid: u64, note: u32, len: u64, uptr: u64) -> Result<u64, i64> {
    let rs = find(pid, note).ok_or(EINVAL)?;
    if len % rs.size as u64 != 0 {
        return Err(EINVAL);
    }
    let len = core::cmp::min(len, rs.bytes() as u64) as usize;
    write(pid, rs, len, uptr)?;
    Ok(len as u64)
}

/// `copy_from_user` of `len` bytes at `uptr`.
fn copy_in(uptr: u64, len: usize) -> Result<Vec<u8>, i64> {
    let mut buf = alloc::vec![0u8; len];
    // SAFETY: the tracer's user pointer, range-checked by the copy.
    if len != 0 && unsafe { copy_from_user(&mut buf, uptr) }.is_err() {
        return Err(EFAULT);
    }
    Ok(buf)
}

// ── x86_64 ──

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::*;
    use narf_arch::x86_64::segments::{self, UserDesc, USER_DESC_BYTES};
    use narf_arch::x86_64::xsave;

    pub(in crate::ptrace) const NT_PRXFPREG: u32 = 0x46e6_2b7f;
    pub(in crate::ptrace) const NT_386_TLS: u32 = 0x200;
    pub(in crate::ptrace) const NT_386_IOPERM: u32 = 0x201;
    pub(in crate::ptrace) const NT_X86_XSTATE: u32 = 0x202;

    const FP: u64 = xsave::XSAVE_X87;
    const SSE: u64 = xsave::XSAVE_SSE;
    const YMM: u64 = xsave::XSAVE_AVX;
    const PKRU: u64 = xsave::XSAVE_PKRU;
    /// The legacy region and the XSAVE header.
    const FXSAVE_BYTES: usize = 512;
    const XSTATE_BV: usize = 512;
    const HEADER_BYTES: usize = 64;
    /// `sizeof(struct user_i387_ia32_struct)`.
    const I387_BYTES: usize = 108;
    /// `IO_BITMAP_BYTES`: the `ioperm` bitmap, which NARF threads never have.
    const IO_BITMAP_BYTES: usize = 65536 / 8;

    /// Which components a copy of the image takes (`enum xstate_copy_mode`).
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub(crate) enum Mode {
        /// x87 only, for the i387 regset.
        Fp,
        /// The legacy region (`NT_PRFPREG`, `NT_PRXFPREG`, PTRACE_GETFPREGS).
        Fx,
        /// The whole standard-format image (`NT_X86_XSTATE`).
        Xsave,
    }

    /// `fpu_user_cfg.max_size`: the bytes of the standard image of the
    /// components every task has, or 0 without XSAVE.
    fn xstate_size() -> usize {
        match xsave::task_xfeatures() {
            0 => 0,
            mask => xsave::area_size_for_mask(mask),
        }
    }

    pub(in crate::ptrace) fn find(pid: u64, note: u32) -> Option<Regset> {
        let compat = with_row(pid, |row| row.segs.compat)?;
        let (size, n) = match (compat, note) {
            (false, NT_PRSTATUS_NOTE) => (8, core::mem::size_of::<user_regs_struct>() / 8),
            (true, NT_PRSTATUS_NOTE) => (4, 17),
            (false, NT_PRFPREG_NOTE) => (8, FXSAVE_BYTES / 8),
            (true, NT_PRFPREG_NOTE) => (4, I387_BYTES / 4),
            (true, NT_PRXFPREG) => (4, FXSAVE_BYTES / 4),
            (_, NT_X86_XSTATE) => (8, xstate_size() / 8),
            (true, NT_386_TLS) => (USER_DESC_BYTES, 3),
            (false, NT_386_IOPERM) => (8, IO_BITMAP_BYTES / 8),
            (true, NT_386_IOPERM) => (4, IO_BITMAP_BYTES / 4),
            _ => return None,
        };
        Some(Regset { note, size, n })
    }

    /// `x86_task_fpu(target)->fpstate->regs` of a stopped thread, as a copy;
    /// the reset image for one that has none yet.
    fn image(pid: u64) -> Vec<u8> {
        crate::user_task::with_task_fpu(pid_to_tid(pid), |area| area.to_vec()).unwrap_or_else(
            || {
                let mut area = alloc::vec![0u8; xsave::FPU_AREA_SIZE];
                area[0..2].copy_from_slice(&0x037fu16.to_ne_bytes());
                area[24..28].copy_from_slice(&0x1f80u32.to_ne_bytes());
                area
            },
        )
    }

    /// The MXCSR_MASK field of the image: what an FXSAVE or XSAVE of it
    /// stored, or, for an image no save has written yet, the CPU's
    /// (`mxcsr_feature_mask`, which `init_fpstate` holds in Linux).
    fn mxcsr_mask(area: &[u8]) -> u32 {
        match get_u32(area, 28) {
            0 => xsave::mxcsr_feature_mask(),
            mask => mask,
        }
    }

    /// `__copy_xstate_to_uabi_buf`: what a debugger sees of the image `area`,
    /// with the components a mode takes and the init state of those not in
    /// use. PKRU is the thread's (`pkru`, in use or not as `pkru_in_use`
    /// says), which the image may not hold.
    pub(crate) fn uabi(area: &[u8], mode: Mode, pkru: u32, pkru_in_use: bool) -> Vec<u8> {
        let user = xsave::task_xfeatures();
        let size = match mode {
            Mode::Xsave => xstate_size(),
            _ => FXSAVE_BYTES,
        };
        let mut out = alloc::vec![0u8; size];
        if user == 0 {
            // No XSAVE: the FXSAVE image as it is.
            out[..FXSAVE_BYTES].copy_from_slice(&area[..FXSAVE_BYTES]);
            return out;
        }
        let mut xfeatures = get_u64(area, XSTATE_BV)
            & match mode {
                Mode::Fp => FP,
                Mode::Fx => FP | SSE,
                Mode::Xsave => user,
            };
        if mode == Mode::Xsave && user & PKRU != 0 {
            // `XSTATE_BV` as the thread's next XSAVE would have it.
            xfeatures = if pkru_in_use {
                xfeatures | PKRU
            } else {
                xfeatures & !PKRU
            };
        }
        // The init state: FCW 0x37f, MXCSR 0x1f80, the rest 0.
        out[0..2].copy_from_slice(&0x037fu16.to_ne_bytes());
        out[24..28].copy_from_slice(&0x1f80u32.to_ne_bytes());
        out[28..32].copy_from_slice(&mxcsr_mask(area).to_ne_bytes());
        if xfeatures & FP != 0 {
            out[0..24].copy_from_slice(&area[0..24]);
            out[32..160].copy_from_slice(&area[32..160]);
        }
        if xfeatures & (SSE | YMM) != 0 {
            out[24..32].copy_from_slice(&area[24..32]);
        }
        if xfeatures & SSE != 0 {
            out[160..416].copy_from_slice(&area[160..416]);
        }
        if mode != Mode::Xsave {
            return out;
        }
        // `xstate_fx_sw_bytes`: the enabled components (XCR0) at byte 464.
        out[464..472].copy_from_slice(&user.to_ne_bytes());
        out[XSTATE_BV..XSTATE_BV + 8].copy_from_slice(&xfeatures.to_ne_bytes());
        for n in 2..64 {
            if xfeatures & (1 << n) == 0 {
                continue;
            }
            let (off, len) = xsave::component_layout(n);
            if off + len > size || off + len > area.len() {
                continue;
            }
            if 1 << n == PKRU {
                out[off..off + 4].copy_from_slice(&pkru.to_ne_bytes());
            } else {
                out[off..off + len].copy_from_slice(&area[off..off + len]);
            }
        }
        out
    }

    /// `twd_fxsr_to_i387`: the full tag word of the abridged one.
    fn twd_fxsr_to_i387(fx: &[u8]) -> u32 {
        let tos = (u32::from(u16::from_ne_bytes([fx[2], fx[3]])) >> 11) & 7;
        let mut twd = u32::from(fx[4]);
        let mut ret = 0xffff_0000u32;
        for i in 0..8u32 {
            let tag = if twd & 1 != 0 {
                let st = 32 + (((i.wrapping_sub(tos)) & 7) as usize) * 16;
                let exponent = u16::from_ne_bytes([fx[st + 8], fx[st + 9]]) & 0x7fff;
                let significand3 = u16::from_ne_bytes([fx[st + 6], fx[st + 7]]);
                match exponent {
                    0x7fff => 2,
                    0 if fx[st..st + 8].iter().all(|b| *b == 0) => 1,
                    0 => 2,
                    _ if significand3 & 0x8000 != 0 => 0,
                    _ => 2,
                }
            } else {
                3
            };
            ret |= tag << (2 * i);
            twd >>= 1;
        }
        ret
    }

    /// `twd_i387_to_fxsr`.
    fn twd_i387_to_fxsr(twd: u32) -> u8 {
        let mut tmp = !twd & 0xffff;
        tmp = (tmp | (tmp >> 1)) & 0x5555;
        tmp = (tmp | (tmp >> 1)) & 0x3333;
        tmp = (tmp | (tmp >> 2)) & 0x0f0f;
        tmp = (tmp | (tmp >> 4)) & 0x00ff;
        tmp as u8
    }

    /// `__convert_from_fxsr`: the i387 regset of the legacy region `fx`, with
    /// `cs` and `ds` for the selectors 64-bit mode does not save.
    fn i387_of(fx: &[u8], cs: u64, ds: u16) -> [u8; I387_BYTES] {
        let mut env = [0u8; I387_BYTES];
        let cwd = u32::from(u16::from_ne_bytes([fx[0], fx[1]])) | 0xffff_0000;
        let swd = u32::from(u16::from_ne_bytes([fx[2], fx[3]])) | 0xffff_0000;
        env[0..4].copy_from_slice(&cwd.to_ne_bytes());
        env[4..8].copy_from_slice(&swd.to_ne_bytes());
        env[8..12].copy_from_slice(&twd_fxsr_to_i387(fx).to_ne_bytes());
        env[12..16].copy_from_slice(&fx[8..12]); // fip = rip
        env[16..20].copy_from_slice(&(cs as u32).to_ne_bytes()); // fcs
        env[20..24].copy_from_slice(&fx[16..20]); // foo = rdp
        env[24..28].copy_from_slice(&(u32::from(ds) | 0xffff_0000).to_ne_bytes()); // fos
        for i in 0..8 {
            env[28 + i * 10..38 + i * 10].copy_from_slice(&fx[32 + i * 16..42 + i * 16]);
        }
        env
    }

    /// `convert_to_fxsr`: the i387 regset `env` into the legacy region `fx`.
    fn i387_into(fx: &mut [u8], env: &[u8]) {
        fx[0..2].copy_from_slice(&env[0..2]);
        fx[2..4].copy_from_slice(&env[4..6]);
        fx[4] = twd_i387_to_fxsr(get_u32(env, 8));
        fx[6..8].copy_from_slice(&env[18..20]); // fop = fcs >> 16
        fx[8..16].copy_from_slice(&u64::from(get_u32(env, 12)).to_ne_bytes()); // rip = fip
        fx[16..24].copy_from_slice(&u64::from(get_u32(env, 20)).to_ne_bytes()); // rdp = foo
        for i in 0..8 {
            fx[32 + i * 16..42 + i * 16].copy_from_slice(&env[28 + i * 10..38 + i * 10]);
        }
    }

    /// The 32-bit general registers: each `user_regs_struct32` word and the
    /// `user_regs_struct` word it is.
    const REGS32: [usize; 17] = {
        use core::mem::offset_of;
        [
            offset_of!(user_regs_struct, rbx),
            offset_of!(user_regs_struct, rcx),
            offset_of!(user_regs_struct, rdx),
            offset_of!(user_regs_struct, rsi),
            offset_of!(user_regs_struct, rdi),
            offset_of!(user_regs_struct, rbp),
            offset_of!(user_regs_struct, rax),
            offset_of!(user_regs_struct, ds),
            offset_of!(user_regs_struct, es),
            offset_of!(user_regs_struct, fs),
            offset_of!(user_regs_struct, gs),
            offset_of!(user_regs_struct, orig_rax),
            offset_of!(user_regs_struct, rip),
            offset_of!(user_regs_struct, cs),
            offset_of!(user_regs_struct, eflags),
            offset_of!(user_regs_struct, rsp),
            offset_of!(user_regs_struct, ss),
        ]
    };

    pub(in crate::ptrace) fn read(pid: u64, rs: Regset) -> Result<Vec<u8>, i64> {
        let regs = get_tracee_regs(pid).ok_or(ESRCH)?;
        let segs = with_row(pid, |row| row.segs).ok_or(ESRCH)?;
        Ok(match (segs.compat, rs.note) {
            (false, NT_PRSTATUS_NOTE) => bytes_of(&regs).to_vec(),
            (true, NT_PRSTATUS_NOTE) => {
                // `getreg32`: each register's low half.
                let words = bytes_of(&regs);
                REGS32
                    .iter()
                    .flat_map(|off| (get_u64(words, *off) as u32).to_ne_bytes())
                    .collect()
            }
            (false, NT_PRFPREG_NOTE) | (true, NT_PRXFPREG) => {
                uabi(&image(pid), Mode::Fx, segs.pkru, segs.pkru_in_use)
            }
            (true, NT_PRFPREG_NOTE) => {
                let fx = uabi(&image(pid), Mode::Fp, segs.pkru, segs.pkru_in_use);
                i387_of(&fx, regs.cs, segs.ds).to_vec()
            }
            (_, NT_X86_XSTATE) => {
                if xsave::task_xfeatures() == 0 {
                    return Err(ENODEV);
                }
                uabi(&image(pid), Mode::Xsave, segs.pkru, segs.pkru_in_use)
            }
            (true, NT_386_TLS) => segs
                .tls
                .iter()
                .enumerate()
                .flat_map(|(i, desc)| {
                    segments::fill_user_desc((segments::GDT_ENTRY_TLS_MIN + i) as u32, *desc)
                        .to_bytes()
                })
                .collect(),
            // `ioperm_get`: no I/O bitmap.
            (_, NT_386_IOPERM) => return Err(ENXIO),
            _ => return Err(EINVAL),
        })
    }

    /// `xfpregs_set`: the whole legacy region and nothing else, with an MXCSR
    /// the CPU has.
    pub(in crate::ptrace) fn set_fx(pid: u64, new: &[u8]) -> Result<(), i64> {
        if new.len() != FXSAVE_BYTES {
            return Err(EINVAL);
        }
        crate::user_task::with_task_fpu(pid_to_tid(pid), |area| {
            if get_u32(new, 24) & !xsave::mxcsr_feature_mask() != 0 {
                return Err(EINVAL);
            }
            area[..FXSAVE_BYTES].copy_from_slice(new);
            if xsave::task_xfeatures() != 0 {
                let bv = get_u64(area, XSTATE_BV) | FP | SSE;
                area[XSTATE_BV..XSTATE_BV + 8].copy_from_slice(&bv.to_ne_bytes());
            }
            Ok(())
        })
        .unwrap_or(Err(ESRCH))
    }

    /// `copy_uabi_to_xstate` after `xstateregs_set`'s check of the length:
    /// the header must name only enabled user components, in the standard
    /// format, with its reserved bytes 0, and MXCSR must be one the CPU has.
    fn set_xstate(pid: u64, buf: &[u8]) -> Result<(), i64> {
        let user = xsave::task_xfeatures();
        let hdr = &buf[XSTATE_BV..XSTATE_BV + HEADER_BYTES];
        let xfeatures = get_u64(hdr, 0);
        if xfeatures & !user != 0 || get_u64(hdr, 8) != 0 || hdr[16..].iter().any(|b| *b != 0) {
            return Err(EINVAL);
        }
        let mut pkru = None;
        crate::user_task::with_task_fpu(pid_to_tid(pid), |area| {
            if xfeatures & (FP | SSE | YMM) != 0 {
                if get_u32(buf, 24) & !xsave::mxcsr_feature_mask() != 0 {
                    return Err(EINVAL);
                }
                if xfeatures & FP == 0 {
                    area[24..32].copy_from_slice(&buf[24..32]);
                }
            }
            for n in 0..64 {
                if xfeatures & (1 << n) == 0 {
                    continue;
                }
                let (off, len) = xsave::component_layout(n);
                if off + len <= buf.len() && off + len <= area.len() {
                    area[off..off + len].copy_from_slice(&buf[off..off + len]);
                }
                if 1 << n == PKRU {
                    pkru = Some(get_u32(buf, off));
                }
            }
            area[XSTATE_BV..XSTATE_BV + 8].copy_from_slice(&xfeatures.to_ne_bytes());
            Ok(())
        })
        .unwrap_or(Err(ESRCH))?;
        if user & PKRU != 0 {
            // `copy_uabi_to_xstate`: the header's PKRU bit is the image's,
            // and a PKRU it leaves out is 0.
            with_row(pid, |row| {
                row.segs.pkru = pkru.unwrap_or(0);
                row.segs.pkru_in_use = pkru.is_some();
                row.segs.written = true;
            });
        }
        Ok(())
    }

    /// `genregs32_set`: one `putreg32` per word, keeping those before the
    /// first that fails. FS and GS take the base of the descriptor they
    /// name; `eax` and `orig_eax` are ints.
    fn set_regs32(pid: u64, words: &[u8]) -> Result<(), i64> {
        use core::mem::offset_of;
        let mut regs = get_tracee_regs(pid).ok_or(ESRCH)?;
        let (mut forced_tf, segs) = with_row(pid, |row| (row.forced_tf, row.segs)).ok_or(ESRCH)?;
        if forced_tf {
            regs.eflags |= EFLAGS_TF;
        }
        let mut result = Ok(());
        for (i, word) in words.chunks_exact(4).enumerate() {
            let value = get_u32(word, 0);
            let off = REGS32[i];
            let value = if off == offset_of!(user_regs_struct, rax)
                || off == offset_of!(user_regs_struct, orig_rax)
            {
                value as i32 as i64 as u64
            } else {
                u64::from(value)
            };
            result = putreg(&mut regs, &mut forced_tf, off, value);
            if result.is_err() {
                break;
            }
            if off == offset_of!(user_regs_struct, fs) {
                regs.fs_base = segs.base_of(value as u16);
            } else if off == offset_of!(user_regs_struct, gs) {
                regs.gs_base = segs.base_of(value as u16);
            }
        }
        if !commit_tracee_regs(pid, regs, forced_tf) {
            return Err(ESRCH);
        }
        result
    }

    pub(in crate::ptrace) fn write(pid: u64, rs: Regset, len: usize, uptr: u64) -> Result<(), i64> {
        let compat = with_row(pid, |row| row.segs.compat).ok_or(ESRCH)?;
        match (compat, rs.note) {
            (false, NT_PRSTATUS_NOTE) => {
                let buf = copy_in(uptr, len)?;
                let words: Vec<u64> = buf.chunks_exact(8).map(|w| get_u64(w, 0)).collect();
                put_tracee_regs(pid, 0, &words)
            }
            (true, NT_PRSTATUS_NOTE) => set_regs32(pid, &copy_in(uptr, len)?),
            (false, NT_PRFPREG_NOTE) | (true, NT_PRXFPREG) => {
                if len != FXSAVE_BYTES {
                    return Err(EINVAL);
                }
                set_fx(pid, &copy_in(uptr, len)?)
            }
            (true, NT_PRFPREG_NOTE) => {
                // `fpregs_set`: the whole regset.
                if len != I387_BYTES {
                    return Err(EINVAL);
                }
                let env = copy_in(uptr, len)?;
                crate::user_task::with_task_fpu(pid_to_tid(pid), |area| {
                    i387_into(area, &env);
                    if xsave::task_xfeatures() != 0 {
                        let bv = get_u64(area, XSTATE_BV) | FP;
                        area[XSTATE_BV..XSTATE_BV + 8].copy_from_slice(&bv.to_ne_bytes());
                    }
                })
                .ok_or(ESRCH)
            }
            (_, NT_X86_XSTATE) => {
                if xsave::task_xfeatures() == 0 {
                    return Err(ENODEV);
                }
                // A whole standard-format image, or EFAULT.
                if len != xstate_size() {
                    return Err(EFAULT);
                }
                set_xstate(pid, &copy_in(uptr, len)?)
            }
            (true, NT_386_TLS) => {
                // `regset_tls_set`: each descriptor valid, from slot 12 on.
                let buf = copy_in(uptr, len)?;
                let mut descs = Vec::new();
                for raw in buf.chunks_exact(USER_DESC_BYTES) {
                    let mut b = [0u8; USER_DESC_BYTES];
                    b.copy_from_slice(raw);
                    let info = UserDesc::from_bytes(b);
                    if !segments::tls_desc_okay(&info) {
                        return Err(EINVAL);
                    }
                    descs.push(desc_for(&info));
                }
                with_row(pid, |row| {
                    for (slot, desc) in row.segs.tls.iter_mut().zip(descs) {
                        *slot = desc;
                    }
                    row.segs.written = true;
                })
                .ok_or(ESRCH)
            }
            // No `.set`.
            (_, NT_386_IOPERM) => Err(EOPNOTSUPP),
            _ => Err(EINVAL),
        }
    }

    /// `set_tls_desc`'s descriptor: empty for either "no segment" spelling.
    fn desc_for(info: &UserDesc) -> u64 {
        if segments::ldt_empty(info) || segments::ldt_zero(info) {
            0
        } else {
            segments::fill_ldt(info)
        }
    }

    /// PTRACE_GETFPREGS (`REGSET64_FP` of the tracer's own view).
    pub(in crate::ptrace) fn get_fpregs(pid: u64, data: u64) -> SyscallReturn {
        let Some(segs) = with_row(pid, |row| row.segs) else {
            return errno_ret(ESRCH);
        };
        let fx = uabi(&image(pid), Mode::Fx, segs.pkru, segs.pkru_in_use);
        // SAFETY: the tracer's user pointer, range-checked by the copy.
        match unsafe { copy_to_user(data, &fx) } {
            Ok(_) => ok(0),
            Err(_) => errno_ret(EFAULT),
        }
    }

    /// PTRACE_SETFPREGS (`xfpregs_set` of all 512 bytes).
    pub(in crate::ptrace) fn set_fpregs(pid: u64, data: u64) -> SyscallReturn {
        match copy_in(data, FXSAVE_BYTES).and_then(|fx| set_fx(pid, &fx)) {
            Ok(()) => ok(0),
            Err(e) => errno_ret(e),
        }
    }

    /// PTRACE_GET_THREAD_AREA (`do_get_thread_area(child, addr, data)`).
    pub(in crate::ptrace) fn get_thread_area(pid: u64, addr: u64, data: u64) -> SyscallReturn {
        let idx = addr as i32;
        if idx < 0 {
            return errno_ret(EIO);
        }
        let idx = idx as usize;
        if !(segments::GDT_ENTRY_TLS_MIN..=segments::GDT_ENTRY_TLS_MAX).contains(&idx) {
            return errno_ret(EINVAL);
        }
        let Some(tls) = with_row(pid, |row| row.segs.tls) else {
            return errno_ret(ESRCH);
        };
        let info = segments::fill_user_desc(idx as u32, tls[idx - segments::GDT_ENTRY_TLS_MIN]);
        // SAFETY: the tracer's user pointer, range-checked by the copy.
        match unsafe { copy_to_user(data, &info.to_bytes()) } {
            Ok(_) => ok(0),
            Err(_) => errno_ret(EFAULT),
        }
    }

    /// PTRACE_SET_THREAD_AREA (`do_set_thread_area(child, addr, data, 0)`):
    /// a valid descriptor in slot `addr`, and the base of FS or GS where the
    /// thread's selector names it.
    pub(in crate::ptrace) fn set_thread_area(pid: u64, addr: u64, data: u64) -> SyscallReturn {
        let idx = addr as i32;
        if idx < 0 {
            return errno_ret(EIO);
        }
        let mut raw = [0u8; USER_DESC_BYTES];
        // SAFETY: the tracer's user pointer, range-checked by the copy.
        if unsafe { copy_from_user(&mut raw, data) }.is_err() {
            return errno_ret(EFAULT);
        }
        let info = UserDesc::from_bytes(raw);
        if !segments::tls_desc_okay(&info) {
            return errno_ret(EINVAL);
        }
        let idx = idx as usize;
        if !(segments::GDT_ENTRY_TLS_MIN..=segments::GDT_ENTRY_TLS_MAX).contains(&idx) {
            return errno_ret(EINVAL);
        }
        let modified = ((idx << 3) | 3) as u16;
        let set = with_row(pid, |row| {
            row.segs.tls[idx - segments::GDT_ENTRY_TLS_MIN] = desc_for(&info);
            if row.segs.fs == modified {
                row.segs.fs_base = u64::from(info.base_addr);
            }
            if row.segs.gs == modified {
                row.segs.gs_base = u64::from(info.base_addr);
            }
            row.segs.written = true;
        });
        match set {
            Some(()) => ok(0),
            None => errno_ret(ESRCH),
        }
    }

    /// PTRACE_ARCH_PRCTL (`do_arch_prctl_64(child, data, addr)`): the FS and
    /// GS bases of the thread. Setting one makes its selector 0; reading one
    /// writes it to the tracer's `arg2`.
    pub(in crate::ptrace) fn arch_prctl(pid: u64, option: u64, arg2: u64) -> SyscallReturn {
        const ARCH_SET_GS: u64 = 0x1001;
        const ARCH_SET_FS: u64 = 0x1002;
        const ARCH_GET_FS: u64 = 0x1003;
        const ARCH_GET_GS: u64 = 0x1004;
        let Some(segs) = with_row(pid, |row| row.segs) else {
            return errno_ret(ESRCH);
        };
        match option {
            ARCH_SET_FS | ARCH_SET_GS => {
                if arg2 >= TASK_SIZE_MAX {
                    return errno_ret(EPERM);
                }
                with_row(pid, |row| {
                    if option == ARCH_SET_FS {
                        row.segs.fs = 0;
                        row.segs.fs_base = arg2;
                    } else {
                        row.segs.gs = 0;
                        row.segs.gs_base = arg2;
                    }
                    row.segs.written = true;
                });
                ok(0)
            }
            ARCH_GET_FS | ARCH_GET_GS => {
                let base = if option == ARCH_GET_FS {
                    segs.fs_base
                } else {
                    segs.gs_base
                };
                // SAFETY: the tracer's user pointer, range-checked by the copy.
                match unsafe { copy_to_user(arg2, &base.to_ne_bytes()) } {
                    Ok(_) => ok(0),
                    Err(_) => errno_ret(EFAULT),
                }
            }
            _ => errno_ret(EINVAL),
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub(super) use x86::*;
#[cfg(target_arch = "x86_64")]
pub(crate) use x86::{uabi, Mode};

// ── arm64 ──

#[cfg(not(target_arch = "x86_64"))]
mod arm64 {
    use super::*;

    pub(in crate::ptrace) const NT_ARM_TLS: u32 = 0x401;
    pub(in crate::ptrace) const NT_ARM_SYSTEM_CALL: u32 = 0x404;
    pub(in crate::ptrace) const NT_ARM_PAC_MASK: u32 = 0x406;
    pub(in crate::ptrace) const NT_ARM_PAC_ENABLED_KEYS: u32 = 0x40a;
    /// `sizeof(struct user_fpsimd_state)`: V0..V31, FPSR, FPCR, 8 reserved
    /// bytes.
    const FPSIMD_BYTES: usize = 528;
    /// `HWCAP_PACA`: the CPU has address authentication.
    const HWCAP_PACA: u64 = 1 << 30;

    /// The regsets of Linux's `aarch64_regsets` that NARF has. The SVE, SME,
    /// FPMR, POE and GCS ones answer EINVAL, as Linux does on a CPU without
    /// the feature, and NARF has no tagged-address ABI and no per-task
    /// pointer-authentication keys, which Linux builds without: EINVAL too.
    pub(in crate::ptrace) fn find(_pid: u64, note: u32) -> Option<Regset> {
        let (size, n) = match note {
            NT_PRSTATUS_NOTE => (8, core::mem::size_of::<user_regs_struct>() / 8),
            NT_PRFPREG_NOTE => (4, FPSIMD_BYTES / 4),
            NT_ARM_TLS => (8, 2),
            NT_ARM_SYSTEM_CALL => (4, 1),
            NT_ARM_PAC_MASK => (8, 2),
            NT_ARM_PAC_ENABLED_KEYS => (8, 1),
            // `struct user_hwdebug_state`, in words.
            super::hwdebug::NT_ARM_HW_BREAK | super::hwdebug::NT_ARM_HW_WATCH => {
                (4, super::hwdebug::HWDEBUG_BYTES / 4)
            }
            _ => return None,
        };
        Some(Regset { note, size, n })
    }

    /// `system_supports_address_auth()`.
    fn pauth() -> bool {
        crate::hwcap::hwcaps().0 & HWCAP_PACA != 0
    }

    /// `user_fpsimd_state` of a trap's FP/SIMD image (Q0..Q31, then FPCR and
    /// FPSR as 64-bit words).
    fn fpsimd_of(fp: &[u8]) -> [u8; FPSIMD_BYTES] {
        let mut out = [0u8; FPSIMD_BYTES];
        out[..512].copy_from_slice(&fp[..512]);
        out[512..516].copy_from_slice(&fp[520..524]); // fpsr
        out[516..520].copy_from_slice(&fp[512..516]); // fpcr
        out
    }

    /// The trap's FP/SIMD image of `user_fpsimd_state` `st`.
    fn fp_of(st: &[u8]) -> [u8; crate::syscall::USER_FP_BYTES] {
        let mut fp = [0u8; crate::syscall::USER_FP_BYTES];
        fp[..512].copy_from_slice(&st[..512]);
        fp[512..516].copy_from_slice(&st[516..520]);
        fp[520..524].copy_from_slice(&st[512..516]);
        fp
    }

    fn fp_image(pid: u64) -> Result<[u8; crate::syscall::USER_FP_BYTES], i64> {
        with_row(pid, |row| {
            row.fp
                .as_deref()
                .copied()
                .unwrap_or([0; crate::syscall::USER_FP_BYTES])
        })
        .ok_or(ESRCH)
    }

    pub(in crate::ptrace) fn read(pid: u64, rs: Regset) -> Result<Vec<u8>, i64> {
        Ok(match rs.note {
            NT_PRSTATUS_NOTE => bytes_of(&get_tracee_regs(pid).ok_or(ESRCH)?).to_vec(),
            NT_PRFPREG_NOTE => fpsimd_of(&fp_image(pid)?).to_vec(),
            // `tls_get`: TPIDR_EL0, and TPIDR2_EL0, which needs SME.
            NT_ARM_TLS => {
                let tp = with_row(pid, |row| row.segs.tp_value).ok_or(ESRCH)?;
                let mut out = tp.to_ne_bytes().to_vec();
                out.extend_from_slice(&[0; 8]);
                out
            }
            // `system_call_get`: `syscallno`, an int.
            NT_ARM_SYSTEM_CALL => {
                let nr = with_row(pid, |row| row.view.orig).ok_or(ESRCH)?;
                (nr as i32).to_ne_bytes().to_vec()
            }
            // `pac_mask_get`: the PAC bits of a 48-bit user address.
            NT_ARM_PAC_MASK => {
                if !pauth() {
                    return Err(EINVAL);
                }
                let mask: u64 = 0x007f_0000_0000_0000;
                let mut out = mask.to_ne_bytes().to_vec();
                out.extend_from_slice(&mask.to_ne_bytes());
                out
            }
            // `pac_enabled_keys_get`: NARF enables no key (SCTLR_EL1.En*).
            NT_ARM_PAC_ENABLED_KEYS => {
                if !pauth() {
                    return Err(EINVAL);
                }
                0u64.to_ne_bytes().to_vec()
            }
            // `hw_break_get`.
            super::hwdebug::NT_ARM_HW_BREAK | super::hwdebug::NT_ARM_HW_WATCH => {
                with_row(pid, |_| ()).ok_or(ESRCH)?;
                let watch = rs.note == super::hwdebug::NT_ARM_HW_WATCH;
                super::hwdebug::get(pid_to_tid(pid), watch)
            }
            _ => return Err(EINVAL),
        })
    }

    pub(in crate::ptrace) fn write(pid: u64, rs: Regset, len: usize, uptr: u64) -> Result<(), i64> {
        match rs.note {
            NT_PRSTATUS_NOTE => put_tracee_regs(pid, 0, &copy_in(uptr, len)?),
            // `fpr_set`: the bytes given over the state as it is.
            NT_PRFPREG_NOTE => {
                let mut st = fpsimd_of(&fp_image(pid)?);
                st[..len].copy_from_slice(&copy_in(uptr, len)?);
                let fp = fp_of(&st);
                with_row(pid, |row| {
                    row.fp = Some(alloc::boxed::Box::new(fp));
                    row.fp_written = true;
                })
                .ok_or(ESRCH)
            }
            NT_ARM_TLS => {
                let buf = copy_in(uptr, len)?;
                if len >= 8 {
                    with_row(pid, |row| {
                        row.segs.tp_value = get_u64(&buf, 0);
                        row.segs.written = true;
                    })
                    .ok_or(ESRCH)?;
                }
                Ok(())
            }
            // `system_call_set`: the system call the thread makes, an int.
            NT_ARM_SYSTEM_CALL => {
                let buf = copy_in(uptr, len)?;
                if len == 4 {
                    with_row(pid, |row| {
                        row.view.orig = get_u32(&buf, 0) as i32 as i64 as u64;
                    })
                    .ok_or(ESRCH)?;
                }
                Ok(())
            }
            // No `.set`.
            NT_ARM_PAC_MASK => Err(EOPNOTSUPP),
            // `ptrauth_set_enabled_keys`: NARF cannot enable a key per task,
            // so only no key is a state it can take.
            NT_ARM_PAC_ENABLED_KEYS => {
                if !pauth() {
                    return Err(EINVAL);
                }
                let buf = copy_in(uptr, len)?;
                if len == 8 && get_u64(&buf, 0) != 0 {
                    return Err(EINVAL);
                }
                Ok(())
            }
            // `hw_break_set`: what slots it gave before an error keep it.
            super::hwdebug::NT_ARM_HW_BREAK | super::hwdebug::NT_ARM_HW_WATCH => {
                let buf = copy_in(uptr, len)?;
                with_row(pid, |_| ()).ok_or(ESRCH)?;
                let watch = rs.note == super::hwdebug::NT_ARM_HW_WATCH;
                let rc = super::hwdebug::set(pid_to_tid(pid), watch, &buf);
                with_row(pid, |row| row.debug_written = true);
                rc
            }
            _ => Err(EINVAL),
        }
    }

    /// PTRACE_PEEKMTETAGS and PTRACE_POKEMTETAGS (`mte_ptrace_copy_tags`):
    /// EIO without MTE; the iovec, or EFAULT; then the tags of the pages of a
    /// PROT_MTE mapping, which NARF does not make: a range of none is EIO,
    /// one of no bytes EFAULT (`__access_remote_tags`).
    pub(in crate::ptrace) fn mte_tags(data: u64) -> SyscallReturn {
        const HWCAP2_MTE: u64 = 1 << 18;
        const TASK_SIZE: u64 = 1 << 48;
        if crate::hwcap::hwcaps().1 & HWCAP2_MTE == 0 {
            return errno_ret(EIO);
        }
        let mut iov = [0u64; 2];
        // SAFETY: the tracer's user pointer, range-checked by the copy.
        if unsafe { copy_from_user(bytes_of_mut(&mut iov), data) }.is_err() {
            return errno_ret(EFAULT);
        }
        if iov[1] == 0 || iov[0].checked_add(iov[1]).is_none_or(|end| end > TASK_SIZE) {
            return errno_ret(EFAULT);
        }
        errno_ret(EIO)
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub(super) use arm64::*;
