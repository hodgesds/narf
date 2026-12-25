// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Virtual-console keyboard/font ioctls and the `/dev/vcs*` nodes.
//!
//! `systemd-vconsole-setup` (and `loadkeys`, `setfont`, `kbd_mode`) walk a
//! VT like this on Linux (`src/vconsole/vconsole-setup.c`):
//!
//! 1. `access("/dev/vcsN")` — is VT N allocated? NARF had no `/dev/vcs*`
//!    at all, so every VT looked unallocated and vconsole-setup exited 1
//!    with "No virtual console that can be configured found: No such file
//!    or directory".
//! 2. `KDGKBMODE` must be `K_XLATE` or `K_UNICODE` (else the VT belongs to
//!    an X server). NARF answered 0 (`K_RAW`).
//! 3. `KDSKBMODE`, then `loadkeys -C /dev/ttyN`: `KDGKBTYPE` (`KB_101`,
//!    else "Couldn't get a file descriptor referring to the console"),
//!    `KDSKBENT` for every key, `KDSKBSENT`, `KDSKBDIACRUC`.
//! 4. `KDFONTOP(KD_FONT_OP_GET)` decides whether the console driver has a
//!    font at all; `ENOSYS` (a console driver without `con_font_get`, e.g.
//!    dummycon) makes vconsole-setup skip the font instead of failing.
//!
//! References: `drivers/tty/vt/vt_ioctl.c::vt_k_ioctl`,
//! `drivers/tty/vt/keyboard.c` (`vt_do_*`), `drivers/tty/vt/vt.c::
//! con_font_op`, `drivers/tty/vt/vc_screen.c`.
//!
//! LINUX-GAP: NARF's console driver has no loadable font, so every font
//! operation ends where dummycon's does (-ENOSYS). `/dev/vcs*` show the text the
//! framebuffer console keeps for each VT, and are empty without one. They send no
//! `SIGIO`.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::console_tty::{is_callers_ctty, vt_perm, TtyPort};
use crate::uaccess::{copy_in, copy_out};
use crate::{FileOps, FileType, FsError, FsFuture, Mode, Stat};
use narf_input::evdev::{DeviceNode, EventType, KeymapSelector, ROUTER};

pub(crate) const KDGETLED: u32 = 0x4B31;
pub(crate) const KDSETLED: u32 = 0x4B32;
pub(crate) const KDGKBTYPE: u32 = 0x4B33;
pub(crate) const KDGKBENT: u32 = 0x4B46;
pub(crate) const KDSKBENT: u32 = 0x4B47;
pub(crate) const KDGKBSENT: u32 = 0x4B48;
pub(crate) const KDSKBSENT: u32 = 0x4B49;
pub(crate) const KDGKBDIACR: u32 = 0x4B4A;
pub(crate) const KDSKBDIACR: u32 = 0x4B4B;
const KDGETKEYCODE: u32 = 0x4B4C;
const KDSETKEYCODE: u32 = 0x4B4D;
const KDKBDREP: u32 = 0x4B52;
pub(crate) const KDGKBMETA: u32 = 0x4B62;
pub(crate) const KDSKBMETA: u32 = 0x4B63;
pub(crate) const KDGKBLED: u32 = 0x4B64;
pub(crate) const KDSKBLED: u32 = 0x4B65;
pub(crate) const KDFONTOP: u32 = 0x4B72;
pub(crate) const KDGKBDIACRUC: u32 = 0x4BFA;
pub(crate) const KDSKBDIACRUC: u32 = 0x4BFB;

/// `VT_RESIZE`, `VT_RESIZEX`, `VT_WAITEVENT`.
const VT_RESIZE: u32 = 0x5609;
const VT_RESIZEX: u32 = 0x560A;
pub(crate) const VT_WAITEVENT: u32 = 0x560E;
/// `VT_GETHIFONTMASK`, `VT_SETACTIVATE`, `VT_GETCONSIZECSRPOS`.
const VT_GETHIFONTMASK: u32 = 0x560D;
const VT_SETACTIVATE: u32 = 0x560F;
const VT_GETCONSIZECSRPOS: u32 = 0x8008_5610;
/// `KIOCSOUND`, `KDMKTONE`.
const KIOCSOUND: u32 = 0x4B2F;
const KDMAPDISP: u32 = 0x4B3C;
const KDUNMAPDISP: u32 = 0x4B3D;
const KDMKTONE: u32 = 0x4B30;
const TIOCLINUX: u32 = 0x541C;

/// `KB_101`.
const KB_101: u8 = 0x02;
/// `CAP_SYS_TTY_CONFIG`, `CAP_SYS_ADMIN`.
const CAP_SYS_TTY_CONFIG: u32 = 26;
const CAP_SYS_ADMIN: u32 = 21;
/// `KD_FONT_OP_*`.
const KD_FONT_OP_SET: u32 = 0;
const KD_FONT_OP_GET: u32 = 1;
const KD_FONT_OP_SET_DEFAULT: u32 = 2;
const KD_FONT_OP_COPY: u32 = 3;
const KD_FONT_OP_SET_TALL: u32 = 4;
const KD_FONT_OP_GET_TALL: u32 = 5;
/// `vt.c`: `max_font_width` / `_height` / `_glyphs`.
const MAX_FONT_WIDTH: u32 = 64;
const MAX_FONT_HEIGHT: u32 = 128;
const MAX_FONT_GLYPHS: u32 = 512;

/// `conv_8bit_to_uni` / `conv_uni_to_8bit` over the default (identity)
/// user map. LINUX-GAP: `PIO_UNISCRNMAP` is not modelled, so the user map
/// never changes.
fn conv_uni_to_8bit(uni: u32) -> u8 {
    if uni < 0x100 {
        uni as u8
    } else {
        0xFF // (unsigned char)-1
    }
}

/// More of `vt_ioctl` and `vt_k_ioctl`, on `vt` through a file of `port`.
fn vt_screen_ioctl(port: &TtyPort, vt: u32, cmd: u32, arg: usize) -> Result<u64, FsError> {
    match cmd {
        // `kd_mksound` on a machine without a speaker.
        KIOCSOUND | KDMKTONE | VT_SETACTIVATE | VT_RESIZE | VT_RESIZEX if !vt_perm(port) => {
            Err(FsError::OperationNotPermitted)
        }
        KIOCSOUND | KDMKTONE => Ok(0),
        // `struct vt_setactivate { unsigned int console; struct vt_mode mode; }`.
        VT_SETACTIVATE => {
            let mut raw = [0u8; 12];
            // SAFETY: `arg` is the caller's `struct vt_setactivate *`.
            unsafe { copy_in(arg, &mut raw)? };
            let console = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
            if !(1..=crate::vt::MAX_VT).contains(&console) {
                return Err(FsError::NoDeviceAddress);
            }
            let signal = |at: usize| i16::from_ne_bytes([raw[at], raw[at + 1]]);
            let mode = crate::vt::VtMode {
                mode: raw[4],
                waitv: raw[5],
                relsig: signal(6),
                acqsig: signal(8),
                frsig: 0,
            };
            // Any mode will do here, unlike for VT_SETMODE.
            crate::vt::set_any_mode(console, mode);
            crate::vt::activate(console)
                .map(|()| 0)
                .map_err(|()| FsError::InvalidData)
        }
        // `struct vt_sizes { __u16 v_rows, v_cols, v_scrollsize; }`, of which the
        // last is not read.
        VT_RESIZE => {
            let mut raw = [0u8; 4];
            // SAFETY: `arg` is the caller's `struct vt_sizes *`.
            unsafe { copy_in(arg, &mut raw)? };
            let [rows, cols] = [0, 2].map(|at| u16::from_ne_bytes([raw[at], raw[at + 1]]));
            crate::vt::resize_all(cols, rows).map(|()| 0)
        }
        VT_RESIZEX => {
            let mut raw = [0u8; 12];
            // SAFETY: `arg` is the caller's `struct vt_consize *`.
            unsafe { copy_in(arg, &mut raw)? };
            let field = |i: usize| u16::from_ne_bytes([raw[2 * i], raw[2 * i + 1]]);
            let (cols, rows) = consize([0, 1, 2, 3, 4, 5].map(field))?;
            crate::vt::resize_all(cols, rows).map(|()| 0)
        }
        // Fonts have at most 256 characters.
        VT_GETHIFONTMASK => {
            // SAFETY: `arg` is the caller's `unsigned short *`.
            unsafe { copy_out(arg, &0u16.to_ne_bytes())? };
            Ok(0)
        }
        // `struct vt_consizecsrpos { __u16 con_rows, con_cols, csr_row, csr_col; }`.
        VT_GETCONSIZECSRPOS => {
            let (cols, rows, (x, y)) = match narf_console::vt_text(vt) {
                Some(text) => (text.cols, text.rows, text.cursor),
                None => {
                    let size = port.winsize();
                    (u32::from(size.cols), u32::from(size.rows), (0, 0))
                }
            };
            let mut raw = [0u8; 8];
            for (field, value) in raw.chunks_exact_mut(2).zip([rows, cols, y, x]) {
                field.copy_from_slice(&(value as u16).to_ne_bytes());
            }
            // SAFETY: `arg` is the caller's `struct vt_consizecsrpos *`.
            unsafe { copy_out(arg, &raw)? };
            Ok(0)
        }
        TIOCLINUX => tioclinux(port, arg),
        KDGETKEYCODE | KDSETKEYCODE | KDKBDREP => keyboard_device_ioctl(cmd, arg),
        // "This could be easily finished."
        KDMAPDISP | KDUNMAPDISP => Err(FsError::InvalidData),
        _ => Err(FsError::Unsupported),
    }
}

/// `vt_resizex`: the columns and rows that a `struct vt_consize` asks for, which has
/// rows, columns, the lines of the screen and of a character, and the pixel columns
/// of both. The framebuffer console knows its screen and its font, so the lines and
/// pixels only have to agree with the rest.
fn consize(raw: [u16; 6]) -> Result<(u16, u16), FsError> {
    let [rows, cols, lines, char_lines, width, char_width] = raw;
    let agree = |asked: u16, whole: u16, part: u16| {
        let fits = whole / part;
        if asked != fits && asked != 0 {
            return Err(FsError::InvalidData);
        }
        Ok(fits)
    };
    let rows = if char_lines != 0 {
        agree(rows, lines, char_lines)?
    } else {
        rows
    };
    let cols = if width != 0 && char_width != 0 {
        agree(cols, width, char_width)?
    } else {
        cols
    };
    if char_lines > 32 {
        return Err(FsError::InvalidData);
    }
    Ok((cols, rows))
}

/// `VT_WAITEVENT`: `struct vt_event { unsigned int event, oldev, newev, pad[4]; }`.
pub(crate) async fn wait_event_ioctl(arg: usize) -> Result<u64, FsError> {
    let mut raw = [0u8; 28];
    // SAFETY: `arg` is the caller's `struct vt_event *`.
    unsafe { copy_in(arg, &mut raw)? };
    let mask = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let event = crate::vt::wait_event(mask).await?;
    for (field, value) in raw.chunks_exact_mut(4).zip(event) {
        field.copy_from_slice(&value.to_ne_bytes());
    }
    // SAFETY: the same structure.
    unsafe { copy_out(arg, &raw)? };
    Ok(0)
}

/// `kbd_match`: the devices that type on a VT, or beep.
fn keyboards() -> impl Iterator<Item = Arc<DeviceNode>> {
    /// `BTN_MISC`, the first code that is no key's.
    const BTN_MISC: u16 = 0x100;
    /// `KEY_BRL_DOT1` to `KEY_BRL_DOT10`.
    const BRAILLE: core::ops::RangeInclusive<u16> = 0x1f1..=0x1fa;
    ROUTER.nodes().into_iter().filter(|node| {
        node.caps.evbit & (1 << (EventType::Snd as u16)) != 0
            || (0..BTN_MISC)
                .chain(BRAILLE)
                .any(|code| node.caps.keybit.get(code))
    })
}

/// `KDGETKEYCODE` and `KDSETKEYCODE` (`struct kbkeycode { unsigned int scancode,
/// keycode; }`): the first keyboard that knows the scancode answers. `KDKBDREP`
/// (`struct kbd_repeat { int delay, period; }`): set the values that are more than 0
/// on every keyboard that repeats, and answer with those of the last.
fn keyboard_device_ioctl(cmd: u32, arg: usize) -> Result<u64, FsError> {
    if cmd == KDKBDREP && !crate::caller_capable(CAP_SYS_TTY_CONFIG) {
        return Err(FsError::OperationNotPermitted);
    }
    let mut raw = [0u8; 8];
    // SAFETY: `arg` is the caller's structure of two 32-bit numbers.
    unsafe { copy_in(arg, &mut raw)? };
    let number = |at: usize| u32::from_ne_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
    let (first, second) = (number(0), number(4));
    let by_scancode = KeymapSelector::Scancode(first);
    match cmd {
        KDGETKEYCODE => {
            // `-ENODEV` without a keyboard, `-EINVAL` if none has the scancode.
            let mut error = FsError::NoDevice;
            for node in keyboards() {
                if let Some((_, entry)) = node.keymap_entry(by_scancode) {
                    let keycode = u32::from(entry.keycode).to_ne_bytes();
                    // SAFETY: the second field of the same structure.
                    unsafe { copy_out(arg.wrapping_add(4), &keycode)? };
                    return Ok(0);
                }
                error = FsError::InvalidData;
            }
            Err(error)
        }
        KDSETKEYCODE => {
            // Having the terminal is not enough (`vt_k_ioctl`).
            if !crate::caller_capable(CAP_SYS_TTY_CONFIG) {
                return Err(FsError::OperationNotPermitted);
            }
            let keycode = u16::try_from(second).unwrap_or(u16::MAX);
            let mut error = FsError::NoDevice;
            for node in keyboards() {
                if node.set_keycode(by_scancode, keycode) {
                    return Ok(0);
                }
                error = FsError::InvalidData;
            }
            Err(error)
        }
        _ => {
            let set = |new: u32, old: u32| if (new as i32) > 0 { new } else { old };
            let mut now = [0u32; 2];
            for node in keyboards() {
                if node.caps.evbit & (1 << (EventType::Rep as u16)) == 0 {
                    continue;
                }
                // The rate of one that a client has to itself is that client's.
                if !node.is_grabbed() {
                    let [delay, period] = node.rep();
                    node.set_rep(set(first, delay), set(second, period));
                }
                now = node.rep();
            }
            let mut raw = [0u8; 8];
            raw[..4].copy_from_slice(&now[0].to_ne_bytes());
            raw[4..].copy_from_slice(&now[1].to_ne_bytes());
            // SAFETY: the caller's structure again.
            unsafe { copy_out(arg, &raw)? };
            Ok(0)
        }
    }
}

/// `tioclinux`: what the byte at `arg` says.
///
/// There is never a selection, so there is nothing to paste, and the console keeps
/// no lines to scroll back to, as fbcon.
///
/// LINUX-GAP: TIOCL_SETSEL, TIOCL_SELLOADLUT, TIOCL_SETKMSGREDIRECT and
/// TIOCL_BLANKSCREEN are -EINVAL, and the screen is never blank.
fn tioclinux(port: &TtyPort, arg: usize) -> Result<u64, FsError> {
    if !is_callers_ctty(port) && !crate::caller_capable(CAP_SYS_ADMIN) {
        return Err(FsError::OperationNotPermitted);
    }
    let mut code = [0u8; 1];
    // SAFETY: `arg` is the caller's `char *`.
    unsafe { copy_in(arg, &mut code)? };
    let read = |at: usize, buf: &mut [u8]| {
        // SAFETY: the parameter is in the same structure of the caller's.
        unsafe { copy_in(arg.wrapping_add(at), buf) }
    };
    let answer = match code[0] {
        // TIOCL_PASTESEL, TIOCL_SELLOADLUT, TIOCL_SETKMSGREDIRECT.
        3 | 5 | 11 if !crate::caller_capable(CAP_SYS_ADMIN) => {
            return Err(FsError::OperationNotPermitted);
        }
        3 => return Ok(0),
        // TIOCL_SETVESABLANK, TIOCL_SCROLLCONSOLE.
        10 => return read(1, &mut [0; 1]).map(|_| 0),
        13 => return read(4, &mut [0; 4]).map(|_| 0),
        // TIOCL_GETSHIFTSTATE.
        6 => crate::vt::shift_state(),
        // TIOCL_GETMOUSEREPORTING, TIOCL_GETKMSGREDIRECT: neither is on.
        7 | 17 => 0,
        // TIOCL_GETFGCONSOLE counts from 0.
        12 => return Ok(u64::from(crate::vt::active_vt() - 1)),
        // TIOCL_UNBLANKSCREEN, TIOCL_BLANKEDSCREEN, TIOCL_GETBRACKETEDPASTE.
        4 | 15 | 16 => return Ok(0),
        _ => return Err(FsError::InvalidData),
    };
    // SAFETY: the answer goes where the subcode was.
    unsafe { copy_out(arg, &[answer])? };
    Ok(0)
}

/// The KD* ioctls `vt_k_ioctl` routes to `keyboard.c` and `con_font_op`, on
/// `vt` through a file of `port`.
pub(crate) fn vt_keyboard_ioctl(
    port: &TtyPort,
    vt: u32,
    cmd: u32,
    arg: usize,
) -> Result<u64, FsError> {
    match cmd {
        // "this is naïve." — `put_user(KB_101, (char __user *)arg)`.
        KDGKBTYPE => {
            // SAFETY: `arg` is the caller's `char *`.
            unsafe { copy_out(arg, &[KB_101])? };
            Ok(0)
        }
        KDGKBMETA => {
            let v = (crate::vt::kbd_meta(vt) as i32).to_ne_bytes();
            // SAFETY: `arg` is the caller's `int *`.
            unsafe { copy_out(arg, &v)? };
            Ok(0)
        }
        // `vt_do_kdskbmeta` — no `perm` check in Linux either.
        KDSKBMETA => crate::vt::set_kbd_meta(vt, arg as u32)
            .map(|()| 0)
            .map_err(|()| FsError::InvalidData),
        // `vt_do_kdskled`: the lock flags of the VT, and the lamps.
        KDGKBLED | KDGETLED => {
            let flags = if cmd == KDGKBLED {
                crate::vt::kbd_lock_flags(vt)
            } else {
                crate::vt::kbd_lamps()
            };
            // SAFETY: `arg` is the caller's `char *`.
            unsafe { copy_out(arg, &[flags])? };
            Ok(0)
        }
        KDSKBLED | KDSETLED if !vt_perm(port) => Err(FsError::OperationNotPermitted),
        KDSKBLED => crate::vt::set_kbd_lock_flags(vt, arg)
            .map(|()| 0)
            .map_err(|()| FsError::InvalidData),
        KDSETLED => {
            crate::vt::set_kbd_lamps(vt, arg);
            Ok(0)
        }
        // `vt_do_kdsk_ioctl`: `struct kbentry { u8 kb_table, kb_index; u16
        // kb_value; }`.
        KDGKBENT | KDSKBENT => {
            let mut kbe = [0u8; 4];
            // SAFETY: `arg` is the caller's `struct kbentry *` (4 bytes).
            unsafe { copy_in(arg, &mut kbe)? };
            let (table, index) = (kbe[0], kbe[1]);
            if cmd == KDGKBENT {
                let v = crate::vt::get_kbent(vt, index, table).to_ne_bytes();
                // SAFETY: `kb_value` is the u16 at offset 2.
                unsafe { copy_out(arg + 2, &v)? };
                return Ok(0);
            }
            // `if (!perm || !capable(CAP_SYS_TTY_CONFIG)) return -EPERM;`:
            // owning the terminal is not enough here.
            if !crate::caller_capable(CAP_SYS_TTY_CONFIG) {
                return Err(FsError::OperationNotPermitted);
            }
            let value = u16::from_ne_bytes([kbe[2], kbe[3]]);
            match crate::vt::set_kbent(
                vt,
                index,
                table,
                value,
                crate::caller_capable(CAP_SYS_ADMIN),
            ) {
                Ok(()) => Ok(0),
                Err(crate::vt::KbentError::Inval) => Err(FsError::InvalidData),
                Err(crate::vt::KbentError::Perm) => Err(FsError::OperationNotPermitted),
            }
        }
        // `vt_do_kdgkb_ioctl`: `struct kbsentry { u8 kb_func; u8
        // kb_string[512]; }`.
        KDGKBSENT | KDSKBSENT => {
            let mut func = [0u8; 1];
            // SAFETY: `kb_func` is the first byte of `struct kbsentry`.
            unsafe { copy_in(arg, &mut func)? };
            if cmd == KDGKBSENT {
                let mut s = crate::vt::get_func(func[0]);
                s.truncate(511);
                s.push(0);
                // SAFETY: `kb_string[512]` follows `kb_func`; `s` is at
                // most 512 bytes including the NUL.
                unsafe { copy_out(arg + 1, &s)? };
                return Ok(0);
            }
            // As for KDSKBENT: the key map and the function strings are shared
            // by every VT.
            if !crate::caller_capable(CAP_SYS_TTY_CONFIG) {
                return Err(FsError::OperationNotPermitted);
            }
            // `strndup_user(kb_string, 512)`: longer than 511 is -EINVAL.
            let mut raw = vec![0u8; 512];
            // SAFETY: `kb_string` is the 512 bytes after `kb_func`.
            unsafe { copy_in(arg + 1, &mut raw)? };
            let len = raw
                .iter()
                .position(|&b| b == 0)
                .ok_or(FsError::InvalidData)?;
            raw.truncate(len);
            crate::vt::set_func(func[0], raw);
            Ok(0)
        }
        // `vt_do_diacrit`.
        KDGKBDIACR => {
            // `struct kbdiacrs { unsigned int kb_cnt; struct kbdiacr
            // kbdiacr[256]; }`, `struct kbdiacr { u8 diacr, base, result; }`.
            let table = crate::vt::accents();
            let mut out = Vec::with_capacity(4 + table.len() * 3);
            out.extend_from_slice(&(table.len() as u32).to_ne_bytes());
            for d in &table {
                out.push(conv_uni_to_8bit(d.diacr));
                out.push(conv_uni_to_8bit(d.base));
                out.push(conv_uni_to_8bit(d.result));
            }
            // SAFETY: `arg` is the caller's `struct kbdiacrs *`.
            unsafe { copy_out(arg, &out)? };
            Ok(0)
        }
        KDGKBDIACRUC => {
            let table = crate::vt::accents();
            let mut out = Vec::with_capacity(4 + table.len() * 12);
            out.extend_from_slice(&(table.len() as u32).to_ne_bytes());
            for d in &table {
                out.extend_from_slice(&d.diacr.to_ne_bytes());
                out.extend_from_slice(&d.base.to_ne_bytes());
                out.extend_from_slice(&d.result.to_ne_bytes());
            }
            // SAFETY: `arg` is the caller's `struct kbdiacrsuc *`.
            unsafe { copy_out(arg, &out)? };
            Ok(0)
        }
        KDSKBDIACR | KDSKBDIACRUC => {
            if !vt_perm(port) {
                return Err(FsError::OperationNotPermitted);
            }
            let mut cnt = [0u8; 4];
            // SAFETY: `kb_cnt` is the leading `unsigned int`.
            unsafe { copy_in(arg, &mut cnt)? };
            let ct = u32::from_ne_bytes(cnt) as usize;
            // `if (ct >= MAX_DIACR) return -EINVAL;`
            if ct >= crate::vt::MAX_DIACR {
                return Err(FsError::InvalidData);
            }
            let size = if cmd == KDSKBDIACR { 3 } else { 12 };
            let mut raw = vec![0u8; ct * size];
            if ct != 0 {
                // SAFETY: `ct` entries follow `kb_cnt`.
                unsafe { copy_in(arg + 4, &mut raw)? };
            }
            let table = raw
                .chunks_exact(size)
                .map(|c| {
                    if size == 3 {
                        // `conv_8bit_to_uni` over the identity user map.
                        crate::vt::DiacrUc {
                            diacr: u32::from(c[0]),
                            base: u32::from(c[1]),
                            result: u32::from(c[2]),
                        }
                    } else {
                        let w = |o: usize| u32::from_ne_bytes([c[o], c[o + 1], c[o + 2], c[o + 3]]);
                        crate::vt::DiacrUc {
                            diacr: w(0),
                            base: w(4),
                            result: w(8),
                        }
                    }
                })
                .collect();
            crate::vt::set_accents(table);
            Ok(0)
        }
        KDFONTOP => font_op(port, vt, arg),
        _ => vt_screen_ioctl(port, vt, cmd, arg),
    }
}

/// `KDFONTOP` -> `con_font_op` for a console driver that has no font
/// operations (`vc_sw->con_font_get/set/default == NULL`). `struct
/// console_font_op { u32 op, flags, width, height, charcount; u8 *data; }` —
/// 32 bytes on LP64, `data` at offset 24.
fn font_op(port: &TtyPort, vt: u32, arg: usize) -> Result<u64, FsError> {
    let mut raw = [0u8; 32];
    // SAFETY: `arg` is the caller's `struct console_font_op *`.
    unsafe { copy_in(arg, &mut raw)? };
    let w = |o: usize| u32::from_ne_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]]);
    let (op, width, height, charcount) = (w(0), w(8), w(12), w(16));
    let data = u64::from_ne_bytes(raw[24..32].try_into().unwrap_or([0; 8]));
    // `if (!perm && op.op != KD_FONT_OP_GET) return -EPERM;`
    if op != KD_FONT_OP_GET && !vt_perm(port) {
        return Err(FsError::OperationNotPermitted);
    }
    // `if (vc->vc_mode != KD_TEXT) return -EINVAL;` comes before the missing
    // driver operation.
    let no_font_ops = || {
        Err(if crate::vt::kd_mode(vt) == crate::vt::KD_TEXT {
            FsError::NotImplemented
        } else {
            FsError::InvalidData
        })
    };
    match op {
        KD_FONT_OP_SET | KD_FONT_OP_SET_TALL => {
            // `con_font_set`'s argument checks come first.
            let vpitch = if op == KD_FONT_OP_SET_TALL {
                height
            } else {
                32
            };
            if data == 0
                || charcount > MAX_FONT_GLYPHS
                || width == 0
                || width > MAX_FONT_WIDTH
                || height == 0
                || height > MAX_FONT_HEIGHT
                || vpitch < height
            {
                return Err(FsError::InvalidData);
            }
            no_font_ops()
        }
        KD_FONT_OP_GET | KD_FONT_OP_GET_TALL => {
            // `if (vpitch > max_font_height) return -EINVAL;`
            let vpitch = if op == KD_FONT_OP_GET_TALL {
                height
            } else {
                32
            };
            if vpitch > MAX_FONT_HEIGHT {
                return Err(FsError::InvalidData);
            }
            no_font_ops()
        }
        KD_FONT_OP_SET_DEFAULT => no_font_ops(),
        // "was buggy and never really used"
        KD_FONT_OP_COPY => Err(FsError::InvalidData),
        _ => Err(FsError::NotImplemented),
    }
}

/// Which `/dev/vcs*` flavour a node is (`vc_screen.c`): text (`vcs`, minor
/// N), attributes (`vcsa`, minor 128+N), Unicode (`vcsu`, minor 64+N). N = 0
/// is the foreground console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VcsKind {
    Text,
    Unicode,
    Attr,
}

/// Parse a `/dev` leaf into a `/dev/vcs*` node that exists: `vcs`, `vcsa`,
/// `vcsu` always, `vcsN`/`vcsaN`/`vcsuN` for an allocated VT N.
pub(crate) fn parse_vcs(name: &str) -> Option<(VcsKind, u32)> {
    let (kind, rest) = if let Some(r) = name.strip_prefix("vcsa") {
        (VcsKind::Attr, r)
    } else if let Some(r) = name.strip_prefix("vcsu") {
        (VcsKind::Unicode, r)
    } else if let Some(r) = name.strip_prefix("vcs") {
        (VcsKind::Text, r)
    } else {
        return None;
    };
    if rest.is_empty() {
        return Some((kind, 0));
    }
    if rest.starts_with('0') || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u32 = rest.parse().ok()?;
    crate::vt::is_allocated(n).then_some((kind, n))
}

/// The `/dev/vcs*` names that exist right now, for `/dev` enumeration.
pub(crate) fn vcs_names() -> Vec<alloc::string::String> {
    let mut out = Vec::new();
    for n in 0..=crate::vt::MAX_VT {
        if n != 0 && !crate::vt::is_allocated(n) {
            continue;
        }
        for prefix in ["vcs", "vcsu", "vcsa"] {
            out.push(if n == 0 {
                alloc::string::String::from(prefix)
            } else {
                alloc::format!("{prefix}{n}")
            });
        }
    }
    out
}

/// A `/dev/vcs*` node, or a file that is open on it.
#[derive(Debug)]
pub(crate) struct DevVcs {
    kind: VcsKind,
    vt: u32,
    /// `vcs_poll_data::event` of an open file: the generation of the text
    /// (`narf_console::vt_text_generation`) that was read last. [`UNPOLLED`]
    /// until the first poll, which reports a change for want of knowing better.
    seen: AtomicU64,
}

/// See [`DevVcs::seen`]. Neither is a generation, which has 32 bits.
const UNPOLLED: u64 = u64::MAX;
const UNSEEN: u64 = 1 << 32;

/// Bytes in front of the cells of `/dev/vcsa*`: rows, columns, and the cursor's
/// column and row.
const VCSA_HEADER: usize = 4;

impl DevVcs {
    pub(crate) const fn new(kind: VcsKind, vt: u32) -> Self {
        Self {
            kind,
            vt,
            seen: AtomicU64::new(UNPOLLED),
        }
    }

    /// `vcs_vc`: the VT, for minor 0 the one in the foreground now. A VT that was
    /// forgotten since the open has nothing to show.
    fn vt(&self) -> Result<u32, FsError> {
        match self.vt {
            0 => Ok(crate::vt::active_vt()),
            vt if crate::vt::is_allocated(vt) => Ok(vt),
            _ => Err(FsError::NoDeviceAddress),
        }
    }

    /// `vcs_size`: how long the file is now. Empty without a framebuffer
    /// console.
    fn size(&self) -> usize {
        let size = self.vt().ok().and_then(narf_console::vt_text_size);
        let cells = size.map(|(cols, rows)| cols as usize * rows as usize);
        match (cells, self.kind) {
            (None, _) => 0,
            (Some(cells), VcsKind::Text) => cells,
            (Some(cells), VcsKind::Unicode) => cells * 4,
            (Some(cells), VcsKind::Attr) => VCSA_HEADER + cells * 2,
        }
    }

    /// The file of VT `vt` as it is now: [`Self::size`] bytes.
    fn contents(&self, vt: u32) -> Vec<u8> {
        let Some(text) = narf_console::vt_text(vt) else {
            return Vec::new();
        };
        match self.kind {
            VcsKind::Text => text.cells.iter().map(|&cell| cell as u8).collect(),
            VcsKind::Unicode => text.chars.iter().flat_map(|c| c.to_ne_bytes()).collect(),
            VcsKind::Attr => {
                let clamp = |n: u32| n.min(0xFF) as u8;
                let (col, row) = text.cursor;
                [text.rows, text.cols, col, row]
                    .map(clamp)
                    .into_iter()
                    .chain(text.cells.iter().flat_map(|cell| cell.to_ne_bytes()))
                    .collect()
            }
        }
    }

    /// `vcs_write` of `buf` at `offset`, which is not past the end of a file of
    /// `size` bytes, to VT `vt`.
    fn store(&self, vt: u32, size: usize, offset: usize, buf: &[u8]) -> usize {
        let buf = &buf[..buf.len().min(size - offset)];
        if buf.is_empty() {
            return 0;
        }
        if self.kind == VcsKind::Text {
            let glyphs: Vec<u16> = buf.iter().map(|&b| u16::from(b)).collect();
            narf_console::write_vt_text(vt, offset, &glyphs, 0x00ff);
            return buf.len();
        }
        let at = |pos: usize| pos.checked_sub(offset).and_then(|i| buf.get(i)).copied();
        // The size of the screen cannot be written. The cursor can, but not
        // through the file of the VT in the foreground (`!viewed`).
        if self.vt != 0 && (at(2).is_some() || at(3).is_some()) {
            if let Some(text) = narf_console::vt_text(vt) {
                let col = at(2).map_or(text.cursor.0, u32::from);
                let row = at(3).map_or(text.cursor.1, u32::from);
                narf_console::set_vt_cursor(vt, col, row);
            }
        }
        // A cell of which only one byte is written keeps the other.
        let write = |pos: usize, cells: &[u16], mask: u16| {
            narf_console::write_vt_text(vt, (pos - VCSA_HEADER) / 2, cells, mask);
        };
        let (mut first, end) = (offset.max(VCSA_HEADER), offset + buf.len());
        if first % 2 != 0 {
            if let Some(byte) = at(first) {
                write(
                    first,
                    &[u16::from_ne_bytes([0, byte])],
                    u16::from_ne_bytes([0, 0xff]),
                );
            }
            first += 1;
        }
        let whole = buf.get(first.saturating_sub(offset)..).unwrap_or(&[]);
        let pairs = whole.chunks_exact(2);
        let cells: Vec<u16> = pairs.map(|b| u16::from_ne_bytes([b[0], b[1]])).collect();
        if !cells.is_empty() {
            write(first, &cells, 0xffff);
        }
        if let Some(byte) = at(end - 1).filter(|_| whole.len() % 2 != 0) {
            write(
                end - 1,
                &[u16::from_ne_bytes([byte, 0])],
                u16::from_ne_bytes([0xff, 0]),
            );
        }
        buf.len()
    }
}

impl FileOps for DevVcs {
    fn open_instance(&self) -> Option<Arc<dyn FileOps>> {
        Some(Arc::new(Self::new(self.kind, self.vt)))
    }

    /// `vcs_poll`: `POLLPRI` when the text changed since it was read, or was never
    /// read, and `POLLHUP` once the VT is forgotten. There is always something to
    /// read and room to write.
    fn poll_readiness(&self) -> u32 {
        const DEFAULT: u32 = crate::POLL_IN | crate::POLL_OUT;
        let seen =
            match self
                .seen
                .compare_exchange(UNPOLLED, UNSEEN, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => UNSEEN,
                Err(seen) => seen,
            };
        if self.vt().is_err() {
            DEFAULT | crate::POLL_ERR | crate::POLL_HUP
        } else if seen != u64::from(narf_console::vt_text_generation(self.vt)) {
            DEFAULT | crate::POLL_PRI
        } else {
            DEFAULT
        }
    }

    fn readiness_notifies(&self) -> bool {
        true
    }

    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        Some(narf_console::VT_TEXT_WAIT.arm(id, interest, waker, || self.poll_readiness()))
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        Some(
            narf_console::VT_TEXT_WAIT
                .arm_persistent(id, interest, waker, || self.poll_readiness()),
        )
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        narf_console::VT_TEXT_WAIT.disarm(id);
        true
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            // "To use a u32 at a time, position and count have to be aligned."
            if self.kind == VcsKind::Unicode && (offset | buf.len() as u64) & 3 != 0 {
                return Err(FsError::InvalidData);
            }
            if buf.is_empty() {
                return Ok(0);
            }
            if self.seen.load(Ordering::Acquire) != UNPOLLED {
                let now = narf_console::vt_text_generation(self.vt);
                self.seen.store(u64::from(now), Ordering::Release);
            }
            let contents = self.contents(self.vt()?);
            let rest = usize::try_from(offset)
                .ok()
                .and_then(|at| contents.get(at..))
                .unwrap_or(&[]);
            let n = rest.len().min(buf.len());
            buf[..n].copy_from_slice(&rest[..n]);
            Ok(n)
        })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            if self.kind == VcsKind::Unicode {
                return Err(FsError::OperationNotSupported);
            }
            let vt = self.vt()?;
            let size = self.size();
            match usize::try_from(offset) {
                Ok(at) if at <= size => Ok(self.store(vt, size, at, buf)),
                _ => Err(FsError::InvalidData),
            }
        })
    }

    /// `vcs_lseek`: `fixed_size_llseek` over what the file holds now, for its
    /// size is not in its inode.
    fn llseek_pos(&self, offset: i64, whence: u32, pos: u64) -> Option<Result<u64, i64>> {
        const ENXIO: i64 = 6;
        const EINVAL: i64 = 22;
        if self.vt().is_err() {
            return Some(Err(ENXIO));
        }
        let size = self.size() as i64;
        let to = match whence {
            0 => Some(offset),
            1 => i64::try_from(pos)
                .ok()
                .and_then(|pos| pos.checked_add(offset)),
            2 => size.checked_add(offset),
            _ => None,
        };
        Some(
            to.filter(|to| (0..=size).contains(to))
                .map(|to| to as u64)
                .ok_or(EINVAL),
        )
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                // `vc_screen.c`: `vcs_init` registers the class with no
                // devnode callback, so devtmpfs creates them 0600.
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        // VCS_MAJOR 7; vcsu at +64, vcsa at +128.
        let base = match self.kind {
            VcsKind::Text => 0,
            VcsKind::Unicode => 64,
            VcsKind::Attr => 128,
        };
        crate::devfs::linux_makedev(7, base + self.vt)
    }

    fn ino(&self) -> u64 {
        crate::devfs::device_inode(self.rdev(), 1)
    }
}
