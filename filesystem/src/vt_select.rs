// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Selecting text on the VT in the foreground, and pasting it (`TIOCLINUX`), as gpm(8)
//! does for the mouse.
//!
//! Linux ref: `drivers/tty/vt/selection.c`.

use crate::console_tty::{vt_event, vt_port, TtyPort};
use crate::killable::SignalWatch;
use crate::uaccess::copy_in;
use crate::FsError;
use alloc::vec::Vec;
use core::future::Future;
use core::ops::Range;
use core::pin::Pin;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll};
use narf_console::vt::{select_ops, VtAnswer, VtEvent, VtSelectOps};
use narf_console::VtText;
use narf_lib::readiness::WaitQueue;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

/// `CAP_SYS_ADMIN`.
const CAP_SYS_ADMIN: u32 = 21;

/// `TIOCL_SELCHAR` and the others.
const SEL_CHAR: u16 = 0;
const SEL_WORD: u16 = 1;
const SEL_LINE: u16 = 2;
const SEL_POINTER: u16 = 3;
const SEL_CLEAR: u16 = 4;
/// `TIOCL_SELMOUSEREPORT`, with the buttons in `TIOCL_SELBUTTONMASK`.
const SEL_MOUSE_REPORT: u16 = 16;
const SEL_BUTTONS: u16 = 15;

/// `inwordLut`: a bit for each ASCII character that is part of a word.
pub(crate) static LETTERS: IrqSafeSpinLock<[u32; 4]> =
    IrqSafeSpinLock::new([0, 0x03ff_e000, 0x87ff_fffe, 0x07ff_fffe]);

/// `vc_sel.buffer`: what was selected last.
pub(crate) static SELECTED: IrqSafeSpinLock<Option<TcbVec<u8>>> = IrqSafeSpinLock::new(None);

/// `sel_loadlut`: the table at `arg`.
pub(crate) fn load_letters(arg: usize) -> Result<(), FsError> {
    let mut raw = [0u8; 16];
    // SAFETY: `arg` is the caller's table of four numbers.
    unsafe { copy_in(arg, &mut raw)? };
    let word = |at: usize| u32::from_ne_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
    *LETTERS.lock() = [word(0), word(4), word(8), word(12)];
    Ok(())
}

/// `set_selection_user`: `struct tiocl_selection { unsigned short xs, ys, xe, ye,
/// sel_mode; }` at `arg`, from a file of `port`.
pub(crate) fn select_ioctl(port: &TtyPort, arg: usize) -> Result<(), FsError> {
    let mut raw = [0u8; 10];
    // SAFETY: `arg` is the caller's structure.
    unsafe { copy_in(arg, &mut raw)? };
    let [xs, ys, xe, ye, mode] =
        [0, 2, 4, 6, 8].map(|at| u16::from_ne_bytes([raw[at], raw[at + 1]]));
    // These two change nothing that a paste would type.
    let harmless = matches!(mode, SEL_CLEAR | SEL_POINTER);
    if !harmless && !crate::caller_capable(CAP_SYS_ADMIN) {
        return Err(FsError::OperationNotPermitted);
    }
    select(port, mode, [(xs, ys), (xe, ye)])
}

/// `vc_selection`: `ends` are columns and rows that count from 1.
pub(crate) fn select(port: &TtyPort, mode: u16, ends: [(u16, u16); 2]) -> Result<(), FsError> {
    crate::vt_blank::poke();
    let vt = crate::vt::active_vt();
    // A screen without room for a character has no cells.
    let text = narf_console::vt_text(vt).filter(|text| text.cols != 0 && text.rows != 0);
    let (Some(ops), Some(text)) = (select_ops(), text) else {
        return Err(FsError::InvalidData);
    };
    if mode == SEL_CLEAR {
        (ops.point)(vt, None);
        (ops.select)(vt, 0..0);
        narf_console::vt::refresh(vt);
        return Ok(());
    }
    // `min_t(u16, x - 1, cols - 1)`.
    let on_screen = |n: u16, size: u32| u32::from(n.wrapping_sub(1)).min(size - 1);
    let ends = ends.map(|(x, y)| (on_screen(x, text.cols), on_screen(y, text.rows)));
    if mode & SEL_MOUSE_REPORT != 0 && (ops.modes)(vt).0 != 0 {
        report_mouse(port, mode & SEL_BUTTONS, ends[0]);
        return Ok(());
    }
    let [a, b] = ends.map(|(x, y)| (y * text.cols + x) as usize);
    if mode == SEL_POINTER {
        (ops.point)(vt, Some(a.max(b)));
        narf_console::vt::refresh(vt);
        return Ok(());
    }
    let screen = Screen::new(vt, &text, ops);
    let cells = screen
        .range(mode, a.min(b), a.max(b))
        .ok_or(FsError::InvalidData)?;
    (ops.select)(vt, cells.clone());
    narf_console::vt::refresh(vt);
    let selected = TcbVec::from(screen.store(cells));
    let before = SELECTED.lock().replace(selected);
    drop(before);
    Ok(())
}

/// `mouse_report`: the button and the place, as characters from the space on.
fn report_mouse(port: &TtyPort, buttons: u16, (x, y): (u32, u32)) {
    let Some(vt) = port.vt() else {
        return;
    };
    let report = [0x1b, b'[', b'M', b' ' + buttons as u8];
    let place = [x, y].map(|n| b'!'.wrapping_add(n as u8));
    let answer = [&report[..], &place[..]].concat();
    vt_event(vt, VtEvent::Answer(VtAnswer::new(&answer)));
}

/// The characters of the screen as a selection has them.
struct Screen {
    cols: usize,
    /// `sel_pos`: Unicode characters, or bytes of the VT's character set.
    chars: Vec<u32>,
    unicode: bool,
    letters: [u32; 4],
}

impl Screen {
    fn new(vt: u32, text: &VtText, ops: &VtSelectOps) -> Self {
        let unicode = crate::vt::kbd_mode(vt) == crate::vt::K_UNICODE;
        let bytes = if unicode { None } else { (ops.bytes)(vt) };
        let chars = match bytes {
            Some((bytes, mask)) => {
                let byte = |cell: &u16| bytes.get(usize::from(cell & mask)).copied();
                let cells = text.cells.iter();
                cells
                    .map(|cell| u32::from(byte(cell).unwrap_or(0)))
                    .collect()
            }
            None => text.chars.clone(),
        };
        Self {
            cols: text.cols as usize,
            chars,
            unicode,
            letters: *LETTERS.lock(),
        }
    }

    fn is_space(&self, at: usize) -> bool {
        self.chars.get(at) == Some(&u32::from(b' '))
    }

    /// `inword`.
    fn is_letter(&self, at: usize) -> bool {
        let c = self.chars.get(at).copied().unwrap_or(0);
        let word = self.letters.get(c as usize / 32);
        word.is_none_or(|word| word & (1 << (c % 32)) != 0)
    }

    /// Whether the cell is in the first column or the last.
    fn at_edge(&self, at: usize) -> bool {
        at % self.cols == 0 || (at + 1) % self.cols == 0
    }

    /// `vc_do_selection`: the cells from `start` to `end`, as `mode` widens them. `None`
    /// if there is no such mode.
    fn range(&self, mode: u16, start: usize, end: usize) -> Option<Range<usize>> {
        let row = |at: usize| at / self.cols * self.cols;
        let (start, mut last) = match mode {
            SEL_CHAR => (start, end),
            SEL_WORD => {
                // As far as the characters are of the kind of the first one.
                let alike = |of: usize| {
                    let space = self.is_space(of);
                    move |&at: &usize| {
                        if space {
                            self.is_space(at)
                        } else {
                            self.is_letter(at)
                        }
                    }
                };
                let left = (row(start)..=start).rev().take_while(alike(start)).last();
                let right = (end..row(end) + self.cols).take_while(alike(end)).last();
                (left.unwrap_or(start), right.unwrap_or(end))
            }
            SEL_LINE => (row(start), row(end) + self.cols - 1),
            _ => return None,
        };
        // "select to end of line if on trailing space"
        if last > start && !self.at_edge(last) && self.is_space(last) {
            let stop = (last + 1..row(last) + self.cols)
                .find(|&at| !self.is_space(at) || self.at_edge(at));
            last = stop.filter(|&at| self.is_space(at)).unwrap_or(last);
        }
        Some(start..last + 1)
    }

    /// `vc_selection_store_chars`: the text of `cells`, each row without the spaces at its
    /// end, which a carriage return stands for.
    fn store(&self, cells: Range<usize>) -> Vec<u8> {
        let mut out = Vec::with_capacity(cells.len());
        let mut text = 0;
        for at in cells {
            let c = self.chars.get(at).copied().unwrap_or(0);
            if self.unicode {
                let c = char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER);
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            } else {
                out.push(c as u8);
            }
            if c != u32::from(b' ') {
                text = out.len();
            }
            if (at + 1) % self.cols == 0 {
                if text != out.len() {
                    out.truncate(text);
                    out.push(b'\r');
                }
                text = out.len();
            }
        }
        out
    }
}

/// How many pastes wait for room, and where.
static PASTING: AtomicU32 = AtomicU32::new(0);
static ROOM: WaitQueue = WaitQueue::new();
static NEXT_PASTE: AtomicU64 = AtomicU64::new(1);

/// The line discipline of a VT took input: there may be room for more.
pub(crate) fn note_room() {
    if PASTING.load(Ordering::Acquire) != 0 {
        ROOM.wake(1);
    }
}

/// `paste_selection`: type the selection on a VT, as fast as somebody reads it.
pub(crate) struct Paste {
    port: &'static TtyPort,
    text: Vec<u8>,
    typed: usize,
    id: u64,
    signals: SignalWatch,
}

impl Paste {
    pub(crate) fn new(vt: u32) -> Self {
        crate::vt_blank::poke();
        let mut text = Vec::new();
        if let Some(selected) = SELECTED.lock().as_ref() {
            let brackets = select_ops().is_some_and(|ops| (ops.modes)(vt).1);
            let [before, after]: [&[u8]; 2] = if brackets {
                [b"\x1b[200~", b"\x1b[201~"]
            } else {
                [b"", b""]
            };
            text = [before, selected.as_slice(), after].concat();
        }
        PASTING.fetch_add(1, Ordering::AcqRel);
        Self {
            port: vt_port(vt),
            text,
            typed: 0,
            id: NEXT_PASTE.fetch_add(1, Ordering::Relaxed),
            signals: SignalWatch::new(),
        }
    }
}

impl Future for Paste {
    type Output = Result<u64, FsError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Queue first: room that is made after the look wakes this again.
        let _ = ROOM.arm(self.id, 1, cx.waker(), || 0);
        self.signals.arm(cx.waker());
        let typed = self.port.type_bytes(&self.text[self.typed..]);
        self.typed += typed;
        if self.typed == self.text.len() {
            return Poll::Ready(Ok(0));
        }
        if self.signals.interrupted() {
            return Poll::Ready(Err(FsError::Interrupted));
        }
        self.signals.sleep_interruptible();
        Poll::Pending
    }
}

impl Drop for Paste {
    fn drop(&mut self) {
        ROOM.disarm(self.id);
        PASTING.fetch_sub(1, Ordering::AcqRel);
    }
}
