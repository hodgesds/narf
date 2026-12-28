// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use crate::console_tty::{__test_reset_cooked, __test_reset_raw, vt_port};
use crate::vt_select::*;
use crate::FsError;
use alloc::sync::Arc;
use alloc::task::Wake;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::ops::Range;
use core::sync::atomic::{AtomicU32, Ordering};
use core::task::{Context, Poll, Waker};
use narf_console::vt::VtSelectOps;
use narf_console::{VtText, VtTextOps};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

/// The screen of every VT: three rows of five columns.
const TEXT: &[u8; 15] = b"ab, cde     f-g";
/// What is shown as selected.
static SHOWN: IrqSafeSpinLock<Range<usize>> = IrqSafeSpinLock::new(0..0);
/// `vc_report_mouse` of every VT; brackets go with a mouse here.
static MOUSE: AtomicU32 = AtomicU32::new(0);

static TEXT_OPS: VtTextOps = VtTextOps {
    size: |_| Some((5, 3)),
    read: |_| {
        Some(VtText {
            cols: 5,
            rows: 3,
            cursor: (0, 0),
            cells: TEXT.iter().map(|&c| 0x0700 | u16::from(c)).collect(),
            chars: TEXT.iter().map(|&c| u32::from(c)).collect(),
        })
    },
    ..VtTextOps::NONE
};
static SELECT_OPS: VtSelectOps = VtSelectOps {
    select: |_, cells| *SHOWN.lock() = cells,
    point: |_, _| {},
    // Upper and lower case are exchanged.
    bytes: |_| Some(((0..=u8::MAX).map(|glyph| glyph ^ 0x20).collect(), 0xff)),
    modes: |_| {
        let mouse = MOUSE.load(Ordering::Relaxed) as u8;
        (mouse, mouse != 0)
    },
};

/// The console of the tests, for as long as the value is there.
struct Console {
    text: Option<&'static VtTextOps>,
    select: Option<&'static VtSelectOps>,
}

impl Console {
    fn install() -> Self {
        crate::vt::__reset_for_test();
        __test_reset_raw();
        MOUSE.store(0, Ordering::Relaxed);
        Self {
            text: narf_console::__test_swap_vt_text_ops(Some(&TEXT_OPS)),
            select: narf_console::vt::__test_swap_select_ops(Some(&SELECT_OPS)),
        }
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        let _ = narf_console::__test_swap_vt_text_ops(self.text);
        let _ = narf_console::vt::__test_swap_select_ops(self.select);
        *SELECTED.lock() = None;
        __test_reset_cooked();
        crate::vt::__reset_for_test();
    }
}

fn selected() -> Vec<u8> {
    SELECTED.lock().clone().unwrap_or_default().into()
}

/// Characters, words and rows, and what is stored of them.
fn smoke_vt_selection_has_the_text_of_its_cells() -> TestResult {
    let _console = Console::install();
    let port = vt_port(1);
    type Case = (u16, (u16, u16), (u16, u16), Range<usize>, &'static [u8]);
    let cases: &[Case] = &[
        // To the last column, and on in the next row.
        (0, (2, 1), (2, 2), 1..7, b"b, cde"),
        (0, (2, 2), (2, 1), 1..7, b"b, cde"),
        // Up to a space at the end of a row: the rest of the row is a line end.
        (0, (1, 2), (3, 2), 5..10, b"de\r"),
        (1, (4, 3), (4, 3), 12..15, b"f-g"),
        (1, (3, 1), (3, 1), 2..3, b","),
        (2, (3, 2), (3, 2), 5..10, b"de\r"),
        // Beyond the screen is its edge.
        (0, (0, 0), (99, 99), 14..15, b"g"),
    ];
    for (mode, start, end, cells, text) in cases {
        if select(port, *mode, [*start, *end]) != Ok(()) {
            return TestResult::Fail("a selection was refused");
        }
        if *SHOWN.lock() != *cells || selected() != *text {
            return TestResult::Fail("a selection has other cells or another text");
        }
    }
    if select(port, 5, [(1, 1), (1, 1)]) != Err(FsError::InvalidData) || selected() != b"g" {
        return TestResult::Fail("a selection of no kind was taken");
    }
    // `TIOCL_SELCLEAR` keeps the text for a paste.
    if select(port, 4, [(0, 0), (0, 0)]) != Ok(()) || !SHOWN.lock().is_empty() || selected() != b"g"
    {
        return TestResult::Fail("the selection did not go from the screen alone");
    }
    // Other letters, and a VT that types bytes.
    let before = *LETTERS.lock();
    let mut table = [0u32, 0, 0x07ff_fffe, 0x07ff_fffe];
    let loaded = load_letters(table.as_mut_ptr() as usize);
    let dash = (select(port, 1, [(4, 3), (4, 3)]), selected());
    *LETTERS.lock() = before;
    let _ = crate::vt::set_kbd_mode(1, crate::vt::K_XLATE);
    let bytes = (select(port, 1, [(1, 1), (1, 1)]), selected());
    if loaded != Ok(()) || dash != (Ok(()), b"-".to_vec()) {
        return TestResult::Fail("the table does not decide what a letter is");
    }
    if bytes != (Ok(()), b"AB".to_vec()) {
        return TestResult::Fail("the text is not in the character set of the VT");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt",
    smoke_vt_selection_has_the_text_of_its_cells
);

struct Counter(AtomicU32);
impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// A paste is typed on the VT, in brackets if the program asked for them, and waits for
/// room. A program that wants the mouse gets it instead of a selection.
fn smoke_vt_paste_types_the_selection() -> TestResult {
    const VT: u32 = 4;
    let _console = Console::install();
    let port = vt_port(VT);
    let mut buf = vec![0u8; 1000];
    let nothing = narf_scheduler::block_on_spin(Paste::new(VT));
    *SELECTED.lock() = Some(b"f-g".to_vec().into());
    let plain = narf_scheduler::block_on_spin(Paste::new(VT));
    let typed = port.read(&mut buf).map(|n| buf[..n].to_vec());
    MOUSE.store(1, Ordering::Relaxed);
    let bracketed = narf_scheduler::block_on_spin(Paste::new(VT));
    let in_brackets = port.read(&mut buf).map(|n| buf[..n].to_vec());
    let mouse = select(port, 17, [(3, 2), (3, 2)]);
    let report = port.read(&mut buf).map(|n| buf[..n].to_vec());

    MOUSE.store(0, Ordering::Relaxed);
    *SELECTED.lock() = Some(vec![b'x'; narf_input::BYTE_RING_CAPACITY + 500].into());
    let woken = Arc::new(Counter(AtomicU32::new(0)));
    let waker = Waker::from(woken.clone());
    let mut cx = Context::from_waker(&waker);
    let mut paste = core::pin::pin!(Paste::new(VT));
    let full = paste.as_mut().poll(&mut cx).is_pending();
    let before = woken.0.load(Ordering::Relaxed);
    let read = port.read(&mut buf);
    let after = woken.0.load(Ordering::Relaxed);
    let done = paste.as_mut().poll(&mut cx);

    if nothing != Ok(0) || plain != Ok(0) || typed.as_deref() != Some(&b"f-g"[..]) {
        return TestResult::Fail("a paste does not type the selection");
    }
    if bracketed != Ok(0) || in_brackets.as_deref() != Some(&b"\x1b[200~f-g\x1b[201~"[..]) {
        return TestResult::Fail("a paste is not in brackets");
    }
    if mouse != Ok(()) || report.as_deref() != Some(&b"\x1b[M!#\""[..]) {
        return TestResult::Fail("the program does not get the mouse");
    }
    if !full || before != 0 || read != Some(1000) || after == 0 || done != Poll::Ready(Ok(0)) {
        return TestResult::Fail("a long paste does not wait for room");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt", smoke_vt_paste_types_the_selection);
