// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The kernel console ttys: the VTs' (`tty1..tty63`) and the 8250 UART's
//! (`ttyS0`).
//!
//! Linux gives the serial port and the virtual terminals separate
//! `tty_struct`s. `ttyS0` (4:64) has its own termios, line discipline, input
//! buffer, session and foreground process group; it reads the UART and writes
//! the UART. The VTs (`tty1..N`, 4:1..) draw on the framebuffer console and
//! read the keyboard. Neither sees the other's input or output; only the
//! kernel log (printk) goes to every registered console. Every VT is a tty of
//! its own too ([`vt_port`]), with all of the above to itself; what they share
//! is the keyboard, whose keys go to the VT in the foreground (`route_keys`) and
//! type there what the key map says ([`crate::vt`]).
//! Each of these ttys is a [`TtyPort`].
//!
//! Probed UARTs beyond the console UART get data ttys on the same
//! machinery: one `/dev/ttyS<N>` (N >= 1, char 4:64+N) per probed
//! non-console UART in the serial registry (see [`serial_port_by_index`]).
//! Each has its own termios, line discipline and foreground group, and
//! its backend is a polled 8250 handle rebuilt from the registry entry
//! — not the console UART's IRQ-fed byte ring. These are data ttys,
//! not registered consoles: `console=` still accepts only `ttyS0`
//! (plus the VTs), `/dev/console` never selects a `ttyS1+` port, and
//! `/sys/class/tty/console/active` never lists one. Selecting a
//! `ttyS1+` port as the kernel console is a follow-up, not part of
//! this change.
//!
//! `/dev/console` (5:1) is whichever of them the kernel command line names
//! last with `console=` ([`console`]), and `/sys/class/tty/console/active`
//! lists every registered console with that one last ([`active_sysfs`]).
//! `/dev/tty0`, and `/dev/console` under `console=tty0`, are the foreground VT
//! of the moment they are opened; the open file stays with that VT.
//!
//! Each port owns its terminal state and line discipline; every front-end
//! (fd 0/1/2's `ConsoleFile`, `/dev/console`, `/dev/tty0`, `/dev/ttyN`,
//! `/dev/ttyS0`) routes `read`/`block_on_input`/termios ioctls through the
//! port it names, so one port has exactly one `termios`, one input stream and
//! one line discipline.
//!
//! Line discipline: when `ICANON` is set (the cooked default) input is
//! buffered into lines — printable bytes echo (if `ECHO`), backspace
//! erases, `^U` kills the line, Enter completes it, `^D` flushes or
//! signals EOF — and `read` returns only completed lines. With `ICANON`
//! clear (raw mode: vi, readline, a PTY-less full-screen app) every byte
//! is immediately readable. When `ISIG` is set, the `c_cc[VINTR/VQUIT/
//! VSUSP]` chars raise their signal at the port's foreground process group
//! instead of reaching the reader.
//!
//! Linux ref: `drivers/tty/n_tty.c` (`n_tty_receive_buf`, `n_tty_read`),
//! `drivers/tty/serial/serial_core.c` (`uart_write`), `drivers/tty/vt/vt.c`
//! (`con_write`), `drivers/tty/vt/keyboard.c` (`put_queue`),
//! `kernel/printk/printk.c` (`console=`, `console_setup`),
//! `drivers/tty/tty_io.c` (`show_cons_active`, `tty_lookup_driver`).

use crate::devfs_pty::{Termios, WinSize};
use crate::ntty::{self, LineState, OutputState};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use narf_drivers_serial::uart_8250::Uart8250;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

/// Which device a [`TtyPort`] drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortKind {
    /// `/dev/tty<n>` (n >= 1): keyboard in while VT n is in the foreground,
    /// the VT's own screen of the framebuffer console out.
    Vt(u32),
    /// `ttyS0`: UART in, UART out.
    Serial,
    /// `/dev/ttyS<n>` (n >= 1): a probed non-console UART, driven by a
    /// polled 8250 handle rebuilt from its registry entry. The handle
    /// is `&'static` (leaked at table build) so `PortKind` stays `Copy`
    /// and every `TtyPort` consumer keeps working unchanged.
    SerialPort(&'static Uart8250, u32),
}

impl PortKind {
    /// True for any UART-backed port (`ttyS0` or a probed-UART tty).
    /// The VT/KD ioctl guard in devfs uses this: a UART answers those
    /// ioctls -ENOTTY, whichever UART it is.
    pub fn is_serial(self) -> bool {
        matches!(self, PortKind::Serial | PortKind::SerialPort(..))
    }
}

/// Typed characters that wait for the line discipline.
struct Typed {
    queue: narf_lib::tcb_arena::TcbDeque<u8>,
    /// How many of them [`TtyPort::typed_chars`] has looked at.
    seen: usize,
}

impl Typed {
    const fn new() -> Self {
        Self {
            queue: narf_lib::tcb_arena::TcbDeque::new(),
            seen: 0,
        }
    }

    fn pop(&mut self) -> Option<u8> {
        let b = self.queue.pop_front()?;
        self.seen = self.seen.saturating_sub(1);
        Some(b)
    }
}

/// One console tty: its termios, window size, line discipline, output
/// column state and foreground process group.
pub struct TtyPort {
    kind: PortKind,
    termios: IrqSafeSpinLock<Option<Termios>>,
    /// The tty's `struct winsize`. 80x24 until the framebuffer console
    /// publishes its text grid to the VT (see [`grid_changed`]). Linux
    /// reports 0x0 for a serial line it was never told the size of, and its
    /// readers then fall back to 80 columns; NARF answers 80x24 for
    /// `ttyS0`, which those readers treat the same way.
    winsize: IrqSafeSpinLock<WinSize>,
    discipline: IrqSafeSpinLock<LineState>,
    /// Typed characters that no read has taken through the line discipline yet
    /// (the `tty_port`'s flip buffers). For a VT, what was pressed while the VT
    /// was in the foreground. For `ttyS0`, what [`Self::take_serial_input`] took
    /// out of the byte ring, ahead of what is in there. Empty for another UART.
    keys: IrqSafeSpinLock<Typed>,
    output: IrqSafeSpinLock<OutputState>,
    /// `atomic_write_lock`: see [`Self::write_lock`].
    writer: crate::devfs_pty::WriteLock,
    /// Foreground process group (job control), 0 when unset. Shared by every
    /// front-end of this port, so a `tcsetpgrp` through `/dev/console` is
    /// visible to fd 0 when both name this port, and the SIGTTIN/SIGTTOU
    /// background check sees one value.
    fg_pgrp: AtomicU64,
    /// How many files are open on the tty (`tty->count`): see [`OpenTty`].
    opens: AtomicUsize,
    /// How often the tty was hung up ([`Self::hang_up`]).
    hangups: AtomicU32,
}

impl core::fmt::Debug for TtyPort {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TtyPort")
            .field("kind", &self.kind)
            .field("fg_pgrp", &self.fg_pgrp())
            .finish_non_exhaustive()
    }
}

const DEFAULT_WINSIZE: WinSize = WinSize {
    rows: 24,
    cols: 80,
    xpixel: 0,
    ypixel: 0,
};

impl TtyPort {
    const fn new(kind: PortKind) -> Self {
        Self {
            kind,
            termios: IrqSafeSpinLock::new(None),
            winsize: IrqSafeSpinLock::new(DEFAULT_WINSIZE),
            discipline: IrqSafeSpinLock::new(LineState::new()),
            keys: IrqSafeSpinLock::new(Typed::new()),
            output: IrqSafeSpinLock::new(OutputState::new()),
            writer: crate::devfs_pty::WriteLock::new(),
            fg_pgrp: AtomicU64::new(0),
            opens: AtomicUsize::new(0),
            hangups: AtomicU32::new(0),
        }
    }

    /// Which device this port drives.
    pub fn kind(&self) -> PortKind {
        self.kind
    }

    /// The VT this port is the tty of; `None` for a UART.
    pub fn vt(&self) -> Option<u32> {
        match self.kind {
            PortKind::Vt(n) => Some(n),
            _ => None,
        }
    }

    /// The VT that the VT ioctls on an open file of this port are about: the
    /// port's own, or the foreground one through a `/dev/console` that is a
    /// UART.
    pub fn ioctl_vt(&self) -> u32 {
        self.vt().unwrap_or_else(crate::vt::active_vt)
    }

    /// The port's stable [`crate::FileOps::tty_id`].
    pub fn tty_id(&self) -> u32 {
        match self.kind {
            PortKind::Vt(n) => crate::tty_id_vt(n),
            PortKind::Serial => crate::TTY_ID_SERIAL0,
            PortKind::SerialPort(_, n) => crate::tty_id_serial(n),
        }
    }

    /// Linux `dev_t` of the port's own node (`/dev/tty<n>` is char 4:n, a VT
    /// session's `tty_nr`; `/dev/ttyS0` for the UART; `/dev/ttyS<n>` is char
    /// 4:64+n, as on Linux).
    pub fn rdev(&self) -> u64 {
        match self.kind {
            PortKind::Vt(n) => (4 << 8) | u64::from(n),
            PortKind::Serial => (4 << 8) | 64,
            PortKind::SerialPort(_, n) => (4 << 8) | (64 + n as u64),
        }
    }

    /// Current foreground process group (`tcgetpgrp`), 0 if unset.
    pub fn fg_pgrp(&self) -> u64 {
        self.fg_pgrp.load(Ordering::Acquire)
    }

    /// Set the foreground process group (`tcsetpgrp` / TIOCSPGRP).
    pub fn set_fg_pgrp(&self, pgrp: u64) {
        self.fg_pgrp.store(pgrp, Ordering::Release);
    }

    /// The session that had `pgrp` in the foreground lost the tty. The next
    /// session may have put a group of its own there already, which stays.
    pub fn clear_fg_pgrp(&self, pgrp: u64) {
        let _ = self
            .fg_pgrp
            .compare_exchange(pgrp, 0, Ordering::AcqRel, Ordering::Acquire);
    }

    /// TIOCGPGRP with POSIX auto-install: when no foreground group is set
    /// yet, CAS-install `caller_pgrp` (a session leader implicitly acquires
    /// the controlling tty's foreground group on first query — this is what
    /// lets a job-control shell's init loop converge). Returns the resulting
    /// fg pgrp. `caller_pgrp == 0` leaves it unset.
    pub fn fg_pgrp_or_install(&self, caller_pgrp: u64) -> u64 {
        let cur = self.fg_pgrp.load(Ordering::Acquire);
        if cur != 0 {
            return cur;
        }
        if caller_pgrp == 0 {
            return 0;
        }
        match self
            .fg_pgrp
            .compare_exchange(0, caller_pgrp, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => caller_pgrp,
            Err(observed) => observed,
        }
    }

    /// True when the termios has TOSTOP set (background writes raise
    /// SIGTTOU).
    pub fn tostop(&self) -> bool {
        self.termios
            .lock()
            .get_or_insert_with(Termios::default)
            .tostop()
    }

    /// Snapshot the termios wire image (cooked default until a program
    /// `TCSETS`es its own).
    pub fn termios(&self) -> [u8; 60] {
        self.termios.lock().get_or_insert_with(Termios::default).raw
    }

    /// Replace the termios wire image (TCSETS/TCSETSW/TCSETSF).
    pub fn set_termios(&self, raw: [u8; 60]) {
        let new = Termios { raw };
        let old = self.termios.lock().replace(new).unwrap_or_default();
        if old.ixon() && !new.ixon() {
            // `n_tty_set_termios`: no ^Q would restart the output now.
            let mut state = self.discipline.lock();
            let was_stopped = state.stopped;
            state.start();
            self.settle(&mut state, was_stopped, Vec::new());
            drop(state);
            crate::vt::show_lamps();
        }
    }

    /// The window size, pixels included, for TIOCGWINSZ.
    pub fn winsize(&self) -> WinSize {
        *self.winsize.lock()
    }

    /// Apply a new window size (TIOCSWINSZ, or the framebuffer console's
    /// grid), signalling the foreground process group when it changed.
    ///
    /// `tty_do_resize` (`drivers/tty/tty_io.c`): an unchanged size returns
    /// early, otherwise `kill_pgrp(pgrp, SIGWINCH, 1)` and store. The early
    /// return keeps a program that re-sends its size from storming SIGWINCH.
    /// The answer is whether the size changed.
    pub fn resize(&self, ws: WinSize) -> bool {
        {
            let mut cur = self.winsize.lock();
            if *cur == ws {
                return false;
            }
            *cur = ws;
        }
        crate::devfs_pty::pty_deliver_signal(self.fg_pgrp(), crate::devfs_pty::SIGWINCH);
        true
    }

    /// Run `bytes` through OPOST and put the result on this port's device
    /// verbatim: the UART for `ttyS0` (`uart_write`), the framebuffer
    /// console for the VT (`con_write`).
    ///
    /// This is the tty write path and must NOT reuse `narf_console::write_str`,
    /// the kernel console path (`uart_console_write`), which inserts a CR of
    /// its own. Doing the translation here, from `c_oflag`, is what makes
    /// `stty -opost` mean something.
    fn opost_out(&self, bytes: &[u8]) {
        let t = Termios {
            raw: self.termios(),
        };
        // A program decides how much it writes: a piece at a time, with room
        // for what the piece becomes (a tab is up to 8 columns) taken before
        // the lock.
        const PIECE: usize = 512;
        let mut processed = Vec::with_capacity(8 * bytes.len().min(PIECE));
        for piece in bytes.chunks(PIECE) {
            processed.clear();
            let mut out = self.output.lock();
            ntty::process_output(&mut out, &t, piece, &mut |c| processed.push(c));
            drop(out);
            self.device_out(&processed);
        }
    }

    /// Put `bytes` on this port's device.
    fn device_out(&self, bytes: &[u8]) {
        match self.kind {
            PortKind::Serial => narf_console::write_uart_raw(bytes),
            // A probed-UART tty writes its own port directly, polled:
            // `Uart8250::write_byte` spins on THRE, the same semantics
            // as the driver's own write path. It never touches the
            // console UART, so a `ttyS1` write cannot leak into `ttyS0`.
            PortKind::SerialPort(uart, _) => {
                for &b in bytes {
                    uart.write_byte(b);
                }
            }
            PortKind::Vt(n) => narf_console::write_vt_raw(n, bytes),
        }
    }

    /// A userspace write to the tty, for which the caller has asked
    /// [`Self::output_stopped`].
    ///
    /// Terminal output must not enter the kernel log: log readers such as
    /// `dmesg --follow` can print to this same tty.
    ///
    /// Returns the count the CALLER supplied: a `\n` that OPOST expanded to
    /// CR-NL still consumed one byte of their buffer.
    pub fn write_user(&self, bytes: &[u8]) -> usize {
        self.opost_out(bytes);
        bytes.len()
    }

    /// `tty->flow.stopped`: `^S`, Scroll Lock or `TCOOFF` stopped the output, and a
    /// write waits.
    pub fn output_stopped(&self) -> bool {
        self.discipline.lock().stopped
    }

    pub(crate) fn writer(&self) -> &crate::devfs_pty::WriteLock {
        &self.writer
    }

    /// `tty->atomic_write_lock`, for [`crate::FileOps::tty_write_lock`]. `None` for
    /// a polled UART: nothing would wake a write that waits there.
    pub fn write_lock(&self) -> Option<crate::devfs_pty::PtyWriter<'_>> {
        (!self.input_unnotified()).then(|| crate::devfs_pty::PtyWriter::console(self))
    }

    /// A file is open on the tty, or init's descriptors are on it (`port->tty`).
    fn in_use(&self) -> bool {
        self.opens.load(Ordering::Acquire) != 0 || core::ptr::eq(self, boot_console())
    }

    /// Run the input byte `b` through the line discipline.
    fn feed(&self, state: &mut LineState, t: &Termios, b: u8) {
        let was_stopped = state.stopped;
        let mut echo = Vec::new();
        ntty::feed_byte(state, t, b, &mut |c| echo.push(c), &mut |x| {
            self.raise_signal(t, x)
        });
        self.settle(state, was_stopped, echo);
    }

    /// Put out `echo` and what waited before it, unless output is stopped. Echo is
    /// output too, so it goes through OPOST like everything else (Linux
    /// `process_echoes` -> `do_output_char`). If output is no longer as in
    /// `was_stopped`, Scroll Lock shows it (`con_stop`, `con_start`), and writers
    /// and pollers go on.
    fn settle(&self, state: &mut LineState, was_stopped: bool, echo: Vec<u8>) {
        let echo = state.take_echo(echo);
        if !echo.is_empty() {
            self.opost_out(&echo);
        }
        if state.stopped == was_stopped {
            return;
        }
        if let Some(vt) = self.vt() {
            crate::vt::set_scroll_lock(vt, state.stopped);
        }
        if was_stopped {
            narf_input::CONSOLE_INPUT_WAIT.wake(crate::POLL_OUT);
        }
    }

    /// `fn_hold`: the Scroll Lock key stops the output and restarts it, on a tty
    /// that is open.
    fn hold(&self) {
        if !self.in_use() {
            return;
        }
        let mut state = self.discipline.lock();
        let was_stopped = state.stopped;
        if was_stopped {
            state.start();
        } else {
            state.stopped = true;
        }
        self.settle(&mut state, was_stopped, Vec::new());
    }

    /// `TCXONC` (`n_tty_ioctl_helper`): stop the output or restart it, or send the
    /// STOP or the START character, which a VT does not show.
    pub fn flow_control(&self, arg: usize) -> Result<u64, crate::FsError> {
        let mut state = self.discipline.lock();
        let was_stopped = state.stopped;
        let flow = match arg {
            // `uart_send_xchar` gets past TCOOFF too.
            2 if self.kind.is_serial() => ntty::Flow::Send(crate::devfs_pty::VSTOP),
            3 if self.kind.is_serial() => ntty::Flow::Send(crate::devfs_pty::VSTART),
            _ => state.flow_control(arg).ok_or(crate::FsError::InvalidData)?,
        };
        self.settle(&mut state, was_stopped, Vec::new());
        drop(state);
        crate::vt::show_lamps();
        if let ntty::Flow::Send(index) = flow {
            let c = Termios {
                raw: self.termios(),
            }
            .cc(index);
            if c != 0 && self.kind.is_serial() {
                self.device_out(&[c]);
            }
        }
        Ok(0)
    }

    /// `isig`: if `b` is a signal character under `t`, its signal goes to this
    /// tty's foreground process group, and the answer is true: the character is
    /// taken, whether or not the group has a process left.
    ///
    /// A console that no session has yet has no such group, and a shell that init
    /// started there still wants its ^C. The signal then goes to the group of the
    /// last reader, if this is the console that it read.
    fn raise_signal(&self, t: &Termios, b: u8) -> bool {
        // The hooks know a signal by its default character.
        let b = match crate::devfs_pty::signal_for_cc(t, b) {
            Some(2) => 0x03,
            Some(3) => 0x1C,
            Some(_) => 0x1A,
            None => return false,
        };
        self.signal_foreground(b);
        true
    }

    /// `__isig`: the signal that the hooks know as the character `b`.
    fn signal_foreground(&self, b: u8) {
        let pgrp = self.fg_pgrp();
        if pgrp == 0 {
            if LAST_READ.load(Ordering::Acquire) == self.tty_id() {
                signal_hook_consumes(b);
            }
            return;
        }
        let raw = SIGNAL_PGRP_HOOK.load(Ordering::Acquire);
        if raw != 0 {
            // SAFETY: stored from a `fn(u64, u8) -> bool` by
            // `install_signal_pgrp_hook`.
            let hook: fn(u64, u8) -> bool = unsafe { core::mem::transmute(raw) };
            hook(pgrp, b);
        }
    }

    /// `n_tty_receive_break`: the Break key is ignored with `IGNBRK`, sends SIGINT
    /// with `BRKINT`, and is a NUL otherwise, marked with `PARMRK`. In raw mode it is a
    /// NUL even with `IGNBRK` (`n_tty_receive_buf_real_raw`).
    fn receive_break(&self) {
        let t = *self.termios.lock().get_or_insert_with(Termios::default);
        if t.ignbrk() && !t.real_raw() {
            return;
        }
        if t.brkint() && !t.real_raw() {
            let mut state = self.discipline.lock();
            self.signal_foreground(0x03);
            if !t.noflsh() {
                state.flush();
                state.held_echo.clear();
                self.drop_queued_input();
            }
            return;
        }
        let bytes: &[u8] = if t.parmrk() { &[0xff, 0, 0] } else { &[0] };
        for &b in bytes {
            self.keys.lock().queue.push_back(b);
        }
    }

    /// Pull the device's next input byte: the UART's received bytes for
    /// `ttyS0`, the characters typed on a VT, a polled read of
    /// the port's own UART for a probed-UART tty. `None` when dry.
    ///
    /// The polled read has no IRQ wake: unlike `ttyS0`'s IRQ-fed ring,
    /// a reader parked on a `ttyS1+` port is served only while a read
    /// is actively polling. Polling readers (getty, a debugger) work;
    /// wakeup semantics are weaker than `ttyS0`'s, by construction.
    fn next_input_byte(&self) -> Option<u8> {
        match self.kind {
            PortKind::Serial => {
                // Under the one lock: bytes that move over keep their place.
                let mut taken = self.keys.lock();
                taken.pop().or_else(narf_input::pop_ascii_byte)
            }
            PortKind::SerialPort(uart, _) => uart.read_byte(),
            PortKind::Vt(_) => self.keys.lock().pop(),
        }
    }

    /// Bring input to the port that waits further out. For a VT these are the
    /// key events the keyboard drivers queued ([`route_keys`]).
    ///
    /// For `ttyS0` it unthrottles serial receive: bytes the RX interrupt left
    /// in the UART because the byte ring was full are pulled in now that the
    /// reader is consuming (see `narf_input::refill_byte_ring`). A probed-UART
    /// tty has no ring — its reads poll the UART directly — so there is
    /// nothing to refill.
    fn refill(&self) {
        if self.vt().is_some() {
            route_keys();
        }
        if self.kind == PortKind::Serial {
            narf_input::refill_byte_ring(narf_console::try_read_byte);
            // Unthrottle the console PL011's RX sources: its handler
            // masks RX/RT while the ring cannot hold the FIFO, and
            // this refill is the reader-side half of that pair
            // (Linux `pl011_unthrottle`). No-op on x86_64 and when
            // no PL011 RX IRQ is armed; unconditional so a refill
            // that raced the handler's mask still re-arms on the
            // next read/poll.
            narf_drivers_serial::pl011::rx_unthrottle();
        }
    }

    /// Drain the device's input through the n_tty discipline into `state`.
    ///
    /// The discipline holds at most [`ntty::N_TTY_BUF_SIZE`] - 1 bytes, as
    /// n_tty's `receive_room` allows. Past that it stops taking input, which
    /// stays queued in the device's ring (and from there in the UART), until
    /// a read makes room: backpressure, never loss. The one exception is
    /// n_tty's: a canonical line that fills the buffer with no line end
    /// would never complete, so it keeps reading and discards everything but
    /// a line terminator, which then ends the line.
    ///
    /// Input is processed only as far as the current read needs it: `want`
    /// bytes in non-canonical mode, one completed line (or an EOF) in
    /// canonical mode. n_tty processes each byte when it arrives, under the
    /// termios in force at that moment; NARF processes queued input when it
    /// is consumed, so taking more than the read needs would run typeahead
    /// through the CURRENT reader's termios. A shell in readline's raw mode
    /// would then swallow the next program's input, `^D` and all, as literal
    /// bytes. Bytes left queued are processed under whatever termios is in
    /// force when they are read.
    fn pump(&self, state: &mut LineState, want: usize) {
        let t = *self.termios.lock().get_or_insert_with(Termios::default);
        // Bound the loop so a fast producer can't wedge us; whatever's left
        // is picked up on the next read.
        let mut budget = 1024usize;
        while budget > 0 {
            budget -= 1;
            let enough = if t.icanon() {
                !state.ready.is_empty()
            } else {
                state.ready.len() >= want.max(1)
            };
            if state.eof || enough {
                break;
            }
            let full = state.held() >= ntty::N_TTY_BUF_SIZE - 1;
            if full && !(t.icanon() && state.ready.is_empty()) {
                break;
            }
            let b = match self.next_input_byte() {
                Some(b) => b,
                None => break,
            };
            if full && !ends_canonical_line(&t, b) {
                continue;
            }
            self.feed(state, &t, b);
        }
        crate::vt_select::note_room();
    }

    /// Queue as many of `bytes` as there is room for, as if they had been typed. The
    /// answer is how many.
    pub(crate) fn type_bytes(&self, bytes: &[u8]) -> usize {
        let typed = {
            let mut keys = self.keys.lock();
            let room = VT_KEYS_MAX.saturating_sub(keys.queue.len());
            let typed = bytes.len().min(room);
            for &b in &bytes[..typed] {
                keys.queue.push_back(b);
            }
            typed
        };
        if typed != 0 {
            narf_input::CONSOLE_INPUT_WAIT.wake(crate::POLL_IN);
        }
        typed
    }

    /// Move the bytes that the UART received for `ttyS0` to [`Self::keys`],
    /// where [`Self::typed_chars`] can look at them.
    fn take_serial_input(&self) {
        {
            let mut keys = self.keys.lock();
            while keys.queue.len() < VT_KEYS_MAX {
                let Some(b) = narf_input::pop_ascii_byte() else {
                    break;
                };
                keys.queue.push_back(b);
            }
        }
        // There is room for what waits in the UART, which wakes this again.
        self.refill();
    }

    /// What a character does when it arrives, whether or not anybody reads.
    ///
    /// The STOP and START characters stop and restart the output, and are taken
    /// out (`n_tty_lookahead_flow_ctrl`), on a tty that is open. Then what was
    /// typed goes through the line discipline up to the last character that sends a
    /// signal, if there is one. The rest waits for a read, as [`Self::pump`]
    /// explains; what is before such a character is dropped by it, unless `NOFLSH`
    /// is set. Without a foreground process group no character sends a signal here.
    pub(crate) fn typed_chars(&self) {
        let t = *self.termios.lock().get_or_insert_with(Termios::default);
        let signals = t.isig() && self.fg_pgrp() != 0;
        let flow = t.ixon() && self.in_use();
        if t.extproc() || !(flow || signals) {
            return;
        }
        if self.kind == PortKind::Serial {
            self.take_serial_input();
        }
        let strip = |b: u8| if t.istrip() { b & 0x7F } else { b };
        let is = |index: usize, b: u8| t.cc(index) != 0 && t.cc(index) == b;
        let is_signal = |b: u8| signals && crate::devfs_pty::signal_for_cc(&t, b).is_some();
        let mut state = self.discipline.lock();
        let was_stopped = state.stopped;
        let mut literal = state.lnext;
        let mut end = 0;
        {
            let mut keys = self.keys.lock();
            let seen = keys.seen;
            let (mut at, mut kept) = (0, 0);
            keys.queue.retain(|&b| {
                let new = at >= seen;
                at += 1;
                let b = strip(b);
                if core::mem::replace(&mut literal, false) {
                    kept += 1;
                    return true;
                }
                if new && flow {
                    if is(crate::devfs_pty::VSTART, b) {
                        state.start();
                        return false;
                    }
                    if is(crate::devfs_pty::VSTOP, b) {
                        state.stopped = true;
                        return false;
                    }
                    if t.ixany() {
                        state.start();
                    }
                }
                kept += 1;
                if is_signal(b) {
                    end = kept;
                }
                literal = t.icanon() && t.iexten() && is(crate::devfs_pty::VLNEXT, b);
                true
            });
            keys.seen = kept;
        }
        self.settle(&mut state, was_stopped, Vec::new());
        for _ in 0..end {
            let Some(b) = self.next_input_byte() else {
                break;
            };
            // `NOFLSH` lets the input pile up. As much is kept as a read finds.
            if state.held() >= ntty::N_TTY_BUF_SIZE - 1 && !is_signal(strip(b)) {
                continue;
            }
            self.feed(&mut state, &t, b);
        }
        crate::vt_select::note_room();
    }

    /// A `read(2)` of the tty: `Some(n)` with the bytes produced, `Some(0)`
    /// at an EOF (a `^D` on an empty canonical line), `None` when nothing is
    /// ready and the caller should park. The EOF latch is consumed by the
    /// read that reports it, so the caller must not ask [`Self::block_on_input`]
    /// afterwards to tell EOF from "no input": with the latch gone that says
    /// "block", and the EOF was lost (`cat` never ended on `^D`).
    pub fn read(&self, buf: &mut [u8]) -> Option<usize> {
        self.read_unless(buf, || false)
    }

    /// [`Self::read`], and `Some(0)` if `hung_up`. That is asked under the lock
    /// that [`Self::hang_up`] holds, so the input of the next session stays its
    /// own (`tty_ldisc_ref_wait`).
    fn read_unless(&self, buf: &mut [u8], hung_up: impl Fn() -> bool) -> Option<usize> {
        if buf.is_empty() {
            return Some(0);
        }
        self.refill();
        LAST_READ.store(self.tty_id(), Ordering::Release);
        let mut state = self.discipline.lock();
        if hung_up() {
            return Some(0);
        }
        self.pump(&mut state, buf.len());
        self.refill();
        if state.readable() == 0 {
            return state.take_eof().then_some(0);
        }
        Some(state.drain_into(buf))
    }

    /// Read input through the line discipline into `buf`. Returns the number
    /// of bytes produced — 0 when nothing is ready yet or at a freshly-raised
    /// EOF; [`Self::read`] tells the two apart.
    pub fn read_into(&self, buf: &mut [u8]) -> usize {
        if buf.is_empty() {
            return 0;
        }
        self.refill();
        LAST_READ.store(self.tty_id(), Ordering::Release);
        let mut state = self.discipline.lock();
        self.pump(&mut state, buf.len());
        self.refill();
        if state.readable() == 0 {
            // Distinguish a pending EOF (^D) from "no input yet": consume the
            // EOF latch and report 0 with no parking.
            state.take_eof();
            return 0;
        }
        state.drain_into(buf)
    }

    /// `TCIFLUSH`: drop the input that no read has taken yet
    /// (`n_tty_flush_buffer`, `tty_buffer_flush`).
    pub fn flush_input(&self) {
        self.refill();
        let mut state = self.discipline.lock();
        state.flush();
        self.drop_queued_input();
    }

    /// Drop what is queued ahead of the line discipline.
    fn drop_queued_input(&self) {
        // As much as a port's queue holds: a sender that goes on does not hold
        // the caller up.
        for _ in 0..VT_KEYS_MAX {
            if self.next_input_byte().is_none() {
                break;
            }
        }
        crate::vt_select::note_room();
    }

    /// `__tty_hangup`: every file open on the tty is hung up, but those of
    /// `/dev/console` (`cons_filp`). The input that nobody has read is dropped
    /// and the line discipline starts afresh, on a VT with the termios it had at
    /// boot (`TTY_DRIVER_RESET_TERMIOS`). The tty can be opened again. The
    /// session that has it is the caller's to end.
    pub fn hang_up(&self) {
        drop(clear_redirect_to_tty(self.tty_id()));
        self.refill();
        {
            let mut state = self.discipline.lock();
            let (stopped, tco_stopped) = (state.stopped, state.tco_stopped);
            self.start_afresh(&mut state);
            // `tty->flow` outlives the line discipline. Whoever waits is woken below.
            if stopped {
                state.stopped = true;
                state.tco_stopped = tco_stopped;
                self.settle(&mut state, false, Vec::new());
            }
            // Last: a file that is opened from here on finds all of that done.
            self.hangups.fetch_add(1, Ordering::AcqRel);
        }
        narf_input::wake_console_hangup(crate::devfs_pty::HUNG_UP_MASK);
    }

    /// `release_tty`: the last file on the tty was closed. What was typed and not
    /// read goes, and a VT has its termios from boot again for the next open
    /// (`TTY_DRIVER_RESET_TERMIOS`). Init's descriptors are not counted: the tty
    /// that they are on is never closed.
    fn last_close(&self) {
        if core::ptr::eq(self, boot_console()) {
            return;
        }
        self.refill();
        let mut state = self.discipline.lock();
        if self.opens.load(Ordering::Acquire) != 0 {
            return;
        }
        self.start_afresh(&mut state);
    }

    /// The state of the tty before its first open: no input, and on a VT the
    /// termios from boot.
    fn start_afresh(&self, state: &mut LineState) {
        self.drop_queued_input();
        let was_stopped = core::mem::take(state).stopped;
        *self.output.lock() = OutputState::new();
        if self.vt().is_some() {
            *self.termios.lock() = Some(Termios::default());
        }
        self.settle(state, was_stopped, Vec::new());
    }

    /// How often the tty was hung up, for a reader to tell that it happened
    /// while it slept.
    pub fn hangups(&self) -> u32 {
        self.hangups.load(Ordering::Acquire)
    }

    /// Should a `read` that produced 0 bytes park (vs. return EOF)? True
    /// when no completed input is buffered and no EOF is pending.
    pub fn block_on_input(&self) -> bool {
        self.discipline.lock().would_block()
    }

    /// `poll(2)` `POLLIN`: true when a `read` would return at once —
    /// completed input (a line in canonical mode, any byte in raw mode) or a
    /// pending `^D` EOF. Linux `n_tty_poll` → `input_available_p`.
    ///
    /// Pending device input is run through the line discipline first, as a
    /// read would, so a partial canonical line does not count: reporting it
    /// readable sends a blocking reader (plymouthd's event loop) into a read
    /// that never returns.
    pub fn poll_readable(&self) -> bool {
        self.refill();
        let mut state = self.discipline.lock();
        self.pump(&mut state, 1);
        !state.would_block()
    }

    /// `n_tty_poll`: `POLLIN` as [`Self::poll_readable`] says, `POLLOUT` unless
    /// output is stopped or a write is under way.
    pub fn poll_mask(&self) -> u32 {
        let mut mask = 0;
        if self.poll_readable() {
            mask |= crate::POLL_IN;
        }
        if !self.output_stopped() && self.writer.is_free() {
            mask |= crate::POLL_OUT;
        }
        mask
    }

    /// Whether this port's input can arrive with no wake: a probed `ttyS1+`
    /// UART is read by polling its LSR and raises no interrupt NARF services
    /// (see [`Self::next_input_byte`]). `ttyS0` and the VTs are interrupt-fed
    /// and wake [`narf_input::CONSOLE_INPUT_WAIT`] on every input event.
    pub fn input_unnotified(&self) -> bool {
        matches!(self.kind, PortKind::SerialPort(..))
    }

    /// `n_tty_poll`'s `poll_wait(file, &tty->read_wait, wait)` followed by
    /// its readiness computation, for a one-shot poller. `None` for a port
    /// with no input wake ([`Self::input_unnotified`]).
    pub fn arm_input(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
        level: impl FnOnce() -> u32,
    ) -> Option<core::task::Poll<u32>> {
        if self.input_unnotified() {
            return None;
        }
        Some(narf_input::CONSOLE_INPUT_WAIT.arm(id, interest, waker, level))
    }

    /// [`Self::arm_input`] for a persistent (epoll) waiter.
    pub fn arm_input_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
        level: impl FnOnce() -> u32,
    ) -> Option<u32> {
        if self.input_unnotified() {
            return None;
        }
        Some(narf_input::CONSOLE_INPUT_WAIT.arm_persistent(id, interest, waker, level))
    }

    /// Remove `id` from this port's input wait queue.
    pub fn disarm_input(&self, id: u64) -> bool {
        if self.input_unnotified() {
            return false;
        }
        narf_input::CONSOLE_INPUT_WAIT.disarm(id);
        true
    }

    /// Bytes immediately readable without blocking — completed
    /// line-discipline output plus raw device input still queued. Used by
    /// FIONREAD and `poll(2)` readiness.
    pub fn readable_bytes(&self) -> usize {
        let queued = match self.kind {
            PortKind::Serial => {
                let taken = self.keys.lock();
                taken.queue.len() + narf_input::pending_bytes()
            }
            PortKind::Vt(_) => {
                self.refill();
                self.keys.lock().queue.len()
            }
            // A polled port reports at most one byte queued: DR set
            // means a read would return at once. This peeks at LSR
            // without consuming the byte.
            PortKind::SerialPort(uart, _) => {
                if uart.read_lsr() & narf_drivers_serial::uart_8250::LSR_DR != 0 {
                    1
                } else {
                    0
                }
            }
        };
        self.discipline.lock().readable() + queued
    }

    fn reset_cooked(&self) {
        *self.discipline.lock() = LineState::new();
        *self.keys.lock() = Typed::new();
        *self.winsize.lock() = WinSize::default();
        *self.termios.lock() = Some(Termios::default());
        self.fg_pgrp.store(0, Ordering::Release);
    }

    fn reset_raw(&self) {
        *self.discipline.lock() = LineState::new();
        *self.keys.lock() = Typed::new();
        let mut t = Termios::default();
        // Clear ISIG|ICANON|ECHO in c_lflag (wire offset 12).
        let mut lf = u32::from_ne_bytes(t.raw[12..16].try_into().unwrap());
        lf &= !0x0000_000b; // ~(ISIG|ICANON|ECHO)
        t.raw[12..16].copy_from_slice(&lf.to_ne_bytes());
        *self.termios.lock() = Some(t);
    }
}

/// Whether `b` ends a canonical line: NL, CR under ICRNL, VEOF, VEOL or
/// VEOL2.
fn ends_canonical_line(t: &Termios, b: u8) -> bool {
    use crate::devfs_pty::{VEOF, VEOL, VEOL2};
    b == b'\n'
        || (b == b'\r' && t.icrnl() && !t.igncr())
        || [VEOF, VEOL, VEOL2]
            .into_iter()
            .any(|i| t.cc(i) != 0 && t.cc(i) == b)
}

/// The [`TtyPort::tty_id`] of the console tty that was read last.
static LAST_READ: AtomicU32 = AtomicU32::new(0);

/// VT 1's tty, `/dev/tty1`: the foreground VT at boot.
pub static VT: TtyPort = TtyPort::new(PortKind::Vt(1));

macro_rules! vt_ttys {
    ($($n:literal)*) => { [$(TtyPort::new(PortKind::Vt($n))),*] };
}

/// The ttys of the VTs from 2 on, in order.
static OTHER_VTS: [TtyPort; crate::vt::MAX_VT as usize - 1] = vt_ttys![
    2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17
    18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33
    34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49
    50 51 52 53 54 55 56 57 58 59 60 61 62 63
];

/// The tty of VT `n`, `/dev/tty<n>` (`1..=MAX_VT`).
pub fn vt_port(n: u32) -> &'static TtyPort {
    (n as usize)
        .checked_sub(2)
        .and_then(|i| OTHER_VTS.get(i))
        .unwrap_or(&VT)
}

/// Every VT's tty.
fn vt_ports() -> impl Iterator<Item = &'static TtyPort> {
    core::iter::once(&VT).chain(OTHER_VTS.iter())
}

/// An open file on a console tty. It counts in the tty's number of open files
/// for as long as it lives, and `/dev/vcs<n>` exists once VT n's tty was opened
/// (`con_install` -> `vc_allocate`).
#[derive(Debug)]
pub struct OpenTty {
    port: &'static TtyPort,
    /// The tty's [`TtyPort::hangups`] when the file was opened.
    opened_at: u32,
}

impl OpenTty {
    /// Open `port`.
    pub fn new(port: &'static TtyPort) -> Self {
        port.opens.fetch_add(1, Ordering::AcqRel);
        if let Some(n) = port.vt() {
            crate::vt::allocate(n);
        }
        if let PortKind::SerialPort(uart, _) = port.kind {
            narf_drivers_serial::registry::opened(uart);
        }
        Self {
            port,
            opened_at: port.hangups(),
        }
    }

    /// `tty_hung_up_p`: the tty was hung up since the file was opened.
    pub fn hung_up(&self) -> bool {
        self.port.hangups() != self.opened_at
    }

    /// [`TtyPort::read`] through this file: `Some(0)` once it is hung up.
    pub fn read(&self, buf: &mut [u8]) -> Option<usize> {
        self.port.read_unless(buf, || self.hung_up())
    }

    /// The tty the file is on.
    pub fn port(&self) -> &'static TtyPort {
        self.port
    }
}

impl Drop for OpenTty {
    fn drop(&mut self) {
        if self.port.opens.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.port.last_close();
        }
        if let PortKind::SerialPort(uart, _) = self.port.kind {
            narf_drivers_serial::registry::closed(uart);
        }
    }
}

/// `vt_in_use`: a file is open on VT `n`'s tty. Init's descriptors 0, 1 and 2
/// are not counted there: the VT they are on is always in use.
pub(crate) fn vt_in_use(n: u32) -> bool {
    vt_port(n).in_use()
}

/// How many typed characters wait for a VT's readers ahead of the line
/// discipline; more are dropped. As much as the serial line's byte ring holds.
const VT_KEYS_MAX: usize = narf_input::BYTE_RING_CAPACITY;

/// Give the key events queued so far to the VT in the foreground.
///
/// Linux's keyboard handler puts each key into `vc_cons[fg_console]`'s tty
/// when it arrives (`put_queue`). NARF's keyboard drivers queue the event, and
/// it reaches its VT here: when [`keyboard_work`] runs, before a VT tty is read
/// or polled, and before anything that decides where a key goes changes (the VT
/// in the foreground, its keyboard mode).
pub(crate) fn route_keys() {
    crate::vt::with_active(deliver_keys);
}

/// [`route_keys`] with the VT state locked: `active` is in the foreground.
pub(crate) fn deliver_keys(active: u32) {
    if narf_input::pending_keys() == 0 {
        return;
    }
    let mut keys = vt_port(active).keys.lock();
    let mut typed = Vec::new();
    // What is queued now: a key that comes later wakes the readers again.
    for _ in 0..narf_input::pending_keys() {
        let Some(k) = narf_input::pop_key() else {
            break;
        };
        crate::vt_blank::ask_poke();
        if let Some(act) = crate::vt::press_key(active, &k, &mut typed) {
            ACT_KEYS.lock().push((active, act));
        }
        let room = VT_KEYS_MAX.saturating_sub(keys.queue.len());
        for b in typed.drain(..).take(room) {
            keys.queue.push_back(b);
        }
    }
}

/// What a key asks for that types nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActKey {
    /// A switch to another VT.
    Switch(SwitchKey),
    /// `Boot`: Ctrl+Alt+Del.
    Boot,
    /// `KeyboardSignal`: the signal of `KDSIGACCEPT`.
    Spawn,
    /// `Scroll_Lock`: stop the output of the VT, or restart it.
    Hold,
    /// `Break`.
    Break,
}

/// Where a key asks to switch to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SwitchKey {
    /// `Console_<n>`.
    To(u32),
    /// `Decr_Console`.
    Previous,
    /// `Incr_Console`.
    Next,
    /// `Last_Console`.
    Last,
}

/// Such keys and the VT that each was pressed on, until [`keyboard_work`] acts on
/// them.
static ACT_KEYS: IrqSafeSpinLock<TcbVec<(u32, ActKey)>> = IrqSafeSpinLock::new(TcbVec::new());

/// What a control function in the output of `vt` asks for (installed by the userspace
/// crate as `narf_console`'s event hook). The CPU may hold the line discipline's lock of
/// `vt`, so [`keyboard_work`] does what needs more than the keyboard's state.
pub fn vt_event(vt: u32, event: narf_console::vt::VtEvent) {
    use narf_console::vt::VtEvent;
    match event {
        // `respond_string`: input like what is typed, all of it or nothing.
        VtEvent::Answer(answer) => {
            let answer = answer.as_bytes();
            let mut keys = vt_port(vt).keys.lock();
            if keys.queue.len() + answer.len() > VT_KEYS_MAX {
                return;
            }
            for &b in answer {
                keys.queue.push_back(b);
            }
        }
        VtEvent::Keyboard { on, off } => {
            crate::vt::set_kbd_modes(vt, on, off);
            return;
        }
        VtEvent::ResetKeyboard => crate::vt::reset_keyboard(vt),
        VtEvent::Lamps(lamps) => crate::vt::choose_lamps(vt, usize::from(lamps)),
        VtEvent::Switch(to) => {
            let to = to.map_or(SwitchKey::Last, SwitchKey::To);
            let mut acts = ACT_KEYS.lock();
            // `want_console`: the last switch counts.
            match acts.last_mut() {
                Some((_, ActKey::Switch(before))) => *before = to,
                _ => acts.push((vt, ActKey::Switch(to))),
            }
        }
        VtEvent::BlankAfter(seconds) => crate::vt_blank::set_interval(seconds),
        VtEvent::Unblank => crate::vt_blank::ask_poke(),
        // There is no speaker, and nothing powers the monitor down.
        VtEvent::Bell { .. } | VtEvent::PowerDownAfter(_) => return,
    }
    narf_input::CONSOLE_INPUT_WAIT.wake(crate::POLL_IN);
}

/// What the keyboard handler does with a key whether or not anybody reads: the
/// key goes to the VT in the foreground, an INTR, QUIT or SUSP character signals
/// that VT's foreground process group (`n_tty_receive_signal_char`), a STOP or
/// START character and Scroll Lock stop its output and restart it, a switch key
/// switches (`set_console`, `console_callback`), and Ctrl+Alt+Del calls its hook.
/// The characters of `ttyS0` act here too.
pub fn keyboard_work() {
    let (active, acts) = crate::vt::with_active(|active| {
        deliver_keys(active);
        (active, core::mem::take(&mut *ACT_KEYS.lock()))
    });
    vt_port(active).typed_chars();
    SERIAL.typed_chars();
    for &(vt, act) in &acts {
        match act {
            ActKey::Hold => vt_port(vt).hold(),
            ActKey::Break => vt_port(vt).receive_break(),
            _ => {}
        }
    }
    crate::vt::show_lamps();
    crate::vt_blank::poke_if_asked();
    let asked = |want: ActKey| acts.iter().any(|&(_, act)| act == want);
    let switches = acts.iter().filter_map(|&(_, act)| match act {
        ActKey::Switch(to) => Some(to),
        ActKey::Boot | ActKey::Spawn | ActKey::Hold | ActKey::Break => None,
    });
    crate::vt::activate_by_keys(active, switches);
    if asked(ActKey::Boot) {
        ctrl_alt_del();
    }
    if asked(ActKey::Spawn) {
        crate::vt::spawn_con();
    }
}

/// `fn()` of the syscall layer: [`install_ctrl_alt_del_hook`].
static CTRL_ALT_DEL_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install what Ctrl+Alt+Del does (`ctrl_alt_del`): restart the machine, or
/// signal init. It is called with no lock held.
pub fn install_ctrl_alt_del_hook(hook: fn()) {
    CTRL_ALT_DEL_HOOK.store(hook as usize, Ordering::Release);
}

fn ctrl_alt_del() {
    let raw = CTRL_ALT_DEL_HOOK.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: stored from a `fn()` by `install_ctrl_alt_del_hook`.
        let hook: fn() = unsafe { core::mem::transmute(raw) };
        hook();
    }
}

/// Run [`keyboard_work`] whenever console input arrives, from now on. Once, at
/// boot. Returns the task's id.
pub fn spawn_keyboard_task() -> narf_scheduler::TaskId {
    /// Not a task's id, which is what other waiters use.
    const WAITER: u64 = u64::MAX;
    narf_scheduler::spawn(core::future::poll_fn(|cx| {
        // Queue first: a key that arrives while this works wakes it again.
        let _ = narf_input::CONSOLE_INPUT_WAIT.arm(WAITER, crate::POLL_IN, cx.waker(), || 0);
        keyboard_work();
        core::task::Poll::Pending
    }))
}

/// The UART's tty (`/dev/ttyS0`).
pub static SERIAL: TtyPort = TtyPort::new(PortKind::Serial);

/// The port behind a console tty id, or `None` for a PTY.
pub fn port_by_id(id: u32) -> Option<&'static TtyPort> {
    if let Some(n) = crate::vt_of_tty_id(id) {
        return Some(vt_port(n));
    }
    match id {
        crate::TTY_ID_SERIAL0 => Some(&SERIAL),
        id if crate::is_console_tty_id(id) => serial_port_by_index(crate::TTY_ID_SERIAL0 - id),
        _ => None,
    }
}

// ── Probed-UART ttys (`/dev/ttyS<N>`, N >= 1) ─────────────────────────

/// Assign `/dev/ttyS` numbers to registry entries, in registry order.
/// Pure (no globals, no hardware): the fixture pins this mapping
/// directly, and [`serial_port_by_index`] builds its table from it.
///
/// Rules, each pinned by the fixture:
/// - `ttyS0` is always the [`SERIAL`] singleton, never a table entry:
///   the entry at the console UART's I/O base (COM1 `0x3F8` on
///   x86_64) maps to `None` and is skipped, whether or not that UART
///   is physically present (the console backend drops bytes when the
///   UART is absent, and `ttyS0` exists regardless).
/// - Every other entry maps to `ttyS(1+k)` in registry order, so with
///   COM1 present and registered first, COM2→`ttyS1`, COM3→`ttyS2`,
///   COM4→`ttyS3`, then PCI/LPSS ports in probe order — Linux's
///   numbering for the legacy block.
/// - Entries past [`crate::MAX_EXTRA_SERIAL_TTYS`] map to `None`.
pub fn serial_numbers_for(entries: &[narf_drivers_serial::registry::UartInfo]) -> Vec<Option<u32>> {
    use narf_drivers_serial::uart_8250::{UartBase, COM1_BASE};
    let mut out: Vec<Option<u32>> = Vec::with_capacity(entries.len());
    let mut next: u32 = 1;
    for entry in entries {
        if entry.base == UartBase::Io(COM1_BASE) || next > crate::MAX_EXTRA_SERIAL_TTYS {
            out.push(None);
        } else {
            out.push(Some(next));
            next += 1;
        }
    }
    out
}

/// The probed-UART tty for `/dev/ttyS<n>` (n >= 1), or `None` when no
/// such port exists (no registry entry, or past the cap).
///
/// The table is built lazily on first lookup from a snapshot of the
/// serial registry, and then frozen: serial initcalls (Stage::Subsys)
/// run before userspace opens nodes, so every probed UART is in the
/// snapshot, and a later PCI hotplug would not appear — a documented
/// limitation, not a silent gap (the node simply does not exist).
/// Each port's 8250 handle is rebuilt from its registry entry: the
/// probe already programmed the hardware (baud, FIFO, MCR), and the
/// handle itself is stateless apart from base/shift/clock, so the
/// rebuilt handle's `uart_type` (`NotDetected`) and `baud` (0) are
/// never consulted — the backend uses only polled byte I/O. I/O-space
/// handles use the standard 1.8432 MHz clock, the only clock the
/// legacy/PCI I/O producers use; MMIO handles use the entry's clock.
///
/// Limitations inherited from the probe, documented here rather than
/// papered over: (1) the legacy probe registers a COM port that is not
/// there too, so that the numbers of the others stay, and it gets a tty
/// whose reads return a perpetual `0xFF` stream (an absent UART reads LSR
/// as `0xFF`, so DR looks set). No `0xFF` filter is added: `0xFF` is
/// a valid data byte, and filtering would invent tty semantics.
/// (2) On aarch64 the 8250 accessors are stubs (writes dropped, reads
/// `None`); the registry holds the QEMU virt PL011 there, but PL011
/// entries are skipped above (no 8250 backend exists for them), so
/// the table is empty in practice.
pub fn serial_port_by_index(n: u32) -> Option<&'static TtyPort> {
    if n == 0 || n > crate::MAX_EXTRA_SERIAL_TTYS {
        return None;
    }
    let ports = *SERIAL_PORTS.lock().get_or_insert_with(build_serial_ports);
    // By number, not position: ports with no tty leave holes.
    ports
        .iter()
        .find(|port| matches!(port.kind(), PortKind::SerialPort(_, index) if index == n))
        .copied()
}

static SERIAL_PORTS: IrqSafeSpinLock<Option<&'static [&'static TtyPort]>> =
    IrqSafeSpinLock::new(None);

fn build_serial_ports() -> &'static [&'static TtyPort] {
    use narf_drivers_serial::registry::{self, UartFamily};
    let entries = registry::uarts();
    let numbers = serial_numbers_for(&entries);
    let mut ports: Vec<&'static TtyPort> = Vec::new();
    for (entry, number) in entries.iter().zip(numbers) {
        let Some(index) = number else {
            continue;
        };
        // PL011 entries have no 8250 backend: rebuilding an 8250
        // handle over PL011 registers would poll LSR at +5 instead
        // of FR at +0x18. A PL011 data tty is a follow-up; until
        // then the entry is invisible here (it stays bindable by H5
        // through `H5Transport::byte_port_for`).
        if entry.kind != UartFamily::Uart8250 {
            continue;
        }
        // A port with a device behind it is that device's driver's
        // (`serdev_tty_port_register`): no tty.
        if narf_drivers_serial::serdev::owns(entry.base) {
            continue;
        }
        // An MMIO port nobody mapped has no registers to be a tty over.
        let Some(uart) = Uart8250::from_entry(entry) else {
            continue;
        };
        let handle: &'static Uart8250 = Box::leak(Box::new(uart));
        ports.push(Box::leak(Box::new(TtyPort::new(PortKind::SerialPort(
            handle, index,
        )))));
    }
    Box::leak(ports.into_boxed_slice())
}

// ── console= : which tty /dev/console is ────────────────────────────────────

/// A console device named by `console=`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleName {
    /// `ttyN`: `tty0` is "the foreground VT", `tty1..` a specific VT.
    Vt(u32),
    /// `ttyS0`.
    Serial(u32),
}

impl ConsoleName {
    fn port(self) -> &'static TtyPort {
        match self {
            ConsoleName::Vt(0) => vt_port(crate::vt::active_vt()),
            ConsoleName::Vt(n) => vt_port(n),
            ConsoleName::Serial(_) => &SERIAL,
        }
    }

    fn name(self) -> String {
        match self {
            ConsoleName::Vt(n) => alloc::format!("tty{n}"),
            ConsoleName::Serial(n) => alloc::format!("ttyS{n}"),
        }
    }
}

/// The registered consoles, in registration order, and the preferred one
/// (`/dev/console`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleConfig {
    pub registered: Vec<ConsoleName>,
    pub preferred: ConsoleName,
    /// Operator-declared serial window size (`console=ttyS0,50x132`,
    /// rows x cols; #2136). A serial line has no window-size channel:
    /// QEMU/tmux cannot tell the guest the pane size, and nothing in
    /// the system issued the `TIOCSWINSZ` that would update the
    /// hardcoded 24x80, so full-screen programs laid out for 80x24
    /// inside a much larger pane. The operator naming the size on
    /// the command line is the discovery signal, applied to the
    /// serial port when the config is first read. `None` keeps the
    /// 24x80 default a local `TIOCSWINSZ` can still replace.
    pub serial_winsize: Option<WinSize>,
}

/// Parse one `console=` option as a `ROWSxCOLS` window size. Both
/// dimensions must be present and non-zero; anything else (a baud
/// option like `115200n8`, a bare number) is not a size.
fn parse_winsize_option(option: &str) -> Option<WinSize> {
    let (rows, cols) = option.split_once('x')?;
    let rows: u16 = rows.parse().ok()?;
    let cols: u16 = cols.parse().ok()?;
    if rows == 0 || cols == 0 {
        return None;
    }
    Some(WinSize {
        rows,
        cols,
        xpixel: 0,
        ypixel: 0,
    })
}

/// Parse the `console=` options of a kernel command line.
///
/// Linux `console_setup`: every `console=<name>[,options]` registers that
/// console, and the LAST one becomes the preferred console `/dev/console`
/// opens (`add_preferred_console` sets `preferred_console` to it, also when
/// the name repeats an earlier one). Names that are not registered
/// consoles are skipped: `ttyS1+` exist as data ttys but are not console
/// candidates (see the module docs), and NARF has no device for `hvc0`,
/// `ttyUSB0`, or a VT above 63.
///
/// With no usable `console=`, NARF registers both consoles and prefers
/// `ttyS0`, as `console=tty0 console=ttyS0` would. Linux falls back to the
/// first console driver that registers; NARF's kernel log has always gone to
/// the UART from the first instruction, a headless VM has only that line, and
/// every QEMU harness talks to the guest through it. A display-first boot
/// (bare metal) says `console=tty0` and gets the VT as `/dev/console`.
pub fn parse_console_config(cmdline: &str) -> ConsoleConfig {
    let mut registered: Vec<ConsoleName> = Vec::new();
    let mut preferred = None;
    let mut serial_winsize = None;
    for arg in cmdline.split_ascii_whitespace() {
        let Some(value) = arg.strip_prefix("console=") else {
            continue;
        };
        let mut options = value.split(',');
        let device = options.next().unwrap_or("");
        let name = if let Some(n) = device.strip_prefix("ttyS") {
            match n.parse::<u32>() {
                Ok(0) => ConsoleName::Serial(0),
                _ => continue,
            }
        } else if let Some(n) = device.strip_prefix("tty") {
            match n.parse::<u32>() {
                Ok(n) if n <= crate::vt::MAX_VT => ConsoleName::Vt(n),
                _ => continue,
            }
        } else {
            continue;
        };
        if !registered.contains(&name) {
            registered.push(name);
        }
        preferred = Some(name);
        // A `ROWSxCOLS` option on the serial console declares its
        // window size (#2136); the last one wins, as the last
        // `console=` wins the preference. Baud/parity options do
        // not parse as a size and are ignored here as before.
        if name == ConsoleName::Serial(0) {
            for option in options {
                if let Some(ws) = parse_winsize_option(option) {
                    serial_winsize = Some(ws);
                }
            }
        }
    }
    match preferred {
        Some(preferred) => ConsoleConfig {
            registered,
            preferred,
            serial_winsize,
        },
        None => ConsoleConfig {
            registered: alloc::vec![ConsoleName::Vt(0), ConsoleName::Serial(0)],
            preferred: ConsoleName::Serial(0),
            serial_winsize,
        },
    }
}

static CONFIG: IrqSafeSpinLock<Option<ConsoleConfig>> = IrqSafeSpinLock::new(None);

fn config() -> ConsoleConfig {
    let mut slot = CONFIG.lock();
    if slot.is_none() {
        let parsed = parse_console_config(narf_boot::cmdline());
        // Apply the operator-declared serial size (#2136) once, at
        // first read: `resize` stores it and signals the foreground
        // group (unset this early) exactly as a `TIOCSWINSZ` would.
        if let Some(ws) = parsed.serial_winsize {
            SERIAL.resize(ws);
        }
        *slot = Some(parsed);
    }
    slot.as_ref().expect("config just inserted").clone()
}

/// Test-only: replace the console configuration (`None` re-reads the kernel
/// command line on next use) and return the previous one.
#[doc(hidden)]
pub fn __test_swap_config(cfg: Option<ConsoleConfig>) -> Option<ConsoleConfig> {
    core::mem::replace(&mut *CONFIG.lock(), cfg)
}

/// The tty an open of `/dev/console` gets: the preferred `console=`, and for
/// `tty0` the VT in the foreground (`vt_console_device`).
pub fn console() -> &'static TtyPort {
    config().preferred.port()
}

/// The tty that init's descriptors 0, 1 and 2 are open on, and the terminal a
/// process starts out with: [`console`] as it was at boot
/// (`console_on_rootfs`), when VT 1 is in the foreground.
pub fn boot_console() -> &'static TtyPort {
    match config().preferred {
        ConsoleName::Vt(0) => &VT,
        name => name.port(),
    }
}

/// `/sys/class/tty/console/active`: the registered consoles, the preferred
/// one (the one `/dev/console` opens) last, as `show_cons_active` prints them.
/// systemd's getty generator starts `serial-getty@` for every non-VT name in
/// it, and plymouth takes its console from the last.
pub fn active_sysfs() -> String {
    let cfg = config();
    let mut names: Vec<String> = cfg
        .registered
        .iter()
        .filter(|&&n| n != cfg.preferred)
        .map(|n| n.name())
        .collect();
    names.push(cfg.preferred.name());
    let mut out = names.join(" ");
    out.push('\n');
    out
}

// ── Hooks into the userspace crate ──────────────────────────────────────────

/// `fn(u8) -> bool` installed by userspace: given a control byte, returns
/// `true` iff it was consumed as a signal and must NOT appear in the read
/// buffer. The fallback when a port has no foreground group to signal.
/// Stored as a raw `usize` so this crate needs no dep on userspace.
static SIGNAL_HOOK: AtomicUsize = AtomicUsize::new(0);

/// `fn(pgrp, u8) -> bool`: raise the signal for a control byte at a process
/// group. Preferred over [`SIGNAL_HOOK`] when the port has a foreground group.
static SIGNAL_PGRP_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the signal-character hook. See `SIGNAL_HOOK`.
pub fn install_signal_hook(hook: fn(u8) -> bool) {
    SIGNAL_HOOK.store(hook as usize, Ordering::Release);
}

/// Install the per-port foreground-group signal hook. See `SIGNAL_PGRP_HOOK`.
pub fn install_signal_pgrp_hook(hook: fn(u64, u8) -> bool) {
    SIGNAL_PGRP_HOOK.store(hook as usize, Ordering::Release);
}

/// Ask the installed signal hook whether `b` should be consumed as a
/// signal. Returns `false` when no hook is installed.
fn signal_hook_consumes(b: u8) -> bool {
    let raw = SIGNAL_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return false;
    }
    // SAFETY: `raw` was stored by `install_signal_hook` from a
    // `fn(u8) -> bool`; transmuting the identical signature back is sound.
    let hook: fn(u8) -> bool = unsafe { core::mem::transmute(raw) };
    hook(b)
}

/// Controlling-tty hooks for the console ttys (`DevConsole::ioctl`),
/// mirroring the PTY-slave `set_controlling_tty_hook`. The per-task
/// session/ctty tables live in the userspace crate; the console front-ends
/// reach them through these fn-pointer hooks installed at boot. Stored as raw
/// `usize` (0 = uninstalled) like `SIGNAL_HOOK`.
static CTTY_SET_HOOK: AtomicUsize = AtomicUsize::new(0);
static CTTY_OWNS_HOOK: AtomicUsize = AtomicUsize::new(0);
static CTTY_DETACH_HOOK: AtomicUsize = AtomicUsize::new(0);
static SID_QUERY_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the console controlling-tty hooks (`TIOCSCTTY` acquire of a tty
/// id, with the ioctl's argument and whether the descriptor is readable;
/// whether a tty id is the caller's controlling terminal, `TIOCNOTTY` detach,
/// `TIOCGSID` session-id query). Called once at boot.
pub fn install_ctty_hooks(
    set: fn(u32, usize, bool) -> Result<(), crate::FsError>,
    owns: fn(u32) -> bool,
    detach: fn(),
    sid: fn() -> u64,
) {
    CTTY_SET_HOOK.store(set as usize, Ordering::Release);
    CTTY_OWNS_HOOK.store(owns as usize, Ordering::Release);
    CTTY_DETACH_HOOK.store(detach as usize, Ordering::Release);
    SID_QUERY_HOOK.store(sid as usize, Ordering::Release);
}

/// `TIOCSCTTY` on a console tty: make `port` the caller's controlling
/// terminal, if the installed hook lets it (no-op if uninstalled). `arg` is
/// the ioctl's argument, 1 to take the terminal from a session that has it,
/// and `readable` the descriptor's `FMODE_READ`.
pub fn tiocsctty(port: &TtyPort, arg: usize, readable: bool) -> Result<(), crate::FsError> {
    let raw = CTTY_SET_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return Ok(());
    }
    // SAFETY: `raw` was stored from a function of this type by
    // `install_ctty_hooks`; fn pointers and usize share size/alignment.
    let hook: fn(u32, usize, bool) -> Result<(), crate::FsError> =
        unsafe { core::mem::transmute(raw) };
    hook(port.tty_id(), arg, readable)
}

/// `current->signal->tty == tty`. Without session tables (early boot) the
/// terminal is the caller's own.
pub(crate) fn is_callers_ctty(port: &TtyPort) -> bool {
    let raw = CTTY_OWNS_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return true;
    }
    // SAFETY: `raw` was stored from a `fn(u32) -> bool` by
    // `install_ctty_hooks`; fn pointers and usize share size/alignment.
    let owns: fn(u32) -> bool = unsafe { core::mem::transmute(raw) };
    owns(port.tty_id())
}

/// `vt_ioctl`'s `perm`, for the ioctls that change a VT, its keyboard or its
/// font: "To have permissions to do most of the vt ioctls, we either have to
/// be the owner of the tty, or have CAP_SYS_TTY_CONFIG".
pub fn vt_perm(port: &TtyPort) -> bool {
    const CAP_SYS_TTY_CONFIG: u32 = 26;
    is_callers_ctty(port) || crate::caller_capable(CAP_SYS_TTY_CONFIG)
}

/// `VT_WAITACTIVE`, `VT_WAITEVENT` and the paste of `TIOCLINUX` on the tty `port`, which
/// sleep; `None` for any other ioctl.
pub fn wait_ioctl(port: &TtyPort, cmd: u32, arg: u64) -> Option<crate::FsFuture<'static, u64>> {
    match cmd {
        crate::devfs_pty::VT_WAITACTIVE => {
            let allowed = vt_perm(port);
            Some(Box::pin(async move {
                if !allowed {
                    return Err(crate::FsError::OperationNotPermitted);
                }
                let target = u32::try_from(arg).map_err(|_| crate::FsError::NoDeviceAddress)?;
                crate::vt::wait_active(target).await?;
                Ok(0)
            }))
        }
        crate::devfs_vt::VT_WAITEVENT => {
            Some(Box::pin(crate::devfs_vt::wait_event_ioctl(arg as usize)))
        }
        crate::devfs_vt::TIOCLINUX => crate::devfs_vt::paste_ioctl(port, arg as usize),
        _ => None,
    }
}

/// Set in the number of a VT's ioctl whose structure is that of an i386 program
/// (`vt_compat_ioctl`): the system call layer sets it for such a call, and refuses a
/// number that has it from the program.
pub const COMPAT_VT_IOCTL: u32 = 0x8000_0000;

/// The ioctls about the keyboard and the font of a VT that `vt_k_ioctl` has
/// beside the modes. A UART has none.
pub fn keyboard_ioctl(port: &TtyPort, cmd: u32, arg: usize) -> Result<u64, crate::FsError> {
    match port.vt() {
        Some(vt) => crate::devfs_vt::vt_keyboard_ioctl(port, vt, cmd, arg),
        None => Err(crate::FsError::Unsupported),
    }
}

/// `KDSIGACCEPT`: the caller asks for signal `arg` when a `KeyboardSignal` key is
/// pressed.
pub fn kdsigaccept(port: &TtyPort, arg: usize) -> Result<u64, crate::FsError> {
    const CAP_KILL: u32 = 5;
    const SIGKILL: usize = 9;
    if !vt_perm(port) || !crate::caller_capable(CAP_KILL) {
        return Err(crate::FsError::OperationNotPermitted);
    }
    if !(1..=64).contains(&arg) || arg == SIGKILL {
        return Err(crate::FsError::InvalidData);
    }
    crate::vt::accept_spawn(arg as i16);
    Ok(0)
}

/// `TIOCNOTTY` on a console tty: detach the caller from it via the installed
/// hook (no-op if uninstalled). ENOTTY when it is not the caller's
/// controlling terminal.
pub fn tiocnotty(port: &TtyPort) -> Result<(), crate::FsError> {
    if !is_callers_ctty(port) {
        return Err(crate::FsError::Unsupported);
    }
    let raw = CTTY_DETACH_HOOK.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: see `tiocsctty`.
        let hook: fn() = unsafe { core::mem::transmute(raw) };
        hook();
    }
    Ok(())
}

/// `TIOCGSID` on a console tty: the caller's session id in visible-pid
/// space (0 when no hook is installed — the caller then reports 0).
pub fn tiocgsid() -> u64 {
    let raw = SID_QUERY_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return 0;
    }
    // SAFETY: `raw` was stored from a `fn() -> u64` by `install_ctty_hooks`.
    let hook: fn() -> u64 = unsafe { core::mem::transmute(raw) };
    hook()
}

/// `TIOCSWINSZ` on `port` (`tiocswinsz`). The text of a VT gets the size (`vt_resize`),
/// 0 for the columns or rows it has, `EINVAL` if the screen has no room for them; its
/// pixels are no matter. Any other tty takes what it is told.
pub fn set_winsize(port: &TtyPort, ws: WinSize) -> Result<(), crate::FsError> {
    match port.vt() {
        Some(vt) => crate::vt::resize(vt, ws.cols, ws.rows),
        None => {
            port.resize(ws);
            Ok(())
        }
    }
}

/// The framebuffer console's text grid changed (installed by the userspace
/// crate as `narf_console`'s grid hook): it is the size of every VT. The serial
/// line is unaffected.
pub fn grid_changed(cols: u16, rows: u16) {
    for vt in 1..=crate::vt::MAX_VT {
        vt_size_changed(vt, cols, rows);
    }
}

/// The text of `vt` has another size (`narf_console::vt::set_size_hook`). As in
/// `vc_do_resize`, rows and columns become its winsize, its foreground process group
/// gets SIGWINCH, and `VT_WAITEVENT` a `VT_EVENT_RESIZE`.
pub fn vt_size_changed(vt: u32, cols: u16, rows: u16) {
    let size = WinSize {
        rows,
        cols,
        xpixel: 0,
        ypixel: 0,
    };
    if vt_port(vt).resize(size) {
        crate::vt::post_resize(vt);
    }
}

/// Test-only: clear the line disciplines of `ttyS0` and the VTs and set them
/// to a canonical (cooked) termios. The ports are process-global, so console
/// tests reset them before exercising a specific mode.
#[doc(hidden)]
pub fn __test_reset_cooked() {
    vt_ports().for_each(TtyPort::reset_cooked);
    SERIAL.reset_cooked();
}

/// Test-only: clear the disciplines and set a RAW termios (ICANON / ECHO /
/// ISIG cleared) so input surfaces byte-at-a-time with no echo or signal
/// interception — the behaviour the byte-drain tests assert.
#[doc(hidden)]
pub fn __test_reset_raw() {
    vt_ports().for_each(TtyPort::reset_raw);
    SERIAL.reset_raw();
}

// ── Tests ────────────────────────────────────────────────────────────────────

/// Capture sink for the output tests: what the VTs write to their screens.
static CAPTURE: IrqSafeSpinLock<TcbVec<u8>> = IrqSafeSpinLock::new(TcbVec::new());

/// Have VT output go to [`CAPTURE`] for as long as the value is there.
struct Capture((usize, usize));

impl Capture {
    fn install() -> Self {
        let before = narf_console::__test_swap_vt_screen_hooks((0, 0));
        CAPTURE.lock().clear();
        narf_console::set_vt_screen_hooks(
            |_| {},
            |_, bytes| {
                CAPTURE.lock().extend_from_slice(bytes);
                (bytes.len(), None)
            },
        );
        Self(before)
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = narf_console::__test_swap_vt_screen_hooks(self.0);
    }
}

/// A userspace write to the VT is processed by OPOST, not by the UART
/// backend's unconditional CR.
///
/// Linux keeps these two paths apart: `uart_console_write`
/// (`drivers/tty/serial/serial_core.c:2081`) hardcodes
/// `if (*s == '\n') putchar(port, '\r')` so a panic renders with no termios
/// at all, while a userspace write reaches the tty driver having already
/// been through the line discipline. Sharing one path meant `stty -opost`
/// did nothing and a full-screen program got CRs it never asked for.
fn smoke_console_userspace_write_honours_opost() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let saved_termios = VT.termios();
    let capture = Capture::install();

    // Default cooked termios carries OPOST|ONLCR: the newline expands.
    let mut t = Termios::default();
    VT.set_termios(t.raw);
    CAPTURE.lock().clear();
    let n = VT.write_user(b"a\nb");
    let cooked = CAPTURE.lock().as_slice().to_vec();

    // Clearing OPOST (c_oflag bit 0) is what cfmakeraw does.
    let mut oflag = u32::from_ne_bytes(t.raw[4..8].try_into().unwrap());
    oflag &= !1;
    t.raw[4..8].copy_from_slice(&oflag.to_ne_bytes());
    VT.set_termios(t.raw);
    CAPTURE.lock().clear();
    VT.write_user(b"a\nb");
    let raw = CAPTURE.lock().as_slice().to_vec();

    VT.set_termios(saved_termios);
    drop(capture);

    if n != 3 {
        return TestResult::Fail("write_user must report the caller's byte count");
    }
    if cooked != b"a\r\nb" {
        return TestResult::Fail("ONLCR must expand the newline on a console write");
    }
    if raw != b"a\nb" {
        return TestResult::Fail("with OPOST clear the console must emit a bare LF");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/console",
    smoke_console_userspace_write_honours_opost
);

/// A log consumer must be able to print the record it just read and still
/// reach EAGAIN. Capturing tty writes back into printk creates an unbounded
/// read/print cycle with another timestamp prepended on every iteration.
fn smoke_console_log_replay_does_not_generate_kernel_records() -> narf_kernel_test::TestResult {
    use narf_console::klog::{self, KmsgRead};
    use narf_kernel_test::TestResult;
    let _capture = Capture::install();
    let mut passed = true;
    for kind in [PortKind::Vt(1), PortKind::Serial] {
        let tty = TtyPort::new(kind);
        klog::emit(klog::LOG_KERN, 6, b"narf-tty-kmsg-replay-regression");
        let mut cursor = klog::next_seq() - 1;
        let mut record = [0u8; klog::PRINTK_MESSAGE_MAX];
        let read = klog::kmsg_read(&mut cursor, &mut record);
        let before = klog::next_seq();
        let n = match read {
            KmsgRead::Record(n) => n,
            _ => {
                passed = false;
                break;
            }
        };
        let written = tty.write_user(&record[..n]);
        let after = klog::next_seq();
        let end = klog::kmsg_read(&mut cursor, &mut record);
        passed &= written == n && before == after && end == KmsgRead::Empty;
    }
    if !passed {
        return TestResult::Fail("printing a kernel log record to a tty generated another record");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/console",
    smoke_console_log_replay_does_not_generate_kernel_records
);

/// `ttyS0` and the VT are separate ttys: a write to the serial tty never
/// reaches the framebuffer console, its termios and foreground group are its
/// own, and UART input reaches only `ttyS0` while key presses reach only the
/// VT (Linux: `uart_write` vs `con_write`; RX through the 8250 port's own
/// `tty_port`, keys through the keyboard handler to `fg_console`).
fn smoke_console_serial_and_vt_are_separate_ttys() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    narf_input::__reset_global_ring_for_test();
    __test_reset_raw();
    let capture = Capture::install();
    SERIAL.write_user(b"serial-only");
    let fb_after_serial = CAPTURE.lock().as_slice().to_vec();
    CAPTURE.lock().clear();
    VT.write_user(b"vt");
    let fb_after_vt = CAPTURE.lock().as_slice().to_vec();
    drop(capture);

    SERIAL.set_fg_pgrp(41);
    VT.set_fg_pgrp(42);
    let pgrps = (SERIAL.fg_pgrp(), VT.fg_pgrp());
    let mut t = SERIAL.termios();
    t[0] ^= 0x40;
    SERIAL.set_termios(t);
    let termios_shared = VT.termios() == SERIAL.termios();

    let _ = narf_input::push_global(narf_input::InputEvent::AsciiByte(b's'));
    let mut buf = [0u8; 8];
    let vt_got_serial = VT.read_into(&mut buf);
    let serial_got = SERIAL.read_into(&mut buf);
    let serial_byte = buf[0];
    __test_reset_cooked();

    if !fb_after_serial.is_empty() {
        return TestResult::Fail("a ttyS0 write reached the framebuffer console");
    }
    if fb_after_vt != b"vt" {
        return TestResult::Fail("a VT write did not reach the framebuffer console");
    }
    if pgrps != (41, 42) {
        return TestResult::Fail("ttyS0 and the VT share a foreground process group");
    }
    if termios_shared {
        return TestResult::Fail("ttyS0 and the VT share a termios");
    }
    if vt_got_serial != 0 {
        return TestResult::Fail("UART input reached the VT tty");
    }
    if serial_got != 1 || serial_byte != b's' {
        return TestResult::Fail("UART input did not reach ttyS0");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/console",
    smoke_console_serial_and_vt_are_separate_ttys
);

/// Every VT is a tty of its own: an id and a device number that no other
/// console tty has, and a termios, a window size and a foreground group that a
/// change on another VT leaves alone.
fn smoke_console_vts_are_separate_ttys() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let mut ids = Vec::new();
    for n in 1..=crate::vt::MAX_VT {
        let port = vt_port(n);
        let id = port.tty_id();
        if port.kind() != PortKind::Vt(n) || port.rdev() != (4 << 8) | u64::from(n) {
            return TestResult::Fail("/dev/tty<n> is not VT n's tty");
        }
        if !crate::is_console_tty_id(id)
            || !port_by_id(id).is_some_and(|found| core::ptr::eq(found, port))
        {
            return TestResult::Fail("a VT's tty id does not lead back to it");
        }
        ids.push(id);
    }
    ids.extend((0..=crate::MAX_EXTRA_SERIAL_TTYS).map(crate::tty_id_serial));
    let all = ids.len();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != all {
        return TestResult::Fail("two console ttys share an id");
    }

    __test_reset_cooked();
    let (one, two) = (vt_port(1), vt_port(2));
    one.resize(WinSize {
        rows: 30,
        cols: 90,
        xpixel: 0,
        ypixel: 0,
    });
    one.set_fg_pgrp(51);
    two.set_fg_pgrp(52);
    let mut t = one.termios();
    t[0] ^= 0x40;
    one.set_termios(t);
    let shared = one.termios() == two.termios()
        || one.winsize() == two.winsize()
        || (one.fg_pgrp(), two.fg_pgrp()) != (51, 52);
    __test_reset_cooked();
    if shared {
        return TestResult::Fail("two VTs share a termios, a window size or a foreground group");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/console", smoke_console_vts_are_separate_ttys);

/// A key goes to the VT that is in the foreground when it is pressed and stays
/// there across a switch, whichever VT is read first. While the keyboard of
/// that VT is `K_OFF` its keys go nowhere.
fn smoke_console_keys_go_to_the_foreground_vt() -> narf_kernel_test::TestResult {
    use narf_input::{InputEvent, KeyCode, KeyEvent, Modifiers};
    use narf_kernel_test::TestResult;
    narf_input::init_global_ring(64);
    narf_input::__reset_global_ring_for_test();
    crate::vt::__reset_for_test();
    __test_reset_raw();
    let press = |code| {
        let _ = narf_input::push_global(InputEvent::Key(KeyEvent {
            code,
            pressed: true,
            modifiers: Modifiers::EMPTY,
        }));
    };
    let read = |n: u32| {
        let mut buf = [0u8; 8];
        let len = vt_port(n).read_into(&mut buf);
        buf[..len].to_vec()
    };
    press(KeyCode::A);
    let idle = vt_port(2).poll_readable();
    let mut ok = crate::vt::activate(2).is_ok();
    press(KeyCode::B);
    let (two, one) = (read(2), read(1));
    // Off, then on again: only what was typed while it was on arrives.
    press(KeyCode::C);
    ok &= crate::vt::set_kbd_mode(2, crate::vt::K_OFF).is_ok();
    press(KeyCode::D);
    ok &= crate::vt::set_kbd_mode(2, crate::vt::K_UNICODE).is_ok();
    press(KeyCode::E);
    let switched = read(2);
    crate::vt::__reset_for_test();
    __test_reset_cooked();
    if idle {
        return TestResult::Fail("a key press made a background VT readable");
    }
    if one != b"a" || two != b"b" {
        return TestResult::Fail("a key did not reach the VT it was pressed on");
    }
    if !ok || switched != b"ce" {
        return TestResult::Fail("K_OFF did not decide by when the key was pressed");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/console",
    smoke_console_keys_go_to_the_foreground_vt
);

/// Alt+Fn, Ctrl+Alt+Fn, Alt+Left and Alt+Right switch VTs when the key arrives,
/// with nobody reading, to a VT that was opened before (`set_console`), unless
/// the keyboard of the VT is off. They type nothing.
fn smoke_console_keys_switch_vts() -> narf_kernel_test::TestResult {
    use narf_input::{InputEvent, KeyCode, KeyEvent, Modifiers};
    use narf_kernel_test::TestResult;
    narf_input::init_global_ring(64);
    narf_input::__reset_global_ring_for_test();
    crate::vt::__reset_for_test();
    __test_reset_raw();
    crate::vt::allocate(2);
    crate::vt::allocate(12);
    let ctrl_alt = Modifiers::CTRL | Modifiers::ALT;
    let push = |code, modifiers| {
        let _ = narf_input::push_global(InputEvent::Key(KeyEvent {
            code,
            pressed: true,
            modifiers,
        }));
    };
    let press = |code, modifiers| {
        push(code, modifiers);
        keyboard_work();
        crate::vt::active_vt()
    };
    let seen = [
        press(KeyCode::F2, Modifiers::ALT),
        press(KeyCode::F3, Modifiers::ALT), // never opened
        press(KeyCode::F12, ctrl_alt),
        press(KeyCode::Right, Modifiers::ALT), // round to the first
        press(KeyCode::Left, Modifiers::ALT),
        press(KeyCode::Left, Modifiers::ALT),
        press(KeyCode::F1, Modifiers::EMPTY),
    ];
    let _ = crate::vt::set_kbd_mode(2, crate::vt::K_OFF);
    let off = press(KeyCode::F1, Modifiers::ALT);
    // Two before the task runs count from each other: from 2 by 12 to 1.
    let _ = crate::vt::set_kbd_mode(2, crate::vt::K_UNICODE);
    push(KeyCode::Right, Modifiers::ALT);
    let twice = press(KeyCode::Right, Modifiers::ALT);
    // `Last_Console` on F3: from 12 back to 2, which is not VT 1.
    let _ = crate::vt::activate(2);
    let _ = crate::vt::activate(12);
    let mapped = crate::vt::set_kbent(12, KeyCode::F3 as u8, 0, 0x0206, true).is_ok();
    let last = press(KeyCode::F3, Modifiers::EMPTY);
    let typed = [1, 2, 12].map(|n| vt_port(n).keys.lock().queue.len());
    crate::vt::__reset_for_test();
    __test_reset_cooked();
    if seen != [2, 2, 12, 1, 12, 2, 2] || twice != 1 {
        return TestResult::Fail("a key did not switch to its VT");
    }
    if !mapped || last != 2 {
        return TestResult::Fail("Last_Console did not go back to the VT before");
    }
    // F1 alone types `ESC [ [ A`.
    if off != 2 || typed != [0, 4, 0] {
        return TestResult::Fail("a switch key worked with K_OFF, or typed something");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/console", smoke_console_keys_switch_vts);

/// The Break key does what `IGNBRK`, `BRKINT` and `PARMRK` say.
fn smoke_console_break_key_follows_the_termios() -> narf_kernel_test::TestResult {
    use narf_input::{InputEvent, KeyCode, KeyEvent, Modifiers};
    use narf_kernel_test::TestResult;
    narf_input::init_global_ring(64);
    narf_input::__reset_global_ring_for_test();
    crate::vt::__reset_for_test();
    __test_reset_raw();
    let port = vt_port(1);
    // No such group: the signal goes nowhere.
    port.set_fg_pgrp(0x7fff_0001);
    let mut ok = crate::vt::set_kbent(1, KeyCode::F4 as u8, 0, 0x0205, true).is_ok();
    // IGNBRK with ISTRIP, and alone in raw mode, BRKINT, PARMRK, none.
    let cases: [(u32, &[u8]); 5] = [
        (0x21, b"a"),
        (1, b"a\0"),
        (2, b""),
        (8, b"a\xff\0\0"),
        (0, b"a\0"),
    ];
    for (iflag, want) in cases {
        let mut raw = port.termios();
        raw[..4].copy_from_slice(&iflag.to_ne_bytes());
        port.set_termios(raw);
        for code in [KeyCode::A, KeyCode::F4] {
            let _ = narf_input::push_global(InputEvent::Key(KeyEvent {
                code,
                pressed: true,
                modifiers: Modifiers::EMPTY,
            }));
        }
        keyboard_work();
        let mut buf = [0u8; 8];
        let len = port.read_into(&mut buf);
        ok &= &buf[..len] == want;
    }
    crate::vt::__reset_for_test();
    __test_reset_cooked();
    if !ok {
        return TestResult::Fail("the Break key did not do what the termios says");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/console",
    smoke_console_break_key_follows_the_termios
);

/// One `write(2)` at a time on a console tty, and `poll` says so. Scroll Lock does
/// nothing to a VT that nobody has open.
fn smoke_console_write_lock_hides_pollout() -> narf_kernel_test::TestResult {
    use narf_input::{InputEvent, KeyCode, KeyEvent, Modifiers};
    use narf_kernel_test::TestResult;
    narf_input::init_global_ring(64);
    narf_input::__reset_global_ring_for_test();
    crate::vt::__reset_for_test();
    __test_reset_cooked();
    let port = vt_port(1);
    let (Some(one), Some(two)) = (port.write_lock(), port.write_lock()) else {
        return TestResult::Fail("a console tty has no write lock");
    };
    let writable = || port.poll_mask() & crate::POLL_OUT != 0;
    let (first, second) = (one.try_lock(), two.try_lock());
    let busy = !writable() && one.has_room();
    one.unlock();
    if !first || second || !busy || !writable() {
        return TestResult::Fail("two writes had a console at once");
    }

    // VT 3 has no file.
    let moved = crate::vt::activate(3).is_ok();
    let _ = narf_input::push_global(InputEvent::Key(KeyEvent {
        code: KeyCode::ScrollLock,
        pressed: true,
        modifiers: Modifiers::EMPTY,
    }));
    keyboard_work();
    let stopped = vt_port(3).output_stopped();
    crate::vt::__reset_for_test();
    __test_reset_cooked();
    if !moved || stopped {
        return TestResult::Fail("Scroll Lock stopped a VT that nobody has open");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/console", smoke_console_write_lock_hides_pollout);

/// `tcflush(TCIFLUSH)` drops what was typed and not read, the part of a line
/// that is being edited too, on that VT alone.
fn smoke_console_flush_drops_unread_input() -> narf_kernel_test::TestResult {
    use narf_input::{InputEvent, KeyCode, KeyEvent, Modifiers};
    use narf_kernel_test::TestResult;
    narf_input::init_global_ring(64);
    narf_input::__reset_global_ring_for_test();
    crate::vt::__reset_for_test();
    __test_reset_cooked();
    let press = |code| {
        let _ = narf_input::push_global(InputEvent::Key(KeyEvent {
            code,
            pressed: true,
            modifiers: Modifiers::EMPTY,
        }));
    };
    let read = |n: u32| {
        let mut buf = [0u8; 8];
        let len = vt_port(n).read_into(&mut buf);
        buf[..len].to_vec()
    };
    press(KeyCode::A);
    press(KeyCode::Enter);
    let other = crate::vt::activate(2).is_ok();
    // Half of it in the line discipline, half on its way there.
    press(KeyCode::B);
    let idle = vt_port(2).poll_readable();
    press(KeyCode::C);
    vt_port(2).flush_input();
    press(KeyCode::D);
    press(KeyCode::Enter);
    let (two, one) = (read(2), read(1));
    crate::vt::__reset_for_test();
    __test_reset_cooked();
    if !other || idle || two != b"d\n" {
        return TestResult::Fail("a flush did not drop what was typed before it");
    }
    if one != b"a\n" {
        return TestResult::Fail("a flush on one VT dropped the input of another");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/console", smoke_console_flush_drops_unread_input);

/// More input than n_tty's 4 KiB buffer is held back, not lost: the line
/// discipline stops at `N_TTY_BUF_SIZE` - 1 bytes and the rest waits in the
/// device's ring until reads make room (`receive_room` / `tty_throttle`).
fn smoke_console_ldisc_backpressure_loses_nothing() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    narf_input::init_global_ring(256);
    narf_input::__reset_global_ring_for_test();
    __test_reset_raw();
    let total = narf_input::BYTE_RING_CAPACITY;
    for i in 0..total {
        // Printable bytes only: the default iflag keeps IXON and ICRNL.
        let _ = narf_input::push_global(narf_input::InputEvent::AsciiByte(b'!' + (i % 90) as u8));
    }
    // Pump for a read that wants everything: the discipline must stop at
    // its bound.
    let mut held = 0usize;
    for _ in 0..8 {
        let mut state = SERIAL.discipline.lock();
        SERIAL.pump(&mut state, usize::MAX);
        held = state.held();
    }
    let mut got = Vec::with_capacity(total);
    let mut buf = [0u8; 512];
    for _ in 0..64 {
        let n = SERIAL.read_into(&mut buf);
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    __test_reset_cooked();
    if held > ntty::N_TTY_BUF_SIZE - 1 {
        return TestResult::Fail("the line discipline held more than N_TTY_BUF_SIZE - 1 bytes");
    }
    if held < ntty::N_TTY_BUF_SIZE - 1 {
        return TestResult::Fail("the line discipline stopped short of N_TTY_BUF_SIZE - 1 bytes");
    }
    if got.len() != total
        || got
            .iter()
            .enumerate()
            .any(|(i, &b)| b != b'!' + (i % 90) as u8)
    {
        return TestResult::Fail("input past the n_tty bound was lost or reordered");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/console",
    smoke_console_ldisc_backpressure_loses_nothing
);

/// Typeahead is processed under the termios of the read that consumes it.
/// n_tty runs each byte through the termios in force when it arrives; NARF
/// processes queued input at read time, so a read takes only what it needs.
/// Here a raw (readline-style) one-byte read must not swallow a canonical
/// line and its `^D` typed after it: once the reader goes canonical, the
/// queued line reads back as a line and `^D` as EOF.
fn smoke_console_typeahead_follows_the_consuming_termios() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    narf_input::init_global_ring(256);
    narf_input::__reset_global_ring_for_test();
    __test_reset_raw();
    for &b in b"xline\r\x04" {
        let _ = narf_input::push_global(narf_input::InputEvent::AsciiByte(b));
    }
    let mut one = [0u8; 1];
    let raw = SERIAL.read_into(&mut one);
    __test_reset_cooked();
    let mut buf = [0u8; 64];
    let line = SERIAL.read_into(&mut buf);
    let line_ok = &buf[..line] == b"line\n";
    // The pending ^D makes the tty readable, and the read returns 0 (EOF).
    let eof_ready = SERIAL.poll_readable();
    let eof_ok = eof_ready && SERIAL.read_into(&mut buf) == 0;
    __test_reset_cooked();
    narf_input::__reset_global_ring_for_test();
    if raw != 1 || one[0] != b'x' {
        return TestResult::Fail("a one-byte raw read did not return its byte");
    }
    if !line_ok {
        return TestResult::Fail("typeahead was not read as a canonical line");
    }
    if !eof_ok {
        return TestResult::Fail("a ^D typed ahead of a canonical reader was not EOF");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/console",
    smoke_console_typeahead_follows_the_consuming_termios
);

/// `console=` selects `/dev/console` as Linux's `console_setup` does: the
/// last usable name wins, unknown names are skipped, a repeated name moves
/// the preference, and `/sys/class/tty/console/active` lists the preferred
/// console last. With none, NARF registers `tty0` and `ttyS0` and prefers
/// the serial line.
fn smoke_console_cmdline_selects_dev_console() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let c = |cmdline: &str| parse_console_config(cmdline);
    let both = c("quiet console=tty0 console=ttyS0,115200n8");
    if both.preferred != ConsoleName::Serial(0)
        || both.registered != [ConsoleName::Vt(0), ConsoleName::Serial(0)]
    {
        return TestResult::Fail("console=tty0 console=ttyS0 must prefer ttyS0");
    }
    let vt = c("console=ttyS0 console=tty0");
    if vt.preferred != ConsoleName::Vt(0) {
        return TestResult::Fail("the last console= must win");
    }
    let repeat = c("console=tty0 console=ttyS0 console=tty0");
    if repeat.preferred != ConsoleName::Vt(0) || repeat.registered.len() != 2 {
        return TestResult::Fail("a repeated console= moves the preference only");
    }
    let unknown = c("console=hvc0 console=ttyS1 console=tty1");
    if unknown.preferred != ConsoleName::Vt(1) || unknown.registered != [ConsoleName::Vt(1)] {
        // ttyS1 is a data tty, not a console candidate; hvc0 has no device.
        return TestResult::Fail("non-console names must be skipped");
    }
    let default = c("root=UUID=x");
    if default.preferred != ConsoleName::Serial(0) || default.registered.len() != 2 {
        return TestResult::Fail("no console= must register tty0 + ttyS0, preferring ttyS0");
    }
    // #2136: a ROWSxCOLS option on the serial console declares its
    // window size; baud options and sizes on other consoles do not.
    let sized = c("console=ttyS0,115200n8,50x132");
    if sized.serial_winsize
        != Some(WinSize {
            rows: 50,
            cols: 132,
            xpixel: 0,
            ypixel: 0,
        })
    {
        return TestResult::Fail("console=ttyS0,50x132 must declare a 50x132 serial size");
    }
    if c("console=ttyS0,115200n8").serial_winsize.is_some()
        || c("console=tty0,50x132").serial_winsize.is_some()
        || c("console=ttyS0,0x132").serial_winsize.is_some()
        || c("console=ttyS0,50x").serial_winsize.is_some()
    {
        return TestResult::Fail("only a nonzero ROWSxCOLS on ttyS0 declares a serial size");
    }

    let saved = __test_swap_config(Some(vt.clone()));
    let vt_active = active_sysfs();
    let vt_console = console().kind();
    let _ = __test_swap_config(Some(both.clone()));
    let both_active = active_sysfs();
    let both_console = console().kind();
    let _ = __test_swap_config(saved);
    if vt_active != "ttyS0 tty0\n" || vt_console != PortKind::Vt(1) {
        return TestResult::Fail("console=ttyS0 console=tty0: /dev/console must be the VT");
    }
    if both_active != "tty0 ttyS0\n" || both_console != PortKind::Serial {
        return TestResult::Fail("console=tty0 console=ttyS0: /dev/console must be ttyS0");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/console",
    smoke_console_cmdline_selects_dev_console
);

// ── TIOCCONS: console output redirection ────────────────────────────────

/// The tty `/dev/console` output is redirected to (`TIOCCONS`), if any.
///
/// Linux `drivers/tty/tty_io.c`: `redirect` holds a reference to the file a
/// privileged `ioctl(fd, TIOCCONS)` named, and `redirected_tty_write` sends
/// every write to `/dev/console` there instead. plymouthd (`--attach-to-
/// session`) points it at a pty slave so the boot messages systemd writes to
/// the console land in plymouth's log and splash; without it plymouthd
/// refuses to start (`EX_UNAVAILABLE`). Only writes through `/dev/console`
/// follow it: the kernel log and the VTs are untouched, as on Linux.
static REDIRECT: IrqSafeSpinLock<Option<alloc::sync::Arc<dyn crate::FileOps>>> =
    IrqSafeSpinLock::new(None);

/// The current redirect target, if one is set.
pub fn redirect() -> Option<alloc::sync::Arc<dyn crate::FileOps>> {
    REDIRECT.lock().clone()
}

/// `TIOCCONS` on a tty other than `/dev/console`: redirect console output to
/// `target`. `Err(())` (Linux `-EBUSY`) when a redirect is already set.
#[allow(clippy::result_unit_err)]
pub fn set_redirect(target: alloc::sync::Arc<dyn crate::FileOps>) -> Result<(), ()> {
    let mut redirect = REDIRECT.lock();
    if redirect.is_some() {
        return Err(());
    }
    *redirect = Some(target);
    Ok(())
}

/// `TIOCCONS` on `/dev/console` itself: stop redirecting. The target's
/// reference is returned so the caller drops it outside the lock.
pub fn take_redirect() -> Option<alloc::sync::Arc<dyn crate::FileOps>> {
    REDIRECT.lock().take()
}

/// A tty hangup: Linux `__tty_hangup` drops the redirect when it points at
/// the tty being hung up, so console output does not keep going to a pty
/// whose master is gone.
pub fn clear_redirect_to_tty(tty_id: u32) -> Option<alloc::sync::Arc<dyn crate::FileOps>> {
    let mut redirect = REDIRECT.lock();
    if redirect.as_ref().and_then(|f| f.tty_id()) == Some(tty_id) {
        redirect.take()
    } else {
        None
    }
}

// ── Probed-UART ttys: fixtures ────────────────────────────────────────

/// Numbering rule, pinned without touching hardware or the global
/// registry: the console-UART entry is skipped (it is `ttyS0`), the
/// rest number sequentially from `ttyS1` in registry order, and the
/// cap drops the tail. A synthetic LPSS MMIO entry numbers exactly
/// like a legacy COM entry — the registry's base kind is irrelevant
/// to numbering, only to the backend the port later rebuilds.
fn smoke_serial_numbers_skip_console_and_cap() -> narf_kernel_test::TestResult {
    use narf_drivers_serial::registry::{UartFamily, UartInfo};
    use narf_drivers_serial::uart_8250::{UartBase, COM1_BASE, COM2_BASE, UART_CLOCK_HZ};
    use narf_memory::PhysAddr;
    let entry = |base: UartBase, shift: u8, clock: u32| UartInfo {
        base,
        reg_shift: shift,
        clock_hz: clock,
        irq: None,
        name: "test",
        baud: 115_200,
        kind: UartFamily::Uart8250,
        regs: None,
    };
    let entries = alloc::vec![
        entry(UartBase::Io(COM1_BASE), 0, UART_CLOCK_HZ),
        entry(UartBase::Io(COM2_BASE), 0, UART_CLOCK_HZ),
        entry(UartBase::Mmio(PhysAddr::new(0xFE00_0000)), 2, 100_000_000),
    ];
    let numbers = serial_numbers_for(&entries);
    if numbers != alloc::vec![None, Some(1u32), Some(2u32)] {
        return narf_kernel_test::TestResult::Fail(
            "COM1 must be skipped and COM2/LPSS must number ttyS1/ttyS2",
        );
    }
    // Cap: 64 extras, then None — build one past the cap.
    let mut many: Vec<UartInfo> = Vec::new();
    for i in 0..(crate::MAX_EXTRA_SERIAL_TTYS + 1) {
        many.push(entry(UartBase::Io(0x1000 + i as u16), 0, UART_CLOCK_HZ));
    }
    let capped = serial_numbers_for(&many);
    if capped.len() != many.len()
        || capped[crate::MAX_EXTRA_SERIAL_TTYS as usize - 1] != Some(crate::MAX_EXTRA_SERIAL_TTYS)
        || capped[crate::MAX_EXTRA_SERIAL_TTYS as usize].is_some()
    {
        return narf_kernel_test::TestResult::Fail("numbering must cap at 64 extra ports");
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/console",
    smoke_serial_numbers_skip_console_and_cap
);

/// A probed-UART port is its own tty: its tty id and rdev follow the
/// Linux 4:64+n scheme, its termios and foreground group are
/// independent of `ttyS0` and the VT, and it counts as a console tty
/// id (so `/dev/tty` opens and PTY job-control filtering treat it
/// like `ttyS0`) without being a registered console. No hardware I/O
/// happens here: only identity, termios and pgrp state are touched —
/// a `write_user`/`read` on a fixture port would poke real ports, so
/// fixtures never call them.
fn smoke_serial_port_is_its_own_tty() -> narf_kernel_test::TestResult {
    use narf_drivers_serial::uart_8250::Uart8250;
    let handle: &'static Uart8250 = Box::leak(Box::new(Uart8250::new(0x2F8, Some(3))));
    let port = TtyPort::new(PortKind::SerialPort(handle, 1));
    if port.tty_id() != crate::tty_id_serial(1) || port.tty_id() != 0xFFFF_FFFC {
        return narf_kernel_test::TestResult::Fail("ttyS1 tty_id must be 0xFFFF_FFFC");
    }
    if port.rdev() != (4 << 8) | 65 {
        return narf_kernel_test::TestResult::Fail("ttyS1 rdev must be char 4:65");
    }
    if !port.kind().is_serial() || port.kind() == PortKind::Serial {
        return narf_kernel_test::TestResult::Fail("ttyS1 kind must be serial but not ttyS0");
    }
    if !crate::is_console_tty_id(port.tty_id()) {
        return narf_kernel_test::TestResult::Fail("ttyS1 must count as a console tty id");
    }
    if crate::is_console_tty_id(crate::tty_id_serial(crate::MAX_EXTRA_SERIAL_TTYS + 1)) {
        return narf_kernel_test::TestResult::Fail("ids past the cap must not be console ids");
    }
    port.set_fg_pgrp(43);
    let mut t = port.termios();
    t[0] ^= 0x40;
    port.set_termios(t);
    if SERIAL.fg_pgrp() == 43 || VT.fg_pgrp() == 43 || SERIAL.termios() == port.termios() {
        return narf_kernel_test::TestResult::Fail("ttyS1 shares state with ttyS0 or the VT");
    }
    // Deliberately no `port_by_id`/`serial_port_by_index` assertion
    // here: those read the global registry, whose contents depend on
    // which probe smokes ran before this one. Identity and state
    // independence above are the fixture's whole claim.
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/console", smoke_serial_port_is_its_own_tty);

/// Console TCFLSH validation matching the pty path and Linux: the argument
/// selects input, output, or both queues (0, 1, 2) and anything else is
/// EINVAL, an already-empty selected queue is a successful no-op, and a
/// non-console node never reaches the flush path.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TtyTcflshArgInput {
    /// arg.
    pub arg: u32,
    /// is console.
    pub is_console: bool,
    /// queue empty.
    pub queue_empty: bool,
}

/// Outcome of the TCFLSH argument validation decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TtyTcflshArgDecision {
    /// Flush.
    Flush,
    /// NoOpEmpty.
    NoOpEmpty,
    /// RefuseEinval.
    RefuseEinval,
    /// RefuseNotConsole.
    RefuseNotConsole,
}

/// Decide the tty tcflsh arg outcome. Rules are ordered: the first matching
/// guard wins, so refusal and deferral states take precedence over the
/// admitting outcome.
#[allow(dead_code)]
pub fn decide_tty_tcflsh_arg(input: TtyTcflshArgInput) -> TtyTcflshArgDecision {
    if !input.is_console {
        return TtyTcflshArgDecision::RefuseNotConsole;
    }
    if input.arg > 2 {
        return TtyTcflshArgDecision::RefuseEinval;
    }
    if input.queue_empty {
        return TtyTcflshArgDecision::NoOpEmpty;
    }
    TtyTcflshArgDecision::Flush
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn tty_tcflsh_arg_decision_code(decision: TtyTcflshArgDecision) -> u32 {
    match decision {
        TtyTcflshArgDecision::Flush => 0,
        TtyTcflshArgDecision::NoOpEmpty => 1,
        TtyTcflshArgDecision::RefuseEinval => 2,
        TtyTcflshArgDecision::RefuseNotConsole => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn tty_tcflsh_arg_is_refusal(decision: TtyTcflshArgDecision) -> bool {
    matches!(
        decision,
        TtyTcflshArgDecision::RefuseEinval | TtyTcflshArgDecision::RefuseNotConsole
    )
}

#[cfg(feature = "kernel-test")]
mod tty_tcflsh_arg_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_tty_tcflsh_arg_wave3700() -> TestResult {
        if decide_tty_tcflsh_arg(TtyTcflshArgInput {
            arg: 0,
            is_console: false,
            queue_empty: false,
        }) != TtyTcflshArgDecision::RefuseNotConsole
        {
            return TestResult::Fail("tty-tcflsh-arg decision wrong");
        }
        if decide_tty_tcflsh_arg(TtyTcflshArgInput {
            arg: 3,
            is_console: true,
            queue_empty: false,
        }) != TtyTcflshArgDecision::RefuseEinval
        {
            return TestResult::Fail("tty-tcflsh-arg decision wrong");
        }
        if decide_tty_tcflsh_arg(TtyTcflshArgInput {
            arg: 2,
            is_console: true,
            queue_empty: true,
        }) != TtyTcflshArgDecision::NoOpEmpty
        {
            return TestResult::Fail("tty-tcflsh-arg decision wrong");
        }
        if decide_tty_tcflsh_arg(TtyTcflshArgInput {
            arg: 1,
            is_console: true,
            queue_empty: false,
        }) != TtyTcflshArgDecision::Flush
        {
            return TestResult::Fail("tty-tcflsh-arg decision wrong");
        }
        if tty_tcflsh_arg_decision_code(TtyTcflshArgDecision::Flush) != 0 {
            return TestResult::Fail("tty-tcflsh-arg decision code wrong");
        }
        if !tty_tcflsh_arg_is_refusal(TtyTcflshArgDecision::RefuseEinval) {
            return TestResult::Fail("tty-tcflsh-arg refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/src", smoke_tty_tcflsh_arg_wave3700);
}
