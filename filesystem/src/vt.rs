// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Virtual-terminal (VT) state: which VT is in the foreground, and what the
//! VT and keyboard ioctls set on each. The ttys of the VTs, `/dev/tty1..63`,
//! are in [`crate::console_tty`].
//!
//! NARF has one physical console, so exactly one VT is *active* at a time.
//! logind treats seat0 as VT-owning (this is hardcoded in
//! logind), so every display manager and compositor on seat0 assumes VT
//! semantics: the DM allocates a VT with `VT_OPENQRY`, passes that `vtnr` to
//! logind's `CreateSession`, and logind marks the session whose `VTNr` equals
//! the *active* VT as the seat's active session. Only the active session is
//! handed DRM device fds via `TakeDevice` — so without a working active-VT,
//! `TakeDevice` is refused ("Could not determine the active graphical
//! session"), the compositor's fallback direct-open of `/dev/dri/card0` fails,
//! and the screen stays black.
//!
//! logind reads the active VT two ways — `VT_GETSTATE` on `/dev/tty0` and the
//! `/sys/class/tty/tty0/active` attribute — so both must agree; see
//! [`active_vt`] and [`active_sysfs`].
//!
//! Logical switching still needs the Linux VT_PROCESS handshake: the old
//! controller must drop DRM master before acknowledging release, then the new
//! controller may acquire it. A completed switch notifies the installed
//! framebuffer-repaint hook (see `notify_switch`), so the text console
//! redraws its character grid over whatever the previous scanout owner
//! left in the pixels.
//! Linux ref: `drivers/tty/vt/vt_ioctl.c`, `include/uapi/linux/vt.h`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll};
use narf_lib::readiness::Readiness;
use narf_lib::sync::SharedRegistryLock;

#[path = "vt_keys.rs"]
mod keys;
#[path = "vt_keys_tests.rs"]
mod keys_tests;
#[path = "vt_tests.rs"]
mod tests;

/// `vt_mode.mode` values (`include/uapi/linux/vt.h`).
pub const VT_AUTO: u8 = 0x00;
/// The process managing this VT wants to be signalled on switch requests
/// (logind sets this on a session's VT so it can ack releases/acquires).
pub const VT_PROCESS: u8 = 0x01;

/// The highest VT NARF exposes as `/dev/ttyN`. Linux caps at
/// `MAX_NR_CONSOLES = 63`.
pub const MAX_VT: u32 = 63;

/// `struct vt_mode` (`include/uapi/linux/vt.h`) — the per-VT switch mode set by
/// `VT_SETMODE` and read back by `VT_GETMODE`. Stored so the round-trip is
/// faithful; release/acquire signals are delivered to its installing thread.
#[derive(Clone, Copy, Debug)]
pub struct VtMode {
    pub mode: u8,
    pub waitv: u8,
    pub relsig: i16,
    pub acqsig: i16,
    pub frsig: i16,
}

impl Default for VtMode {
    fn default() -> Self {
        Self {
            mode: VT_AUTO,
            waitv: 0,
            relsig: 0,
            acqsig: 0,
            frsig: 0,
        }
    }
}

struct State {
    /// The active VT — VT 1 at boot. `VT_GETSTATE.v_active` and
    /// `/sys/class/tty/tty0/active` both read this.
    active: u32,
    /// `last_console`: the VT that was active before.
    last: u32,
    /// The VTs that have a console (`vc_cons_allocated`): opened, or switched
    /// to, at least once.
    allocated: BTreeSet<u32>,
    /// Per-VT switch modes set via `VT_SETMODE`.
    modes: BTreeMap<u32, VtMode>,
    controllers: BTreeMap<u32, u64>,
    /// The VTs in [`KD_GRAPHICS`] (`vc->vc_mode`), set via `KDSETMODE`.
    graphics: BTreeSet<u32>,
    /// A process-controlled active VT must acknowledge before it changes.
    pending: Option<u32>,
    /// Per-VT owner `(uid, gid)`. logind `chown`s a session's VT to the session
    /// user (and back to root on restore); the default is `root:tty` = `(0, 5)`,
    /// matching devtmpfs' `/dev/ttyN`.
    owners: BTreeMap<u32, (u32, u32)>,
}

static STATE: SharedRegistryLock<State> = SharedRegistryLock::new(State {
    active: 1,
    last: 1,
    allocated: BTreeSet::new(),
    modes: BTreeMap::new(),
    controllers: BTreeMap::new(),
    graphics: BTreeSet::new(),
    pending: None,
    owners: BTreeMap::new(),
});

static CURRENT_CONTROLLER: AtomicUsize = AtomicUsize::new(0);
static SIGNAL_CONTROLLER: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_CHANGED: Readiness = Readiness::new(0);
static NEXT_WAITER: AtomicU64 = AtomicU64::new(1);

/// Install the userspace thread-identity and privileged signal enqueue hooks.
/// Identities are opaque kernel task tokens, never caller-supplied Linux pids.
/// The signal hook returns false for a dead controller. It runs under the VT
/// state lock, like Linux's console lock: it must only enqueue/wake, and must
/// neither wait nor re-enter this module. Install before userspace starts.
pub fn install_process_hooks(current: fn() -> u64, signal: fn(u64, u32) -> bool) {
    CURRENT_CONTROLLER.store(current as usize, Ordering::Release);
    SIGNAL_CONTROLLER.store(signal as usize, Ordering::Release);
}

fn current_controller() -> u64 {
    let raw = CURRENT_CONTROLLER.load(Ordering::Acquire);
    if raw == 0 {
        return 0;
    }
    // SAFETY: only install_process_hooks writes this pointer/signature.
    let current: fn() -> u64 = unsafe { core::mem::transmute(raw) };
    current()
}

fn signal_controller(task: u64, signal: i16) -> bool {
    let raw = SIGNAL_CONTROLLER.load(Ordering::Acquire);
    if raw == 0 || task == 0 {
        return false;
    }
    // SAFETY: only install_process_hooks writes this pointer/signature.
    let enqueue: fn(u64, u32) -> bool = unsafe { core::mem::transmute(raw) };
    enqueue(task, signal as u32)
}

/// `reset_vc`: the process that controlled `vt` is gone, so the VT goes back
/// to switching by itself, to text, and to a keyboard that types.
fn reset_vc(state: &mut State, vt: u32) {
    state.modes.remove(&vt);
    state.controllers.remove(&vt);
    state.graphics.remove(&vt);
    KBD.lock().vt(vt).mode = K_UNICODE;
}

/// Complete a switch with release already acknowledged (or VT_AUTO).
/// Caller holds STATE, serializing acquire signals with subsequent releases.
fn complete_switch(state: &mut State, target: u32) {
    // What was typed until now was typed on the old VT.
    crate::console_tty::deliver_keys(state.active);
    // `redraw_screen`: the modifiers are those of the keys that are held now.
    KBD.lock().compute_shift_state();
    state.last = state.active;
    state.active = target;
    state.pending = None;
    let mode = state.modes.get(&target).copied().unwrap_or_default();
    if mode.mode == VT_PROCESS {
        let controller = state.controllers.get(&target).copied().unwrap_or(0);
        if !signal_controller(controller, mode.acqsig) {
            reset_vc(state, target);
        }
    }
}

/// Keeps the calls of [`show_active`] in the order of what they saw.
static SHOW: SharedRegistryLock<()> = SharedRegistryLock::new(());

/// Tell the console output paths which VT is on the screen, and whether its
/// text is, which is also the answer. Runs under no VT lock.
fn show_active() -> bool {
    let _order = SHOW.lock();
    let (vt, text) = {
        let state = STATE.lock();
        (state.active, !state.graphics.contains(&state.active))
    };
    narf_console::set_shown_vt(vt, text);
    text
}

/// A switch completed: sysfs and waiters are notified after the VT state
/// lock is released, and the installed framebuffer-repaint hook is told the
/// new active VT, whose screen it paints (`redraw_screen`). The previous
/// scanout owner may have overwritten the framebuffer pixels while it held the
/// display (a DRM master compositor takes the framebuffer on acquire and
/// releases it on close), so the whole screen is painted, not what differs. A
/// VT in text mode takes the display from whoever has it (`fbcon_switch`); a
/// compositor that goes on drawing takes it back with its next frame.
/// No-op when no hook is installed (serial-only boot). Runs under no VT lock.
///
/// VT `old` was given the keys that were pressed before the switch, a ^C among
/// them perhaps, which acts now.
fn notify_switch(old: u32, target: u32) {
    crate::console_tty::vt_port(old).typed_chars();
    set_lamps(true);
    narf_console::prepare_vt(target);
    if show_active() {
        narf_console::fb_release_from_user();
    }
    crate::vt_blank::mode_changed(target);
    crate::sysfs::notify_tty_active();
    ACTIVE_CHANGED.notify(1);
    post_event(VT_EVENT_SWITCH, old, target);
    narf_console::notify_vt_switch(target);
}

/// The default VT node owner — `root:tty` (`gid 5`), as devtmpfs creates
/// `/dev/ttyN`.
const DEFAULT_VT_OWNER: (u32, u32) = (0, 5);

/// The currently active VT (1-based). `VT_GETSTATE` and the sysfs `active`
/// attribute both surface this; logind compares it against each session's
/// `VTNr` to decide which session is active on seat0.
pub fn active_vt() -> u32 {
    with_active(|active| active)
}

/// Run `f` with the active VT, which does not change before `f` returns. `f`
/// runs under the VT state lock: it must neither wait nor re-enter that state.
pub(crate) fn with_active<R>(f: impl FnOnce(u32) -> R) -> R {
    let state = STATE.lock();
    f(state.active)
}

/// `VT_ACTIVATE(n)` — make `n` the active VT. This is the switch logind
/// performs to activate a session (`chvt`-equivalent). A VT_PROCESS controller
/// receives relsig and must acknowledge via release_display before active VT
/// and sysfs change. A dead controller falls back to VT_AUTO, as in Linux. A
/// VT_AUTO VT in graphics mode is not left: whoever draws on it could not be
/// told (`change_console`), and none is while switching is locked
/// ([`lock_switch`]); the answer is success all the same.
pub fn activate(n: u32) -> Result<(), ()> {
    if !(1..=MAX_VT).contains(&n) {
        return Err(());
    }
    let old;
    {
        let mut state = STATE.lock();
        state.allocated.insert(n);
        if state.active == n || DONT_SWITCH.load(Ordering::Acquire) {
            return Ok(());
        }
        old = state.active;
        let mode = state.modes.get(&old).copied().unwrap_or_default();
        if mode.mode == VT_PROCESS {
            // Publish before signalling: another CPU may immediately ack.
            state.pending = Some(n);
            let controller = state.controllers.get(&old).copied().unwrap_or(0);
            if signal_controller(controller, mode.relsig) {
                return Ok(());
            }
            crate::console_tty::deliver_keys(old);
            reset_vc(&mut state, old);
        }
        if state.graphics.contains(&old) {
            return Ok(());
        }
        complete_switch(&mut state, n);
    }
    notify_switch(old, n);
    Ok(())
}

/// `set_console`: keys pressed on VT `from` ask for another, each from where the
/// one before it goes (`want_console`). A VT that was never opened has no console
/// to switch to.
pub(crate) fn activate_by_keys(
    from: u32,
    keys: impl Iterator<Item = crate::console_tty::SwitchKey>,
) {
    use crate::console_tty::SwitchKey;
    let mut want = None;
    for to in keys {
        let from = want.unwrap_or(from);
        // `fn_dec_console`, `fn_inc_console`: the next one that has a console.
        let beside = |step: u32| {
            (1..MAX_VT)
                .map(|i| (from - 1 + i * step) % MAX_VT + 1)
                .find(|&n| is_allocated(n))
        };
        want = match to {
            SwitchKey::To(n) => Some(n).filter(|&n| is_allocated(n)),
            SwitchKey::Previous => beside(MAX_VT - 1),
            SwitchKey::Next => beside(1),
            SwitchKey::Last => {
                // `is_allocated` takes the lock again.
                let last = STATE.lock().last;
                Some(last).filter(|&n| is_allocated(n))
            }
        }
        .or(want);
    }
    if let Some(n) = want {
        let _ = activate(n);
    }
}

/// `vt_dont_switch`: no key and no `VT_ACTIVATE` switches VTs.
static DONT_SWITCH: AtomicBool = AtomicBool::new(false);

/// `VT_LOCKSWITCH`, `VT_UNLOCKSWITCH`, which need `CAP_SYS_TTY_CONFIG`. A switch
/// that waits for a `VT_PROCESS` controller still completes.
pub fn lock_switch(lock: bool) -> Result<(), crate::FsError> {
    const CAP_SYS_TTY_CONFIG: u32 = 26;
    if !crate::caller_capable(CAP_SYS_TTY_CONFIG) {
        return Err(crate::FsError::OperationNotPermitted);
    }
    DONT_SWITCH.store(lock, Ordering::Release);
    Ok(())
}

/// VT_RELDISP: reject a pending release (0), accept it (nonzero), or
/// acknowledge acquisition (2) when no release is pending. Linux vt_reldisp
/// requires VT_PROCESS and rejects release acknowledgements without a request.
pub fn release_display(vt: u32, response: u64) -> Result<(), ()> {
    let target: u32;
    {
        let mut state = STATE.lock();
        if state
            .modes
            .get(&vt)
            .is_none_or(|mode| mode.mode != VT_PROCESS)
        {
            return Err(());
        }
        if state.active != vt || state.pending.is_none() {
            return if response == 2 { Ok(()) } else { Err(()) };
        }
        target = state.pending.take().unwrap();
        if response == 0 {
            return Ok(());
        }
        complete_switch(&mut state, target);
    }
    notify_switch(vt, target);
    Ok(())
}

/// `VT_WAITEVENT`'s events (`include/uapi/linux/vt.h`).
const VT_EVENT_SWITCH: u32 = 0x01;
pub(crate) const VT_EVENT_BLANK: u32 = 0x02;
pub(crate) const VT_EVENT_UNBLANK: u32 = 0x04;
const VT_EVENT_RESIZE: u32 = 0x08;
const VT_MAX_EVENT: u32 = 0x0F;

/// `struct vt_event`, without the padding: an event, the VT that it was on and the
/// one that it is on now.
type VtEvent = [u32; 3];

/// `vt_events`: who waits for which events, and what came, by the id of the wait.
static EVENT_WAITS: SharedRegistryLock<BTreeMap<u64, (u32, Option<VtEvent>)>> =
    SharedRegistryLock::new(BTreeMap::new());
static EVENT_POSTED: Readiness = Readiness::new(0);

/// `vt_event_post`. A wait that has not ended yet has the last event that it is
/// for. Runs under no VT lock.
pub(crate) fn post_event(event: u32, old: u32, new: u32) {
    let mut wake = false;
    for (mask, got) in EVENT_WAITS.lock().values_mut() {
        if *mask & event != 0 {
            *mask = event;
            *got = Some([event, old, new]);
            wake = true;
        }
    }
    if wake {
        EVENT_POSTED.notify(1);
    }
}

/// The text of `vt` has another size (`vc_do_resize`).
pub(crate) fn post_resize(vt: u32) {
    if is_allocated(vt) {
        post_event(VT_EVENT_RESIZE, vt, vt);
    }
}

/// `vt_event_wait`.
struct WaitEvent {
    id: u64,
    signals: crate::killable::SignalWatch,
}

impl Future for WaitEvent {
    type Output = Result<VtEvent, crate::FsError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let _ = EVENT_POSTED.arm(self.id, 1, cx.waker());
        self.signals.arm(cx.waker());
        let got = EVENT_WAITS.lock().get(&self.id).and_then(|wait| wait.1);
        if let Some(got) = got {
            return Poll::Ready(Ok(got));
        }
        if self.signals.interrupted() {
            return Poll::Ready(Err(crate::FsError::Interrupted));
        }
        self.signals.sleep_interruptible();
        Poll::Pending
    }
}

impl Drop for WaitEvent {
    fn drop(&mut self) {
        EVENT_POSTED.disarm(self.id);
        EVENT_WAITS.lock().remove(&self.id);
    }
}

/// `VT_WAITEVENT`: sleep until one of the events in `mask` comes, or a signal
/// (`EINTR`). A bit that is no event is `EINVAL`.
pub(crate) async fn wait_event(mask: u32) -> Result<VtEvent, crate::FsError> {
    if mask & !VT_MAX_EVENT != 0 {
        return Err(crate::FsError::InvalidData);
    }
    let wait = WaitEvent {
        id: NEXT_WAITER.fetch_add(1, Ordering::Relaxed),
        signals: crate::killable::SignalWatch::new(),
    };
    EVENT_WAITS.lock().insert(wait.id, (mask, None));
    wait.await
}

/// `VT_RESIZE`: [`resize`] for every VT there is, up to the first that fails.
pub(crate) fn resize_all(cols: u16, rows: u16) -> Result<(), crate::FsError> {
    (1..=MAX_VT)
        .filter(|&vt| is_allocated(vt))
        .try_for_each(|vt| resize(vt, cols, rows))
}

/// `vc_resize`: `cols` columns and `rows` rows for the text of `vt`, 0 for as many as
/// it has. `EINVAL` if the screen has no room for them.
pub(crate) fn resize(vt: u32, cols: u16, rows: u16) -> Result<(), crate::FsError> {
    /// `VC_MAXCOL`, `VC_MAXROW`.
    const MOST: u16 = 32767;
    if cols > MOST || rows > MOST {
        return Err(crate::FsError::InvalidData);
    }
    match narf_console::resize_vt_text(vt, u32::from(cols), u32::from(rows)) {
        Some(true) => Ok(()),
        Some(false) => Err(crate::FsError::InvalidData),
        // `dummycon` has nothing to say about it.
        None => {
            let or_same = |new: u16, old: u16| if new == 0 { old } else { new };
            let was = crate::console_tty::vt_port(vt).winsize();
            let (cols, rows) = (or_same(cols, was.cols), or_same(rows, was.rows));
            crate::console_tty::vt_size_changed(vt, cols, rows);
            Ok(())
        }
    }
}

struct WaitActive {
    target: u32,
    id: u64,
    signals: crate::killable::SignalWatch,
}

impl Future for WaitActive {
    type Output = Result<(), crate::FsError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Register before checking, so completion cannot race past the wait.
        let _ = ACTIVE_CHANGED.arm(self.id, 1, cx.waker());
        self.signals.arm(cx.waker());
        if active_vt() == self.target {
            ACTIVE_CHANGED.disarm(self.id);
            return Poll::Ready(Ok(()));
        }
        if self.signals.interrupted() {
            return Poll::Ready(Err(crate::FsError::Interrupted));
        }
        self.signals.sleep_interruptible();
        Poll::Pending
    }
}

impl Drop for WaitActive {
    fn drop(&mut self) {
        ACTIVE_CHANGED.disarm(self.id);
    }
}

/// Sleep until the requested VT is active, or a signal comes (`EINTR`). No state/IRQ
/// lock crosses await;
/// the future unregisters its durable wake on completion or cancellation.
pub fn wait_active(target: u32) -> crate::FsFuture<'static, ()> {
    if !(1..=MAX_VT).contains(&target) {
        return alloc::boxed::Box::pin(async { Err(crate::FsError::NoDeviceAddress) });
    }
    alloc::boxed::Box::pin(WaitActive {
        target,
        id: NEXT_WAITER.fetch_add(1, Ordering::Relaxed),
        signals: crate::killable::SignalWatch::new(),
    })
}

/// `VT_OPENQRY`: the lowest VT whose tty nobody has open, for a display manager
/// to run its session on. It stays free until it is opened. `None` when every
/// VT is in use.
pub fn openqry() -> Option<u32> {
    (1..=MAX_VT).find(|&n| !crate::console_tty::vt_in_use(n))
}

/// `VT_GETSTATE.v_state`: bit n is VT n in use, as far as 16 bits go. Bit 0 is
/// `/dev/tty0`, which is always open.
pub fn in_use_mask() -> u16 {
    (1..16)
        .filter(|&n| crate::console_tty::vt_in_use(n))
        .fold(1, |mask, n| mask | 1 << n)
}

/// The switch mode for VT `vt` (default `VT_AUTO` if never set).
pub fn get_mode(vt: u32) -> VtMode {
    STATE.lock().modes.get(&vt).copied().unwrap_or_default()
}

/// Record the switch mode `VT_SETMODE` installs for VT `vt`.
pub fn set_mode(vt: u32, mode: VtMode) -> Result<(), ()> {
    if !(1..=MAX_VT).contains(&vt) || !matches!(mode.mode, VT_AUTO | VT_PROCESS) {
        return Err(());
    }
    set_any_mode(vt, mode);
    Ok(())
}

/// [`set_mode`] as `VT_SETACTIVATE` does it: a mode that is none switches as
/// `VT_AUTO` does.
pub(crate) fn set_any_mode(vt: u32, mut mode: VtMode) {
    let controller = current_controller();
    // Linux ignores frsig and clears a previous pending release on SETMODE.
    mode.frsig = 0;
    let mut state = STATE.lock();
    state.modes.insert(vt, mode);
    state.controllers.insert(vt, controller);
    if state.active == vt {
        state.pending = None;
    }
}

/// `KD_TEXT`, `KD_GRAPHICS` (`include/uapi/linux/kd.h`).
pub const KD_TEXT: u32 = 0x00;
pub const KD_GRAPHICS: u32 = 0x01;
/// `KD_TEXT0`, `KD_TEXT1`: "obsolete", both set `KD_TEXT`.
const KD_TEXT0: u32 = 0x02;
const KD_TEXT1: u32 = 0x03;

/// `KDGETMODE`: `vc->vc_mode` of VT `vt`.
pub fn kd_mode(vt: u32) -> u32 {
    if STATE.lock().graphics.contains(&vt) {
        KD_GRAPHICS
    } else {
        KD_TEXT
    }
}

/// `vt_kdsetmode`: text or graphics, else -EINVAL (`Err`). While the VT is in
/// graphics mode nothing draws its text; back in text mode, a VT that is in the
/// foreground is painted anew (`do_unblank_screen`).
pub fn set_kd_mode(vt: u32, mode: u32) -> Result<(), ()> {
    let graphics = match mode {
        KD_GRAPHICS => true,
        KD_TEXT | KD_TEXT0 | KD_TEXT1 => false,
        _ => return Err(()),
    };
    {
        let mut state = STATE.lock();
        let changed = if graphics {
            state.graphics.insert(vt)
        } else {
            state.graphics.remove(&vt)
        };
        if !changed || state.active != vt {
            return Ok(());
        }
    }
    show_active();
    crate::vt_blank::mode_changed(vt);
    if !graphics {
        narf_console::notify_vt_switch(vt);
    }
    Ok(())
}

/// The owner `(uid, gid)` of VT `vt` (default `root:tty` if never chowned).
/// logind chowns a session's VT to the session user so the compositor can drive
/// it, and back to root on restore.
pub fn owner(vt: u32) -> (u32, u32) {
    STATE
        .lock()
        .owners
        .get(&vt)
        .copied()
        .unwrap_or(DEFAULT_VT_OWNER)
}

/// `chown(/dev/ttyN, uid, gid)` — record the new owner of VT `vt`. A `-1`
/// (`u32::MAX`) component means "leave unchanged", matching `chown(2)`.
pub fn set_owner(vt: u32, uid: u32, gid: u32) {
    let mut s = STATE.lock();
    let cur = s.owners.get(&vt).copied().unwrap_or(DEFAULT_VT_OWNER);
    let new = (
        if uid == u32::MAX { cur.0 } else { uid },
        if gid == u32::MAX { cur.1 } else { gid },
    );
    s.owners.insert(vt, new);
}

/// `vc_allocate`: VT `vt` has a console from now on.
pub(crate) fn allocate(vt: u32) {
    STATE.lock().allocated.insert(vt);
}

/// `VT_DISALLOCATE`: forget VT `n` and its text, or with 0 every VT that can be
/// forgotten (`vt_disallocate`, `vt_disallocate_all`). `Busy` for one that is
/// open or in the foreground. VT 1 always stays.
pub fn disallocate(n: usize) -> Result<(), crate::FsError> {
    let forget = |vt: u32| {
        {
            // An open counts first and allocates then, under this lock: what is
            // opened from here on is allocated afterwards.
            let mut state = STATE.lock();
            if state.active == vt || crate::console_tty::vt_in_use(vt) {
                return Err(crate::FsError::Busy);
            }
            if vt == 1 {
                return Ok(());
            }
            state.allocated.remove(&vt);
            state.modes.remove(&vt);
            state.controllers.remove(&vt);
            state.graphics.remove(&vt);
        }
        narf_console::free_vt(vt);
        Ok(())
    };
    if n > MAX_VT as usize {
        return Err(crate::FsError::NoDeviceAddress);
    }
    if n != 0 {
        return forget(n as u32);
    }
    for vt in 2..=MAX_VT {
        let _ = forget(vt);
    }
    Ok(())
}

/// Whether VT `vt` is allocated — Linux's `vc_cons_allocated`, which is what
/// makes `/dev/vcsN` exist (`vcs_make_sysfs` runs from `con_install`). VT 1
/// is the boot console and always allocated; others once somebody has opened
/// them or switched to them.
pub fn is_allocated(vt: u32) -> bool {
    vt == 1 || (vt <= MAX_VT && STATE.lock().allocated.contains(&vt))
}

/// The contents of `/sys/class/tty/tty0/active` — the active VT's tty name plus
/// a trailing newline, e.g. `"tty1\n"`. logind parses this to learn the active
/// VT on seat0.
pub fn active_sysfs() -> String {
    alloc::format!("tty{}\n", active_vt())
}

/// Reset the VT state to its boot default (`active = 1`, nothing allocated, no
/// modes or non-default owners). Test-only: the state is a process-global
/// singleton, so each test must start from a known baseline.
#[doc(hidden)]
pub fn __reset_for_test() {
    let mut s = STATE.lock();
    s.active = 1;
    s.last = 1;
    s.allocated.clear();
    s.modes.clear();
    s.controllers.clear();
    s.graphics.clear();
    s.pending = None;
    s.owners.clear();
    drop(s);
    crate::vt_blank::__reset_for_test();
    DONT_SWITCH.store(false, Ordering::Release);
    show_active();
    *KBD.lock() = Kbd::new();
    show_lamps();
}

// ── Keyboard translation state (drivers/tty/vt/keyboard.c) ─────────────
//
// The KD* keyboard ioctls `loadkeys`, `kbd_mode`, `setfont` and
// systemd-vconsole-setup drive. The tables are GLOBAL in Linux (one
// `key_maps[]`, one `func_table[]`, one `accent_table[]` for every VT) and
// the translation mode is per VT (`kbd_table[console].kbdmode`). What a key does
// with them is in `keys`. At boot they are those of `defkeymap.map`.

/// `K_RAW` .. `K_OFF` (`include/uapi/linux/kd.h`).
pub const K_RAW: u32 = 0x00;
pub const K_XLATE: u32 = 0x01;
pub const K_MEDIUMRAW: u32 = 0x02;
pub const K_UNICODE: u32 = 0x03;
pub const K_OFF: u32 = 0x04;
/// `K_METABIT` / `K_ESCPREFIX`.
pub const K_METABIT: u32 = 0x03;
pub const K_ESCPREFIX: u32 = 0x04;
/// `NR_KEYS`, `MAX_NR_KEYMAPS`, `MAX_NR_FUNC`, `MAX_DIACR`.
pub const NR_KEYS: usize = 256;
pub const MAX_NR_KEYMAPS: usize = 256;
pub const MAX_NR_FUNC: usize = 256;
pub const MAX_DIACR: usize = 256;
/// `K(KT_SPEC, 0)`, `K(KT_SPEC, 15)`, `K(KT_SPEC, 127)`.
pub const K_HOLE: u16 = 0x0200;
pub const K_SAK: u16 = 0x020f;
pub const K_ALLOCATED: u16 = 0x027e;
pub const K_NOSUCHMAP: u16 = 0x027f;

/// `keyboard.c::max_vals[]`, indexed by `KTYP`; its length is `NR_TYPES`.
/// KT_FN is `ARRAY_SIZE(func_table) - 1`, KT_SPEC `ARRAY_SIZE(fn_handler) -
/// 1` (20 handlers), KT_PAD `NR_PAD - 1`, KT_DEAD `NR_DEAD - 1`, KT_SHIFT
/// `NR_SHIFT - 1`, KT_ASCII `NR_ASCII - 1`, KT_LOCK/KT_SLOCK `NR_LOCK - 1`,
/// KT_BRL `NR_BRL - 1`.
const MAX_VALS: [u16; 15] = [255, 255, 19, 19, 26, 255, 3, 8, 255, 25, 8, 255, 8, 255, 10];

/// `struct kbdiacruc { __u32 diacr, base, result; }`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiacrUc {
    pub diacr: u32,
    pub base: u32,
    pub result: u32,
}

/// `struct kbd_struct`: the keyboard's side of a VT.
#[derive(Clone, Copy)]
struct VtKbd {
    /// `kbdmode`, as the `K_*` value that `KDGKBMODE` reports.
    mode: u32,
    /// `VC_META`: Alt with a character is ESC and the character
    /// (`K_ESCPREFIX`), not the character with bit 7 (`K_METABIT`).
    meta_esc: bool,
    /// `lockstate`, `slockstate`: modifiers that are locked, or count for the
    /// next key.
    lockstate: u8,
    slockstate: u8,
    /// `ledflagstate`, `default_ledflagstate`: Scroll, Num and Caps Lock.
    leds: u8,
    default_leds: u8,
    /// `LED_SHOW_IOCTL`: the lamps show what `KDSETLED` said.
    leds_by_ioctl: bool,
    /// The modes that output of the VT switches, `narf_console::vt::KBD_*`.
    modes: u8,
}

impl VtKbd {
    /// `kbd_init`: `vt.default_utf8` is on, and `KBD_DEFMODE` has `VC_META`.
    const BOOT: Self = Self {
        mode: K_UNICODE,
        meta_esc: true,
        lockstate: 0,
        slockstate: 0,
        leds: 0,
        default_leds: 0,
        leds_by_ioctl: false,
        modes: narf_console::vt::KBD_REPEAT,
    };
}

struct Kbd {
    /// `kbd_table[]`, by VT number.
    vts: [VtKbd; MAX_VT as usize + 1],
    /// `ledioctl`: the last `KDSETLED`.
    led_ioctl: u8,
    /// The key maps that `KDSKBENT` made (`K_ALLOCATED`), which start out empty.
    maps: BTreeSet<u8>,
    /// Built-in maps a `KDSKBENT(0, K_NOSUCHMAP)` deallocated.
    removed: BTreeSet<u8>,
    /// The entries that `KDSKBENT` set.
    entries: BTreeMap<(u8, u8), u16>,
    /// The strings of `func_table[]` that `KDSKBSENT` set.
    funcs: BTreeMap<u8, alloc::vec::Vec<u8>>,
    /// `accent_table[]`, once `KDSKBDIACR[UC]` has replaced it.
    accents: Option<alloc::vec::Vec<DiacrUc>>,
    keys: keys::Keys,
}

impl Kbd {
    const fn new() -> Self {
        Self {
            vts: [VtKbd::BOOT; MAX_VT as usize + 1],
            led_ioctl: 0,
            maps: BTreeSet::new(),
            removed: BTreeSet::new(),
            entries: BTreeMap::new(),
            funcs: BTreeMap::new(),
            accents: None,
            keys: keys::Keys::new(),
        }
    }

    /// VT `vt`'s part.
    fn vt(&mut self, vt: u32) -> &mut VtKbd {
        &mut self.vts[vt.min(MAX_VT) as usize]
    }

    /// Entry `idx` of the key map `map`, which exists.
    fn entry(&self, map: u8, idx: u8) -> u16 {
        match self.entries.get(&(map, idx)) {
            Some(&entry) => entry,
            None if !self.maps.contains(&map) => keys::default_entry(map, idx),
            None if idx == 0 => K_ALLOCATED,
            None => K_HOLE,
        }
    }

    /// The string of function key `func`.
    fn func(&self, func: u8) -> &[u8] {
        match self.funcs.get(&func) {
            Some(string) => string,
            None => keys::default_func(func),
        }
    }

    /// The character that `base` with the accent `diacr` is.
    fn accented(&self, diacr: u32, base: u32) -> Option<u32> {
        let found = |a: &DiacrUc| a.diacr == diacr && a.base == base;
        match &self.accents {
            Some(table) => table.iter().copied().find(found),
            None => keys::default_accents().find(found),
        }
        .map(|a| a.result)
    }
}

static KBD: SharedRegistryLock<Kbd> = SharedRegistryLock::new(Kbd::new());

/// `defkeymap.c::key_maps[]`: plain, shift, altgr, ctrl, shift_ctrl, alt,
/// ctrl_alt.
fn default_map(map: u8) -> bool {
    matches!(map, 0 | 1 | 2 | 4 | 5 | 8 | 12)
}

fn map_exists(k: &Kbd, map: u8) -> bool {
    k.maps.contains(&map) || (default_map(map) && !k.removed.contains(&map))
}

/// `vt_do_kdgkbmode`.
pub fn kbd_mode(vt: u32) -> u32 {
    KBD.lock().vt(vt).mode
}

/// `vt_do_kdskbmode`: one of the five modes, else -EINVAL (`Err`).
pub fn set_kbd_mode(vt: u32, mode: u32) -> Result<(), ()> {
    if !matches!(mode, K_RAW | K_XLATE | K_MEDIUMRAW | K_UNICODE | K_OFF) {
        return Err(());
    }
    // What was typed until now was typed in the old mode.
    crate::console_tty::route_keys();
    let mut k = KBD.lock();
    k.vt(vt).mode = mode;
    if matches!(mode, K_XLATE | K_UNICODE) {
        k.compute_shift_state();
    }
    Ok(())
}

/// `kbd_keycode`: a key was pressed or released with VT `vt` in the foreground.
/// What it types is added to `out`; the answer is what else it asks for.
pub(crate) fn press_key(
    vt: u32,
    ev: &narf_input::KeyEvent,
    out: &mut alloc::vec::Vec<u8>,
) -> Option<crate::console_tty::ActKey> {
    KBD.lock().key(vt, ev, out)
}

/// `vt_spawn_con`: who wants to hear of a `KeyboardSignal` key, and the signal.
static SPAWN_CON: SharedRegistryLock<Option<(u64, i16)>> = SharedRegistryLock::new(None);

/// `KDSIGACCEPT`: the calling thread gets `signal` for that key.
pub(crate) fn accept_spawn(signal: i16) {
    *SPAWN_CON.lock() = Some((current_controller(), signal));
}

/// `fn_spawn_con`: the key was pressed.
pub(crate) fn spawn_con() {
    let mut taker = SPAWN_CON.lock();
    if let Some((task, signal)) = *taker {
        if !signal_controller(task, signal) {
            *taker = None;
        }
    }
}

/// `vt_get_shift_state`: the modifiers that are held, a bit for each `KG_*`.
pub(crate) fn shift_state() -> u8 {
    KBD.lock().keys.shift_state()
}

/// `con_stop`, `con_start`: Scroll Lock shows whether VT `vt`'s output is stopped.
pub(crate) fn set_scroll_lock(vt: u32, on: bool) {
    /// `LED_SCR`.
    const LED_SCR: u8 = 1;
    let mut k = KBD.lock();
    let leds = &mut k.vt(vt).leds;
    *leds = (*leds & !LED_SCR) | u8::from(on);
}

/// Switch the modes `on` of VT `vt`'s keyboard on, and `off` off (`set_kbd`, `clr_kbd`).
pub(crate) fn set_kbd_modes(vt: u32, on: u8, off: u8) {
    let mut k = KBD.lock();
    let modes = &mut k.vt(vt).modes;
    *modes = (*modes | on) & !off;
}

/// `vt_reset_keyboard`. The lamps show it after [`show_lamps`].
pub(crate) fn reset_keyboard(vt: u32) {
    let mut k = KBD.lock();
    let kbd = k.vt(vt);
    *kbd = VtKbd {
        mode: kbd.mode,
        meta_esc: kbd.meta_esc,
        leds: kbd.default_leds,
        default_leds: kbd.default_leds,
        ..VtKbd::BOOT
    };
}

/// `KDGKBLED`: the lock flags of VT `vt`, and in the upper half those that a
/// reset gives it.
pub fn kbd_lock_flags(vt: u32) -> u8 {
    let mut k = KBD.lock();
    let kbd = k.vt(vt);
    kbd.leds | (kbd.default_leds << 4)
}

/// `KDSKBLED`: set them, -EINVAL (`Err`) for a bit that is none.
pub fn set_kbd_lock_flags(vt: u32, flags: usize) -> Result<(), ()> {
    if flags & !0x77 != 0 {
        return Err(());
    }
    let mut k = KBD.lock();
    let kbd = k.vt(vt);
    kbd.leds = flags as u8 & 7;
    kbd.default_leds = (flags >> 4) as u8 & 7;
    drop(k);
    show_lamps();
    Ok(())
}

/// `KDGETLED`, `getledstate`: what the lamps show, those of the VT in the
/// foreground.
pub fn kbd_lamps() -> u8 {
    with_active(|active| {
        let mut k = KBD.lock();
        let (kbd, by_ioctl) = (*k.vt(active), k.led_ioctl);
        if kbd.leds_by_ioctl {
            by_ioctl
        } else {
            kbd.leds
        }
    })
}

/// `ledstate`: the lamps as every keyboard shows them.
static LAMPS: SharedRegistryLock<u8> = SharedRegistryLock::new(0);

/// `kbd_bh`: have the keyboards show [`kbd_lamps`], if those changed. Runs under no
/// VT lock.
pub(crate) fn show_lamps() {
    set_lamps(false);
}

/// [`show_lamps`], and `all` of them after a switch ("ledstate = ~leds"): a program on
/// the VT before may have set them itself.
fn set_lamps(all: bool) {
    use narf_input::evdev::{led, ROUTER};
    // `LED_SCR`, `LED_NUM` and `LED_CAP`, in this order.
    let as_leds = |lamps: u8| {
        [led::LED_SCROLLL, led::LED_NUML, led::LED_CAPSL]
            .iter()
            .enumerate()
            .fold(0u16, |leds, (bit, code)| {
                leds | (u16::from((lamps >> bit) & 1) << code)
            })
    };
    let mut shown = LAMPS.lock();
    let lamps = kbd_lamps();
    let changed = core::mem::replace(&mut *shown, lamps) ^ lamps;
    let changed = if all { 7 } else { changed };
    if changed != 0 {
        ROUTER.set_leds(as_leds(changed), as_leds(lamps));
    }
}

/// `KDSETLED`, `setledstate`: have the lamps show `lamps` while VT `vt` is in the
/// foreground, or its lock flags again if that is no set of lamps.
pub fn set_kbd_lamps(vt: u32, lamps: usize) {
    choose_lamps(vt, lamps);
    show_lamps();
}

/// The part of [`set_kbd_lamps`] that is before [`show_lamps`].
pub(crate) fn choose_lamps(vt: u32, lamps: usize) {
    let mut k = KBD.lock();
    let by_ioctl = lamps & !7 == 0;
    if by_ioctl {
        k.led_ioctl = lamps as u8;
    }
    k.vt(vt).leds_by_ioctl = by_ioctl;
}

/// `vt_do_kdgkbmeta`.
pub fn kbd_meta(vt: u32) -> u32 {
    if KBD.lock().vt(vt).meta_esc {
        K_ESCPREFIX
    } else {
        K_METABIT
    }
}

/// `vt_do_kdskbmeta`: `K_METABIT` or `K_ESCPREFIX`, else -EINVAL.
pub fn set_kbd_meta(vt: u32, meta: u32) -> Result<(), ()> {
    let meta_esc = match meta {
        K_METABIT => false,
        K_ESCPREFIX => true,
        _ => return Err(()),
    };
    KBD.lock().vt(vt).meta_esc = meta_esc;
    Ok(())
}

/// `vt_kdgkbent`.
pub fn get_kbent(vt: u32, idx: u8, map: u8) -> u16 {
    let unicode = kbd_mode(vt) == K_UNICODE;
    let k = KBD.lock();
    if !map_exists(&k, map) {
        return if idx != 0 { K_HOLE } else { K_NOSUCHMAP };
    }
    let val = k.entry(map, idx);
    if !unicode && (val >> 8) as usize >= MAX_VALS.len() {
        return K_HOLE;
    }
    val
}

/// Why a `KDSKBENT` was refused: `Inval` is -EINVAL, `Perm` -EPERM.
#[derive(Debug, PartialEq, Eq)]
pub enum KbentError {
    Inval,
    Perm,
}

/// `vt_kdskbent`, in its order. `sys_admin` is `capable(CAP_SYS_ADMIN)`,
/// which only a change to or from `K_SAK` consults.
pub fn set_kbent(vt: u32, idx: u8, map: u8, val: u16, sys_admin: bool) -> Result<(), KbentError> {
    let unicode = kbd_mode(vt) == K_UNICODE;
    let mut k = KBD.lock();
    if idx == 0 && val == K_NOSUCHMAP {
        // Deallocate map `map` (never the plain map).
        if map != 0 && map_exists(&k, map) {
            k.maps.remove(&map);
            k.entries.retain(|(m, _), _| *m != map);
            if default_map(map) {
                k.removed.insert(map);
            }
        }
        return Ok(());
    }
    let ktyp = (val >> 8) as usize;
    if ktyp < MAX_VALS.len() {
        if (val & 0xff) > MAX_VALS[ktyp] {
            return Err(KbentError::Inval);
        }
    } else if !unicode {
        return Err(KbentError::Inval);
    }
    // "assignment to entry 0 only tests validity of args"
    if idx == 0 {
        return Ok(());
    }
    if !map_exists(&k, map) {
        k.removed.remove(&map);
        k.maps.insert(map);
    }
    let old = k.entry(map, idx);
    if val == old {
        return Ok(());
    }
    if (old == K_SAK || val == K_SAK) && !sys_admin {
        return Err(KbentError::Perm);
    }
    k.entries.insert((map, idx), val);
    if map == 0 {
        // The key may have become a modifier, or none.
        k.compute_shift_state();
    }
    Ok(())
}

/// `KDGKBSENT`: the function-key string (empty when unset).
pub fn get_func(func: u8) -> alloc::vec::Vec<u8> {
    KBD.lock().func(func).to_vec()
}

/// `KDSKBSENT`: store `s` (already `strndup_user`'d, no NUL).
pub fn set_func(func: u8, s: alloc::vec::Vec<u8>) {
    KBD.lock().funcs.insert(func, s);
}

/// `KDGKBDIACRUC`.
pub fn accents() -> alloc::vec::Vec<DiacrUc> {
    match &KBD.lock().accents {
        Some(table) => table.clone(),
        None => keys::default_accents().collect(),
    }
}

/// `KDSKBDIACR[UC]`: replace the accent table (`ct < MAX_DIACR` checked by
/// the caller).
pub fn set_accents(table: alloc::vec::Vec<DiacrUc>) {
    KBD.lock().accents = Some(table);
}
