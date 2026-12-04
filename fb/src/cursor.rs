// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pointer-cursor renderer.
//!
//! Consumes `PointerEvent`s from the global input ring, accumulates
//! a cursor position (clamped to the active scanout's dimensions),
//! and draws a small sprite at that position. The pixels under the
//! sprite are saved before each draw and restored on the next move
//! so the cursor doesn't permanently overwrite whatever's beneath
//! it (FB console output, future window contents, etc).
//!
//! Why direct ring-consumption: there is no input-dispatch fan-out
//! today — the i8042/i2c-hid drivers push to a single global ring
//! that nobody else pops. This task is currently the sole consumer.
//! When a keyboard subscriber appears the right move is to split
//! the ring into per-event-class channels rather than to filter
//! here. Until then we drain everything and drop non-pointer
//! events.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use narf_graphics::Pixel32;
use narf_lib::sync::IrqSafeSpinLock;

use crate::{FbWriter, Rect};

/// Sprite footprint. Keep small — every move costs `W*H` MMIO
/// writes for save + draw + (eventual) restore.
const W: u32 = 8;
const H: u32 = 12;

/// Solid-fill cursor colour (XRGB8888 white).
const CURSOR_COLOUR: Pixel32 = Pixel32(0xFFFF_FFFF);

/// Diagnostics — bumped every frame the renderer actually moves the
/// cursor or processes a button. Tests + future "is the input pipe
/// alive" probes read this.
static MOVES: AtomicU32 = AtomicU32::new(0);
static EVENTS_DROPPED_NO_FB: AtomicU32 = AtomicU32::new(0);

/// Saved-pixels buffer + last-drawn rect. `None` until the first
/// pointer event arrives — that lets us do a "first paint" cleanly
/// without restoring uninitialised data.
struct SavedRect {
    pixels: Vec<Pixel32>,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
}

static SAVED: IrqSafeSpinLock<Option<SavedRect>> = IrqSafeSpinLock::new(None);

/// Cursor logical position in pixels. Initialised at first FB-attach
/// to the centre of the scanout.
static POS_X: AtomicU32 = AtomicU32::new(u32::MAX);
static POS_Y: AtomicU32 = AtomicU32::new(u32::MAX);

/// Read the move counter — visible to smokes that exercise the
/// pump end-to-end.
pub fn moves() -> u32 {
    MOVES.load(Ordering::Acquire)
}

/// Number of pointer events dropped because no FB was active. Live
/// ISO without a working scanout still drains the ring (so it
/// doesn't fill); the counter just lets observability spot it.
pub fn dropped_for_no_fb() -> u32 {
    EVENTS_DROPPED_NO_FB.load(Ordering::Acquire)
}

/// Test-only: clear all renderer state. Hermetic isolation between
/// smokes that share the global input ring.
#[doc(hidden)]
pub fn __reset_for_test() {
    POS_X.store(u32::MAX, Ordering::Release);
    POS_Y.store(u32::MAX, Ordering::Release);
    MOVES.store(0, Ordering::Release);
    EVENTS_DROPPED_NO_FB.store(0, Ordering::Release);
    *SAVED.lock() = None;
}

/// Initialise cursor position to the FB centre (called the first
/// time we have a valid `FbWriter`).
fn init_centre(fb: &FbWriter) {
    if POS_X.load(Ordering::Relaxed) == u32::MAX {
        POS_X.store(fb.width() / 2, Ordering::Release);
        POS_Y.store(fb.height() / 2, Ordering::Release);
    }
}

/// Clamp `(x + dx, y + dy)` to `[0, max-W)`. Saturating so a wild
/// touchpad delta can't underflow into a huge unsigned position.
fn clamp_pos(cur: u32, delta: i32, max: u32, sprite: u32) -> u32 {
    let signed = cur as i64 + delta as i64;
    let upper = (max.saturating_sub(sprite)) as i64;
    if signed < 0 {
        0
    } else if signed > upper {
        upper.max(0) as u32
    } else {
        signed as u32
    }
}

/// Save the WxH region at (x,y) into a Vec for later restore.
fn snapshot(fb: &FbWriter, x: u32, y: u32) -> Vec<Pixel32> {
    let mut pixels = Vec::with_capacity((W * H) as usize);
    // SAFETY: FbWriter::new validated the cap; framebuffer() is
    // exclusive for the lifetime of `fbm`.
    // SAFETY: Valid memory or trusted environment
    let fbm = unsafe { fb.scanout_for_cursor() };
    for row in 0..H {
        for col in 0..W {
            let p = fbm
                .read_pixel(x + col, y + row)
                .unwrap_or(Pixel32(0xFF00_0000));
            pixels.push(p);
        }
    }
    pixels
}

/// Restore previously-saved pixels at their original position.
fn restore(fb: &FbWriter, save: &SavedRect) -> Result<(), crate::FbWriteError> {
    fb.blit(Rect::new(save.x, save.y, save.w, save.h), &save.pixels)
}

/// Drain the Pointer event ring, apply each event to the cursor
/// state, and re-draw the sprite if anything moved. Per-class
/// rings (audit #6) mean we no longer need the re-push hack —
/// Key / AsciiByte / Scroll go to their own consumers via
/// `narf_input::pop_key` / `pop_ascii_byte` / `pop_scroll`.
pub fn drain_and_render(fb: &FbWriter) {
    if fb.check_live().is_err() {
        return;
    }
    init_centre(fb);
    // Publish the live scanout size so the absolute-pointer driver
    // (virtio-tablet) maps each axis onto its true on-screen extent
    // instead of a square nominal span (which stretches the shorter axis).
    narf_input::set_scanout_dims(fb.width(), fb.height());
    let mut moved = false;
    // Bound the drain by ring capacity (256) so a producer that's
    // outpacing us doesn't trap the loop.
    for _ in 0..256 {
        let p = match narf_input::pop_pointer() {
            Some(p) => p,
            None => break,
        };
        let cx = POS_X.load(Ordering::Relaxed);
        let cy = POS_Y.load(Ordering::Relaxed);
        let nx = clamp_pos(cx, p.dx, fb.width(), W);
        let ny = clamp_pos(cy, p.dy, fb.height(), H);
        if nx != cx || ny != cy {
            POS_X.store(nx, Ordering::Release);
            POS_Y.store(ny, Ordering::Release);
            moved = true;
        }
        // p.buttons is dropped on the floor — future click
        // handling will read PointerButtons from the same channel.
    }
    // An absolute pointer (virtio-tablet) publishes a true screen position;
    // prefer it over the relative accumulation so the cursor sits exactly under
    // the host pointer (no origin drift). Clamp the sprite fully on-screen.
    if let Some((ax, ay)) = narf_input::cursor_abs_px() {
        let nx = ax.min(fb.width().saturating_sub(W));
        let ny = ay.min(fb.height().saturating_sub(H));
        if nx != POS_X.load(Ordering::Relaxed) || ny != POS_Y.load(Ordering::Relaxed) {
            POS_X.store(nx, Ordering::Release);
            POS_Y.store(ny, Ordering::Release);
            moved = true;
        }
    }
    // A userspace compositor owns the scanout. Don't paint the kernel
    // console sprite over the desktop — but DO render the compositor's
    // own pointer from the DRM cursor-ioctl state. weston (drm-backend)
    // sets the cursor via DRM_IOCTL_MODE_CURSOR; without a HW cursor
    // plane the move is otherwise a no-op and the pointer is invisible.
    // render_user_cursor short-circuits when nothing changed, so it's
    // cheap to call every pump tick.
    if narf_console::fb_user_owned() {
        render_user_cursor(fb);
        return;
    }
    if !moved {
        return;
    }
    // The adopted scanout's own cursor needs no snapshot or redraw.
    if hardware_cursor(Some((
        POS_X.load(Ordering::Relaxed),
        POS_Y.load(Ordering::Relaxed),
    ))) {
        return;
    }
    // Snapshot-restore-then-draw cycle. try_lock, NOT lock: the cursor is drawn
    // concurrently from many CPUs, so a blocking acquire thundering-herds SAVED
    // under load. If another CPU is mid-draw, skip — the next tick redraws (a
    // dropped frame is invisible).
    let Some(mut g) = SAVED.try_lock() else {
        return;
    };
    if let Some(prev) = g.take() {
        let _ = restore(fb, &prev);
    }
    let x = POS_X.load(Ordering::Relaxed);
    let y = POS_Y.load(Ordering::Relaxed);
    let saved_pixels = snapshot(fb, x, y);
    if fb.fill(Rect::new(x, y, W, H), CURSOR_COLOUR).is_ok() {
        let _ = fb.flush(Rect::new(x, y, W, H));
        *g = Some(SavedRect {
            pixels: saved_pixels,
            x,
            y,
            w: W,
            h: H,
        });
        MOVES.fetch_add(1, Ordering::Release);
    }
}

// ---------------------------------------------------------------------------
// Compositor ("user") cursor.
//
// A userspace compositor (weston drm-backend) owns the scanout and draws its
// own UI, but it expects the kernel/HW to draw the pointer via the DRM cursor
// ioctl (DRM_IOCTL_MODE_CURSOR{,2}). NARF synthesises a single CRTC with no
// real hardware cursor plane, so the DRM bridge funnels the cursor state here
// and we composite a sprite onto the scanout ourselves — same snapshot /
// restore discipline as the console cursor, just driven by ioctl state instead
// of the global pointer ring, and active *while* the FB is user-owned.
// ---------------------------------------------------------------------------

/// Arrow sprite footprint.
const ARROW_W: u32 = 12;
const ARROW_H: u32 = 19;

/// Left-tip pointer arrow as a row-major bitmap. Bit `c` (LSB = leftmost
/// column) set ⇒ draw a white pixel; clear ⇒ transparent (background shows
/// through). A solid wedge with a short tail — recognisable as a pointer
/// without needing per-pixel alpha.
const ARROW_FILL: [u16; ARROW_H as usize] = [
    0b0000_0000_0001,
    0b0000_0000_0011,
    0b0000_0000_0111,
    0b0000_0000_1111,
    0b0000_0001_1111,
    0b0000_0011_1111,
    0b0000_0111_1111,
    0b0000_1111_1111,
    0b0001_1111_1111,
    0b0011_1111_1111,
    0b0000_0111_1111,
    0b0000_0111_0011,
    0b0000_0010_0011,
    0b0000_0000_0011,
    0b0000_0000_0001,
    0,
    0,
    0,
    0,
];

/// Renderer-private state. The cursor *position / visibility* lives in
/// `narf_console` (the neutral crate the DRM bridge and this renderer share);
/// here we only track the saved background under the last-drawn sprite and
/// the last position we drew at (to skip redundant redraws of an idle
/// pointer).
static USER_SAVED: IrqSafeSpinLock<Option<SavedRect>> = IrqSafeSpinLock::new(None);
static USER_LAST_X: AtomicU32 = AtomicU32::new(u32::MAX);
static USER_LAST_Y: AtomicU32 = AtomicU32::new(u32::MAX);
/// Last compositor-blit generation the user-cursor renderer observed. A
/// change means the frame under the sprite was repainted (see
/// `narf_console::bump_scanout_gen`).
static USER_LAST_GEN: AtomicUsize = AtomicUsize::new(0);

/// Render the pointer over a user-owned (compositor) scanout. When the
/// compositor drives the cursor through the DRM cursor ioctl we honour its
/// position + visibility; otherwise we fall back to the kernel pointer
/// position accumulated from the global input ring, so the user still gets a
/// tracking pointer even when the compositor's own input path isn't wired up
/// (e.g. weston failing to create its libinput devices).
fn render_user_cursor(fb: &FbWriter) {
    // If the compositor blitted a fresh full frame since we last drew, the
    // pixels we snapshotted under the sprite are stale (the blit repainted
    // them and erased our sprite). Drop the snapshot WITHOUT restoring — the
    // blit already painted the clean background — and force a redraw at the
    // current position by clearing the "last drawn at" short-circuit.
    let gen = narf_console::scanout_gen();
    if gen != USER_LAST_GEN.swap(gen, Ordering::AcqRel) {
        // try_lock, NOT lock: avoid a thundering-herd on concurrent draws.
        if let Some(mut g) = USER_SAVED.try_lock() {
            *g = None;
        }
        USER_LAST_X.store(u32::MAX, Ordering::Release);
        USER_LAST_Y.store(u32::MAX, Ordering::Release);
    }
    match user_pointer(narf_console::user_cursor_state()) {
        Some((x, y)) => {
            USER_HIDDEN.store(false, Ordering::Release);
            render_cursor_at(fb, x, y);
        }
        // Hide the console's pointer (or the last legacy cursor) once.
        None if !USER_HIDDEN.swap(true, Ordering::AcqRel) => erase_cursor(fb),
        None => {}
    }
}

/// The pointer is hidden on the compositor-owned scanout (set once
/// [`erase_cursor`] ran for it, cleared when a cursor shows again).
static USER_HIDDEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Where the pointer shows on a compositor-owned scanout, from the legacy
/// DRM cursor ioctl state `(x, y, visible, managed)`: only where the
/// compositor put a visible cursor through DRM_IOCTL_MODE_CURSOR. Linux
/// draws no pointer of its own while a DRM master owns the display; a
/// compositor that never uses the legacy cursor (KWin composites its
/// pointer, or puts it on a cursor plane) gets none from the kernel, which
/// would otherwise show a second pointer over its own.
pub(crate) fn user_pointer(state: (u32, u32, bool, bool)) -> Option<(u32, u32)> {
    let (x, y, visible, managed) = state;
    (managed && visible).then_some((x, y))
}

/// The arrow as a premultiplied ARGB image for a hardware cursor: opaque
/// white where the bitmap is set, fully transparent elsewhere.
pub(crate) fn arrow_image() -> [u32; (ARROW_W * ARROW_H) as usize] {
    let mut image = [0u32; (ARROW_W * ARROW_H) as usize];
    for row in 0..ARROW_H {
        for col in 0..ARROW_W {
            if (ARROW_FILL[row as usize] >> col) & 1 != 0 {
                image[(row * ARROW_W + col) as usize] = CURSOR_COLOUR.0;
            }
        }
    }
    image
}

/// Show or hide the pointer on the adopted scanout's hardware cursor, when
/// its owner published one. True when handled: no software sprite may then
/// be drawn into that surface.
pub(crate) fn hardware_cursor(position: Option<(u32, u32)>) -> bool {
    if !crate::adopted_external_scanout() {
        return false;
    }
    #[cfg(feature = "amdgpu")]
    let cursor = narf_drivers_gpu::amdgpu_dcn_display::active_scanout_cursor();
    #[cfg(not(feature = "amdgpu"))]
    type Cursor = fn((u32, u32, &[u32]), Option<(i32, i32)>) -> bool;
    #[cfg(not(feature = "amdgpu"))]
    let cursor: Option<Cursor> = None;
    let Some(cursor) = cursor else {
        return false;
    };
    let image = arrow_image();
    let at = position.map(|(x, y)| (x.min(i32::MAX as u32) as i32, y.min(i32::MAX as u32) as i32));
    if cursor((ARROW_W, ARROW_H, &image), at) {
        MOVES.fetch_add(1, Ordering::Release);
        true
    } else {
        false
    }
}

/// Erase the currently-drawn cursor sprite (restore the saved background).
fn erase_cursor(fb: &FbWriter) {
    if hardware_cursor(None) {
        return;
    }
    // try_lock, NOT lock: avoid a thundering-herd on concurrent draws.
    let Some(mut g) = USER_SAVED.try_lock() else {
        return;
    };
    if let Some(prev) = g.take() {
        let _ = restore(fb, &prev);
    }
    USER_LAST_X.store(u32::MAX, Ordering::Release);
    USER_LAST_Y.store(u32::MAX, Ordering::Release);
}

/// Composite the arrow sprite at `(ux, uy)` onto the scanout, snapshotting
/// the pixels underneath so the next move can restore them. No-op when the
/// sprite is already drawn at that position (idle pointer = zero MMIO).
fn render_cursor_at(fb: &FbWriter, ux: u32, uy: u32) {
    // Clamp the sprite box fully on-screen.
    let x = ux.min(fb.width().saturating_sub(ARROW_W));
    let y = uy.min(fb.height().saturating_sub(ARROW_H));
    if USER_LAST_X.load(Ordering::Acquire) == x && USER_LAST_Y.load(Ordering::Acquire) == y {
        return;
    }
    if hardware_cursor(Some((x, y))) {
        USER_LAST_X.store(x, Ordering::Release);
        USER_LAST_Y.store(y, Ordering::Release);
        return;
    }

    // try_lock, NOT lock: avoid a thundering-herd on concurrent draws.
    let Some(mut g) = USER_SAVED.try_lock() else {
        return;
    };
    // Erase the previous sprite first.
    if let Some(prev) = g.take() {
        let _ = restore(fb, &prev);
    }

    // Snapshot the background under the new box, then overlay the arrow.
    let mut buf = {
        // SAFETY: same exclusivity contract as snapshot() above.
        // SAFETY: Valid memory or trusted environment
        let fbm = unsafe { fb.scanout_for_cursor() };
        let mut v = Vec::with_capacity((ARROW_W * ARROW_H) as usize);
        for row in 0..ARROW_H {
            for col in 0..ARROW_W {
                v.push(
                    fbm.read_pixel(x + col, y + row)
                        .unwrap_or(Pixel32(0xFF00_0000)),
                );
            }
        }
        v
    };
    let saved_pixels = buf.clone();
    for row in 0..ARROW_H {
        let fill = ARROW_FILL[row as usize];
        for col in 0..ARROW_W {
            if (fill >> col) & 1 != 0 {
                buf[(row * ARROW_W + col) as usize] = CURSOR_COLOUR;
            }
        }
    }
    if fb.blit(Rect::new(x, y, ARROW_W, ARROW_H), &buf).is_ok() {
        let _ = fb.flush(Rect::new(x, y, ARROW_W, ARROW_H));
        *g = Some(SavedRect {
            pixels: saved_pixels,
            x,
            y,
            w: ARROW_W,
            h: ARROW_H,
        });
        USER_LAST_X.store(x, Ordering::Release);
        USER_LAST_Y.store(y, Ordering::Release);
        MOVES.fetch_add(1, Ordering::Release);
    }
}

/// Cycle period between cursor pump passes. ~50M @ 3.3 GHz ≈
/// 15 ms ≈ 60 Hz — the cursor refresh rate any eye can
/// distinguish. Timer-driven sleep (not `yield_now`) so other
/// tasks (init / shell / driver pumps) get full slices between
/// frames. The old `yield_now` pattern busy-looped on QEMU's
/// fast scheduler interleaving and starved init on real HW
/// where MMIO + AML walks made each drain noticeably costlier.
const PUMP_PERIOD_CYCLES: u64 = 50_000_000;

/// Cursor pump. Loops forever, pulling from the input ring + the
/// active FB writer, then sleeping. Falls back to silently
/// dropping events when no FB is up so the input ring never
/// fills.
pub async fn pump(fb: FbWriter) {
    loop {
        let seen = (
            narf_input::pointer_generation(),
            narf_console::cursor_generation(),
        );
        drain_and_render(&fb);
        // Frame pacing: a burst of events is drained at most once per
        // `PUMP_PERIOD_CYCLES`.
        narf_time::sleep_cycles(PUMP_PERIOD_CYCLES).await;
        // Linux has no cursor timer outside fbcon's text-mode blink: a
        // cursor moves on input and on the compositor's cursor ioctls
        // (`drm_mode_cursor_ioctl`). With nothing new since the snapshot
        // above, sleep until one of those happens.
        cursor_activity(seen).await;
    }
}

/// Resolves once the pointer or the cursor state changed since `seen`.
pub(crate) fn cursor_activity(seen: (u64, u64)) -> impl core::future::Future<Output = ()> {
    core::future::poll_fn(move |cx| {
        let changed = || {
            (
                narf_input::pointer_generation(),
                narf_console::cursor_generation(),
            ) != seen
        };
        if changed() {
            return core::task::Poll::Ready(());
        }
        narf_input::set_pointer_waker(cx.waker());
        narf_console::set_cursor_waker(cx.waker());
        // Registered before the re-check: a change in between is seen.
        if changed() {
            return core::task::Poll::Ready(());
        }
        core::task::Poll::Pending
    })
}

/// Sleep-pump variant for the userspace `sys_sleep` busy-wait,
/// matching the FB-drain pump pattern. Reads the boot-cached
/// writer; callable as a `fn()` from the syscall path.
pub fn sleep_pump_tick() {
    if let Some(fb) = crate::pump_writer_ref() {
        drain_and_render(fb);
    } else {
        // Drain pointer events anyway so the per-class ring
        // doesn't fill while we wait for an FB to come up.
        while narf_input::pop_pointer().is_some() {
            EVENTS_DROPPED_NO_FB.fetch_add(1, Ordering::Release);
        }
    }
}
