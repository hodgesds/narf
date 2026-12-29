// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! i8042 PS/2 mouse driver — AUX channel + IRQ 12.
//!
//! The i8042 controller multiplexes two PS/2 channels behind the
//! same data port (0x60). The keyboard channel uses IRQ 1; the
//! AUX (mouse) channel uses IRQ 12. Distinguishing the two from a
//! port-0x60 read is via the controller's status register: bit 5
//! (AUX_FULL) means the next data byte came from AUX. We use the
//! per-IRQ entry instead — IRQ 1 reads keyboard, IRQ 12 reads mouse —
//! so the status check is only used by the init path that drains
//! init replies.
//!
//! Standard PS/2 mouse 3-byte packet:
//!
//! ```
//!   byte 0 — status:
//!     bit 0: left button
//!     bit 1: right button
//!     bit 2: middle button
//!     bit 3: always 1 (sync)
//!     bit 4: X sign
//!     bit 5: Y sign
//!     bit 6: X overflow (ignored)
//!     bit 7: Y overflow (ignored)
//!   byte 1 — dx (signed via bit 4 of byte 0)
//!   byte 2 — dy (signed via bit 5 of byte 0; positive = up, so
//!            we negate to match the screen-down convention)
//! ```
//!
//! IntelliMouse / Explorer 4-byte packet (after the knock in
//! `crate::psmouse::negotiate_protocol` — sample rates 200/100/80
//! then `GETID` → 0x03, or 200/200/80 → 0x04; see
//! `psmouse.rs` for the grounded references):
//!
//! ```
//!   bytes 0..=2 — as above
//!   byte 3 — wheel / extra buttons:
//!     IntelliMouse: whole byte is the Z (wheel) movement,
//!       4-bit two's complement (-8..+7) sign-extended;
//!       reported as `REL_WHEEL = -(signed char)byte3` (Linux
//!       `psmouse_process_byte`).
//!     Explorer: bits 7-6 select the meaning — `0x80` vertical
//!       tilt scroll, `0x40` horizontal tilt scroll, `0x00`/`0xC0`
//!       wheel in the low nibble plus 4th button (bit 4,
//!       `BTN_SIDE`) and 5th button (bit 5, `BTN_EXTRA`).
//! ```
//!
//! Elantech absolute packets (after the magic knock + firmware
//! signature in `crate::psmouse::detect_elantech`, which also
//! enables absolute mode via the register writes in
//! `elantech_set_absolute_mode`):
//!
//! ```
//!   v1 — 4 bytes: byte 0 finger count + parity bits + buttons,
//!     byte 1 high coordinate bits, bytes 2/3 low X/Y.
//!   v2/v3/v4 — 6 bytes: byte 0 finger count (+ traces for v4),
//!     bytes 1/2 X (+ pressure high nibble), byte 3 width /
//!     packet-type bits, bytes 4/5 Y (+ pressure low nibble).
//!     v3 two-finger reports arrive as head + tail packet pairs;
//!     v4 adds per-finger head packets, delta motion packets,
//!     and status packets (finger bitmap). See `psmouse.rs` for
//!     the Linux-grounded layouts and the per-version checks.
//! ```
//!
//! Elantech packets have no `0x08` sync bit in byte 0, so the
//! relative path's resync rule does not apply to them — validity
//! comes from the per-version packet checks instead, and an
//! invalid packet is dropped whole (`PSMOUSE_BAD_DATA`).
//! Decoded frames ride the global ring as `AbsoluteEvent`
//! (`ABS_X`/`ABS_Y`, primary contact) + per-slot `TouchEvent`s,
//! and the evdev node as one protocol-B MT frame per packet,
//! carrying the frame `ABS_PRESSURE` / `ABS_TOOL_WIDTH` (v2 when
//! the firmware reports pressure, v3 always, v4 from the oldest
//! live contact), `ABS_MT_TOUCH_MAJOR` on v4 head packets, and
//! the `BTN_TOOL_*` keys from the hardware finger count
//! (`BTN_TOOL_QUADTAP` only on hw v2/v4). Trackpoint packets
//! report on a second evdev node, "ETPS/2 Elantech TrackPoint"
//! (`REL_X`/`REL_Y` + stick buttons), registered only when the
//! pad reports a trackpoint.
//!
//! Init sequence:
//!   1. Enable the AUX channel via cmd 0xA8.
//!   2. Set bit 1 (AUX IRQ) in the controller config; clear bit 5
//!      (AUX disable).
//!   3. GETID (0xF2), then defaults/disabled state (0xF6), as in
//!      Linux psmouse_probe. Do not require an initial FF/BAT reset.
//!      A failed device probe or final ENABLE does not publish a node.
//!   4. Negotiate the protocol (`psmouse::negotiate_protocol`):
//!      Synaptics/ALPS/Elantech probes, TrackPoint secondary ID, then
//!      RESET_DIS + a reset and IntelliMouse/Explorer knocks for an
//!      unclaimed mouse. On failure the device stays a 3-byte standard
//!      mouse. An Elantech match returns before the reset/knocks, with
//!      absolute mode already enabled.
//!   5. Synaptics absolute-mode enablement (`crate::psmouse`):
//!      query the hardware (identify/model/firmware/board/
//!      capability/resolution), then set the absolute mode byte
//!      (ABSOLUTE + HIGH_RATE + W_MODE + DISABLE_GESTURE,
//!      committed with SETRATE 0x14). The detect is not repeated
//!      here — it already ran inside `negotiate_protocol` (Linux
//!      detects once; `__synaptics_init` never re-detects). Only
//!      attempted when the negotiated hardware is Synaptics — an
//!      Elantech match claims the device outright and must see no
//!      further probes. On success the pad streams 6-byte absolute
//!      packets; on any failure it stays a 3-byte relative mouse.
//!      Before enablement the PNP/DMI quirk inputs are collected
//!      (see `PsmouseQuirkInputs`): the quirk table overrides the
//!      queried axis ranges and flags (ForcePad / TopButtonPad /
//!      Cr-48), the Toshiba KBC cap lowers the rate the mode byte
//!      is composed from, and an OLPC XO skips absolute
//!      enablement entirely (relative force).
//!   6. Restore the sample rate to 100 (the knocks leave it at 80,
//!      or 40 after the Explorer tilt knock; Linux
//!      `psmouse_initialize` does the same, after the protocol is
//!      settled). The wire rate set is skipped for Elantech — a
//!      rate set loses register 0x07 on v4 hardware (Linux
//!      `elantech_set_rate_restore_reg_07`) — and for a negotiated
//!      Synaptics absolute pad, whose rate Linux clamps to 80 via
//!      the mode byte with no `SETRATE` byte on the wire (Linux
//!      `synaptics_set_rate`). Resolution (SETRES 3) and 1:1
//!      scaling are restored for every non-Elantech protocol.
//!      ALPS absolute mode (`crate::alps`): once a pad is identified
//!      by `psmouse::negotiate_protocol` — which runs
//!      `psmouse::alps_enable_absolute` (`alps::probe_alps` +
//!      `alps::enter_absolute_mode`) and claims the device outright
//!      on success — the packet length becomes 6 bytes (8 for v4)
//!      and complete packets are decoded by `alps::AlpsDecoder`.
//!      Touchpad reports ride the global ring as `TouchEvent`s (one
//!      per live slot, with `Down` / `Move` / `Up` state) plus
//!      single-touch `AbsoluteEvent`s, and evdev via the
//!      slot-protocol-B emitter (`MtEvdevState`). Trackstick
//!      packets report on their own evdev node (dev2, Linux
//!      `alps_init`); bare pass-through packets report on dev2
//!      for V2 DUALPOINT pads and on the lazily-registered
//!      bare-mouse node (dev3) otherwise. The legacy ring still
//!      carries a single-stream `PointerEvent` for both.
//!      Activation is explicit (`set_alps_protocol`, called from
//!      `enable_mouse_channel` with the negotiated info); until
//!      then the 3-byte path below is byte-for-byte the old
//!      behaviour. Resume re-runs the whole bring-up, so a pad
//!      that loses absolute mode across suspend is re-probed and
//!      re-entered — or deactivated if the re-probe fails.
//!      Packet resync (Linux `alps_process_byte` +
//!      `psmouse_handle_byte`): a bad packet counts toward
//!      `resetafter` (`pktsize * 2` — 12, or 16 for v4); a
//!      completed valid packet clears the count, and a
//!      v3-Rushmore packet with a smashed last byte is consumed
//!      without counting. At the threshold the feed drops to the
//!      resync state and arms a reconnect request, serviced from
//!      task context (`service_alps_reconnect`, via `poll()`)
//!      by re-running the bring-up; a good packet meanwhile
//!      cancels the request. Bare-PS/2 packets are taken for any
//!      protocol but v8 while fully in sync (no `ALPS_PASS`
//!      requirement). Interleaved v2 extension bytes are
//!      validated as reassembled packet bytes 3–5, and a stashed
//!      interleaved packet flushes as a plain packet 20 ms after
//!      it was stashed (checked lazily on the next byte and in
//!      `poll()` — the IRQ path has no timer callback).
//!   7. Send 0xD4 + 0xF4 (enable data reporting). This flips the
//!      mouse from "idle" to "actively sending packets" — for a
//!      negotiated Synaptics pad, the 6-byte absolute stream.
//!
//! A negotiated Synaptics pad reports absolute finger position
//! (`ABS_X` / `ABS_Y` / `ABS_PRESSURE` + `BTN_TOUCH`, Linux
//! `synaptics_process_packet` semantics: BTN_TOUCH hysteresis
//! `z > 30` on / `z < 25` off, X/Y only when `z > 0 && x > 1`)
//! plus the full button set (Linux `synaptics_report_buttons`):
//! ClickPad primary as BTN_LEFT, middle button, four-button
//! BTN_FORWARD/BTN_BACK, extended `BTN_0+i`, ForcePad press
//! (50 ms hold → BTN_LEFT), and scroll pulses (one BTN_BACK /
//! BTN_FORWARD pulse pair per ±4 of accumulated `w == 2`
//! delta, with no position on a scroll packet).
//! A pad advertising `SYN_CAP_PASS_THROUGH` diverts
//! pass-through packets to the serio pass-through port instead:
//! the guest stick reassembles standard 3-byte packets and
//! reports `REL_X`/`REL_Y` + buttons on the pad's second evdev
//! node (Linux `synaptics_pass_pt_packet`); an Elantech v3/v4
//! trackpoint packet reports on the Elantech trackpoint node
//! instead (Linux `elantech_report_trackpoint`, see
//! `elantech_trackpoint_caps`). See `trackpoint_evdev_caps`
//! and the pass-through routing section below.
//! On AGM pads (`SYN_CAP_ADV_GESTURE`) the `w == 2` packets feed
//! the second-contact state and each SGM packet reports two
//! semi-MT slots (Linux `synaptics_report_semi_mt_data`: min/max
//! corners) plus `ABS_PRESSURE` and the `BTN_TOOL_*` finger-count
//! keys, all in one `SYN_REPORT` frame (Linux
//! `synaptics_process_packet`: a single `input_sync` at the tail).
//! The frame tail reports the SGM contact's `ABS_X`/`ABS_Y` and
//! `BTN_TOUCH` from the `z` hysteresis (`z > 30` on / `z < 25`
//! off), not the oldest live contact / "any live slot" the shared
//! slot-protocol-B emitter would default to.
//! The legacy global ring still gets pixel-scale relative deltas
//! derived from successive absolute samples (same shape as the
//! virtio-tablet `abs_to_px` bridge), and the absolute cursor
//! position is published via `set_cursor_abs_px` so the kernel
//! cursor sits at the true finger position.

use core::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering,
};

// Not claimed: the kernel reserves the ports of the keyboard controller for
// this driver (`keyboard` in `narf_memory::ioport`), as Linux does.
use narf_arch::x86_64::io_port::{inb, outb};
use narf_input::{
    abs,
    btn::{BTN_TOOL_DOUBLETAP, BTN_TOOL_QUADTAP, BTN_TOOL_QUINTTAP, BTN_TOOL_TRIPLETAP},
    evdev::{
        dispatch_abs_to_node, dispatch_key_to_node, dispatch_pointer_to_node,
        dispatch_pointer_wheel_to_node, dispatch_syn_report_to_node,
        dispatch_synaptics_abs_to_node, key, prop, rel, DeviceCaps, DeviceId, DeviceNode,
        EvdevEvent, EventType, MtContactUpdate, MtEvdevState, MtFrameTail, ROUTER,
    },
    push_global, scanout_dims, set_cursor_abs_px, AbsoluteEvent, AxisInfo, InputEvent,
    PointerButtons, PointerEvent, ScrollEvent, TouchEvent, TouchState,
};

extern crate alloc;
use alloc::string::String;
use alloc::sync::Arc;

use crate::alps::{self, AlpsDecode, AlpsDecoder, AlpsEvent, AlpsFields, AlpsProtocol};
use crate::i8042::{PS2_CMD, PS2_DATA, PS2_STATUS};
use crate::psmouse::{self, Ps2Transport};
use crate::psmouse_quirks::{self, DmiSystem};

const STATUS_INPUT_FULL: u8 = 1 << 1;

const CMD_ENABLE_AUX: u8 = 0xA8;
const CMD_READ_CONFIG: u8 = 0x20;
const CMD_WRITE_CONFIG: u8 = 0x60;
const CMD_WRITE_AUX: u8 = 0xD4;

const CONF_KBD_IRQ: u8 = 1 << 0;
const CONF_AUX_IRQ: u8 = 1 << 1;
const CONF_AUX_DIS: u8 = 1 << 5;

/// Controller-config wait; controller commands respond in µs.
const CONFIG_WAIT_MS: u64 = 5;
/// Mouse-channel reply wait; see i8042.rs for the EC-latency rationale.
/// PS/2 mouse reset also returns a 3rd "device id" byte that can
/// arrive up to ~100 ms after BAT.
// Linux libps2 allows 200 ms for an ACK, 500 ms for command replies,
// and 4 s for a power-on BAT. Reset's ACK itself can take 1 s.
const MOUSE_ACK_MS: u64 = 200;
const MOUSE_REPLY_MS: u64 = 500;
const MOUSE_BAT_MS: u64 = 4000;

const MOUSE_ACK: u8 = 0xFA;
const MOUSE_BAT_OK: u8 = 0xAA;

#[derive(Debug)]
pub struct State {
    /// Bytes 0..=7 of the in-flight packet. `phase` tracks how many
    /// bytes we've collected. When phase reaches the negotiated
    /// packet length (3 standard, 4 IntelliMouse/Explorer/Elantech
    /// v1, 6 Synaptics absolute / Elantech v2–v4 / ALPS, 8 ALPS v4
    /// — see `crate::psmouse::packet_len` and
    /// `alps::AlpsDecoder::packet_len`), we emit the PointerEvent /
    /// ScrollEvent / absolute frame + reset to 0.
    pkt: [AtomicU8; 8],
    phase: AtomicU8,
    rel_dx_acc: AtomicI32,
    rel_dy_acc: AtomicI32,
    /// Accumulated wheel deltas (vertical / horizontal) since the
    /// last `take_wheel_delta()`; mirrors `rel_dx_acc`/`rel_dy_acc`.
    rel_wheel_acc: AtomicI32,
    rel_hwheel_acc: AtomicI32,
    /// Last reported button bitmask (bit0=left, bit1=right,
    /// bit2=middle, bit3=side/4th, bit4=extra/5th), so evdev
    /// `EV_KEY` events are emitted only on press/release edges.
    prev_buttons: AtomicU8,
    /// Last reported Synaptics absolute-button bitmask, edge-only
    /// like `prev_buttons` but for the absolute path (Linux
    /// `synaptics_report_buttons`): bit0=left, bit1=right,
    /// bit2=middle, bit3=forward(up), bit4=back(down),
    /// bits 5..=12=`BTN_0`..=`BTN_7`. The relative path keeps its
    /// own `prev_buttons`; the MT paths track left/right/middle
    /// in `MtEvdevState` and only read bits 3..=12 from here.
    syn_prev_buttons: AtomicU16,
    /// Accumulated Synaptics scroll delta (Linux `priv->scroll`):
    /// `w == 2` scroll packets add their signed delta; every
    /// ±4 emits one `BTN_BACK`/`BTN_FORWARD` pulse pair.
    syn_scroll: AtomicI32,
    /// Last finger-down absolute position in scanout pixels (for the
    /// legacy relative bridge); `i32::MIN` = no sample yet.
    prev_abs_px: AtomicI32,
    prev_abs_py: AtomicI32,
    /// BTN_TOUCH hysteresis state (Linux `synaptics_process_packet`:
    /// asserts when `z > 30`, releases when `z < 25`). Shared by
    /// the single-finger path and the AGM semi-MT path — a pad
    /// takes exactly one of them.
    touch_pressed: core::sync::atomic::AtomicBool,
    /// Streaming Synaptics packet type, as a
    /// [`psmouse::SynapticsPktType`] discriminant (0=NewAbs,
    /// 1=Strict, 2=Relaxed, 3=OldAbs). Starts as
    /// `SynapticsPktType::initial(newabs)`; a NEWABS pad is
    /// classified strict/relaxed from its first full packet
    /// (Linux `synaptics_detect_pkt_type`).
    syn_pkt_type: AtomicU8,
    /// Monotonic cycle count of the last byte the feed path saw
    /// (Linux `psmouse->last`): a partial packet older than
    /// `PSMOUSE_RESYNC_STALE_MS` is dropped and the device is
    /// resynced (see [`feed_byte`]).
    last_byte_cycles: AtomicU64,
    initialized: core::sync::atomic::AtomicBool,
}

impl State {
    pub const fn new() -> Self {
        Self {
            pkt: [
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
                AtomicU8::new(0),
            ],
            phase: AtomicU8::new(0),
            rel_dx_acc: AtomicI32::new(0),
            rel_dy_acc: AtomicI32::new(0),
            rel_wheel_acc: AtomicI32::new(0),
            rel_hwheel_acc: AtomicI32::new(0),
            prev_buttons: AtomicU8::new(0),
            syn_prev_buttons: AtomicU16::new(0),
            syn_scroll: AtomicI32::new(0),
            prev_abs_px: AtomicI32::new(i32::MIN),
            prev_abs_py: AtomicI32::new(i32::MIN),
            touch_pressed: core::sync::atomic::AtomicBool::new(false),
            syn_pkt_type: AtomicU8::new(0),
            last_byte_cycles: AtomicU64::new(0),
            initialized: core::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

pub static STATE: State = State::new();

// ── Error recovery (issue #2835) ────────────────────────────────────────────
//
// Linux `psmouse-base.c` (`psmouse_receive_byte` /
// `psmouse_handle_byte` / `psmouse_resync` / `__psmouse_reconnect`,
// v7.4-rc5): a bad packet counts toward `resetafter` (default 5)
// and then reconnects, a stale partial packet resyncs, and a BAT
// announcement (`0xAA 0x00`) mid-stream reconnects at once. The
// pure transitions live in [`psmouse::PsmouseRecovery`]; this
// section is the IRQ-safe half — the feed path records the event
// and raises a request, and the task-context worker
// ([`recovery_task`]) runs the port I/O. The IRQ path never
// touches the ports and never blocks: a byte that arrives while
// a resync/reconnect is running is either fed normally (the
// protocol is unchanged) or dropped by the usual rules.

/// Recovery state machine (see [`psmouse::PsmouseRecovery`]).
/// Only ever taken for a few integer ops, so IRQ context is
/// safe — same shape as `ELANTECH_STATE` above.
static RECOVERY: narf_lib::sync::IrqSafeSpinLock<psmouse::PsmouseRecovery> =
    narf_lib::sync::IrqSafeSpinLock::new(psmouse::PsmouseRecovery::new());

/// Pending recovery work for [`recovery_task`]: 0 = none,
/// 1 = resync, 2 = reconnect. Reconnect dominates resync (a BAT
/// arriving while a resync is pending upgrades the request).
/// Stored as a plain `u8` so the values stay in sync with
/// [`psmouse::RecoveryRequest`] by construction below.
static RECOVERY_REQUEST: AtomicU8 = AtomicU8::new(0);

/// The recovery worker was spawned (once, by [`start_recovery_task`]).
static RECOVERY_TASK_STARTED: AtomicBool = AtomicBool::new(false);

/// The recovery worker, while it has nothing to do.
static WORKER: narf_lib::waker_list::WakerSlot = narf_lib::waker_list::WakerSlot::new();

/// A `0xAA` byte arrived at phase 0 and is being held pending
/// the next byte (Linux `psmouse_receive_byte`: `packet[0] ==
/// PSMOUSE_RET_BAT && pktcnt <= 2` — wait for the second byte
/// before deciding BAT vs. packet data).
static BAT_PENDING: AtomicBool = AtomicBool::new(false);

/// Stale-partial threshold in cycles (Linux `HZ/2` = 500 ms).
fn stale_cycles() -> u64 {
    narf_time::ns_to_cycles(psmouse::PSMOUSE_RESYNC_STALE_MS.saturating_mul(1_000_000))
}

/// Raise a recovery request, upgrading but never downgrading
/// (a pending reconnect stays a reconnect).
fn request_recovery(req: psmouse::RecoveryRequest) {
    let want = match req {
        psmouse::RecoveryRequest::None => return,
        psmouse::RecoveryRequest::Resync => 1,
        psmouse::RecoveryRequest::Reconnect => 2,
    };
    let _ = RECOVERY_REQUEST.fetch_max(want, Ordering::AcqRel);
    WORKER.wake();
}

/// Take the pending recovery request for the worker (0 = none).
fn take_recovery_request() -> u8 {
    RECOVERY_REQUEST.swap(0, Ordering::AcqRel)
}

/// Drop a partial packet wholesale: phase, the ALPS
/// interleave/extension state, and the Elantech v3 head stash
/// (Linux `__psmouse_set_state` resets `pktcnt`; the
/// per-protocol partial state is NARF's equivalent of the
/// packet buffer it clears).
fn drop_partial_packet() {
    STATE.phase.store(0, Ordering::Release);
    if ALPS_ACTIVE.load(Ordering::Acquire) {
        let mut alps = ALPS.lock();
        alps.pending_interleaved = None;
        alps.ext = [0; 3];
        alps.ext_phase = 0;
        alps.extending = false;
        alps.interleaved_collecting = false;
        alps.bare_candidate = false;
        alps.stash_ns = 0;
    }
    ELANTECH_STATE.lock().v3_head_pending = false;
}

/// Reset all recovery state (fresh probe starts clean). Called
/// from `drop_stale_registration` (re-probe) and `resume()`.
fn reset_recovery_state() {
    *RECOVERY.lock() = psmouse::PsmouseRecovery::new();
    RECOVERY_REQUEST.store(0, Ordering::Release);
    BAT_PENDING.store(false, Ordering::Release);
}

/// One bad packet arrived (a drop site in the feed functions
/// below). Counts toward the reconnect threshold; no-ops until
/// the device is streaming (`initialized`), so probe bytes and
/// fixtures that never initialised cannot trip recovery.
fn note_bad_data() {
    if !STATE.initialized.load(Ordering::Acquire) {
        return;
    }
    let req = RECOVERY.lock().on_bad_data();
    if req == psmouse::RecoveryRequest::Reconnect {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  i8042-mouse: lost sync, requesting reconnect"
        );
        request_recovery(req);
    }
}

/// One full packet arrived. Clears the bad-packet count, and
/// notes the resync when this packet is the one that got the
/// stream back (Linux `psmouse_handle_byte`: "driver
/// resynced"). No-ops until streaming, as in [`note_bad_data`].
fn note_full_packet() {
    if !STATE.initialized.load(Ordering::Acquire) {
        return;
    }
    if RECOVERY.lock().on_full_packet() {
        use core::fmt::Write as _;
        let _ = writeln!(narf_console::Writer, "  i8042-mouse: resynced");
    }
}

/// Test-only: peek at the pending recovery request (0 = none,
/// 1 = resync, 2 = reconnect).
pub fn recovery_request_for_test() -> u8 {
    RECOVERY_REQUEST.load(Ordering::Acquire)
}

/// Test-only: the current bad-packet count.
pub fn recovery_out_of_sync_for_test() -> u32 {
    RECOVERY.lock().out_of_sync_cnt
}

/// Test-only: the current recovery state.
pub fn recovery_state_for_test() -> psmouse::PsmouseState {
    RECOVERY.lock().state
}

/// Test-only: force the recovery state (lets resync fixtures
/// enter `Resyncing` without a device). Restored by
/// `__reset_for_test`.
pub fn __set_recovery_state_for_test(state: psmouse::PsmouseState) {
    RECOVERY.lock().set_state(state);
}

/// Test-only: mark the device streaming so the feed path runs
/// its recovery rules (BAT, stale partial, bad-data counting).
/// Restored by `__reset_for_test`.
pub fn __set_initialized_for_test(initialized: bool) {
    STATE.initialized.store(initialized, Ordering::Release);
}

/// Test-only: backdate the last-fed-byte timestamp so the next
/// fed byte trips the stale-partial rule deterministically.
pub fn __set_last_byte_cycles_for_test(cycles: u64) {
    STATE.last_byte_cycles.store(cycles, Ordering::Release);
}

/// Evdev device node for the PS/2 mouse. Registered in `init()`.
static MOUSE_EVDEV_NODE: narf_lib::sync::SharedRegistryLock<Option<Arc<DeviceNode>>> =
    narf_lib::sync::SharedRegistryLock::new(None);

/// Evdev id of the registered mouse node, if any. `init()` used
/// to discard it, so no production path could ever unregister the
/// mouse — the re-probe hook (issue #771) needs it.
static MOUSE_EVDEV_ID: narf_lib::sync::IrqSafeSpinLock<Option<DeviceId>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Raw pointer cache for lock-free IRQ access.
static MOUSE_NODE_PTR: core::sync::atomic::AtomicPtr<DeviceNode> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Linux `enum psmouse_type` (`drivers/input/mouse/psmouse.h`,
/// v7.4-rc5): `PSMOUSE_PS2 = 1`, `PSMOUSE_ALPS = 8` — the
/// `id.product` values Linux assigns the bare-mouse (dev3) and
/// trackstick (dev2) devices in `alps_init` /
/// `alps_do_register_bare_ps2_mouse`.
const PSMOUSE_PS2_PRODUCT: u16 = 1;
const PSMOUSE_ALPS_PRODUCT: u16 = 8;

/// Evdev device node for the ALPS trackstick (dev2). Registered
/// by `init()` when the negotiated pad is DUALPOINT (Linux
/// `alps_init`); the IRQ path dispatches stick packets here
/// instead of the pad node.
static ALPS_DEV2_NODE: narf_lib::sync::SharedRegistryLock<Option<Arc<DeviceNode>>> =
    narf_lib::sync::SharedRegistryLock::new(None);

/// Evdev id of the registered trackstick node, if any (see
/// [`MOUSE_EVDEV_ID`]: the re-probe hook needs it to unregister
/// the node).
static ALPS_DEV2_ID: narf_lib::sync::IrqSafeSpinLock<Option<DeviceId>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Raw pointer cache for lock-free IRQ access to dev2.
static ALPS_DEV2_PTR: core::sync::atomic::AtomicPtr<DeviceNode> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Evdev device node for the ALPS bare PS/2 mouse (dev3).
/// Lazily registered on the first bare pass-through packet
/// (Linux `alps_report_bare_ps2_packet` +
/// `alps_register_bare_ps2_mouse` work); see
/// [`ALPS_DEV3_PENDING`].
static ALPS_DEV3_NODE: narf_lib::sync::SharedRegistryLock<Option<Arc<DeviceNode>>> =
    narf_lib::sync::SharedRegistryLock::new(None);

/// Evdev id of the registered bare-mouse node, if any.
static ALPS_DEV3_ID: narf_lib::sync::IrqSafeSpinLock<Option<DeviceId>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Raw pointer cache for lock-free IRQ access to dev3.
static ALPS_DEV3_PTR: core::sync::atomic::AtomicPtr<DeviceNode> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// A bare pass-through packet arrived while dev3 was
/// unregistered. The packet itself produces no evdev event
/// (Linux drops it), and [`recovery_task`] is woken to register
/// dev3 for the next one (`schedule_work(&priv->dev3_register_work)`);
/// see [`register_alps_dev3`].
static ALPS_DEV3_PENDING: AtomicBool = AtomicBool::new(false);

/// How many registrations [`drop_stale_registration`] has ended. A dev3
/// that is being registered meanwhile belongs to the old pad and goes too
/// (`disable_work_sync` in `alps_disconnect`). Counted, and compared with
/// what it was, with [`ALPS_DEV3_NODE`] locked.
static REGISTRATIONS_ENDED: AtomicU32 = AtomicU32::new(0);

/// Evdev device node for the pass-through guest (trackpoint).
/// Registered in `init()` when the negotiated pad carries a
/// Synaptics guest — a pad advertising `SYN_CAP_PASS_THROUGH`
/// (Linux `synaptics_pt_create`). An Elantech stick does NOT
/// ride this node: it has its own registration, see
/// [`elantech_trackpoint_caps`].
/// Mirrors the mouse node's statics above.
static PT_EVDEV_NODE: narf_lib::sync::SharedRegistryLock<Option<Arc<DeviceNode>>> =
    narf_lib::sync::SharedRegistryLock::new(None);

/// Evdev id of the registered trackpoint node, if any.
static PT_EVDEV_ID: narf_lib::sync::IrqSafeSpinLock<Option<DeviceId>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Raw pointer cache for lock-free IRQ access to the
/// trackpoint node.
static PT_NODE_PTR: core::sync::atomic::AtomicPtr<DeviceNode> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// The serio pass-through port (Linux `priv->pt_port` /
/// `etd->tp_dev`): the guest's packet reassembly plus the
/// open/activated/four-byte flags. Only ever taken on the
/// IRQ/test feed path, so IRQ context is safe.
static PT_PORT: narf_lib::sync::IrqSafeSpinLock<psmouse::Ps2Passthrough> =
    narf_lib::sync::IrqSafeSpinLock::new(psmouse::Ps2Passthrough::new());

/// Accumulated trackpoint deltas since the last
/// `take_pt_rel_delta()`; mirrors `rel_dx_acc`/`rel_dy_acc`
/// for the main mouse, kept separate so a fixture can tell
/// stick motion from pad motion.
static PT_REL_DX: AtomicI32 = AtomicI32::new(0);
static PT_REL_DY: AtomicI32 = AtomicI32::new(0);

/// Last reported trackpoint button bitmask (bit0=left,
/// bit1=right, bit2=middle), so evdev `EV_KEY` events are
/// emitted only on press/release edges — mirrors
/// `State::prev_buttons` for the main mouse.
static PT_PREV_BUTTONS: AtomicU8 = AtomicU8::new(0);

/// Elantech decode state (v3 head stash, v4 finger slots, v1
/// jumpy-cursor counter). Only ever taken on the IRQ/test feed
/// path, so IRQ context is safe.
static ELANTECH_STATE: narf_lib::sync::IrqSafeSpinLock<psmouse::ElantechState> =
    narf_lib::sync::IrqSafeSpinLock::new(psmouse::ElantechState::new());
/// Previous Elantech touch slots, for `TouchEvent` Down/Move/Up
/// derivation on the global ring.
static ELANTECH_PREV: narf_lib::sync::IrqSafeSpinLock<[psmouse::ElantechSlot; 5]> =
    narf_lib::sync::IrqSafeSpinLock::new([psmouse::ElantechSlot::new(); 5]);
/// Previous v1 rocker states, for `BTN_FORWARD`/`BTN_BACK` edge
/// emission in `dispatch_elantech_frame` (the MT emitter owns
/// left/right/middle only).
static ELANTECH_PREV_FWD: AtomicBool = AtomicBool::new(false);
static ELANTECH_PREV_BACK: AtomicBool = AtomicBool::new(false);
/// Monotonic tracking ids for the Elantech path (Linux
/// `input_mt_new_trkid`): one id per live slot, fresh on every
/// new contact, so a finger landing on a reused slot never
/// reuses the previous finger's id. Only ever taken on the
/// IRQ/test feed path, so IRQ context is safe.
static ELANTECH_TRACKING: narf_lib::sync::IrqSafeSpinLock<psmouse::Ps2SlotTracking> =
    narf_lib::sync::IrqSafeSpinLock::new(psmouse::Ps2SlotTracking::new());
/// Evdev protocol-B MT emitter for the Elantech pad (5 slots).
/// Created in `init()` once the protocol is known; `None` in
/// tests that only force the protocol (global-ring assertions
/// still run there).
static ELANTECH_MT: narf_lib::sync::IrqSafeSpinLock<Option<MtEvdevState>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
/// Evdev device node for the Elantech trackpoint (Linux
/// `elantech_setup_ps2`: a second input device, "ETPS/2 Elantech
/// TrackPoint", registered only when the pad reports a
/// trackpoint). Registered in `init()`; `None` otherwise.
static ELANTECH_TP_NODE: narf_lib::sync::SharedRegistryLock<Option<Arc<DeviceNode>>> =
    narf_lib::sync::SharedRegistryLock::new(None);
/// Evdev id of the registered trackpoint node, if any (needed
/// to unregister it on re-probe, like `MOUSE_EVDEV_ID`).
static ELANTECH_TP_ID: narf_lib::sync::IrqSafeSpinLock<Option<DeviceId>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
/// Raw pointer cache for lock-free IRQ access to the trackpoint
/// node (same shape as `MOUSE_NODE_PTR`).
static ELANTECH_TP_NODE_PTR: core::sync::atomic::AtomicPtr<DeviceNode> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
/// Last trackpoint button levels (bit0=left, bit1=right,
/// bit2=middle), for edge-only `EV_KEY` emission on the
/// trackpoint node.
static ELANTECH_TP_BTNS: AtomicU8 = AtomicU8::new(0);

/// ForcePad press state for the negotiated Synaptics pad
/// (Linux `priv->press` / `priv->report_press` /
/// `priv->press_start`); updated once per NEWABS packet by the
/// button resolver, reset by `__reset_for_test` / `resume()`.
/// Only ever taken on the IRQ/test feed path, so IRQ context is
/// safe.
static SYNAPTICS_FORCEP: narf_lib::sync::IrqSafeSpinLock<psmouse::SynapticsForcePadState> =
    narf_lib::sync::IrqSafeSpinLock::new(psmouse::SynapticsForcePadState::new());
/// Synaptics AGM decode state (second-contact position + finger
/// count from `w == 2` packets). Only ever taken on the IRQ/test
/// feed path, so IRQ context is safe.
static SYNAPTICS_AGM: narf_lib::sync::IrqSafeSpinLock<psmouse::SynapticsAgmState> =
    narf_lib::sync::IrqSafeSpinLock::new(psmouse::SynapticsAgmState::new());
/// Previous Synaptics semi-MT slots, for `TouchEvent` Down/Move/Up
/// derivation on the global ring.
static SYNAPTICS_PREV: narf_lib::sync::IrqSafeSpinLock<[psmouse::SynapticsMtSlot; 2]> =
    narf_lib::sync::IrqSafeSpinLock::new([psmouse::SynapticsMtSlot::new(); 2]);
/// Monotonic tracking ids for the Synaptics semi-MT path (same
/// Linux `input_mt_new_trkid` rule as the Elantech path); the
/// image-sensor path keeps its ids in `SYNAPTICS_IMAGE_MT`
/// instead. Only ever taken on the IRQ/test feed path, so IRQ
/// context is safe.
static SYNAPTICS_SEMI_MT_TRACKING: narf_lib::sync::IrqSafeSpinLock<psmouse::Ps2SlotTracking> =
    narf_lib::sync::IrqSafeSpinLock::new(psmouse::Ps2SlotTracking::new());
/// Evdev protocol-B MT emitter for the Synaptics pad (2 MT
/// slots, semi-MT for AGM pads, tracked full-MT for
/// image-sensor pads). Created in `init()` for AGM / image-sensor
/// pads; `None` in tests that only force the protocol
/// (global-ring assertions still run there).
static SYNAPTICS_MT: narf_lib::sync::IrqSafeSpinLock<Option<MtEvdevState>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
/// Image-sensor MT tracking state (previous slot positions +
/// tracking ids + next id). Only ever taken on the IRQ/test feed
/// path, so IRQ context is safe.
static SYNAPTICS_IMAGE_MT: narf_lib::sync::IrqSafeSpinLock<psmouse::SynapticsImageMtState> =
    narf_lib::sync::IrqSafeSpinLock::new(psmouse::SynapticsImageMtState::new());
// ── ALPS absolute-mode state ────────────────────────────────────────────────

/// Default protocol for the inert decoder (v3, first-byte check
/// `0x8f/0x8f`, no flags). Only used while ALPS is inactive;
/// [`set_alps_protocol`] replaces it with the negotiated model.
const ALPS_DEFAULT_PROTOCOL: AlpsProtocol = AlpsProtocol {
    version: alps::AlpsVersion::V3,
    byte0: 0x8f,
    mask0: 0x8f,
    flags: 0,
};

/// ALPS IRQ state, held behind one lock. The packet bytes
/// themselves live in [`State::pkt`] (atomics, shared with the
/// 3-byte path); everything ALPS-specific — the decoder's
/// multi-packet state, the evdev MT emitter, the previous
/// TouchEvent slots — lives here.
///
/// Locking: the feed path takes this lock only while ALPS is
/// active, and only to decode a completed packet and compute
/// its output actions. The computed global-ring events are
/// pushed after the lock is dropped (the ring takes its own
/// lock); the evdev dispatch runs under this lock because the
/// MT emitter state lives here. No other code takes this lock
/// while holding a ring or node lock, so the order is acyclic.
#[derive(Debug)]
struct AlpsState {
    /// An ALPS protocol is active (set by
    /// [`set_alps_protocol`], cleared by
    /// [`clear_alps_protocol`] / [`__reset_for_test`]).
    active: bool,
    /// Packet decoder for the negotiated protocol.
    decoder: AlpsDecoder,
    /// Slot-protocol-B evdev emitter (created on activation).
    mt: Option<MtEvdevState>,
    /// Bitmask of TouchEvent slots live in the previous frame.
    prev_slots: u8,
    /// Last reported position per slot (Up events reuse it —
    /// Linux reports no position on a lift).
    prev_pos: [(i32, i32); 4],
    /// Per-device button levels (`PointerButtons` bits:
    /// left/right/middle/forward/back) last reported on each
    /// evdev node — dev1 is the pad, dev2 the trackstick, dev3
    /// the bare mouse. Linux `alps_report_buttons`
    /// (v7.4-rc5) reports each of left/right/middle on the
    /// device that last reported that button pressed, so a
    /// button is pressed on at most one device at a time and a
    /// press on one stream with its release on the other still
    /// produces the release — on the holding device. The
    /// v3/v5 `ts_*` bits and the v6 touchpad buttons are
    /// reported directly on dev2 instead (Linux direct
    /// `input_report_key` calls), so they can coexist with a
    /// pad-held button on dev1. Forward/back live on dev1
    /// only (Linux reports them directly on the pad device).
    dev1_buttons: u8,
    dev2_buttons: u8,
    dev3_buttons: u8,
    /// Merged button bitmask in the previous frame
    /// (`PointerButtons` bits: left/right/middle/forward/back)
    /// — the OR of the three per-device levels above, so the
    /// ring PointerEvent is pushed on change only. Single
    /// merged view for the legacy single-stream ring: a button
    /// pressed on any device reads as pressed here until every
    /// device holding it releases it.
    prev_buttons: u8,
    /// Last reported v1/v2 four-direction-button levels
    /// (`AlpsFields::extra_buttons` bits 0..3 →
    /// `BTN_0..BTN_3`), for evdev edge detection (the ring has
    /// no representation for them).
    prev_extra_buttons: u8,
    /// Stashed 6-byte packet awaiting its 3 interleaved
    /// extension bytes (v2 `ALPS_PS2_INTERLEAVED` only).
    pending_interleaved: Option<[u8; 6]>,
    /// Extension bytes collected so far.
    ext: [u8; 3],
    /// Extension bytes collected (0..3).
    ext_phase: u8,
    /// Collecting interleaved extension bytes.
    extending: bool,
    /// This packet's byte 3 triggered the interleave path, so
    /// the remaining bytes skip the high-bit validation (Linux
    /// `alps_process_byte` checks the interleave before the
    /// validation — the stuffed PS/2 dx/dy bytes may have bit 7
    /// set).
    interleaved_collecting: bool,
    /// The byte at phase 0 started a bare 3-byte PS/2 packet
    /// from the pass-through port (any protocol but v8 — Linux
    /// `alps_process_byte` takes the bare path for any
    /// protocol ≠ V8, with no `ALPS_PASS` requirement — and
    /// only while fully in sync; a v8 first byte cannot be
    /// distinguished from a PS/2 packet's).
    bare_candidate: bool,
    /// Bad packets since the last good one (Linux
    /// `psmouse->out_of_sync_cnt`): incremented on every
    /// `PSMOUSE_BAD_DATA`, cleared by a completed valid
    /// packet. At `resetafter` (below) the parser drops to
    /// the resync state and arms a reconnect request instead
    /// of trusting per-byte resync against persistent garbage.
    out_of_sync_cnt: u8,
    /// A reconnect was requested by the resync threshold
    /// (Linux `alps_reconnect`, via `serio_reconnect`): the
    /// pad is re-probed and re-entered into absolute mode by
    /// task context (`service_alps_reconnect`); the feed keeps
    /// parsing meanwhile, and a good packet cancels the
    /// request (Linux "driver resynced").
    reconnect_pending: bool,
    /// `narf_time::monotonic_ns()` when the interleaved packet
    /// was stashed (Linux `alps_handle_interleaved_ps2` arms a
    /// 20 ms flush timer at `pktcnt == 6`; NARF checks the
    /// deadline lazily — see `feed_byte_alps`).
    stash_ns: u64,
}

impl AlpsState {
    const fn new() -> Self {
        AlpsState {
            active: false,
            decoder: AlpsDecoder::new(ALPS_DEFAULT_PROTOCOL),
            mt: None,
            prev_slots: 0,
            prev_pos: [(0, 0); 4],
            dev1_buttons: 0,
            dev2_buttons: 0,
            dev3_buttons: 0,
            prev_buttons: 0,
            prev_extra_buttons: 0,
            pending_interleaved: None,
            ext: [0; 3],
            ext_phase: 0,
            extending: false,
            interleaved_collecting: false,
            bare_candidate: false,
            out_of_sync_cnt: 0,
            reconnect_pending: false,
            stash_ns: 0,
        }
    }

    /// Bad packets tolerated before the resync threshold trips
    /// (Linux `alps_init`: `resetafter = pktsize * 2` — 12 for
    /// 6-byte packets, 16 for v4's 8-byte packets).
    fn resetafter(&self) -> u8 {
        (self.decoder.packet_len() * 2) as u8
    }

    /// Whether the stashed interleaved packet's 20 ms flush
    /// delay has passed (Linux `alps_handle_interleaved_ps2`
    /// arms `msecs_to_jiffies(20)` at `pktcnt == 6`).
    fn interleaved_flush_due(&self) -> bool {
        self.extending
            && narf_time::monotonic_ns().saturating_sub(self.stash_ns) >= ALPS_INTERLEAVED_FLUSH_NS
    }

    /// Validate one interleaved extension byte as the
    /// reassembled packet byte it is (Linux
    /// `alps_process_byte` keeps the per-byte validation
    /// running on the tail: the tail bytes are packet bytes
    /// 3–5, so the <V5 high-bit rule applies to them).
    /// `pktcnt` is the 1-based count of reassembled packet
    /// bytes collected so far (3 head + extension bytes).
    fn interleaved_tail_valid(&self, pktcnt: usize) -> bool {
        let Some(stashed) = self.pending_interleaved else {
            return false;
        };
        let mut pkt = [0u8; 6];
        pkt[..3].copy_from_slice(&stashed[..3]);
        pkt[3] = self.ext[0] & 0xf7;
        pkt[4] = self.ext[1];
        pkt[5] = self.ext[2];
        self.decoder.is_valid_packet_byte(&pkt, pktcnt)
    }

    /// Record one bad packet (Linux `PSMOUSE_BAD_DATA` in
    /// `psmouse_handle_byte`): count it toward the resync
    /// threshold; at `resetafter` bad packets the parser drops
    /// to the resync state — partial packet and interleaved
    /// state discarded, count cleared — and arms a reconnect
    /// request (Linux `serio_reconnect` → `alps_reconnect`).
    /// The IRQ path never issues the reconnect itself: port
    /// I/O is task-context only.
    fn note_bad_data(&mut self) {
        self.out_of_sync_cnt = self.out_of_sync_cnt.saturating_add(1);
        if self.out_of_sync_cnt >= self.resetafter() {
            self.out_of_sync_cnt = 0;
            self.pending_interleaved = None;
            self.ext = [0; 3];
            self.ext_phase = 0;
            self.extending = false;
            self.interleaved_collecting = false;
            self.bare_candidate = false;
            self.stash_ns = 0;
            self.reconnect_pending = true;
        }
    }

    /// Record one completed valid packet (Linux
    /// `PSMOUSE_FULL_PACKET` in `psmouse_handle_byte`): the
    /// bad-byte count clears and a pending reconnect request
    /// is cancelled — the pad resynced on its own. The packet
    /// counts toward [`narf_input::I8042_MOUSE_PACKET_COUNT`]
    /// like every other protocol's full packet, which is also
    /// how the resync poll ([`resync_with_transport`]) sees
    /// that a polled ALPS packet landed.
    fn note_full_packet(&mut self) {
        self.out_of_sync_cnt = 0;
        self.reconnect_pending = false;
        narf_input::I8042_MOUSE_PACKET_COUNT.fetch_add(1, Ordering::Relaxed);
    }

    fn reset(&mut self) {
        self.active = false;
        self.decoder = AlpsDecoder::new(ALPS_DEFAULT_PROTOCOL);
        self.mt = None;
        self.prev_slots = 0;
        self.prev_pos = [(0, 0); 4];
        self.dev1_buttons = 0;
        self.dev2_buttons = 0;
        self.dev3_buttons = 0;
        self.prev_buttons = 0;
        self.prev_extra_buttons = 0;
        self.pending_interleaved = None;
        self.ext = [0; 3];
        self.ext_phase = 0;
        self.extending = false;
        self.interleaved_collecting = false;
        self.bare_candidate = false;
        self.out_of_sync_cnt = 0;
        self.reconnect_pending = false;
        self.stash_ns = 0;
    }
}

static ALPS: narf_lib::sync::IrqSafeSpinLock<AlpsState> =
    narf_lib::sync::IrqSafeSpinLock::new(AlpsState::new());

/// Interleaved-packet flush delay (Linux
/// `alps_handle_interleaved_ps2`: `msecs_to_jiffies(20)`).
const ALPS_INTERLEAVED_FLUSH_NS: u64 = 20_000_000;

/// A reconnect is being serviced by task context (guards
/// `service_alps_reconnect` against re-entry through
/// `poll()` inside the bring-up).
static ALPS_RECONNECTING: AtomicBool = AtomicBool::new(false);

/// Deliver a stashed interleaved packet whose 20 ms flush
/// delay has passed (Linux `alps_flush_packet`): the tail
/// bytes must be clean or the packet is refused silently —
/// the timer path never reports `BAD_DATA`. Returns the
/// ring events for the caller to push after dropping the
/// ALPS lock.
fn flush_stashed_interleaved(alps: &mut AlpsState) -> AlpsEmit {
    let stashed = alps.pending_interleaved.take().unwrap_or([0; 6]);
    alps.extending = false;
    alps.ext_phase = 0;
    alps.stash_ns = 0;
    STATE.phase.store(0, Ordering::Release);
    let mut out = AlpsEmit::new();
    if (stashed[3] | stashed[4] | stashed[5]) & 0x80 == 0 {
        let decoded = alps.decoder.decode(&stashed);
        emit_decoded(alps, decoded, &mut out);
    }
    out
}

/// Flush a stale stashed interleaved packet (Linux
/// `alps_flush_packet`), for task context: `i8042::poll()`
/// calls this after draining, so a stash whose 20 ms delay
/// passed with no further bytes still delivers. No-op when
/// no packet is stashed or the delay has not passed.
pub(crate) fn flush_stale_alps_interleaved() {
    if !ALPS_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let mut alps = ALPS.lock();
    if !alps.interleaved_flush_due() {
        return;
    }
    let out = flush_stashed_interleaved(&mut alps);
    drop(alps);
    out.push_to_ring();
}

/// Clear a pending ALPS reconnect request without servicing
/// it: any fresh bring-up (`enable_mouse_channel`, called by
/// `init()` / `resume()` / `reprobe()` as well as by the
/// reconnect service itself) supersedes the request.
pub(crate) fn clear_alps_reconnect_request() {
    ALPS.lock().reconnect_pending = false;
}

/// Run the pending ALPS reconnect (Linux `alps_reconnect`:
/// reset + identify + `hw_init`), if the feed armed one.
/// Task context only — the bring-up drives the 8042 ports
/// and must never run from the IRQ feed. Re-running
/// `enable_mouse_channel` is the NARF form of the
/// reset/identify/`hw_init` sequence (what `resume()` does);
/// a pad that no longer answers is deactivated instead of
/// leaving a stale decoder parsing relative bytes. No-op
/// when nothing is pending, and re-entrant-safe: a nested
/// call (via `poll()` inside the bring-up) finds the
/// request already taken.
pub(crate) fn service_alps_reconnect() {
    if !ALPS_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let pending = {
        let mut alps = ALPS.lock();
        core::mem::replace(&mut alps.reconnect_pending, false)
    };
    if !pending {
        return;
    }
    if ALPS_RECONNECTING.swap(true, Ordering::AcqRel) {
        // Another service is already running; re-arm so the
        // request is not lost.
        ALPS.lock().reconnect_pending = true;
        return;
    }
    let reporting_ok = matches!(enable_mouse_channel(true), Ok(true));
    STATE.initialized.store(reporting_ok, Ordering::Release);
    narf_input::I8042_MOUSE_INIT_OK.store(reporting_ok, Ordering::Release);
    ALPS_RECONNECTING.store(false, Ordering::Release);
}

/// Test-only: bad packets since the last good one.
pub fn alps_out_of_sync_cnt_for_test() -> u8 {
    ALPS.lock().out_of_sync_cnt
}

/// Test-only: whether the feed armed a reconnect request.
pub fn alps_reconnect_pending_for_test() -> bool {
    ALPS.lock().reconnect_pending
}

/// Test-only: backdate the interleaved stash timestamp so
/// the 20 ms flush delay is already past, without waiting
/// real time. No-op when no packet is stashed.
#[doc(hidden)]
pub fn __alps_age_stash_for_test() {
    let mut alps = ALPS.lock();
    if alps.extending {
        alps.stash_ns =
            narf_time::monotonic_ns().saturating_sub(ALPS_INTERLEAVED_FLUSH_NS + 1_000_000);
    }
}

/// Whether an ALPS protocol is active (cheap atomic check for
/// the per-byte feed path; the full state lives in [`ALPS`]).
static ALPS_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Activate ALPS absolute mode for a negotiated protocol.
/// `dev_id` is the pad's E7 signature (selects the SS4-Plus
/// v8 multi-finger macros). The packet length becomes 6 (8 for
/// v4) from the next byte; any partial 3-byte packet is
/// discarded. Called once from the probe/negotiation path
/// (after `alps::probe_alps` + `alps::enter_absolute_mode`
/// succeed) and by tests.
pub fn set_alps_protocol(protocol: AlpsProtocol, dev_id: [u8; 3]) {
    STATE.phase.store(0, Ordering::Release);
    let mut alps = ALPS.lock();
    alps.reset();
    alps.active = true;
    alps.decoder = AlpsDecoder::with_dev_id(protocol, dev_id);
    alps.mt = Some(MtEvdevState::new(4));
    ALPS_ACTIVE.store(true, Ordering::Release);
}

/// Deactivate ALPS absolute mode (back to 3-byte packets).
pub fn clear_alps_protocol() {
    STATE.phase.store(0, Ordering::Release);
    ALPS.lock().reset();
    ALPS_ACTIVE.store(false, Ordering::Release);
}

/// The active ALPS protocol, if any.
pub fn alps_protocol() -> Option<AlpsProtocol> {
    if ALPS_ACTIVE.load(Ordering::Acquire) {
        Some(ALPS.lock().decoder.protocol)
    } else {
        None
    }
}

pub fn take_rel_delta() -> (i32, i32) {
    let dx = STATE.rel_dx_acc.swap(0, Ordering::AcqRel);
    let dy = STATE.rel_dy_acc.swap(0, Ordering::AcqRel);
    (dx, dy)
}

/// Take the accumulated wheel deltas since the last call:
/// `(vertical REL_WHEEL, horizontal REL_HWHEEL)`.
pub fn take_wheel_delta() -> (i32, i32) {
    let wheel = STATE.rel_wheel_acc.swap(0, Ordering::AcqRel);
    let hwheel = STATE.rel_hwheel_acc.swap(0, Ordering::AcqRel);
    (wheel, hwheel)
}

pub fn is_initialized() -> bool {
    STATE.initialized.load(Ordering::Acquire)
}

// ── PS/2 wakeup source (issue #2840) ────────────────────────────────────────
//
// Linux `i8042_start` (`drivers/input/serio/i8042.c`, v7.4-rc5)
// marks every serio port wakeup-capable
// (`device_set_wakeup_capable(&serio->dev, true)`); suspend arms
// the ports that may wake (`i8042_pm_suspend`:
// `enable_irq_wake(irq)` where `device_may_wakeup`), resume
// disarms them (`i8042_pm_resume`: `disable_irq_wake(irq)`), and
// every received byte records a wakeup event
// (`psmouse_receive_byte`: `pm_wakeup_event(&serio->dev, 0)`).
// The NARF record is the IRQ-12 vector stashed at routing time
// (`narf_input::I8042_MOUSE_IRQ_VECTOR`, 0 = never routed): a
// non-zero vector is the configured wakeup source, exactly as
// `I2cHidWakeup` (`i2c_hid_pm.rs`, issue #2823) records
// `may_wakeup` + vector for i2c-hid. The keyboard port is out of
// scope here (atkbd wakeup is its own item).

/// IRQ-12 vector currently armed as a wake source (0 = none).
/// The stored vector — not a re-read of the routing atomic —
/// pairs each arm with its own disarm, so a re-route between
/// suspend and resume cannot unbalance the wake depth (same
/// shape as `i2c_hid_pm::WAKE_ARMED`).
static WAKE_ARMED_VECTOR: AtomicU8 = AtomicU8::new(0);

/// Wakeup events recorded on AUX input, this driver's own
/// wakeup-source record (Linux `struct wakeup_source`'s
/// `event_count`): one per AUX byte delivered while a wakeup
/// source is configured. The actual system wake is the armed
/// vector — a delivery on it during the suspend window latches
/// `wakeup_pending` (`narf_interrupts::wake::note_delivery`).
static WAKEUP_EVENTS: AtomicU64 = AtomicU64::new(0);

/// The AUX port's wakeup vector, if IRQ 12 was routed.
pub(crate) fn wakeup_vector() -> Option<u8> {
    match narf_input::I8042_MOUSE_IRQ_VECTOR.load(Ordering::Acquire) {
        0 => None,
        vector => Some(vector),
    }
}

/// Whether the AUX port is a configured wakeup source: IRQ 12
/// was routed, so the port is wakeup-capable. Port-level, as in
/// Linux: `i8042_start` marks the port capable at registration
/// (`device_set_wakeup_capable`), independent of which device —
/// if any — is bound behind it. The suspend hook that calls
/// [`arm_wake_for_suspend`] only runs when a PS/2 device
/// initialised (`i8042::pm_suspend`), so arming stays scoped to
/// present hardware; with no routed IRQ there is nothing to arm.
pub(crate) fn may_wakeup() -> bool {
    wakeup_vector().is_some()
}

/// Arm the AUX wake vector for suspend: Linux's PM core arms
/// wake IRQs at `dpm_suspend_noirq` (`device_wakeup_arm_wake_irqs`
/// for bus devices, `dev_pm_arm_wake_irq` → `enable_irq_wake`).
/// Idempotent — a second arm without a resume in between is a
/// no-op — and best-effort: a vector that cannot arm leaves the
/// device asleep without wake, but suspend itself still succeeds.
/// Called from `i8042::pm_suspend`, after the channels are
/// quiesced.
pub(crate) fn arm_wake_for_suspend() {
    if WAKE_ARMED_VECTOR.load(Ordering::Acquire) != 0 || !may_wakeup() {
        return;
    }
    let Some(vector) = wakeup_vector() else {
        return;
    };
    if narf_interrupts::wake::enable_irq_wake(vector).is_ok() {
        WAKE_ARMED_VECTOR.store(vector, Ordering::Release);
    }
}

/// Undo [`arm_wake_for_suspend`]: `disable_irq_wake` for the
/// vector this suspend armed, and only then — a suspend that
/// never armed (no mouse, no routed IRQ, or an arm that failed)
/// touches nothing, so the wake depth stays balanced. Called
/// from `i8042::pm_resume` before any channel bring-up, as
/// Linux's `i8042_pm_resume` disarms before the controller
/// resume.
pub(crate) fn disarm_wake_after_resume() {
    let vector = WAKE_ARMED_VECTOR.swap(0, Ordering::AcqRel);
    if vector != 0 {
        let _ = narf_interrupts::wake::disable_irq_wake(vector);
    }
}

/// Record one input wakeup event (Linux `pm_wakeup_event` in
/// `psmouse_receive_byte`): called once per AUX byte delivered
/// on IRQ 12 while a wakeup source is configured. No-op without
/// a configured source — Linux's `pm_wakeup_event` is a no-op
/// without an attached source.
pub(crate) fn note_input_wakeup_event() {
    if wakeup_vector().is_some() {
        WAKEUP_EVENTS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Test hook: how many input wakeup events have been recorded.
#[doc(hidden)]
pub fn __wakeup_event_count_for_test() -> u64 {
    WAKEUP_EVENTS.load(Ordering::Acquire)
}

/// Test hook: the vector currently armed as a wake source (0 = none).
#[doc(hidden)]
pub fn __wake_armed_vector_for_test() -> u8 {
    WAKE_ARMED_VECTOR.load(Ordering::Acquire)
}

/// The resume outcome for one reconnect attempt (issue #2840):
/// the pure decision behind [`resume`], fixture-testable
/// without touching the ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResumeOutcome {
    /// Bring-up succeeded and the re-negotiated (hardware,
    /// protocol) pair matches the pre-suspend pair: keep the
    /// existing evdev registration.
    Keep,
    /// Rescan: either the bring-up failed, or it succeeded but
    /// the device re-negotiated a different (hardware, protocol)
    /// pair. Linux fails the reconnect in both cases —
    /// `__psmouse_reconnect` returns -1 on a type mismatch, and
    /// `serio_reconnect_port` disconnects + rescans
    /// (`serio_find_driver`) on any reconnect failure — so the
    /// NARF rescan (re-probe) runs for both. If the rescan's
    /// probe also fails, the mouse is left deactivated, and a
    /// later re-probe can retry.
    Rescan,
}

/// Pure resume decision (issue #2840): `bringup_ok` is whether
/// the channel bring-up (after its retry) reported the device,
/// and the pairs are the pre-suspend and re-negotiated
/// (hardware, protocol).
pub(crate) fn resume_outcome(
    bringup_ok: bool,
    old: (psmouse::PsmouseHardware, psmouse::PsmouseProtocol),
    new: (psmouse::PsmouseHardware, psmouse::PsmouseProtocol),
) -> ResumeOutcome {
    if bringup_ok && old == new {
        ResumeOutcome::Keep
    } else {
        ResumeOutcome::Rescan
    }
}

/// SMBIOS Type-1 manufacturer + product name for the Elantech
/// N24 DMI check (issue #2840). Empty strings when no SMBIOS
/// system table was parsed — the N24 predicate then never
/// matches. Same copy + NUL-trim shape as
/// `drivers/platform/src/intel_hid.rs::read_dmi`.
fn read_system_dmi() -> (String, String) {
    fn smbios_string(bytes: &[u8]) -> String {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).trim().into()
    }
    let mut sys = [narf_firmware_smbios::SmbiosSystem::ZERO];
    if narf_firmware_smbios::copy_system(&mut sys) > 0 {
        (
            smbios_string(&sys[0].manufacturer),
            smbios_string(&sys[0].product_name),
        )
    } else {
        (String::new(), String::new())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InitError {
    Timeout,
}

fn deadline_cycles(ms: u64) -> u64 {
    // `ns_to_cycles` is the calibrated fixed-point scale — 5 ms means
    // 5 ms at the ACTUAL TSC rate, not at a truncated integer GHz, and
    // it floors rather than collapsing to zero before calibration.
    narf_time::now_cycles().saturating_add(narf_time::ns_to_cycles(ms.saturating_mul(1_000_000)))
}

fn wait_input_clear_ms(ms: u64) -> Result<(), InitError> {
    let deadline = deadline_cycles(ms);
    while narf_time::now_cycles() < deadline {
        // SAFETY: 0x64 status read.
        if unsafe { inb(PS2_STATUS) } & STATUS_INPUT_FULL == 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(InitError::Timeout)
}

fn wait_output_ms(ms: u64, aux_reply: bool) -> Option<u8> {
    let deadline = deadline_cycles(ms);
    while narf_time::now_cycles() < deadline {
        // Status and data must be read together, as in the normal receive
        // path. A keyboard byte is never an AUX command reply (a late keyboard
        // BAT or a scancode could otherwise abort mouse probing immediately).
        {
            let _port = crate::i8042::PORT_LOCK.lock();
            if let Some((status, byte)) = crate::i8042::read_byte_locked() {
                let from_aux = status & crate::i8042::STATUS_AUX_DATA != 0;
                if from_aux == aux_reply {
                    return (status & 0xC0 == 0).then_some(byte);
                }
                if !from_aux {
                    crate::i8042::keyboard_byte(byte);
                }
                // Unsolicited AUX bytes during a controller config reply are
                // stale input; negotiation has not selected a decoder yet.
            }
        }
        core::hint::spin_loop();
    }
    None
}

/// Send one byte to the AUX (mouse) device: `0xD4` prefix on the
/// command port, then the byte on the data port. Returns `true`
/// when the device ACKs (`0xFA`) within `MOUSE_REPLY_MS`.
fn aux_send(byte: u8) -> bool {
    // Linux libps2 retries a RESEND response. Each attempt must reissue the
    // i8042 WRITE_AUX prefix; a failed input-buffer wait must not write anyway.
    for _ in 0..3 {
        if wait_input_clear_ms(MOUSE_ACK_MS).is_err() {
            return false;
        }
        // SAFETY: 0xD4 selects AUX for the next data-port write, and the
        // caller owns the controller command exchange during bring-up.
        unsafe {
            outb(PS2_CMD, CMD_WRITE_AUX);
        }
        if wait_input_clear_ms(MOUSE_ACK_MS).is_err() {
            return false;
        }
        // SAFETY: input buffer is empty and WRITE_AUX was accepted above.
        unsafe {
            outb(PS2_DATA, byte);
        }
        match wait_output_ms(
            if byte == psmouse::CMD_RESET {
                1000
            } else {
                MOUSE_ACK_MS
            },
            true,
        ) {
            Some(MOUSE_ACK) => return true,
            Some(0xFE) => continue,
            _ => return false,
        }
    }
    false
}

/// Send a command byte plus one parameter byte to the AUX device
/// (e.g. `0xF3` + rate). Both bytes must ACK.
fn aux_send_param(cmd: u8, param: u8) -> bool {
    aux_send(cmd) && aux_send(param)
}

/// Reset the AUX device: `0xFF`, expect ACK, then BAT (`0xAA`,
/// up to 4 s), then the device-id byte (informational).
/// Restores power-on defaults (3-byte packets, rate 100,
/// reporting disabled).
fn aux_reset() -> bool {
    if !aux_send(psmouse::CMD_RESET) {
        return false;
    }
    if wait_output_ms(MOUSE_BAT_MS, true) != Some(MOUSE_BAT_OK) {
        return false;
    }
    // Device id (0x00 for standard mouse) follows BAT but
    // is informational; don't gate on it.
    let _ = wait_output_ms(MOUSE_REPLY_MS, true);
    true
}

/// `crate::psmouse::Ps2Transport` over the i8042 AUX channel.
/// Used by `psmouse::negotiate_protocol` and
/// `psmouse::synaptics_enable_absolute` during `init()`.
struct AuxTransport;

impl Ps2Transport for AuxTransport {
    fn send(&mut self, byte: u8) -> bool {
        aux_send(byte)
    }

    fn recv(&mut self) -> Option<u8> {
        wait_output_ms(MOUSE_REPLY_MS, true)
    }

    fn sleep_ms(&mut self, ms: u64) {
        // Probe-retry delay: spin on the monotonic clock (the probe
        // runs before the executor exists, so there is no async
        // sleep to await here).
        let deadline = deadline_cycles(ms);
        while narf_time::now_cycles() < deadline {
            core::hint::spin_loop();
        }
    }

    fn reset(&mut self) -> bool {
        aux_reset()
    }
}

/// The PNP/DMI inputs for the Synaptics quirk table (issue
/// #2841; Linux `psmouse_matches_pnp_id` + `dmi_check_system`).
/// Collected once per bring-up in [`enable_mouse_channel`]
/// (init and resume share the path) and threaded into the
/// Synaptics enablement, the rate restore, and the OLPC guard.
/// Both sources are best-effort: no ACPI PNP0F13 node, or no
/// SMBIOS Type 1 record, means the corresponding quirks simply
/// do not match — the pad still comes up unquirked.
struct PsmouseQuirkInputs {
    /// Serio PNP firmware id, Linux-shaped (`"PNP: LEN0033
    /// PNP0f13"`); empty when the AUX port has no ACPI node.
    pnp_firmware_id: String,
    /// SMBIOS Type 1 manufacturer (`DMI_SYS_VENDOR`).
    dmi_sys_vendor: String,
    /// SMBIOS Type 1 product name (`DMI_PRODUCT_NAME`).
    dmi_product_name: String,
    /// SMBIOS Type 1 version (`DMI_PRODUCT_VERSION`).
    dmi_product_version: String,
}

impl PsmouseQuirkInputs {
    /// Read both quirk sources from the firmware tables.
    fn collect() -> Self {
        Self {
            pnp_firmware_id: collect_psmouse_pnp_firmware_id(),
            dmi_sys_vendor: read_dmi_string(|sys| &sys.manufacturer),
            dmi_product_name: read_dmi_string(|sys| &sys.product_name),
            dmi_product_version: read_dmi_string(|sys| &sys.version),
        }
    }

    /// The DMI strings as a `DmiSystem` for the quirk matchers.
    fn dmi(&self) -> DmiSystem<'_> {
        DmiSystem {
            sys_vendor: &self.dmi_sys_vendor,
            product_name: &self.dmi_product_name,
            product_version: &self.dmi_product_version,
        }
    }

    /// OLPC XO detection (Linux `broken_olpc_ec`): absolute mode
    /// stays off on these machines.
    fn is_olpc_xo(&self) -> bool {
        psmouse_quirks::is_olpc_xo(&self.dmi())
    }

    /// The Synaptics report rate for this machine (Toshiba KBC
    /// cap — see `psmouse_quirks::synaptics_effective_rate`).
    fn effective_synaptics_rate(&self, requested_rate: u32) -> u32 {
        psmouse_quirks::synaptics_effective_rate(requested_rate, &self.dmi())
    }
}

/// Linux `pnp_aux_devids` (`drivers/input/serio/i8042-acpipnpio.h`):
/// the PnP IDs the i8042 AUX-port driver binds, matched against every
/// PnP ID of a device (`_HID` and `_CID`) with Linux `compare_pnp_id`.
const PNP_AUX_DEVIDS: &[&str] = &[
    "AUI0200", "FJC6000", "FJC6001", "PNP0f03", "PNP0f0b", "PNP0f0e", "PNP0f12", "PNP0f13",
    "PNP0f19", "PNP0f1c", "SYN0801",
];

/// The serio PNP firmware id of the PS/2 AUX port (Linux
/// `serio->firmware_id`, e.g. `"PNP: LEN0068 PNP0f13"`): the PnP ID
/// list (`_HID` first, then `_CID`) of the ACPI device the i8042
/// AUX-port driver binds, as Linux `i8042_pnp_aux_probe` records it.
/// The device is found the way Linux's pnp core finds it: any of its
/// PnP IDs — usually the `_CID` — matches [`PNP_AUX_DEVIDS`]. On a
/// ThinkPad the TrackPoint/touchpad node is `_HID` `LEN0068` with
/// `_CID` `PNP0F13`, and that `LEN0068` is what the Synaptics /
/// TrackPoint quirk tables key on, so a `_HID`-only `PNP0F13` match
/// would leave the id empty there. Empty when no such node exists
/// (QEMU's DSDT has one, but a device-tree / FDT boot has no ACPI at
/// all).
fn collect_psmouse_pnp_firmware_id() -> String {
    let mut out = String::new();
    narf_aml::for_each_device(|node| {
        if !out.is_empty() {
            return;
        }
        let ids = narf_aml::pnp::pnp_ids(&node.path);
        let is_aux = ids.iter().any(|id| {
            PNP_AUX_DEVIDS
                .iter()
                .any(|want| narf_aml::pnp::compare_pnp_id(id, want))
        });
        if !is_aux {
            return;
        }
        out.push_str("PNP:");
        for id in &ids {
            out.push(' ');
            out.push_str(id);
        }
    });
    out
}

/// One SMBIOS Type 1 string (Linux `dmi_get_system_info`),
/// via the firmware SMBIOS tables (same source as
/// `drivers/platform`'s `read_dmi`). Empty when the tables are
/// not parsed yet or carry no such record.
fn read_dmi_string(pick: impl Fn(&narf_firmware_smbios::SmbiosSystem) -> &[u8; 64]) -> String {
    let mut sys = [narf_firmware_smbios::SmbiosSystem::ZERO];
    if narf_firmware_smbios::copy_system(&mut sys) == 0 {
        return String::new();
    }
    let bytes = pick(&sys[0]);
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().into()
}

/// Re-enable the AUX (mouse) channel: enable AUX, restore the
/// AUX-IRQ config, probe GETID and set defaults, negotiate the
/// protocol, restore the sample rate, attempt Synaptics
/// absolute-mode enablement, activate a negotiated ALPS pad,
/// enable data reporting.
/// Returns whether the mouse is reporting — best effort: a system
/// without a PS/2 mouse returns `false`, not an error. A timeout
/// in the controller-side config exchange is an `Err`, matching
/// `init()`.
///
/// Shared verbatim by `init()` (steps 1-7) and `resume()` (#770):
/// resume re-runs exactly this bring-up instead of a second,
/// drift-prone copy of the sequence. `reconnect` selects the
/// negotiation entry: `false` is a fresh probe
/// ([`psmouse::NegotiateMode::Probe`]), `true` is a resume
/// reconnect ([`psmouse::NegotiateMode::Reconnect`], carrying
/// the machine's DMI for the Elantech N24 cycle — issue #2840).
///
/// Exclusive-access contract (same as `init()`): `i8042::init`
/// already ran and no other agent is driving the 8042 ports
/// concurrently.
fn enable_mouse_channel(reconnect: bool) -> Result<bool, InitError> {
    // A fresh bring-up supersedes any pending ALPS reconnect
    // request (clear it before the step-1 poll below, which
    // would otherwise service it into a nested bring-up).
    clear_alps_reconnect_request();
    // 1. Enable AUX channel.
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: 0x64 cmd.
    unsafe {
        outb(PS2_CMD, CMD_ENABLE_AUX);
    }

    // Drain already pending input before asking the controller for its
    // untagged config response; keyboard input follows the normal decoder.
    crate::i8042::poll();

    // 2. Update config: set AUX_IRQ, clear AUX_DIS.
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: 0x64 cmd write; input buffer drained above so the controller
    // accepts `CMD_READ_CONFIG` (0x20), which queues config byte to 0x60.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_CMD, CMD_READ_CONFIG);
    }
    let mut conf = wait_output_ms(CONFIG_WAIT_MS, false).ok_or(InitError::Timeout)?;
    conf |= CONF_AUX_IRQ;
    conf &= !CONF_AUX_DIS;
    conf |= CONF_KBD_IRQ;
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: 0x64 cmd write; input buffer drained above so `CMD_WRITE_CONFIG`
    // (0x60) is accepted, telling the controller the next 0x60 write is the
    // new config byte.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_CMD, CMD_WRITE_CONFIG);
    }
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: 0x60 data write; input buffer drained above. Delivers the
    // recomputed config byte that the preceding `CMD_WRITE_CONFIG` is awaiting.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_DATA, conf);
    }

    // Linux probes GETID and resets defaults without making a power-on
    // FF/BAT reset a prerequisite. TrackPoint detection can then claim the
    // device before an unnecessary reset or wheel knock changes its state.
    psmouse::set_detected(
        psmouse::PsmouseHardware::Generic,
        psmouse::PsmouseProtocol::Standard,
    );
    clear_alps_protocol();
    if let Err(error) = psmouse::probe_device(&mut AuxTransport) {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  i8042-mouse: device probe failed: {:?}",
            error
        );
        return Ok(false);
    }
    let mut reporting_ok = true;

    // Quirk inputs for steps 4c/4d (issue #2841): the PNP
    // firmware id of the AUX port plus the DMI system strings.
    // Collected once here so init and resume agree; both sources
    // are best-effort (missing tables → no quirks match).
    let quirks = PsmouseQuirkInputs::collect();

    if reporting_ok {
        // 4b. Negotiate the protocol: Synaptics/ALPS/Elantech
        // vendor probes, a reset to defaults, then the
        // IntelliMouse/Explorer knocks (see `crate::psmouse`). On
        // any failure the device stays a 3-byte standard mouse —
        // the packet parser below keys off the negotiated length,
        // so a failed knock can never corrupt the stream. An
        // Elantech match returns before the reset/knocks, with
        // absolute mode already enabled; an ALPS match does the
        // same once `alps_enable_absolute` has entered absolute
        // mode. Clear any stale ALPS activation first: a resume
        // re-probe that fails must deactivate the decoder, not
        // leave it parsing relative bytes as absolute packets.
        clear_alps_protocol();
        // The DMI strings must outlive the negotiation call, so
        // they are read into locals here rather than inside the
        // mode expression.
        let (dmi_vendor, dmi_product) = if reconnect {
            read_system_dmi()
        } else {
            (String::new(), String::new())
        };
        let mode = if reconnect {
            psmouse::NegotiateMode::Reconnect {
                dmi_vendor: &dmi_vendor,
                dmi_product: &dmi_product,
            }
        } else {
            psmouse::NegotiateMode::Probe
        };
        let (hw, proto) = psmouse::negotiate_protocol(&mut AuxTransport, mode);
        psmouse::set_detected(hw, proto);
    }

    if reporting_ok && psmouse::hardware() == psmouse::PsmouseHardware::Synaptics {
        // 4c. Synaptics absolute-mode enablement (see
        // `crate::psmouse`): query, mode set. The detect already
        // ran inside `negotiate_protocol` and is not repeated
        // here (Linux detects once in `psmouse_extensions`;
        // `__synaptics_init` never re-detects). Must run while
        // reporting is still disabled and before the 0xF4
        // enable below. Only attempted on a negotiated Synaptics
        // pad — an Elantech match claims the device outright and
        // must see no further probes. On any failure the pad stays
        // a 3-byte relative mouse — the packet parser keys off the
        // negotiated length, so a failed enablement can never
        // corrupt the stream.
        //
        // OLPC XO (issue #2841): absolute-mode packet spew
        // overloads the EC and keyboard presses get missed, so the
        // pad stays in relative mode (Linux `broken_olpc_ec` in
        // `synaptics_setup_ps2`). The quirk table (min/max,
        // ForcePad / TopButtonPad / Cr-48 flags, Toshiba rate cap)
        // is applied inside the enablement.
        if quirks.is_olpc_xo() {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  i8042-mouse: OLPC XO detected, forcing relative protocol",
            );
        } else {
            match psmouse::synaptics_enable_absolute_with_quirks(
                &mut AuxTransport,
                psmouse::SYNAPTICS_RATE,
                &quirks.pnp_firmware_id,
                &quirks.dmi(),
            ) {
                Ok(hw) => {
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "  i8042-mouse: Synaptics pad: model {:#08x} fw {:#08x} caps {:#08x} mode {:#04x}",
                        hw.model_id, hw.firmware_id, hw.capabilities, hw.mode,
                    );
                    psmouse::set_detected(
                        psmouse::PsmouseHardware::Synaptics,
                        psmouse::PsmouseProtocol::SynapticsAbsolute,
                    );
                    // The IRQ path needs the queried words (AGM /
                    // multifinger) for the `w == 2` decode and the
                    // semi-MT report; `init()` reads them back for
                    // the evdev caps below.
                    psmouse::set_synaptics_info(&hw);
                    STATE.syn_pkt_type.store(
                        psmouse::SynapticsPktType::initial(hw.newabs) as u8,
                        Ordering::Release,
                    );
                }
                Err(e) => {
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "  i8042-mouse: Synaptics enablement failed ({:?}); staying relative",
                        e,
                    );
                }
            }
        }
    }

    if reporting_ok {
        // 4d. Restore rate / resolution / scaling (Linux
        // `psmouse_initialize`, which runs after the protocol is
        // settled — hence after the Synaptics enablement above):
        // the knocks leave the rate at 80, or 40 after the
        // Explorer tilt knock. Best-effort — a missed restore
        // only costs report rate, not correctness.
        // No wire rate set for Elantech or for a negotiated
        // Synaptics absolute pad: Elantech loses register 0x07
        // on v4 hardware (Linux `elantech_set_rate_restore_reg_07`
        // exists for exactly this reason), and for Synaptics the
        // rate is governed by the mode byte — Linux
        // `synaptics_set_rate` clamps to 80 with no `SETRATE`
        // byte on the wire. A relative pad (including a Synaptics
        // pad whose enablement failed) keeps the generic 100 Hz
        // restore. Resolution and 1:1 scaling are restored for
        // every non-Elantech protocol, including Synaptics
        // absolute mode.
        let proto = psmouse::protocol();
        if !matches!(
            proto,
            psmouse::PsmouseProtocol::ElantechV1
                | psmouse::PsmouseProtocol::Elantech
                | psmouse::PsmouseProtocol::SynapticsAbsolute
        ) {
            // Toshiba KBC cap (issue #2841): on a Toshiba machine
            // with a Synaptics pad the restore rate is 40 pps, not
            // 100 — the KBC drops Synaptics data at full rate
            // (Linux `impaired_toshiba_kbc`). Other hardware keeps
            // the 100 pps restore. A Synaptics absolute pad never
            // reaches this wire set — its rate is governed by the
            // mode byte, which the quirk already caps.
            let restore_rate = if psmouse::hardware() == psmouse::PsmouseHardware::Synaptics {
                quirks.effective_synaptics_rate(psmouse::RESTORE_RATE as u32) as u8
            } else {
                psmouse::RESTORE_RATE
            };
            let _ = aux_send_param(psmouse::CMD_SET_RATE, restore_rate);
        }
        if !matches!(
            proto,
            psmouse::PsmouseProtocol::ElantechV1 | psmouse::PsmouseProtocol::Elantech
        ) {
            // Linux restores resolution and 1:1 scaling after protocol probing.
            let _ = aux_send_param(psmouse::CMD_SET_RES, 3);
            let _ = aux_send(psmouse::CMD_SET_SCALE11);
        }
    }

    if reporting_ok
        && psmouse::hardware() == psmouse::PsmouseHardware::Alps
        && matches!(
            psmouse::protocol(),
            psmouse::PsmouseProtocol::Alps | psmouse::PsmouseProtocol::AlpsV4
        )
    {
        // 4e. ALPS absolute-mode activation (see `crate::alps`):
        // the wire work already happened inside
        // `negotiate_protocol` (`alps_enable_absolute`); this arms
        // the IRQ-path decoder with the negotiated model + E7
        // signature, so the next bytes are parsed as absolute
        // packets. The packet length becomes 6 (8 for v4) from the
        // next byte; any partial 3-byte packet is discarded.
        // No-op when negotiation did not return an ALPS protocol
        // (failed enablement falls back to a relative mouse).
        if let Some(info) = psmouse::alps_info() {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  i8042-mouse: ALPS pad: version {} dev {:02x}-{:02x}-{:02x} pktsize {}",
                info.protocol.version.as_str(),
                info.dev_id[0],
                info.dev_id[1],
                info.dev_id[2],
                info.protocol.packet_len(),
            );
            set_alps_protocol(info.protocol, info.dev_id);
        }
    }

    if reporting_ok {
        // 4f. Enable data reporting (0xF4) — ACK. This flips the
        // mouse from "idle" to "actively sending packets" — for a
        // negotiated Synaptics pad, the 6-byte absolute stream.
        if !aux_send(psmouse::CMD_ENABLE) {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  i8042-mouse: ENABLE not acknowledged"
            );
            reporting_ok = false;
        }
    }

    // Bytes that arrived during the probe (e.g. while a probe
    // wait drained the port) are pre-stream garbage in the old
    // framing; drop any partial packet so the first streamed
    // packet starts clean.
    STATE.phase.store(0, Ordering::Release);

    Ok(reporting_ok)
}

/// Bring up the PS/2 mouse channel. Best-effort — most QEMU configs
/// don't expose a PS/2 mouse (USB / virtio-mouse instead), in
/// which case the device-side commands will time out and we
/// proceed without sending PointerEvents.
///
/// # Safety
/// BSP-only at the time of call; assumes `i8042::init` already
/// ran (so the keyboard channel is configured). Concurrent agents
/// driving 0x60/0x64 are forbidden.
pub unsafe fn init() -> Result<(), InitError> {
    if STATE.initialized.load(Ordering::Acquire) {
        return Ok(());
    }

    // 1-4. Enable AUX, probe/negotiate the device, then enable reporting.
    // Shared with `resume()`; see `enable_mouse_channel`.
    if !enable_mouse_channel(false)? {
        return Err(InitError::Timeout);
    }
    STATE.initialized.store(true, Ordering::Release);

    // Register the PS/2 mouse as an evdev device. Capabilities
    // follow the negotiated protocol and the queried hardware:
    // a Synaptics pad in absolute mode advertises the queried
    // min/max (nominal fallback), the queried resolution, fuzz 8
    // when the pad reports reduced filtering, `ABS_TOOL_WIDTH`
    // when it reports palm detection, and only the buttons/tools
    // its capability bits claim (Linux `set_input_params` /
    // `set_abs_position_params`); wheel mice advertise
    // `REL_WHEEL`, Explorer mice add `REL_HWHEEL` (4.0 tilt) plus
    // the 4th/5th buttons (`BTN_SIDE`/`BTN_EXTRA`). A Synaptics
    // or ALPS pad detected by the vendor probes keeps its vendor
    // name; an Elantech pad reports absolute packets (`ABS_X`/
    // `ABS_Y` + protocol-B MT slots) and no relative axes at all.
    let caps = mouse_evdev_caps();
    let (dev_id, node_arc) = ROUTER.register_device(caps);
    MOUSE_NODE_PTR.store(Arc::as_ptr(&node_arc) as *mut DeviceNode, Ordering::Release);
    *MOUSE_EVDEV_NODE.lock() = Some(node_arc);
    *MOUSE_EVDEV_ID.lock() = Some(dev_id);

    // ALPS trackstick (dev2): a DUALPOINT pad gets its own
    // evdev node at init (Linux `alps_init` registers dev2
    // unconditionally for DUALPOINT; allocation failure fails
    // init there — here registration is infallible, so a
    // DUALPOINT pad always has a stick node after `init()`).
    // The bare-mouse node (dev3) is lazy (see
    // `register_alps_dev3`): no model-table pad routes
    // bare packets to it yet, so nothing registers it here.
    if let Some(info) = psmouse::alps_info() {
        if info.protocol.flags & alps::FLAG_DUALPOINT != 0 {
            let caps2 = alps_trackstick_caps(&info);
            let (dev2_id, node2) = ROUTER.register_device(caps2);
            ALPS_DEV2_PTR.store(Arc::as_ptr(&node2) as *mut DeviceNode, Ordering::Release);
            *ALPS_DEV2_NODE.lock() = Some(node2);
            *ALPS_DEV2_ID.lock() = Some(dev2_id);
        }
    }
    // The pass-through guest (trackpoint) gets its own evdev
    // node when the negotiated Synaptics pad carries one (Linux
    // `synaptics_pt_create`); the port's child is a fixed
    // 3-byte standard-protocol stick, open and activated from
    // registration (`Ps2Passthrough::new`). An Elantech stick
    // is registered separately below (`elantech_trackpoint_caps`).
    if let Some(pt_caps) = trackpoint_evdev_caps() {
        let (pt_id, pt_node) = ROUTER.register_device(pt_caps);
        PT_NODE_PTR.store(Arc::as_ptr(&pt_node) as *mut DeviceNode, Ordering::Release);
        *PT_EVDEV_NODE.lock() = Some(pt_node);
        *PT_EVDEV_ID.lock() = Some(pt_id);
    }

    // Second evdev node for the Elantech trackpoint (Linux
    // `elantech_setup_ps2` registers it only when the pad
    // reports a trackpoint); without one, trackpoint packets
    // are consumed without reporting.
    if let Some(info) = psmouse::elantech_info() {
        if info.has_trackpoint {
            let (tp_id, tp_arc) = ROUTER.register_device(elantech_trackpoint_caps());
            ELANTECH_TP_NODE_PTR.store(Arc::as_ptr(&tp_arc) as *mut DeviceNode, Ordering::Release);
            *ELANTECH_TP_NODE.lock() = Some(tp_arc);
            *ELANTECH_TP_ID.lock() = Some(tp_id);
        }
    }

    Ok(())
}

/// Start the recovery worker (issue #2835), which drains the resync and
/// reconnect requests that the IRQ feed path raises and runs the port I/O in
/// task context. Once: a failed re-probe leaves the worker waiting for the
/// next request. Called when IRQ 12 is routed: the worker runs on the CPU
/// that takes the interrupt and moves with it, so that a re-probe never
/// replaces the decoder state under a handler on another CPU. Without a
/// routed interrupt nothing but the boot CPU's poll feeds the decoder.
pub(crate) fn start_recovery_task() {
    if RECOVERY_TASK_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    match wakeup_vector() {
        Some(vector) => {
            // DRIVER_3 (input): recovery is port I/O to this AUX
            // channel plus decoder scalars, in task context.
            narf_interrupts::irq_thread::spawn_irq_thread_in_domain(
                vector,
                recovery_task(),
                narf_lib::id::DomainId::DRIVER_3,
            );
        }
        None => {
            narf_scheduler::spawn_with_spec_in_domain(
                recovery_task(),
                narf_scheduler::TaskSpec::boot_cpu(),
                narf_lib::id::DomainId::DRIVER_3,
            );
        }
    }
}

/// The exact capability set registered by init, also used by publication
/// regression fixtures without touching the controller ports.
pub(crate) fn mouse_evdev_caps() -> DeviceCaps {
    let proto = psmouse::protocol();
    let hw = psmouse::hardware();
    let absolute = proto == psmouse::PsmouseProtocol::SynapticsAbsolute;
    let is_elantech = matches!(
        proto,
        psmouse::PsmouseProtocol::ElantechV1 | psmouse::PsmouseProtocol::Elantech
    );
    let is_alps = matches!(
        proto,
        psmouse::PsmouseProtocol::Alps | psmouse::PsmouseProtocol::AlpsV4
    );
    // The negotiated Elantech info, shared by the button gating
    // below and the absolute-caps block (Linux
    // `elantech_set_input_params` keys the middle button and the
    // buttonpad off the queried hardware).
    let elantech = if is_elantech {
        psmouse::elantech_info()
    } else {
        None
    };
    let mut caps = DeviceCaps::new();
    if absolute {
        caps.set_identity(
            "PS/2 Synaptics TouchPad",
            "isa0060/serio1/input0",
            "",
            narf_input::evdev::InputId::new(narf_input::evdev::bus::I8042, 0x0002, 0x0001, 0),
        );
        caps.add_prop(narf_input::evdev::prop::POINTER);
        // Linux `set_abs_position_params`: the queried min/max
        // (nominal fallback when the pad does not answer), fuzz 8
        // when the pad reports reduced filtering, and the queried
        // resolution.
        let ext_cap_0c = psmouse::synaptics_ext_cap_0c();
        let capabilities = psmouse::synaptics_capabilities();
        let fuzz = if psmouse::syn_cap_reduced_filtering(ext_cap_0c) {
            psmouse::SYN_REDUCED_FILTER_FUZZ
        } else {
            0
        };
        let pos = |min_q: u32, max_q: u32, min_nom: i32, max_nom: i32, res: u32| AxisInfo {
            min: if min_q != 0 { min_q as i32 } else { min_nom },
            max: if max_q != 0 { max_q as i32 } else { max_nom },
            fuzz,
            flat: 0,
            res: res as i32,
        };
        caps.add_abs_info(
            abs::ABS_X,
            pos(
                psmouse::synaptics_x_min(),
                psmouse::synaptics_x_max(),
                psmouse::SYN_X_MIN_NOMINAL,
                psmouse::SYN_X_MAX_NOMINAL,
                psmouse::synaptics_x_res(),
            ),
        );
        caps.add_abs_info(
            abs::ABS_Y,
            pos(
                psmouse::synaptics_y_min(),
                psmouse::synaptics_y_max(),
                psmouse::SYN_Y_MIN_NOMINAL,
                psmouse::SYN_Y_MAX_NOMINAL,
                psmouse::synaptics_y_res(),
            ),
        );
        caps.add_abs_info(
            abs::ABS_PRESSURE,
            AxisInfo {
                min: 0,
                max: 255,
                fuzz: 0,
                flat: 0,
                res: 0,
            },
        );
        // Linux `set_input_params`: clickpads report only the
        // left button; otherwise right, plus middle when the pad
        // claims a middle button.
        let clickpad = psmouse::syn_cap_clickpad(ext_cap_0c);
        caps.add_key(key::BTN_LEFT);
        // Linux `set_input_params`: a ClickPad reports only the
        // left button; otherwise the middle button rides when the
        // pad has one. Forward/back ride when the pad has four
        // buttons or a middle button (the middle-button `w == 2`
        // packets are the scroll source), and `BTN_0+i` ride for
        // each extended button unless they belong to the
        // trackstick. `INPUT_PROP_BUTTONPAD` marks the clickpad;
        // TOPBUTTONPAD needs the PNP-ID match in issue #2841.
        if !clickpad {
            caps.add_key(key::BTN_RIGHT);
            if psmouse::syn_cap_middle_button(capabilities) {
                caps.add_key(key::BTN_MIDDLE);
            }
        }
        caps.add_key(key::BTN_TOUCH);
        caps.add_key(key::BTN_TOOL_FINGER);
        if psmouse::synaptics_has_multifinger(capabilities, ext_cap_0c) {
            caps.add_key(BTN_TOOL_DOUBLETAP);
            caps.add_key(BTN_TOOL_TRIPLETAP);
        }
        if psmouse::syn_cap_four_button(capabilities)
            || psmouse::syn_cap_middle_button(capabilities)
        {
            caps.add_key(key::BTN_FORWARD);
            caps.add_key(key::BTN_BACK);
        }
        if !psmouse::syn_cap_ext_buttons_stick(psmouse::synaptics_ext_cap_10()) {
            for i in 0..psmouse::syn_cap_multi_button_no(psmouse::synaptics_ext_cap()) {
                caps.add_key(key::BTN_0 + i as u16);
            }
        }
        // Palm width (Linux `set_input_params`): the decoded `w`
        // 4..=15 palm width rides `ABS_TOOL_WIDTH` when the pad
        // reports palm detection.
        if psmouse::syn_cap_palm_detect(capabilities) {
            caps.add_abs_info(
                abs::ABS_TOOL_WIDTH,
                AxisInfo {
                    min: 0,
                    max: 15,
                    fuzz: 0,
                    flat: 0,
                    res: 0,
                },
            );
        }
        if clickpad {
            caps.add_prop(prop::BUTTONPAD);
        }
        if psmouse::syn_cap_image_sensor(ext_cap_0c) || psmouse::syn_cap_adv_gesture(ext_cap_0c) {
            // Two MT slots (Linux `set_input_params`): an
            // image-sensor pad gets the tracked full-MT report
            // (`synaptics_report_mt_data`, per-contact
            // `ABS_MT_PRESSURE`, tool keys up to five fingers),
            // an ADV_GESTURE pad the two-slot semi-MT report
            // (`synaptics_report_semi_mt_data`, min/max corners,
            // `ABS_PRESSURE` per frame, no `ABS_MT_PRESSURE`).
            // Both share the slot axes; a pad claiming both bits
            // takes the image-sensor report (Linux checks that bit
            // first).
            let axis = |max: i32| AxisInfo {
                min: 0,
                max,
                fuzz: 0,
                flat: 0,
                res: 0,
            };
            caps.add_abs_info(abs::ABS_MT_SLOT, axis(1));
            caps.add_abs_info(abs::ABS_MT_TRACKING_ID, axis(0xFFFF));
            caps.add_abs_info(
                abs::ABS_MT_POSITION_X,
                pos(
                    psmouse::synaptics_x_min(),
                    psmouse::synaptics_x_max(),
                    psmouse::SYN_X_MIN_NOMINAL,
                    psmouse::SYN_X_MAX_NOMINAL,
                    psmouse::synaptics_x_res(),
                ),
            );
            caps.add_abs_info(
                abs::ABS_MT_POSITION_Y,
                pos(
                    psmouse::synaptics_y_min(),
                    psmouse::synaptics_y_max(),
                    psmouse::SYN_Y_MIN_NOMINAL,
                    psmouse::SYN_Y_MAX_NOMINAL,
                    psmouse::synaptics_y_res(),
                ),
            );
            if psmouse::syn_cap_image_sensor(ext_cap_0c) {
                caps.add_abs_info(
                    abs::ABS_MT_PRESSURE,
                    AxisInfo {
                        min: 0,
                        max: 255,
                        fuzz: 0,
                        flat: 0,
                        res: 0,
                    },
                );
                caps.add_key(BTN_TOOL_QUADTAP);
                caps.add_key(BTN_TOOL_QUINTTAP);
            } else if psmouse::syn_cap_adv_gesture(psmouse::synaptics_ext_cap_0c())
                && psmouse::synaptics_cr48_profile_sensor()
            {
                // Cr-48 profile sensor (issue #2841; Linux
                // `set_input_params`): an AGM pad on a Cr-48
                // reports tracked full-MT, so it advertises
                // per-contact `ABS_MT_PRESSURE` like an
                // image-sensor pad — but no 4th/5th-finger tool
                // keys (those are image-sensor-only in Linux).
                caps.add_abs_info(
                    abs::ABS_MT_PRESSURE,
                    AxisInfo {
                        min: 0,
                        max: 255,
                        fuzz: 0,
                        flat: 0,
                        res: 0,
                    },
                );
            }
            *SYNAPTICS_MT.lock() = Some(MtEvdevState::new(2));
        }
    } else {
        let name = match (hw, proto) {
            (psmouse::PsmouseHardware::Elantech, _) => "PS/2 Elantech TouchPad",
            (psmouse::PsmouseHardware::Synaptics, _) => "PS/2 Synaptics TouchPad",
            (psmouse::PsmouseHardware::Alps, _) => "PS/2 ALPS TouchPad",
            (psmouse::PsmouseHardware::TrackPoint, _) => psmouse::trackpoint_info()
                .map(|info| info.name())
                .unwrap_or("TPPS/2 TrackPoint"),
            (_, psmouse::PsmouseProtocol::IntelliMouse) => "PS/2 Wheel Mouse",
            (_, psmouse::PsmouseProtocol::Explorer | psmouse::PsmouseProtocol::ExplorerTilt) => {
                "PS/2 Explorer Mouse"
            }
            _ => "PS/2 Generic Mouse",
        };
        caps.set_identity(
            name,
            "isa0060/serio1/input0",
            "",
            narf_input::evdev::InputId::new(
                narf_input::evdev::bus::I8042,
                0x0002,
                if hw == psmouse::PsmouseHardware::TrackPoint {
                    0x000a
                } else {
                    0x0001
                },
                psmouse::trackpoint_info()
                    .map(|info| info.firmware as u16)
                    .unwrap_or(0),
            ),
        );
        caps.add_prop(narf_input::evdev::prop::POINTER);
        if hw == psmouse::PsmouseHardware::TrackPoint {
            caps.add_prop(narf_input::evdev::prop::POINTING_STICK);
        }
        if !is_elantech && !is_alps {
            caps.add_rel(rel::REL_X);
            caps.add_rel(rel::REL_Y);
        }
        caps.add_key(key::BTN_LEFT);
        // Right button: a Synaptics pad in relative mode keeps
        // Linux `set_input_params` gating (clickpads report only
        // the left button); an Elantech pad's right button is
        // declared in the `is_elantech` block below (cleared on
        // a v3/v4 buttonpad); other PS/2 mice keep the
        // psmouse-base right button.
        let syn_clickpad = hw == psmouse::PsmouseHardware::Synaptics
            && psmouse::syn_cap_clickpad(psmouse::synaptics_ext_cap_0c());
        if !is_elantech && !syn_clickpad {
            caps.add_key(key::BTN_RIGHT);
        }
        // Middle button: gated on the queried capability — a
        // Synaptics pad in relative mode needs the middle-button
        // bit (and no clickpad); an Elantech pad's middle button
        // is declared in the `is_elantech` block below (only
        // when the model has one); generic, Explorer and
        // TrackPoint mice keep the psmouse-base middle button. A
        // Synaptics pad whose absolute enablement failed never
        // stored its queried words, so it keeps the psmouse-base
        // middle button too (Linux falls back to the base caps
        // when Synaptics init fails).
        let middle = if hw == psmouse::PsmouseHardware::Synaptics {
            psmouse::synaptics_identity() == 0
                || (!syn_clickpad
                    && psmouse::syn_cap_middle_button(psmouse::synaptics_capabilities()))
        } else {
            !is_elantech
        };
        if middle {
            caps.add_key(key::BTN_MIDDLE);
        }
        match proto {
            psmouse::PsmouseProtocol::IntelliMouse => {
                caps.add_rel(rel::REL_WHEEL);
            }
            psmouse::PsmouseProtocol::Explorer => {
                caps.add_rel(rel::REL_WHEEL);
                caps.add_key(key::BTN_SIDE);
                caps.add_key(key::BTN_EXTRA);
            }
            psmouse::PsmouseProtocol::ExplorerTilt => {
                caps.add_rel(rel::REL_WHEEL);
                caps.add_rel(rel::REL_HWHEEL);
                caps.add_key(key::BTN_SIDE);
                caps.add_key(key::BTN_EXTRA);
            }
            psmouse::PsmouseProtocol::Standard => {}
            // Elantech absolute caps are declared in the `is_elantech`
            // block just below (ABS_X/Y + MT slots, no REL axes).
            psmouse::PsmouseProtocol::ElantechV1 | psmouse::PsmouseProtocol::Elantech => {}
            // Synaptics absolute caps are declared in the `absolute`
            // block above (ABS_X/Y + pressure, no REL axes).
            psmouse::PsmouseProtocol::SynapticsAbsolute => {}
            // ALPS absolute caps are declared in the `is_alps`
            // block just below (ABS_X/Y + MT slots, no REL axes).
            psmouse::PsmouseProtocol::Alps | psmouse::PsmouseProtocol::AlpsV4 => {}
        }
        if is_elantech {
            // Absolute axes + protocol-B MT slots, per hardware
            // version (Linux `elantech_set_input_params`): the
            // queried ranges with the default-31 / v4-queried
            // resolution, `BTN_TOOL_QUADTAP` on v2 and v4 only,
            // `INPUT_PROP_SEMI_MT` on v2, pressure/width when the
            // firmware reports them (v4 always), and the v4
            // `ABS_MT_TOUCH_MAJOR` range (`ETP_WMAX_V2 * width`).
            // `ABS_MT_PRESSURE` rides whenever the firmware
            // reports pressure: the feed path emits per-contact
            // pressure for every version, so the caps describe
            // what the driver actually sends (Linux's v2/v3
            // omission reflects its semi-MT reporting, which
            // NARF's unified MT emitter does not share).
            if let Some(info) = elantech {
                let axis = |max: u32| AxisInfo {
                    min: 0,
                    max: max as i32,
                    fuzz: 0,
                    flat: 0,
                    res: 0,
                };
                let axis_x = AxisInfo {
                    min: 0,
                    max: info.x_max as i32,
                    fuzz: 0,
                    flat: 0,
                    res: info.x_res as i32,
                };
                let axis_y = AxisInfo {
                    min: 0,
                    max: info.y_max as i32,
                    fuzz: 0,
                    flat: 0,
                    res: info.y_res as i32,
                };
                caps.add_abs_info(abs::ABS_X, axis_x);
                caps.add_abs_info(abs::ABS_Y, axis_y);
                caps.add_abs_info(abs::ABS_MT_SLOT, axis(4));
                caps.add_abs_info(abs::ABS_MT_TRACKING_ID, axis(0xFFFF));
                caps.add_abs_info(abs::ABS_MT_POSITION_X, axis_x);
                caps.add_abs_info(abs::ABS_MT_POSITION_Y, axis_y);
                // Frame pressure/width (Linux `elantech_set_input_params`,
                // v7.4-rc5): v2/v3 declare `ABS_PRESSURE` /
                // `ABS_TOOL_WIDTH` only when the firmware reports
                // pressure; v4 always declares them (range of
                // pressure and width is the same as v2, "report
                // ABS_PRESSURE, ABS_TOOL_WIDTH for compatibility"),
                // plus `ABS_MT_PRESSURE` and `ABS_MT_TOUCH_MAJOR`
                // (0..15 × the queried width: the firmware reports
                // how many trace lines the finger spans, converted
                // to surface units as protocol B requires).
                if info.hw_version == 4 || info.reports_pressure {
                    let pressure = axis(psmouse::ETP_PMAX_V2);
                    caps.add_abs_info(abs::ABS_PRESSURE, pressure);
                    caps.add_abs_info(abs::ABS_TOOL_WIDTH, axis(psmouse::ETP_WMAX_V2));
                    caps.add_abs_info(abs::ABS_MT_PRESSURE, pressure);
                }
                if info.hw_version == 4 {
                    caps.add_abs_info(
                        abs::ABS_MT_TOUCH_MAJOR,
                        axis(psmouse::ETP_WMAX_V2 * info.width),
                    );
                }
                caps.add_key(key::BTN_TOUCH);
                caps.add_key(key::BTN_TOOL_FINGER);
                caps.add_key(BTN_TOOL_DOUBLETAP);
                caps.add_key(BTN_TOOL_TRIPLETAP);
                // `BTN_TOOL_QUADTAP` only on hw v2 and v4 (Linux
                // `elantech_set_input_params` sets it in `case 2`
                // and `case 4`; v3 has no 4-finger report).
                if info.hw_version == 2 || info.hw_version == 4 {
                    caps.add_key(BTN_TOOL_QUADTAP);
                }
                if info.hw_version == 2 {
                    caps.add_prop(prop::SEMI_MT);
                }
                if info.hw_version >= 3 && info.buttonpad {
                    caps.add_prop(prop::BUTTONPAD);
                }
                // Linux `elantech_set_input_params` (+
                // `elantech_set_buttonpad_prop`, hw v3/v4 only):
                // BTN_RIGHT stays advertised except on a buttonpad
                // (the event stream already maps both buttons to
                // BTN_LEFT there), BTN_MIDDLE only when the model
                // has one, and the v1 rocker keys only on old
                // firmware with the capability bit.
                if !info.buttonpad || info.hw_version < 3 {
                    caps.add_key(key::BTN_RIGHT);
                }
                if info.has_middle_button {
                    caps.add_key(key::BTN_MIDDLE);
                }
                if info.hw_version == 1 && info.fw_version < 0x020000 && info.has_rocker {
                    caps.add_key(key::BTN_FORWARD);
                    caps.add_key(key::BTN_BACK);
                }
                *ELANTECH_MT.lock() = Some(MtEvdevState::new(5));
            } else {
                // No negotiated info (unreachable for a negotiated
                // Elantech protocol); keep the previous keys.
                caps.add_key(key::BTN_RIGHT);
                caps.add_key(key::BTN_MIDDLE);
            }
        }
        if is_alps {
            // Absolute axes + protocol-B MT slots: `ABS_X`/`ABS_Y`
            // span the negotiated version ranges, `ABS_MT_SLOT`
            // spans the 4 decoder slots, and pressure rides
            // `ABS_PRESSURE` (the feed path reports `z` on every
            // frame). The MT emitter itself is created by
            // `set_alps_protocol` in `enable_mouse_channel`.
            // The trackstick gets its own evdev node at init
            // (Linux `alps_init` dev2, `alps_trackstick_caps`);
            // the bare-mouse node is lazy (Linux dev3, see
            // `register_alps_dev3`).
            if let Some(info) = psmouse::alps_info() {
                let axis = |max: i32| AxisInfo {
                    min: 0,
                    max,
                    fuzz: 0,
                    flat: 0,
                    res: 0,
                };
                let xmax = info.protocol.version.x_max();
                let ymax = info.protocol.version.y_max();
                caps.add_abs_info(abs::ABS_X, axis(xmax));
                caps.add_abs_info(abs::ABS_Y, axis(ymax));
                caps.add_abs_info(abs::ABS_MT_SLOT, axis(3));
                caps.add_abs_info(abs::ABS_MT_TRACKING_ID, axis(0xFFFF));
                caps.add_abs_info(abs::ABS_MT_POSITION_X, axis(xmax));
                caps.add_abs_info(abs::ABS_MT_POSITION_Y, axis(ymax));
                caps.add_abs_info(abs::ABS_PRESSURE, axis(255));
                caps.add_key(key::BTN_TOUCH);
                caps.add_key(key::BTN_TOOL_FINGER);
                caps.add_key(BTN_TOOL_DOUBLETAP);
                caps.add_key(BTN_TOOL_TRIPLETAP);
                caps.add_key(BTN_TOOL_QUADTAP);
                // Button classes the emit path reports (Linux
                // `alps_init` caps, `alps.c:3089-3098`, v7.4-rc5):
                // the v1/v2 wheel rides `REL_WHEEL`, front/back
                // ride `BTN_FORWARD`/`BTN_BACK`, and the four
                // direction buttons ride `BTN_0..BTN_3` — each
                // gated on the negotiated protocol flags, so a
                // pad without the hardware does not advertise
                // them. (The trackstick's `REL_X`/`REL_Y` and
                // the `INPUT_PROP_BUTTONPAD` property stay with
                // #2831's separate-device registration.)
                let flags = info.protocol.flags;
                if flags & alps::FLAG_WHEEL != 0 {
                    caps.add_rel(rel::REL_WHEEL);
                }
                if flags & (alps::FLAG_FW_BK_1 | alps::FLAG_FW_BK_2) != 0 {
                    caps.add_key(key::BTN_FORWARD);
                    caps.add_key(key::BTN_BACK);
                }
                if flags & alps::FLAG_FOUR_BUTTONS != 0 {
                    caps.add_key(key::BTN_0);
                    caps.add_key(key::BTN_1);
                    caps.add_key(key::BTN_2);
                    caps.add_key(key::BTN_3);
                }
                // Clickpad (Linux `alps_init`: `INPUT_PROP_BUTTONPAD`
                // when `ALPS_BUTTONPAD`; the flag itself is set by
                // the per-version setup in #2826 — V7 `fw_ver`, V8
                // OTP — so no negotiated pad carries it yet).
                if info.protocol.flags & alps::FLAG_BUTTONPAD != 0 {
                    caps.add_prop(prop::BUTTONPAD);
                }
            }
        }
    }
    caps
}

/// Capability set for the ALPS trackstick device (dev2), also
/// used by publication fixtures without touching the controller
/// ports. Linux `alps_init` (`drivers/input/mouse/alps.c`,
/// v7.4-rc5) for `ALPS_DUALPOINT`: name
/// `"AlpsPS/2 ALPS DualPoint Stick"`, phys `<serio phys>/input1`
/// (the pad node is `input0`), id `BUS_I8042 / 0x0002 /
/// PSMOUSE_ALPS / proto_version`, `REL_X`/`REL_Y` +
/// `BTN_LEFT/RIGHT/MIDDLE`, `ABS_PRESSURE` 0..127 only when
/// `ALPS_DUALPOINT_WITH_PRESSURE`, props
/// `INPUT_PROP_POINTER | INPUT_PROP_POINTING_STICK`.
pub(crate) fn alps_trackstick_caps(info: &psmouse::AlpsInfo) -> DeviceCaps {
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "AlpsPS/2 ALPS DualPoint Stick",
        "isa0060/serio1/input1",
        "",
        narf_input::evdev::InputId::new(
            narf_input::evdev::bus::I8042,
            0x0002,
            PSMOUSE_ALPS_PRODUCT,
            info.protocol.version.code(),
        ),
    );
    caps.add_rel(rel::REL_X);
    caps.add_rel(rel::REL_Y);
    if info.protocol.flags & alps::FLAG_DUALPOINT_WITH_PRESSURE != 0 {
        caps.add_abs_info(
            abs::ABS_PRESSURE,
            AxisInfo {
                min: 0,
                max: 127,
                fuzz: 0,
                flat: 0,
                res: 0,
            },
        );
    }
    caps.add_key(key::BTN_LEFT);
    caps.add_key(key::BTN_RIGHT);
    caps.add_key(key::BTN_MIDDLE);
    caps.add_prop(prop::POINTER);
    caps.add_prop(prop::POINTING_STICK);
    caps
}

/// Capability set for the ALPS bare PS/2 mouse device (dev3),
/// also used by publication fixtures. Linux
/// `alps_do_register_bare_ps2_mouse` (`alps.c`, v7.4-rc5): name
/// `"PS/2 ALPS Mouse"`, phys `<serio phys>/input2` when a
/// trackstick device exists else `input1`, id `BUS_I8042 /
/// 0x0002 / PSMOUSE_PS2 / 0x0000`, `REL_X`/`REL_Y` +
/// `BTN_LEFT/RIGHT/MIDDLE`, prop `INPUT_PROP_POINTER`.
pub(crate) fn alps_bare_mouse_caps(has_trackstick: bool) -> DeviceCaps {
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "PS/2 ALPS Mouse",
        if has_trackstick {
            "isa0060/serio1/input2"
        } else {
            "isa0060/serio1/input1"
        },
        "",
        narf_input::evdev::InputId::new(
            narf_input::evdev::bus::I8042,
            0x0002,
            PSMOUSE_PS2_PRODUCT,
            0,
        ),
    );
    caps.add_rel(rel::REL_X);
    caps.add_rel(rel::REL_Y);
    caps.add_key(key::BTN_LEFT);
    caps.add_key(key::BTN_RIGHT);
    caps.add_key(key::BTN_MIDDLE);
    caps.add_prop(prop::POINTER);
    caps
}

/// Capability set for the Elantech trackpoint's second evdev
/// node (Linux `elantech_setup_ps2`, v7.4-rc5): "ETPS/2 Elantech
/// TrackPoint" on `.../input1`, bus I8042, vendor 0x0002,
/// product `PSMOUSE_ELANTECH`, `EV_KEY` + `EV_REL` with
/// `REL_X`/`REL_Y` and `BTN_LEFT`/`BTN_MIDDLE`/`BTN_RIGHT`,
/// properties `POINTER` + `POINTING_STICK`.
pub(crate) fn elantech_trackpoint_caps() -> DeviceCaps {
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "ETPS/2 Elantech TrackPoint",
        "isa0060/serio1/input1",
        "",
        narf_input::evdev::InputId::new(
            narf_input::evdev::bus::I8042,
            0x0002,
            psmouse::PSMOUSE_ELANTECH_PRODUCT,
            0,
        ),
    );
    caps.add_prop(narf_input::evdev::prop::POINTER);
    caps.add_prop(narf_input::evdev::prop::POINTING_STICK);
    caps.add_rel(rel::REL_X);
    caps.add_rel(rel::REL_Y);
    caps.add_key(key::BTN_LEFT);
    caps.add_key(key::BTN_MIDDLE);
    caps.add_key(key::BTN_RIGHT);
    caps
}

// ── Device power management (#770) ─────────────────────────────
//
// The mouse channel is covered by the single "i8042" device-PM
// entry registered by `crate::i8042`; `i8042::pm_resume` calls
// this after re-enabling the keyboard channel.
//
// Resume: drop any partial packet + stale relative deltas (motion +
// wheel — the controller reset below means pre-suspend bytes will
// never complete — a split packet would otherwise wedge the phase
// machine or inject a stale jump), reset the button edge tracker
// (the reset leaves all buttons up; a button still held after
// resume must re-emit its press edge), then re-run the channel
// bring-up `init()` used. No-op when the mouse never
// initialised; the evdev node is NOT re-registered — unless the
// re-negotiated protocol changed (issue #2840), in which case
// the node IS re-registered by the rescan, with the new
// protocol's capabilities.

/// Re-enable the AUX channel after suspend. No-op when the mouse
/// never initialised.
///
/// Resume re-runs the channel bring-up `init()` used — including
/// the vendor negotiation, so a negotiated ALPS pad is re-probed
/// and re-entered into absolute mode (Linux `alps_reconnect`),
/// and a pad that no longer answers is deactivated instead of
/// leaving a stale decoder parsing relative bytes.
///
/// Issue #2840 (Linux `psmouse-base.c` / `serio.c` /
/// `elantech.c`, v7.4-rc5) completes the resume in four ways:
/// * Protocol-change check: the pre-suspend (hardware, protocol)
///   pair is snapshotted and compared after the bring-up. A
///   mismatch fails the reconnect (Linux `__psmouse_reconnect`:
///   re-negotiated type != old type → `rc = -1`), and the resume
///   falls back to a full rescan — here [`reprobe`], which drops
///   the stale evdev registration and re-runs `init()`, so the
///   node is re-registered with the new protocol's capabilities
///   instead of silently keeping the old ones.
/// * Reconnect retry: a failed bring-up is retried once, the
///   synchronous analogue of Linux `serio_resume` queuing a full
///   reconnect to kseriod after a failed fast reconnect; the
///   rescan below is the last attempt. At most three bring-up
///   attempts total (attempt + retry + rescan's `init()`).
/// * N24 cycle: the bring-up runs as a reconnect negotiation,
///   so an Elantech pad on a matching DMI machine gets the
///   disable/enable cycle before absolute-mode re-entry (Linux
///   `elantech_reconnect`).
/// * Wakeup: the IRQ-12 wake arm is undone by
///   `i8042::pm_resume` before this runs (Linux
///   `i8042_pm_resume`: `disable_irq_wake`); see
///   [`arm_wake_for_suspend`] / [`disarm_wake_after_resume`].
pub(crate) fn resume() {
    STATE.phase.store(0, Ordering::Release);
    STATE.rel_dx_acc.store(0, Ordering::Release);
    STATE.rel_dy_acc.store(0, Ordering::Release);
    STATE.rel_wheel_acc.store(0, Ordering::Release);
    STATE.rel_hwheel_acc.store(0, Ordering::Release);
    STATE.prev_buttons.store(0, Ordering::Release);
    STATE.syn_prev_buttons.store(0, Ordering::Release);
    STATE.syn_scroll.store(0, Ordering::Release);
    *SYNAPTICS_FORCEP.lock() = psmouse::SynapticsForcePadState::new();
    STATE.prev_abs_px.store(i32::MIN, Ordering::Release);
    STATE.prev_abs_py.store(i32::MIN, Ordering::Release);
    STATE.touch_pressed.store(false, Ordering::Release);
    STATE.syn_pkt_type.store(0, Ordering::Release);
    // Same for the pass-through guest: a half-assembled guest
    // packet and any held-button edge state are stale across
    // suspend, exactly like the main mouse's phase/delta/button
    // state above (the node registration itself survives unless
    // the rescan below re-probes).
    PT_PORT.lock().reset();
    PT_REL_DX.store(0, Ordering::Release);
    PT_REL_DY.store(0, Ordering::Release);
    PT_PREV_BUTTONS.store(0, Ordering::Release);
    // A resume re-probes the device, so any pending recovery
    // request is stale — the fresh bring-up supersedes it.
    reset_recovery_state();
    if MOUSE_NODE_PTR.load(Ordering::Acquire).is_null() {
        return;
    }
    let old = (psmouse::hardware(), psmouse::protocol());
    let mut reporting_ok = matches!(enable_mouse_channel(true), Ok(true));
    if !reporting_ok {
        // Reconnect retry (issue #2840): one immediate second
        // attempt — the synchronous analogue of Linux's deferred
        // kseriod reconnect (`serio_resume` queues
        // `SERIO_RECONNECT_PORT` after a failed fast reconnect).
        reporting_ok = matches!(enable_mouse_channel(true), Ok(true));
    }
    if resume_outcome(
        reporting_ok,
        old,
        (psmouse::hardware(), psmouse::protocol()),
    ) == ResumeOutcome::Rescan
    {
        // Full rescan (issue #2840): drop the stale evdev
        // registration and re-run `init()`, which re-registers
        // the node with the re-negotiated protocol's
        // capabilities. A rescan whose probe fails leaves the
        // mouse deactivated (no node, `initialized` clear), so a
        // later re-probe can retry. At most three bring-up
        // attempts total (attempt + retry + rescan's `init()`).
        // SAFETY: same exclusive-port-ownership contract as
        // `init()` — the device-PM resume path runs on the boot
        // CPU with other CPUs quiesced and interrupts gated
        // (see `i8042::pm_resume`).
        reporting_ok = unsafe { reprobe() }.is_ok();
    }
    STATE.initialized.store(reporting_ok, Ordering::Release);
    narf_input::I8042_MOUSE_INIT_OK.store(reporting_ok, Ordering::Release);
}

/// Return the evdev `DeviceNode` for the PS/2 mouse if registered.
pub fn mouse_evdev_node() -> Option<Arc<DeviceNode>> {
    MOUSE_EVDEV_NODE.lock().clone()
}

/// Return the evdev `DeviceNode` for the pass-through guest
/// (trackpoint) if registered.
pub fn trackpoint_evdev_node() -> Option<Arc<DeviceNode>> {
    PT_EVDEV_NODE.lock().clone()
}

/// The capability set for the pass-through guest's evdev node,
/// when the negotiated Synaptics pad carries a stick — `None`
/// otherwise. The node is the pad's second input device (Linux
/// `synaptics_pt_create` registers the serio port whose child
/// psmouse owns the input device): "TPPS/2 TrackPoint" (the
/// generic guest name — NARF does not probe the guest, so no
/// per-vendor name), phys `isa0060/serio1/input1`, product
/// `0x000a` (`PSMOUSE_TRACKPOINT`, the value the standalone
/// TrackPoint node already uses), `REL_X`/`REL_Y` +
/// `BTN_LEFT`/`BTN_RIGHT`/`BTN_MIDDLE`, `POINTER` +
/// `POINTING_STICK`.
///
/// An Elantech stick does NOT use this node: it is registered
/// separately by [`elantech_trackpoint_caps`] ("ETPS/2 Elantech
/// TrackPoint", product `0x000e`), so a pad never ends up with
/// two nodes of the same identity.
pub(crate) fn trackpoint_evdev_caps() -> Option<DeviceCaps> {
    let proto = psmouse::protocol();
    if proto != psmouse::PsmouseProtocol::SynapticsAbsolute
        || !psmouse::syn_cap_pass_through(psmouse::synaptics_capabilities())
    {
        return None;
    }
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "TPPS/2 TrackPoint",
        "isa0060/serio1/input1",
        "",
        narf_input::evdev::InputId::new(narf_input::evdev::bus::I8042, 0x0002, 0x000a, 0),
    );
    caps.add_prop(prop::POINTER);
    caps.add_prop(prop::POINTING_STICK);
    caps.add_rel(rel::REL_X);
    caps.add_rel(rel::REL_Y);
    caps.add_key(key::BTN_LEFT);
    caps.add_key(key::BTN_RIGHT);
    caps.add_key(key::BTN_MIDDLE);
    Some(caps)
}

/// Unregister the stale mouse node (if any) and clear the probe
/// state, so a fresh `init()` re-probes the AUX channel. Shared
/// by `reprobe()` and the test hook below — this is the half of
/// re-probe that does not touch the I/O ports.
fn drop_stale_registration() {
    {
        let _dev3 = ALPS_DEV3_NODE.lock();
        REGISTRATIONS_ENDED.fetch_add(1, Ordering::AcqRel);
    }
    // Linux `serio_pause_rx` before `serio->drv` goes: unpublish the nodes,
    // then wait for a handler on another CPU that may still use one.
    for node in [
        &MOUSE_NODE_PTR,
        &ALPS_DEV2_PTR,
        &ALPS_DEV3_PTR,
        &PT_NODE_PTR,
        &ELANTECH_TP_NODE_PTR,
    ] {
        node.swap(core::ptr::null_mut(), Ordering::SeqCst);
    }
    crate::i8042::synchronize_port_irqs();
    let id = MOUSE_EVDEV_ID.lock().take();
    if let Some(id) = id {
        ROUTER.unregister_device(id);
    }
    *MOUSE_EVDEV_NODE.lock() = None;
    // The ALPS secondary nodes are part of the same
    // registration: a re-probe that re-negotiates a different
    // (or no) ALPS pad must not leave a stale stick/bare-mouse
    // node behind (Linux `alps_disconnect` unregisters dev2/dev3).
    let taken_id = ALPS_DEV2_ID.lock().take();
    if let Some(id) = taken_id {
        ROUTER.unregister_device(id);
    }
    *ALPS_DEV2_NODE.lock() = None;
    let (taken_id, taken_node) = {
        let mut node = ALPS_DEV3_NODE.lock();
        let id = ALPS_DEV3_ID.lock().take();
        (id, node.take())
    };
    if let Some(id) = taken_id {
        ROUTER.unregister_device(id);
    }
    drop(taken_node);
    ALPS_DEV3_PENDING.store(false, Ordering::Release);
    // The trackpoint node rides the same re-probe cycle: a fresh
    // `init()` re-registers it when the renegotiated pad still
    // carries a stick, and the port forgets any half-assembled
    // guest packet with it.
    let taken_id = PT_EVDEV_ID.lock().take();
    if let Some(id) = taken_id {
        ROUTER.unregister_device(id);
    }
    *PT_EVDEV_NODE.lock() = None;
    PT_PORT.lock().reset();
    PT_REL_DX.store(0, Ordering::Release);
    PT_REL_DY.store(0, Ordering::Release);
    PT_PREV_BUTTONS.store(0, Ordering::Release);
    // The trackpoint is a second registration on the same
    // channel; a stale one must go with the pad node, or a
    // re-probe would leave two trackpoint nodes behind.
    let taken_id = ELANTECH_TP_ID.lock().take();
    if let Some(id) = taken_id {
        ROUTER.unregister_device(id);
    }
    *ELANTECH_TP_NODE.lock() = None;
    ELANTECH_TP_BTNS.store(0, Ordering::Release);
    // A power-cycled mouse forgets any half-assembled packet and
    // any accumulated delta; the fresh probe starts clean.
    STATE.phase.store(0, Ordering::Release);
    STATE.rel_dx_acc.store(0, Ordering::Release);
    STATE.rel_dy_acc.store(0, Ordering::Release);
    STATE.rel_wheel_acc.store(0, Ordering::Release);
    STATE.rel_hwheel_acc.store(0, Ordering::Release);
    STATE.prev_buttons.store(0, Ordering::Release);
    STATE.syn_prev_buttons.store(0, Ordering::Release);
    STATE.syn_scroll.store(0, Ordering::Release);
    *SYNAPTICS_FORCEP.lock() = psmouse::SynapticsForcePadState::new();
    STATE.initialized.store(false, Ordering::Release);
    reset_recovery_state();
}

/// Re-probe the PS/2 mouse (AUX) channel after boot (issue
/// #771). Same shape as the keyboard hook in `i8042::reprobe`:
/// unregister the stale evdev node first, then re-run the full
/// `init()` probe, which registers a fresh node on success. A
/// failed probe leaves no node behind and leaves `initialized`
/// clear, so a later re-probe can retry.
///
/// # Safety
/// Same contract as `init()`: no other agent concurrently
/// driving the 8042 ports; call from task context, never IRQ
/// context. IRQ 12 is already routed, so a packet byte arriving
/// mid-probe may be consumed by a probe wait (failing that
/// probe step) or decoded normally by the IRQ handler.
pub unsafe fn reprobe() -> Result<(), InitError> {
    drop_stale_registration();
    // SAFETY: same exclusive-port-ownership contract as `init`;
    // the caller upholds it.
    unsafe { init() }?;
    start_recovery_task();
    Ok(())
}

/// Test hook: seed a mouse registration the way `init()` does,
/// so fixtures can exercise the re-probe bookkeeping without
/// touching the I/O ports.
#[doc(hidden)]
pub fn __seed_mouse_registration_for_test(id: DeviceId, node: Arc<DeviceNode>) {
    MOUSE_NODE_PTR.store(Arc::as_ptr(&node) as *mut DeviceNode, Ordering::Release);
    *MOUSE_EVDEV_NODE.lock() = Some(node);
    *MOUSE_EVDEV_ID.lock() = Some(id);
}

/// Test hook: seed a trackpoint registration the way `init()`
/// does (mirrors the mouse hook above).
#[doc(hidden)]
pub fn __seed_pt_registration_for_test(id: DeviceId, node: Arc<DeviceNode>) {
    PT_NODE_PTR.store(Arc::as_ptr(&node) as *mut DeviceNode, Ordering::Release);
    *PT_EVDEV_NODE.lock() = Some(node);
    *PT_EVDEV_ID.lock() = Some(id);
}

/// Test hook: run exactly the unregister half of `reprobe()`.
#[doc(hidden)]
pub fn __drop_stale_mouse_registration_for_test() {
    drop_stale_registration();
}

// ── Error recovery worker (issue #2835) ─────────────────────────────────────

/// One polled packet for the resync validation (Linux
/// `psmouse_resync`: `psmouse->poll()` + feed the reply through
/// the protocol handler). Sends `0xEB`, reads one packet, and
/// feeds each byte through the decoder directly — bypassing the
/// BAT/stale prelude in [`feed_byte`], exactly as Linux feeds
/// the poll reply through the protocol handler rather than
/// `psmouse_receive_byte`. A full packet must land for the poll
/// to count. `false` when the device does not answer (a reset
/// device answers short) or the packet is bad.
///
/// An active ALPS pad polls through Linux `alps_poll`
/// ([`psmouse::alps_poll`]): the pass-through bracket on
/// `ALPS_PASS` models, the first-byte check against the
/// negotiated model, and the trackstick re-poll when the byte
/// that lost sync looked like a trackstick packet. The polled
/// packet is then fed like any other.
fn poll_packet<T: Ps2Transport>(t: &mut T) -> bool {
    if let Some(protocol) = alps_protocol() {
        let badbyte = RECOVERY.lock().badbyte;
        let mut packet = [0u8; 8];
        if !psmouse::alps_poll(t, protocol, badbyte, &mut packet) {
            return false;
        }
        for &byte in &packet[..protocol.packet_len()] {
            feed_byte_inner(byte);
        }
        return true;
    }
    if !t.send(psmouse::CMD_POLL) {
        return false;
    }
    let len = psmouse::packet_len();
    for _ in 0..len {
        match t.recv() {
            Some(byte) => feed_byte_inner(byte),
            None => return false,
        }
    }
    true
}

/// The resync sequence (Linux `psmouse_resync`), over any
/// transport so fixtures can drive it with canned replies; the
/// worker below passes the real AUX transport.
///
/// 1. DISABLE (Linux `ps2_sendbyte`, no long ACK wait — NARF's
///    transport waits up to 200 ms for the ACK where Linux
///    waits 20 ms; same outcome, slower on a mouse that is
///    mid-packet, and the transport owns its timeout).
///    A missed ACK fails the resync unless this is the third
///    or later resync and the device never ACKed disable
///    (the ALPS quirk — see `PsmouseRecovery`).
/// 2. Poll + validate: one packet must decode.
/// 3. Re-enable, up to 5 attempts, 200 ms apart — even when the
///    poll failed, otherwise the mouse may be left disabled.
///
/// Returns `true` when the protocol re-validated and the device
/// is streaming again. On `false` the caller reconnects.
/// A stale request (state no longer `Resyncing` — another path
/// already recovered the device) succeeds trivially.
pub(crate) async fn resync_with_transport<T: Ps2Transport>(t: &mut T) -> bool {
    {
        let mut recovery = RECOVERY.lock();
        if recovery.state != psmouse::PsmouseState::Resyncing {
            return true;
        }
        recovery.num_resyncs += 1;
    }
    let disable_acked = t.send(psmouse::CMD_DISABLE);
    let mut failed = false;
    {
        let mut recovery = RECOVERY.lock();
        if disable_acked {
            recovery.acks_disable_command = true;
        } else if recovery.disable_ack_failed() {
            failed = true;
        }
    }
    if !failed {
        drop_partial_packet();
        BAT_PENDING.store(false, Ordering::Release);
        let before = narf_input::I8042_MOUSE_PACKET_COUNT.load(Ordering::Acquire);
        let polled = poll_packet(t);
        let after = narf_input::I8042_MOUSE_PACKET_COUNT.load(Ordering::Acquire);
        if !polled || after <= before {
            failed = true;
        }
    }
    let mut enabled = false;
    for _ in 0..psmouse::PSMOUSE_RESYNC_ENABLE_TRIES {
        if t.send(psmouse::CMD_ENABLE) {
            enabled = true;
            break;
        }
        narf_time::sleep_ms(psmouse::PSMOUSE_RESYNC_ENABLE_DELAY_MS).await;
    }
    if !enabled {
        failed = true;
    }
    let mut recovery = RECOVERY.lock();
    if failed {
        recovery.resync_failed();
        false
    } else {
        recovery.resync_succeeded();
        true
    }
}

/// The reconnect sequence (Linux `serio_reconnect()` →
/// `__psmouse_reconnect`: reset + probe + re-detect, failing
/// when the device changed type). NARF's equivalent is the
/// full re-probe (`reprobe()`, issue #771): drop the stale
/// registration and re-run `init()`, which re-negotiates from
/// scratch and accepts a changed protocol — strictly more
/// capable than Linux's same-type check, and the same path
/// `resume()` already relies on. Best-effort: a failed probe
/// leaves no node behind and the state at `Ignore`, so a later
/// manual re-probe can retry.
fn reconnect_channel() {
    // Drain any request raised while a resync was running
    // (e.g. a BAT pair in the polled packet) — this reconnect
    // covers it.
    let _ = take_recovery_request();
    use core::fmt::Write as _;
    // SAFETY: task context, never IRQ context; the worker is
    // the only agent driving the 8042 ports during recovery,
    // and `reprobe` documents the same contract.
    let ok = unsafe { reprobe() }.is_ok();
    {
        let mut recovery = RECOVERY.lock();
        if ok {
            recovery.set_state(psmouse::PsmouseState::Activated);
        } else {
            recovery.set_state(psmouse::PsmouseState::Ignore);
        }
    }
    let _ = writeln!(
        narf_console::Writer,
        "  i8042-mouse: reconnect {}",
        if ok { "succeeded" } else { "failed" },
    );
}

/// Resolves when the feed path has left the worker something to do.
async fn work_queued() {
    core::future::poll_fn(|cx| {
        WORKER.set(cx.waker());
        if ALPS_DEV3_PENDING.load(Ordering::Acquire)
            || RECOVERY_REQUEST.load(Ordering::Acquire) != 0
        {
            core::task::Poll::Ready(())
        } else {
            core::task::Poll::Pending
        }
    })
    .await;
}

/// Recovery worker (issue #2835): takes the requests the IRQ
/// feed path raises and runs the port I/O in task context —
/// the IRQ path never touches the ports (Linux `psmouse_resync`
/// runs as a workqueue item, `serio_reconnect` from process
/// context, for the same reason).
///
/// * Resync → `resync_with_transport` on the AUX channel; on
///   failure fall through to the reconnect, as Linux does
///   (`psmouse_resync` failure arm issues the reconnect).
/// * Reconnect → `reconnect_channel` (full re-probe).
///
/// It also registers the bare PS/2 mouse behind an ALPS pad
/// ([`register_alps_dev3`]).
///
/// The feed path wakes it for each request, as `queue_work` and
/// `schedule_work` start the work in Linux. A quiet device costs
/// it nothing.
async fn recovery_task() {
    loop {
        work_queued().await;
        register_alps_dev3();
        match take_recovery_request() {
            0 => {}
            1 => {
                if !resync_with_transport(&mut AuxTransport).await {
                    reconnect_channel();
                }
            }
            _ => reconnect_channel(),
        }
    }
}

/// Route a decoded packet (`dx`/`dy` motion, wheel deltas, full
/// button state) to the evdev node as one frame. Button `EV_KEY`
/// events are emitted only on press/release edges (compared against
/// `STATE.prev_buttons`) so a held button isn't re-reported every
/// packet. Without this the compositor saw motion but never clicks.
fn dispatch_packet_to_evdev(dx: i32, dy: i32, wheel: i32, hwheel: i32, buttons: PointerButtons) {
    let raw = MOUSE_NODE_PTR.load(Ordering::Acquire);
    if raw.is_null() {
        return;
    }
    // SAFETY: `raw` is the `Arc::as_ptr` of the node stored once in `init()`
    // before IRQ 12 is armed; the Arc is held alive in `MOUSE_EVDEV_NODE`,
    // so the pointee outlives this borrow. Non-null checked just above.
    let node_ref: &DeviceNode = unsafe { &*raw };

    // bit0 left, bit1 right, bit2 middle, bit3 side/4th, bit4 extra/5th.
    let mut cur_btn = 0u8;
    if buttons.contains(PointerButtons::LEFT) {
        cur_btn |= 0x01;
    }
    if buttons.contains(PointerButtons::RIGHT) {
        cur_btn |= 0x02;
    }
    if buttons.contains(PointerButtons::MIDDLE) {
        cur_btn |= 0x04;
    }
    if buttons.contains(PointerButtons::SIDE) {
        cur_btn |= 0x08;
    }
    if buttons.contains(PointerButtons::EXTRA) {
        cur_btn |= 0x10;
    }
    let prev_btn = STATE.prev_buttons.swap(cur_btn, Ordering::AcqRel);
    let changed = cur_btn ^ prev_btn;
    let mut changes: [(u16, bool); 5] = [(0, false); 5];
    let mut n = 0;
    if changed & 0x01 != 0 {
        changes[n] = (key::BTN_LEFT, cur_btn & 0x01 != 0);
        n += 1;
    }
    if changed & 0x02 != 0 {
        changes[n] = (key::BTN_RIGHT, cur_btn & 0x02 != 0);
        n += 1;
    }
    if changed & 0x04 != 0 {
        changes[n] = (key::BTN_MIDDLE, cur_btn & 0x04 != 0);
        n += 1;
    }
    if changed & 0x08 != 0 {
        changes[n] = (key::BTN_SIDE, cur_btn & 0x08 != 0);
        n += 1;
    }
    if changed & 0x10 != 0 {
        changes[n] = (key::BTN_EXTRA, cur_btn & 0x10 != 0);
        n += 1;
    }
    dispatch_pointer_wheel_to_node(node_ref, dx, dy, wheel, hwheel, &changes[..n]);
}

/// Edge-tracked button changes for one resolved Synaptics
/// packet (Linux `synaptics_report_buttons`): left, right,
/// middle, forward(up), back(down), and the extended buttons
/// (`BTN_0+i` from `ext_states`), each reported only on a
/// press/release edge against `STATE.syn_prev_buttons` (bit0
/// left, bit1 right, bit2 middle, bit3 forward, bit4 back, bits
/// 5..=12 `BTN_0`..=`BTN_7`). Returns the changes and their
/// count; the single-finger path reports all of them, the MT
/// paths report only forward/back/ext (their `MtEvdevState`
/// owns left/right/middle).
fn synaptics_button_changes(
    hw: &psmouse::SynapticsHwState,
    ext_states: &[bool; 8],
) -> ([(u16, bool); 13], usize) {
    let mut cur: u16 = (hw.left as u16)
        | ((hw.right as u16) << 1)
        | ((hw.middle as u16) << 2)
        | ((hw.up as u16) << 3)
        | ((hw.down as u16) << 4);
    for (i, &pressed) in ext_states.iter().enumerate() {
        if pressed {
            cur |= 1 << (5 + i);
        }
    }
    let prev = STATE.syn_prev_buttons.swap(cur, Ordering::AcqRel);
    let changed = cur ^ prev;
    const CODES: [u16; 13] = [
        key::BTN_LEFT,
        key::BTN_RIGHT,
        key::BTN_MIDDLE,
        key::BTN_FORWARD,
        key::BTN_BACK,
        key::BTN_0,
        key::BTN_1,
        key::BTN_2,
        key::BTN_3,
        key::BTN_4,
        key::BTN_5,
        key::BTN_6,
        key::BTN_7,
    ];
    let mut changes: [(u16, bool); 13] = [(0, false); 13];
    let mut n = 0;
    for (bit, &code) in CODES.iter().enumerate() {
        if changed & (1 << bit) != 0 {
            changes[n] = (code, cur & (1 << bit) != 0);
            n += 1;
        }
    }
    (changes, n)
}

/// Emit scroll pulses for one accumulated scroll step (Linux
/// `synaptics_process_packet`: each +4 of accumulator is a
/// `BTN_BACK` pulse, each -4 a `BTN_FORWARD` pulse; a pulse
/// reports the button's complement, syncs, then restores the
/// button's state and syncs again).
fn dispatch_synaptics_scroll_pulses(
    node: &DeviceNode,
    back_pulses: u32,
    forward_pulses: u32,
    down: bool,
    up: bool,
) {
    let now = narf_time::monotonic_ns();
    for _ in 0..back_pulses {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Key,
            code: key::BTN_BACK,
            value: if !down { 1 } else { 0 },
        });
        node.dispatch(EvdevEvent::syn_report(now));
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Key,
            code: key::BTN_BACK,
            value: if down { 1 } else { 0 },
        });
        node.dispatch(EvdevEvent::syn_report(now));
    }
    for _ in 0..forward_pulses {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Key,
            code: key::BTN_FORWARD,
            value: if !up { 1 } else { 0 },
        });
        node.dispatch(EvdevEvent::syn_report(now));
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Key,
            code: key::BTN_FORWARD,
            value: if up { 1 } else { 0 },
        });
        node.dispatch(EvdevEvent::syn_report(now));
    }
}

// ── Pass-through guest (trackpoint) routing ────────────────────────────────
//
// The guest behind the pad — the Synaptics serio pass-through
// port's child — reports on the pad's second evdev node (see
// [`trackpoint_evdev_caps`]) and on the legacy global ring (the
// cursor pump's pointer channel, same as a relative mouse
// packet). The Elantech stick is NOT a pass-through guest: it
// reports on its own node ([`dispatch_elantech_trackpoint`]);
// this section's Elantech half covers only the legacy ring +
// the trackpoint delta accumulator.

/// Dispatch one decoded trackpoint report to the legacy global
/// ring, the trackpoint delta accumulator, and the trackpoint
/// evdev node (a no-op when no node is registered). Button
/// edges only, mirroring [`dispatch_packet_to_evdev`].
fn dispatch_pt_relative(dx: i32, dy: i32, left: bool, right: bool, middle: bool) {
    let mut buttons = PointerButtons::EMPTY;
    if left {
        buttons.insert(PointerButtons::LEFT);
    }
    if right {
        buttons.insert(PointerButtons::RIGHT);
    }
    if middle {
        buttons.insert(PointerButtons::MIDDLE);
    }
    PT_REL_DX.fetch_add(dx, Ordering::Relaxed);
    PT_REL_DY.fetch_add(dy, Ordering::Relaxed);
    let _ = push_global(InputEvent::Pointer(PointerEvent { dx, dy, buttons }));
    let raw = PT_NODE_PTR.load(Ordering::Acquire);
    if raw.is_null() {
        return;
    }
    // SAFETY: same contract as `dispatch_packet_to_evdev` —
    // the Arc is held alive in `PT_EVDEV_NODE`, so the pointee
    // outlives this borrow. Non-null checked just above.
    let node_ref: &DeviceNode = unsafe { &*raw };
    let cur_btn = (if left { 0x01 } else { 0 })
        | (if right { 0x02 } else { 0 })
        | (if middle { 0x04 } else { 0 });
    let prev_btn = PT_PREV_BUTTONS.swap(cur_btn, Ordering::AcqRel);
    let changed = cur_btn ^ prev_btn;
    let mut changes: [(u16, bool); 3] = [(0, false); 3];
    let mut n = 0;
    if changed & 0x01 != 0 {
        changes[n] = (key::BTN_LEFT, cur_btn & 0x01 != 0);
        n += 1;
    }
    if changed & 0x02 != 0 {
        changes[n] = (key::BTN_RIGHT, cur_btn & 0x02 != 0);
        n += 1;
    }
    if changed & 0x04 != 0 {
        changes[n] = (key::BTN_MIDDLE, cur_btn & 0x04 != 0);
        n += 1;
    }
    dispatch_pointer_wheel_to_node(node_ref, dx, dy, 0, 0, &changes[..n]);
}

/// Feed one byte forwarded from a Synaptics pass-through
/// packet into the guest's packet reassembly; a completed
/// 3-byte guest packet decodes as a standard relative packet
/// (Linux: the serio child is a `psmouse` running the
/// standard protocol handler).
fn feed_pt_byte(byte: u8) {
    let pkt = PT_PORT.lock().feed(byte);
    let Some(pkt) = pkt else {
        return;
    };
    let rel = psmouse::decode_standard_relative(&pkt);
    dispatch_pt_relative(rel.dx, rel.dy, rel.left, rel.right, rel.middle);
}

/// Forward one diverted Synaptics pass-through packet to the
/// guest (Linux `synaptics_pass_pt_packet`): byte 1 always,
/// bytes 4 and 5 once the port is open and the child is
/// activated. NARF's child is a fixed 3-byte standard-protocol
/// stick, so the four-byte-client branch never engages here
/// (see [`Ps2Passthrough`]).
fn forward_synaptics_pt_packet(packet: &[u8; 6]) {
    let port = *PT_PORT.lock();
    let (bytes, len) = psmouse::synaptics_pt_forward(packet, port.open, port.activated, false);
    for &b in bytes.iter().take(len) {
        feed_pt_byte(b);
    }
}

/// Report one Elantech v3/v4 trackpoint packet to the legacy
/// global ring + the trackpoint delta accumulator (Linux
/// `elantech_report_trackpoint`): the 9-bit decode +
/// misreport guard live in
/// [`psmouse::decode_elantech_trackpoint`]; a guarded packet
/// reports nothing (Linux drops it without a sync). The evdev
/// node half is NOT here — it is [`dispatch_elantech_trackpoint`]
/// on the Elantech trackpoint node, called at the same sites —
/// so a packet reaches exactly one node.
fn report_elantech_trackpoint(packet: &[u8; 6]) {
    let Some(tp) = psmouse::decode_elantech_trackpoint(packet) else {
        return;
    };
    dispatch_pt_relative(tp.dx, tp.dy, tp.left, tp.right, tp.middle);
}

/// Test-only: accumulated trackpoint delta since the last
/// call (mirrors `take_rel_delta` for the main mouse).
pub fn take_pt_rel_delta() -> (i32, i32) {
    (
        PT_REL_DX.swap(0, Ordering::AcqRel),
        PT_REL_DY.swap(0, Ordering::AcqRel),
    )
}

/// Test-only: point the trackpoint dispatch at `node`
/// (mirrors `__set_evdev_node_for_test` for the mouse node).
/// The node is kept alive in `PT_EVDEV_NODE`; call
/// `__reset_for_test` afterwards to release it.
pub fn __set_pt_evdev_node_for_test(node: &Arc<DeviceNode>) {
    PT_NODE_PTR.store(Arc::as_ptr(node) as *mut DeviceNode, Ordering::Release);
    *PT_EVDEV_NODE.lock() = Some(node.clone());
}

/// Test-only: point the Elantech trackpoint dispatch at `node`
/// (mirrors `__set_pt_evdev_node_for_test` for the
/// pass-through guest). The node is kept alive in
/// `ELANTECH_TP_NODE`; call `__reset_for_test` afterwards to
/// release it.
pub fn __set_elantech_tp_evdev_node_for_test(node: &Arc<DeviceNode>) {
    ELANTECH_TP_NODE_PTR.store(Arc::as_ptr(node) as *mut DeviceNode, Ordering::Release);
    *ELANTECH_TP_NODE.lock() = Some(node.clone());
}

/// Test-only: force the pass-through port's open / activated
/// flags (lets fixtures exercise the forwarding gates without
/// a device). Restored by `__reset_for_test`.
pub fn set_pt_port_state_for_test(open: bool, activated: bool) {
    let mut port = PT_PORT.lock();
    port.open = open;
    port.activated = activated;
}

/// Route a decoded Synaptics absolute packet to the evdev node
/// as one frame: ABS_X/ABS_Y (when `moved`), ABS_PRESSURE,
/// BTN_TOUCH on hysteresis edges, the caller-computed button
/// edge changes, one SYN_REPORT (via
/// `dispatch_synaptics_abs_to_node`).
fn dispatch_absolute_to_evdev(
    hw: &psmouse::SynapticsHwState,
    y_inv: i32,
    moved: bool,
    touch: Option<bool>,
    btn_changes: &[(u16, bool)],
) {
    let raw = MOUSE_NODE_PTR.load(Ordering::Acquire);
    if raw.is_null() {
        return;
    }
    // SAFETY: `raw` is the `Arc::as_ptr` of the node stored once in `init()`
    // before IRQ 12 is armed (or by `__set_evdev_node_for_test`, which keeps
    // the Arc alive in `MOUSE_EVDEV_NODE`); the Arc is held alive, so the
    // pointee outlives this borrow. Non-null checked just above.
    let node_ref: &DeviceNode = unsafe { &*raw };

    dispatch_synaptics_abs_to_node(
        node_ref,
        hw.x,
        y_inv,
        hw.z as i32,
        moved,
        touch,
        btn_changes,
    );
}

/// Route one decoded Synaptics SGM packet on an AGM pad: per-slot
/// `TouchEvent`s (Down/Move/Up from the previous frame) on the
/// global ring, and one protocol-B MT frame on the evdev node
/// (Linux `synaptics_report_semi_mt_data` + the
/// `synaptics_process_packet` tail: `ABS_PRESSURE` from the SGM
/// pressure, `BTN_TOOL_FINGER` / `BTN_TOOL_DOUBLETAP` /
/// `BTN_TOOL_TRIPLETAP` from the finger count). The whole packet
/// is one frame with one `SYN_REPORT` (Linux has a single
/// `input_sync` at the tail of `synaptics_process_packet`): the
/// MT slots carry the min/max corners, and the frame tail carries
/// the SGM contact's `ABS_X`/`ABS_Y` (not the min corner),
/// `BTN_TOUCH` from the `z` hysteresis, the frame `ABS_PRESSURE`,
/// and the tool keys. Forward/back and the extended buttons ride
/// before the frame (Linux `synaptics_report_buttons`), covered by
/// the frame's `SYN_REPORT`. A no-change frame emits nothing on evdev.
///
/// Per-slot pressure is not defined by Linux's semi-MT report
/// (it carries no `ABS_MT_PRESSURE`), so the MT updates carry
/// none; both ring slots carry the frame's SGM pressure instead,
/// matching the `ABS_PRESSURE` in the evdev frame. The semi-MT
/// slots are positional (min/max corners), so a slot has no
/// stable per-contact identity of its own: each slot activation
/// issues a fresh monotonic tracking id (Linux
/// `input_mt_new_trkid`, held in
/// `SYNAPTICS_SEMI_MT_TRACKING`), so a finger landing on a
/// reused slot never reuses the previous finger's id.
fn dispatch_synaptics_semi_mt(
    hw: &psmouse::SynapticsHwState,
    num_fingers: u8,
    ext_states: &[bool; 8],
) {
    let agm = SYNAPTICS_AGM.lock().agm;
    let slots = psmouse::synaptics_semi_mt_slots(hw, &agm, num_fingers);
    let mut tracking = SYNAPTICS_SEMI_MT_TRACKING.lock();
    let mut prev = SYNAPTICS_PREV.lock();
    let mut ids = [0i32; 2];
    for (slot, s) in slots.iter().enumerate() {
        let was = prev[slot].active;
        let was_id = tracking.ids[slot];
        let (state, id) = match (was, s.active) {
            (false, true) => (Some(TouchState::Down), Some(tracking.new_tracking_id())),
            (true, true) => match was_id {
                Some(id) => (Some(TouchState::Move), Some(id)),
                // A live slot always holds an id; if one was
                // ever lost, recover as a fresh Down rather
                // than reporting a move with no id.
                None => (Some(TouchState::Down), Some(tracking.new_tracking_id())),
            },
            // A release carries the old id (the image-sensor
            // path's ring shape).
            (true, false) => (Some(TouchState::Up), was_id),
            (false, false) => (None, None),
        };
        tracking.ids[slot] = if s.active { id } else { None };
        ids[slot] = id.unwrap_or(0);
        if let Some(state) = state {
            // A release reports the last known position.
            let (x, y) = if s.active {
                (s.x, s.y)
            } else {
                (prev[slot].x, prev[slot].y)
            };
            let _ = push_global(InputEvent::Touch(TouchEvent {
                slot: slot as u8,
                tracking_id: id,
                id: id.unwrap_or(slot as i32) as u16,
                x,
                y,
                pressure: hw.z as i32,
                state,
                distance: 0,
                touch_major: 0,
                touch_minor: 0,
                orientation: 0,
            }));
        }
    }
    *prev = slots;
    drop(prev);
    drop(tracking);
    let raw = MOUSE_NODE_PTR.load(Ordering::Acquire);
    if raw.is_null() {
        return;
    }
    let mut mt = SYNAPTICS_MT.lock();
    let Some(mt) = mt.as_mut() else {
        return;
    };
    // SAFETY: `raw` is the `Arc::as_ptr` of the node stored once in `init()`
    // before IRQ 12 is armed; the Arc is held alive in `MOUSE_EVDEV_NODE`,
    // so the pointee outlives this borrow. Non-null checked just above.
    let node_ref: &DeviceNode = unsafe { &*raw };
    let updates = [
        MtContactUpdate {
            slot: 0,
            active: slots[0].active,
            tracking_id: ids[0],
            x: slots[0].x,
            y: slots[0].y,
            pressure: None,
            touch_major: None,
            touch_minor: None,
            distance: None,
            tool_type: None,
        },
        MtContactUpdate {
            slot: 1,
            active: slots[1].active,
            tracking_id: ids[1],
            x: slots[1].x,
            y: slots[1].y,
            pressure: None,
            touch_major: None,
            touch_minor: None,
            distance: None,
            tool_type: None,
        },
    ];
    // Forward/back and the extended buttons ride before the frame
    // so the frame's `SYN_REPORT` covers them (same shape as the
    // Elantech rocker edges); left/right/middle are owned by the
    // MT frame. Pressure, tool keys, `BTN_TOUCH` and the primary
    // position are owned by the tail — they are NOT re-reported
    // here (the tail is change-gated inside the emitter; a second
    // push would double-report).
    let now = narf_time::monotonic_ns();
    let mut extra_changed = false;
    let (changes, n) = synaptics_button_changes(hw, ext_states);
    for &(code, pressed) in &changes[..n] {
        if code == key::BTN_FORWARD
            || code == key::BTN_BACK
            || (key::BTN_0..=key::BTN_7).contains(&code)
        {
            node_ref.dispatch(EvdevEvent {
                time: now,
                type_: EventType::Key,
                code,
                value: if pressed { 1 } else { 0 },
            });
            extra_changed = true;
        }
    }
    let emitted = mt.dispatch_frame_with_tail(
        node_ref,
        &updates,
        hw.left,
        hw.right,
        hw.middle,
        Some(MtFrameTail {
            // Frame tail (Linux `synaptics_process_packet`):
            // `ABS_PRESSURE` is the SGM `z`; the tool keys follow
            // the pad-reported finger count (up to 3 on the
            // semi-MT path — the live slot count would cap at 2);
            // `BTN_TOUCH` is the `z` hysteresis (`z > 30` on,
            // `z < 25` off, held between — the same state the
            // single-finger path keeps in `STATE.touch_pressed`);
            // `ABS_X`/`ABS_Y` are the SGM contact's position while
            // a finger is down, not the min corner.
            pressure: Some(hw.z as i32),
            tool_finger_count: Some(num_fingers),
            touch: Some({
                let touch = if hw.z > psmouse::SYN_TOUCH_ON_Z {
                    true
                } else if hw.z < psmouse::SYN_TOUCH_OFF_Z {
                    false
                } else {
                    STATE.touch_pressed.load(Ordering::Acquire)
                };
                STATE.touch_pressed.store(touch, Ordering::Release);
                touch
            }),
            primary: if num_fingers > 0 {
                Some((hw.x, psmouse::synaptics_invert_y(hw.y)))
            } else {
                None
            },
            extra_buttons: None,
        }),
    );
    if extra_changed && emitted == 0 {
        node_ref.dispatch(EvdevEvent::syn_report(narf_time::monotonic_ns()));
    }
}

/// Route one decoded Synaptics SGM packet on an image-sensor pad:
/// per-slot `TouchEvent`s (Down/Move/Up from the previous frame)
/// on the global ring, and one tracked protocol-B MT frame on the
/// evdev node (Linux `synaptics_image_sensor_process` +
/// `synaptics_report_mt_data`): the contacts are assigned to MT
/// slots by best-match tracking (`input_mt_assign_slots`,
/// `DMAX * x_res`), each slot reports its own `ABS_MT_PRESSURE`,
/// and the `BTN_TOOL_*` keys follow the finger count (up to
/// `QUINTTAP`). The whole packet is one frame with one
/// `SYN_REPORT` (Linux syncs once per packet): the MT slots carry
/// the tracked contacts with per-contact `ABS_MT_PRESSURE`, and
/// the frame tail carries the `ABS_PRESSURE` and the tool keys.
/// Forward/back and the extended buttons ride before the frame
/// (Linux `synaptics_report_buttons`), covered by the frame's
/// `SYN_REPORT`.
/// The MT frame owns `ABS_X`/`ABS_Y`/`BTN_TOUCH`/buttons
/// (`MtEvdevState` wire rules — the oldest live contact, #2837).
/// A no-change frame emits nothing on evdev.
///
/// Tracking ids are stable per contact: a contact that stays on
/// its slot keeps its id, a new contact gets the next id, a
/// lifted contact releases its slot. When a contact takes over a
/// slot whose previous contact is gone (the `input_mt_assign_slots`
/// `-1` corner: every live slot is far from the new contact), the
/// old contact is released first and the new one goes down on the
/// same slot, so the wire never carries a tracking-id change on a
/// live slot.
fn dispatch_synaptics_image_mt(
    hw: &psmouse::SynapticsHwState,
    num_fingers: u8,
    ext_states: &[bool; 8],
) {
    let agm = SYNAPTICS_AGM.lock().agm;
    let slots = psmouse::synaptics_image_mt_slots(hw, &agm, num_fingers);
    let pressures = psmouse::synaptics_image_mt_pressures(hw, &agm);
    let dmax = psmouse::SYN_MT_DMAX_MM * psmouse::synaptics_x_res() as i32;
    let mut state = SYNAPTICS_IMAGE_MT.lock();
    let assigned = psmouse::synaptics_mt_assign_slots(&state.slots, &slots, dmax);
    // Slot per contact. `assigned[i]` is `-1` where Linux leaves
    // the contact unassigned (every live slot is far from it);
    // such a contact takes the first slot no other contact took
    // this frame instead — the evdev emitter cannot express
    // slot `-1`.
    let mut used = [false; 2];
    let mut slot_of = [-1i32; 2];
    for i in 0..2 {
        if !slots[i].active {
            continue;
        }
        let mut s = assigned[i];
        if !(0..=1).contains(&s) || used[s as usize] {
            s = (0..2).find(|&k| !used[k]).map(|k| k as i32).unwrap_or(-1);
        }
        slot_of[i] = s;
        if s >= 0 {
            used[s as usize] = true;
        }
    }
    // Per-slot evdev updates (at most two per slot: a release
    // then a down, on takeover) and ring events, in slot order.
    // A release reports the last known position with pressure 0
    // (the contact is gone); a down/move the contact's position
    // and pressure.
    let blank = MtContactUpdate {
        slot: 0,
        active: false,
        tracking_id: 0,
        x: 0,
        y: 0,
        pressure: None,
        touch_major: None,
        touch_minor: None,
        distance: None,
        tool_type: None,
    };
    let mut updates = [blank; 4];
    let mut n_updates = 0;
    let mut next_slots = [psmouse::SynapticsMtSlot::new(); 2];
    let mut next_ids = [None; 2];
    for s in 0..2 {
        let contact = (0..2).find(|&i| slot_of[i] == s as i32);
        let was = state.slots[s].active;
        let was_id = state.tracking_ids[s];
        let (last_x, last_y) = (state.slots[s].x, state.slots[s].y);
        if was {
            if let Some(i) = contact {
                if assigned[i] == s as i32 {
                    if let Some(id) = was_id {
                        // Continuing contact: same slot, same id.
                        updates[n_updates] = MtContactUpdate {
                            slot: s,
                            active: true,
                            tracking_id: id,
                            x: slots[i].x,
                            y: slots[i].y,
                            pressure: Some(pressures[i] as i32),
                            touch_major: None,
                            touch_minor: None,
                            distance: None,
                            tool_type: None,
                        };
                        n_updates += 1;
                        let _ = push_global(InputEvent::Touch(TouchEvent {
                            slot: s as u8,
                            tracking_id: Some(id),
                            id: id as u16,
                            x: slots[i].x,
                            y: slots[i].y,
                            pressure: pressures[i] as i32,
                            state: TouchState::Move,
                            distance: 0,
                            touch_major: 0,
                            touch_minor: 0,
                            orientation: 0,
                        }));
                        next_slots[s] = slots[i];
                        next_ids[s] = Some(id);
                        continue;
                    }
                }
                // Takeover: the previous contact is gone (or its
                // id was lost); release it, then bring the new
                // contact down on the same slot.
                let id = state.new_tracking_id();
                updates[n_updates] = MtContactUpdate {
                    slot: s,
                    active: false,
                    tracking_id: 0,
                    x: last_x,
                    y: last_y,
                    pressure: None,
                    touch_major: None,
                    touch_minor: None,
                    distance: None,
                    tool_type: None,
                };
                n_updates += 1;
                updates[n_updates] = MtContactUpdate {
                    slot: s,
                    active: true,
                    tracking_id: id,
                    x: slots[i].x,
                    y: slots[i].y,
                    pressure: Some(pressures[i] as i32),
                    touch_major: None,
                    touch_minor: None,
                    distance: None,
                    tool_type: None,
                };
                n_updates += 1;
                let _ = push_global(InputEvent::Touch(TouchEvent {
                    slot: s as u8,
                    tracking_id: was_id,
                    id: was_id.unwrap_or(s as i32) as u16,
                    x: last_x,
                    y: last_y,
                    pressure: 0,
                    state: TouchState::Up,
                    distance: 0,
                    touch_major: 0,
                    touch_minor: 0,
                    orientation: 0,
                }));
                let _ = push_global(InputEvent::Touch(TouchEvent {
                    slot: s as u8,
                    tracking_id: Some(id),
                    id: id as u16,
                    x: slots[i].x,
                    y: slots[i].y,
                    pressure: pressures[i] as i32,
                    state: TouchState::Down,
                    distance: 0,
                    touch_major: 0,
                    touch_minor: 0,
                    orientation: 0,
                }));
                next_slots[s] = slots[i];
                next_ids[s] = Some(id);
            } else {
                // Lifted contact.
                updates[n_updates] = MtContactUpdate {
                    slot: s,
                    active: false,
                    tracking_id: 0,
                    x: last_x,
                    y: last_y,
                    pressure: None,
                    touch_major: None,
                    touch_minor: None,
                    distance: None,
                    tool_type: None,
                };
                n_updates += 1;
                let _ = push_global(InputEvent::Touch(TouchEvent {
                    slot: s as u8,
                    tracking_id: was_id,
                    id: was_id.unwrap_or(s as i32) as u16,
                    x: last_x,
                    y: last_y,
                    pressure: 0,
                    state: TouchState::Up,
                    distance: 0,
                    touch_major: 0,
                    touch_minor: 0,
                    orientation: 0,
                }));
            }
        } else if let Some(i) = contact {
            // New contact on a free slot.
            let id = state.new_tracking_id();
            updates[n_updates] = MtContactUpdate {
                slot: s,
                active: true,
                tracking_id: id,
                x: slots[i].x,
                y: slots[i].y,
                pressure: Some(pressures[i] as i32),
                touch_major: None,
                touch_minor: None,
                distance: None,
                tool_type: None,
            };
            n_updates += 1;
            let _ = push_global(InputEvent::Touch(TouchEvent {
                slot: s as u8,
                tracking_id: Some(id),
                id: id as u16,
                x: slots[i].x,
                y: slots[i].y,
                pressure: pressures[i] as i32,
                state: TouchState::Down,
                distance: 0,
                touch_major: 0,
                touch_minor: 0,
                orientation: 0,
            }));
            next_slots[s] = slots[i];
            next_ids[s] = Some(id);
        }
        // Else: the slot stays empty.
    }
    state.slots = next_slots;
    state.tracking_ids = next_ids;
    drop(state);
    let raw = MOUSE_NODE_PTR.load(Ordering::Acquire);
    if raw.is_null() {
        return;
    }
    let mut mt = SYNAPTICS_MT.lock();
    let Some(mt) = mt.as_mut() else {
        return;
    };
    // SAFETY: `raw` is the `Arc::as_ptr` of the node stored once in `init()`
    // before IRQ 12 is armed; the Arc is held alive in `MOUSE_EVDEV_NODE`,
    // so the pointee outlives this borrow. Non-null checked just above.
    let node_ref: &DeviceNode = unsafe { &*raw };
    // Forward/back and the extended buttons ride before the frame
    // so the frame's `SYN_REPORT` covers them (same shape as the
    // Elantech rocker edges); left/right/middle are owned by the
    // MT frame. Pressure, tool keys, `BTN_TOUCH` and the primary
    // position are owned by the tail — they are NOT re-reported
    // here (the tail is change-gated inside the emitter; a second
    // push would double-report).
    let now = narf_time::monotonic_ns();
    let mut extra_changed = false;
    let (changes, n) = synaptics_button_changes(hw, ext_states);
    for &(code, pressed) in &changes[..n] {
        if code == key::BTN_FORWARD
            || code == key::BTN_BACK
            || (key::BTN_0..=key::BTN_7).contains(&code)
        {
            node_ref.dispatch(EvdevEvent {
                time: now,
                type_: EventType::Key,
                code,
                value: if pressed { 1 } else { 0 },
            });
            extra_changed = true;
        }
    }
    let emitted = mt.dispatch_frame_with_tail(
        node_ref,
        &updates[..n_updates],
        hw.left,
        hw.right,
        hw.middle,
        Some(MtFrameTail {
            // Frame tail (Linux's pointer-emulation + finger-count
            // tail, in the same frame): `ABS_PRESSURE` from the
            // SGM pressure — the SGM contact is the oldest
            // whenever both contacts land in the same frame — and
            // the `BTN_TOOL_*` keys from the finger count (up to
            // QUINTTAP — the count can exceed the two live slots).
            // `ABS_X`/`ABS_Y`/`BTN_TOUCH` stay on the emitter's
            // standing rules (oldest live contact, #2837).
            pressure: Some(hw.z as i32),
            tool_finger_count: Some(num_fingers),
            touch: None,
            primary: None,
            extra_buttons: None,
        }),
    );
    if extra_changed && emitted == 0 {
        node_ref.dispatch(EvdevEvent::syn_report(narf_time::monotonic_ns()));
    }
}

/// Map an absolute sample onto the on-screen pixel `span` of its
/// axis using the advertised range (virtio-tablet `abs_to_px`
/// shape: clamp into the range, then scale linearly).
fn syn_abs_to_px(v: i32, min: i32, max: i32, span: i64) -> i32 {
    if max > min {
        (((v.clamp(min, max) - min) as i64 * span) / (max - min) as i64) as i32
    } else {
        0
    }
}

/// Decode a completed 6-byte Synaptics absolute packet (Linux
/// `synaptics_process_packet`, single-finger path): evdev ABS +
/// BTN_TOUCH + buttons, plus the legacy relative bridge.
fn decode_absolute_packet() {
    let mut buf = [0u8; 6];
    for (i, slot) in STATE.pkt.iter().take(6).enumerate() {
        buf[i] = slot.load(Ordering::Acquire);
    }
    let mut pkt_type =
        psmouse::SynapticsPktType::from_u8(STATE.syn_pkt_type.load(Ordering::Acquire));
    // The first full NEWABS packet classifies the pad as strict
    // or relaxed (Linux `synaptics_detect_pkt_type`).
    if pkt_type == psmouse::SynapticsPktType::NewAbs {
        pkt_type = psmouse::synaptics_detect_pkt_type(&buf);
        STATE.syn_pkt_type.store(pkt_type as u8, Ordering::Release);
    }
    // Pass-through diversion (Linux `synaptics_process_byte`):
    // a pad advertising the capability routes PT packets to
    // the guest instead of decoding them as touchpad data.
    // The packet still counts as full (the feed fn notes it
    // after this returns, and the count below matches the
    // AGM early-return shape).
    if psmouse::syn_cap_pass_through(psmouse::synaptics_capabilities())
        && psmouse::synaptics_is_pt_packet(&buf)
    {
        forward_synaptics_pt_packet(&buf);
        narf_input::I8042_MOUSE_PACKET_COUNT.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let mut hw = match pkt_type {
        psmouse::SynapticsPktType::OldAbs => psmouse::decode_synaptics_oldabs(&buf),
        _ => psmouse::decode_synaptics_newabs(&buf),
    };
    // AGM packet (Linux `synaptics_parse_hw_state`: only NEWABS,
    // only on AGM pads, only when `w == 2`): it updates the
    // second-contact state / finger count and produces no report
    // itself — the next SGM packet reports both contacts. A
    // `w == 2` OLDABS packet is an ordinary single-finger packet
    // (Linux never routes OLDABS through `synaptics_parse_agm`).
    if pkt_type != psmouse::SynapticsPktType::OldAbs
        && psmouse::synaptics_has_agm(psmouse::synaptics_ext_cap_0c())
        && hw.w == 2
    {
        let mut agm = SYNAPTICS_AGM.lock();
        psmouse::parse_synaptics_agm(&buf, hw.w, &mut agm);
        narf_input::I8042_MOUSE_PACKET_COUNT.fetch_add(1, Ordering::Relaxed);
        return;
    }
    // Button resolution (Linux `synaptics_parse_hw_state`,
    // NEWABS branch): clickpad primary, middle button, four
    // buttons, extended buttons, ForcePad press state. OLDABS
    // packets keep the raw left/right decode — Linux's OLDABS
    // branch reports nothing else.
    let caps = psmouse::SynapticsButtonCaps {
        capabilities: psmouse::synaptics_capabilities(),
        ext_cap: psmouse::synaptics_ext_cap(),
        ext_cap_0c: psmouse::synaptics_ext_cap_0c(),
        ext_cap_10: psmouse::synaptics_ext_cap_10(),
        identity: psmouse::synaptics_identity(),
        is_forcepad: psmouse::synaptics_is_forcepad(),
    };
    if pkt_type != psmouse::SynapticsPktType::OldAbs {
        let mut forcepad = SYNAPTICS_FORCEP.lock();
        psmouse::synaptics_resolve_buttons(
            &buf,
            &mut hw,
            &caps,
            &mut forcepad,
            narf_time::monotonic_ns(),
        );
    }
    let ext_states = psmouse::synaptics_ext_button_states(
        hw.ext_buttons,
        caps.ext_cap,
        caps.ext_cap_10,
        caps.identity,
        (buf[0] ^ buf[3]) & 0x02 != 0,
    );
    // Scroll packets (Linux `synaptics_process_packet`): a
    // middle-button `w == 2` packet carries only a scroll delta —
    // accumulate it and emit one BTN_BACK pulse per +4, one
    // BTN_FORWARD pulse per -4, then return without position or
    // other buttons. Image-sensor pads never scroll (Linux
    // returns from `synaptics_image_sensor_process` first).
    if hw.scroll != 0 && !psmouse::syn_cap_image_sensor(caps.ext_cap_0c) {
        let acc = STATE
            .syn_scroll
            .fetch_add(hw.scroll as i32, Ordering::AcqRel)
            + hw.scroll as i32;
        let (back, forward, rest) = psmouse::synaptics_scroll_pulses(acc);
        STATE.syn_scroll.store(rest, Ordering::Release);
        if back + forward > 0 {
            let raw = MOUSE_NODE_PTR.load(Ordering::Acquire);
            if !raw.is_null() {
                // SAFETY: same node-lifetime argument as the
                // dispatchers below — the Arc is held alive in
                // `MOUSE_EVDEV_NODE`.
                let node_ref: &DeviceNode = unsafe { &*raw };
                dispatch_synaptics_scroll_pulses(node_ref, back, forward, hw.down, hw.up);
            }
        }
        narf_input::I8042_MOUSE_PACKET_COUNT.fetch_add(1, Ordering::Relaxed);
        return;
    }
    // X/Y are reported only for a real finger (Linux:
    // `hw.z > 0 && hw.x > 1`); pressure, touch and buttons are
    // reported on every packet.
    let moved = hw.z > 0 && hw.x > 1;
    let y_inv = psmouse::synaptics_invert_y(hw.y);

    if psmouse::syn_cap_image_sensor(psmouse::synaptics_ext_cap_0c()) {
        // Image-sensor pad: the SGM packet reports up to two
        // tracked contacts (Linux `synaptics_image_sensor_process`
        // + `synaptics_report_mt_data`); the finger count comes
        // from `w` + the AGM-CONTACT count. The MT frame owns
        // ABS_X/Y + BTN_TOUCH + buttons; the legacy bridge below
        // still runs on the SGM position.
        let num_fingers =
            psmouse::synaptics_image_sensor_num_fingers(&hw, SYNAPTICS_AGM.lock().agm_count);
        dispatch_synaptics_image_mt(&hw, num_fingers, &ext_states);
    } else if psmouse::syn_cap_adv_gesture(psmouse::synaptics_ext_cap_0c()) {
        // AGM pad: the SGM packet reports both contacts as two
        // semi-MT slots (Linux `synaptics_report_semi_mt_data`).
        // The MT frame owns ABS_X/Y + BTN_TOUCH + buttons; the
        // legacy bridge below still runs on the SGM position.
        //
        // Cr-48 profile sensor (issue #2841): the sensor tracks
        // contacts well enough for the tracked full-MT report
        // instead (Linux `synaptics_process_packet`:
        // `cr48_profile_sensor` → `synaptics_report_mt_data`),
        // with the AGM finger count. The image-MT dispatch reuses
        // the SGM + AGM packet state, so no new slot code is
        // needed — only the routing changes.
        let num_fingers = psmouse::synaptics_num_fingers(&hw, psmouse::synaptics_capabilities());
        if psmouse::synaptics_cr48_profile_sensor() {
            dispatch_synaptics_image_mt(&hw, num_fingers, &ext_states);
        } else {
            dispatch_synaptics_semi_mt(&hw, num_fingers, &ext_states);
        }
    } else {
        // BTN_TOUCH hysteresis: asserts when `z > 30`, releases
        // when `z < 25`; between the thresholds the state holds.
        let touch_change = if hw.z > psmouse::SYN_TOUCH_ON_Z {
            if STATE.touch_pressed.swap(true, Ordering::AcqRel) {
                None
            } else {
                Some(true)
            }
        } else if hw.z < psmouse::SYN_TOUCH_OFF_Z {
            if STATE.touch_pressed.swap(false, Ordering::AcqRel) {
                Some(false)
            } else {
                None
            }
        } else {
            None
        };

        let (changes, n) = synaptics_button_changes(&hw, &ext_states);
        dispatch_absolute_to_evdev(&hw, y_inv, moved, touch_change, &changes[..n]);
    }
    narf_input::I8042_MOUSE_PACKET_COUNT.fetch_add(1, Ordering::Relaxed);

    // Legacy bridge (virtio-tablet shape): map the absolute
    // sample onto scanout pixels and publish the true cursor
    // position; the delta between successive pixel samples
    // keeps the legacy ring / rel accumulator moving at pixel
    // scale instead of raw pad units. No scanout yet (dims 0) →
    // skip the bridge for this frame; evdev above already
    // carried the absolute position.
    if moved {
        let (scan_w, scan_h) = scanout_dims();
        if scan_w != 0 && scan_h != 0 {
            let px = syn_abs_to_px(
                hw.x,
                psmouse::SYN_X_MIN_NOMINAL,
                psmouse::SYN_X_MAX_NOMINAL,
                scan_w as i64,
            )
            .clamp(0, scan_w.saturating_sub(1) as i32);
            let py = syn_abs_to_px(
                y_inv,
                psmouse::SYN_Y_MIN_NOMINAL,
                psmouse::SYN_Y_MAX_NOMINAL,
                scan_h as i64,
            )
            .clamp(0, scan_h.saturating_sub(1) as i32);
            set_cursor_abs_px(px as u32, py as u32);
            let prev_x = STATE.prev_abs_px.swap(px, Ordering::AcqRel);
            let prev_y = STATE.prev_abs_py.swap(py, Ordering::AcqRel);
            if prev_x != i32::MIN && prev_y != i32::MIN {
                let dx = px - prev_x;
                let dy = py - prev_y;
                let mut buttons = PointerButtons::EMPTY;
                if hw.left {
                    buttons.insert(PointerButtons::LEFT);
                }
                if hw.right {
                    buttons.insert(PointerButtons::RIGHT);
                }
                STATE.rel_dx_acc.fetch_add(dx, Ordering::Relaxed);
                STATE.rel_dy_acc.fetch_add(dy, Ordering::Relaxed);
                let _ = push_global(InputEvent::Pointer(PointerEvent { dx, dy, buttons }));
            }
        }
    } else {
        // Finger lifted: the next touchdown starts a fresh
        // stroke so the cursor cannot jump across the pad.
        STATE.prev_abs_px.store(i32::MIN, Ordering::Release);
        STATE.prev_abs_py.store(i32::MIN, Ordering::Release);
    }
}

/// Shared packet state machine: one byte in, one packet out when
/// the negotiated packet length is reached. Used by BOTH the IRQ
/// handler and the test feed — a single decode path, so a 4-byte
/// packet can never be parsed as 3-byte in one path and 4-byte in
/// the other (that would corrupt the stream, not just fail a test).
/// Elantech absolute packets take their own branch: byte 0 carries
/// finger counts / traces / parity, not the PS/2 sync bit, so the
/// `0x08` resync below would drop live v2/v3/v4 packets.
/// ALPS absolute packets take the first branch while an ALPS
/// protocol is active; everything else is the relative path.
/// Synaptics absolute packets take their own branch too: bytes
/// 0..=4 are validated per packet type and a bad byte drops the
/// partial packet (Linux `synaptics_validate_byte`).
///
/// Recovery prelude (Linux `psmouse_receive_byte`, issue #2835)
/// — only while streaming (`initialized`); probe bytes and
/// uninitialised fixtures pass straight through to the decoder:
///
/// * Stale partial packet: a packet started over
///   `PSMOUSE_RESYNC_STALE_MS` (500 ms, Linux `HZ/2`) ago is
///   thrown away and the device is resynced ("lost
///   synchronization, throwing N bytes away" → `RESYNCING` +
///   resync work). A lone `0xAA` held for a BAT decision does
///   not count — it is not a partial packet yet.
/// * BAT announcement: a `0xAA` at phase 0 is held for the next
///   byte; `0xAA 0x00` means the device reset itself and the
///   stream is dead → reconnect at once. Any other second byte
///   replays the held `0xAA` as packet byte 0 (a real packet can
///   legitimately start with `0xAA` — all buttons + Y overflow)
///   and then feeds the new byte normally, exactly as Linux
///   does.
fn feed_byte(byte: u8) {
    if STATE.initialized.load(Ordering::Acquire) {
        let now = narf_time::now_cycles();
        if STATE.phase.load(Ordering::Acquire) > 0 {
            let last = STATE.last_byte_cycles.load(Ordering::Acquire);
            if now.saturating_sub(last) > stale_cycles() {
                use core::fmt::Write as _;
                let phase = STATE.phase.load(Ordering::Acquire);
                let _ = writeln!(
                    narf_console::Writer,
                    "  i8042-mouse: lost synchronization, throwing {} bytes away",
                    phase,
                );
                let badbyte = STATE.pkt[0].load(Ordering::Acquire);
                drop_partial_packet();
                RECOVERY.lock().begin_resync(badbyte);
                request_recovery(psmouse::RecoveryRequest::Resync);
            }
        }
        STATE.last_byte_cycles.store(now, Ordering::Release);
        if BAT_PENDING.load(Ordering::Acquire) {
            BAT_PENDING.store(false, Ordering::Release);
            if byte == psmouse::RET_ID {
                RECOVERY.lock().on_bat_announcement();
                request_recovery(psmouse::RecoveryRequest::Reconnect);
                return;
            }
            // Not a BAT: replay the held 0xAA, then this byte.
            feed_byte_inner(psmouse::BAT_OK);
            feed_byte_inner(byte);
            return;
        }
        // Re-read: a stale drop above reset the phase, so a
        // 0xAA arriving right after one still gets the BAT hold.
        if STATE.phase.load(Ordering::Acquire) == 0 && byte == psmouse::BAT_OK {
            BAT_PENDING.store(true, Ordering::Release);
            STATE.pkt[0].store(byte, Ordering::Release);
            return;
        }
    }
    feed_byte_inner(byte);
}

fn feed_byte_inner(byte: u8) {
    if ALPS_ACTIVE.load(Ordering::Acquire) {
        feed_byte_alps(byte);
    } else {
        match psmouse::protocol() {
            psmouse::PsmouseProtocol::ElantechV1 | psmouse::PsmouseProtocol::Elantech => {
                feed_elantech_byte(byte)
            }
            psmouse::PsmouseProtocol::SynapticsAbsolute => feed_synaptics_byte(byte),
            _ => feed_relative_byte(byte),
        }
    }
}

/// Synaptics absolute-packet feed: collect 6 bytes, validating
/// bytes 0..=4 per current packet type (Linux
/// `synaptics_validate_byte`, idx 0..=4) and dropping the partial
/// packet on the first bad byte; then decode.
fn feed_synaptics_byte(byte: u8) {
    let phase = STATE.phase.load(Ordering::Acquire) as usize;
    if phase <= 4 {
        let mut probe = [0u8; 6];
        for (i, slot) in STATE.pkt.iter().take(6).enumerate() {
            probe[i] = slot.load(Ordering::Acquire);
        }
        probe[phase] = byte;
        let pkt_type =
            psmouse::SynapticsPktType::from_u8(STATE.syn_pkt_type.load(Ordering::Acquire));
        if !psmouse::synaptics_validate_byte(&probe, phase, pkt_type) {
            // Linux `synaptics_process_byte`: a byte failing
            // validation is `PSMOUSE_BAD_DATA` — drop the
            // partial packet and count it toward the reconnect
            // threshold (see `note_bad_data`).
            STATE.phase.store(0, Ordering::Release);
            note_bad_data();
            return;
        }
    }
    STATE.pkt[phase].store(byte, Ordering::Release);
    let next = phase + 1;
    if next < 6 {
        STATE.phase.store(next as u8, Ordering::Release);
        return;
    }
    STATE.phase.store(0, Ordering::Release);
    decode_absolute_packet();
    note_full_packet();
}

/// Elantech absolute-packet feed: collect `packet_len` bytes with
/// no sync-bit filtering, then run the per-version packet check
/// and decode (Linux `elantech_process_byte`). An invalid packet
/// is dropped and the phase resets (`PSMOUSE_BAD_DATA`); a
/// debounce packet is ignored whole; a v3 head packet only
/// stashes its finger and produces no frame yet.
fn feed_elantech_byte(byte: u8) {
    let len = psmouse::packet_len() as u8;
    let phase = STATE.phase.load(Ordering::Acquire);
    STATE.pkt[phase as usize].store(byte, Ordering::Release);
    let next = phase + 1;
    if next < len {
        STATE.phase.store(next, Ordering::Release);
        return;
    }
    STATE.phase.store(0, Ordering::Release);
    let mut raw = [0u8; 6];
    for (i, b) in raw.iter_mut().enumerate().take(len as usize) {
        *b = STATE.pkt[i].load(Ordering::Acquire);
    }
    let Some(info) = psmouse::elantech_info() else {
        return;
    };
    let frame = {
        let mut state = ELANTECH_STATE.lock();
        match psmouse::protocol() {
            psmouse::PsmouseProtocol::ElantechV1 => {
                let p4 = [raw[0], raw[1], raw[2], raw[3]];
                if !psmouse::elantech_packet_check_v1(&p4, info.fw_version) {
                    note_bad_data();
                    return;
                }
                psmouse::decode_elantech_v1(
                    &mut state,
                    &p4,
                    info.fw_version,
                    info.y_max,
                    info.jumpy_cursor,
                    info.has_rocker,
                )
            }
            _ => {
                if info.hw_version == 2 {
                    // Ignore debounce.
                    if psmouse::elantech_is_debounce_v2(&raw) {
                        return;
                    }
                    if !psmouse::elantech_packet_check_v2(&raw, info.reports_pressure) {
                        note_bad_data();
                        return;
                    }
                    Some(psmouse::decode_elantech_v2(&mut state, &raw, info.y_max))
                } else if info.hw_version == 3 {
                    match psmouse::elantech_packet_check_v3(&raw, info.crc_enabled) {
                        // Debounce packets are consumed, not bad
                        // data (Linux `elantech_process_byte`
                        // returns `PSMOUSE_GOOD_DATA`).
                        psmouse::ElantechPacket::Debounce => return,
                        // Trackpoint packets report on the second
                        // evdev node (Linux
                        // `elantech_report_trackpoint`, issue
                        // #2844) and count as a full packet, like
                        // every other consumed packet.
                        psmouse::ElantechPacket::Trackpoint => {
                            report_elantech_trackpoint(&raw);
                            dispatch_elantech_trackpoint(&raw);
                            narf_input::I8042_MOUSE_PACKET_COUNT.fetch_add(1, Ordering::Relaxed);
                            note_full_packet();
                            return;
                        }
                        psmouse::ElantechPacket::Unknown => {
                            note_bad_data();
                            return;
                        }
                        t => psmouse::decode_elantech_v3(
                            &mut state,
                            &raw,
                            t,
                            info.y_max,
                            info.buttonpad,
                        ),
                    }
                } else {
                    match psmouse::elantech_packet_check_v4(
                        &raw,
                        info.crc_enabled,
                        info.fw_version,
                        info.samples_1,
                        info.has_trackpoint,
                    ) {
                        // Trackpoint packets report on the second
                        // evdev node (Linux
                        // `elantech_report_trackpoint`, issue
                        // #2844) and count as a full packet, like
                        // every other consumed packet.
                        psmouse::ElantechPacket::Trackpoint => {
                            report_elantech_trackpoint(&raw);
                            dispatch_elantech_trackpoint(&raw);
                            narf_input::I8042_MOUSE_PACKET_COUNT.fetch_add(1, Ordering::Relaxed);
                            note_full_packet();
                            return;
                        }
                        psmouse::ElantechPacket::Unknown => {
                            note_bad_data();
                            return;
                        }
                        t => psmouse::decode_elantech_v4(
                            &mut state,
                            &raw,
                            t,
                            info.y_max,
                            info.width,
                            info.buttonpad,
                        ),
                    }
                }
            }
        }
    };
    let Some(frame) = frame else {
        // The packet was valid and consumed, but produced no
        // frame yet (a v3 head packet stashed for its tail, or a
        // v1 jumpy-cursor discard) — Linux still counts it as a
        // full packet (`PSMOUSE_FULL_PACKET`).
        note_full_packet();
        return;
    };
    narf_input::I8042_MOUSE_PACKET_COUNT.fetch_add(1, Ordering::Relaxed);
    dispatch_elantech_frame(&frame, &info);
    note_full_packet();
}

/// Route one decoded Elantech frame: absolute X/Y for the primary
/// contact plus per-slot `TouchEvent`s (Down/Move/Up from the
/// previous frame) on the global ring, and one protocol-B MT frame
/// on the evdev node (`ABS_X`/`ABS_Y` follow the oldest live contact,
/// `BTN_TOUCH` tracks any contact, integrated buttons ride as
/// `BTN_LEFT`/`BTN_RIGHT` edges — `MtEvdevState` owns those wire
/// rules; a no-change frame emits nothing there). The middle button
/// rides only when the model has one (Linux gates `BTN_MIDDLE` in
/// the caps, `elantech_set_input_params`; this emitter does not
/// check caps, so the gate lives here). The v1 rocker buttons ride
/// as `BTN_FORWARD`/`BTN_BACK` edges alongside the frame, with
/// exactly one `SYN_REPORT` per frame. The frame
/// `ABS_PRESSURE` / `ABS_TOOL_WIDTH` (issue #2844, Linux
/// `elantech_report_absolute_v2/v3` + v4 pointer emulation) ride
/// the same evdev frame, pushed to the node before the MT
/// dispatch so its `SYN_REPORT` terminates the frame; the
/// `BTN_TOOL_*` keys come from the hardware finger count, not
/// the live-slot count (semi-MT v1/v2/v3 report 3–4 fingers on
/// one or two slots).
fn dispatch_elantech_frame(frame: &psmouse::ElantechFrame, info: &psmouse::ElantechInfo) {
    if frame.fingers != 0 {
        let primary = frame.slots[0];
        let _ = push_global(InputEvent::Absolute(AbsoluteEvent {
            axis: abs::ABS_X,
            value: primary.x as i32,
        }));
        let _ = push_global(InputEvent::Absolute(AbsoluteEvent {
            axis: abs::ABS_Y,
            value: primary.y as i32,
        }));
    }
    // Each slot activation issues a fresh monotonic tracking id
    // (Linux `input_mt_new_trkid`, held in `ELANTECH_TRACKING`),
    // so a finger landing on a reused slot never reuses the
    // previous finger's id; a held contact keeps its id and a
    // release carries the old id (the image-sensor path's ring
    // shape).
    let mut tracking = ELANTECH_TRACKING.lock();
    let mut prev = ELANTECH_PREV.lock();
    let mut ids = [0i32; 5];
    for (slot, s) in frame.slots.iter().enumerate() {
        let was = prev[slot].active;
        let was_id = tracking.ids[slot];
        let (state, id) = match (was, s.active) {
            (false, true) => (Some(TouchState::Down), Some(tracking.new_tracking_id())),
            (true, true) => match was_id {
                Some(id) => (Some(TouchState::Move), Some(id)),
                // A live slot always holds an id; if one was
                // ever lost, recover as a fresh Down rather
                // than reporting a move with no id.
                None => (Some(TouchState::Down), Some(tracking.new_tracking_id())),
            },
            (true, false) => (Some(TouchState::Up), was_id),
            (false, false) => (None, None),
        };
        tracking.ids[slot] = if s.active { id } else { None };
        ids[slot] = id.unwrap_or(0);
        if let Some(state) = state {
            // A release reports the last known position.
            let (x, y) = if s.active {
                (s.x, s.y)
            } else {
                (prev[slot].x, prev[slot].y)
            };
            let _ = push_global(InputEvent::Touch(TouchEvent {
                slot: slot as u8,
                tracking_id: id,
                id: id.unwrap_or(slot as i32) as u16,
                x: x as i32,
                y: y as i32,
                pressure: if info.reports_pressure {
                    s.pressure as i32
                } else {
                    0
                },
                state,
                distance: 0,
                touch_major: 0,
                touch_minor: 0,
                orientation: 0,
            }));
        }
    }
    *prev = frame.slots;
    drop(prev);
    drop(tracking);
    // Frame pressure/width for this frame (`None` = the axis is
    // not reported on this hardware version):
    // - v2: the packet's pressure/width, only when the firmware
    //   reports pressure (Linux gates the report on
    //   `reports_pressure`; a no-finger frame reports 0/0);
    // - v3: the packet's pressure/width, always;
    // - v4: pointer emulation (Linux
    //   `input_mt_report_pointer_emulation`): `ABS_PRESSURE`
    //   from the oldest live contact (0 when none),
    //   `ABS_TOOL_WIDTH` from that contact's trace count
    //   (`slot.width` is traces × the queried width, so divide
    //   it back out; skipped when no contact is live, so the
    //   last value persists exactly as Linux leaves it).
    // v1 reports neither axis. The oldest live contact is the
    // one with the smallest tracking id (ids are monotonic per
    // contact; `ids[slot]` is the id this frame carries).
    let (frame_pressure, frame_width): (Option<i32>, Option<i32>) = match info.hw_version {
        2 if info.reports_pressure => (Some(frame.pressure as i32), Some(frame.width as i32)),
        3 => (Some(frame.pressure as i32), Some(frame.width as i32)),
        4 => {
            let mut oldest: Option<(i32, &psmouse::ElantechSlot)> = None;
            for (slot, s) in frame.slots.iter().enumerate() {
                if s.active && oldest.is_none_or(|(old_id, _)| ids[slot] < old_id) {
                    oldest = Some((ids[slot], s));
                }
            }
            match oldest {
                Some((_, s)) => {
                    let traces = if info.width == 0 {
                        0
                    } else {
                        (s.width / info.width as u16) as i32
                    };
                    (Some(s.pressure as i32), Some(traces))
                }
                None => (Some(0), None),
            }
        }
        _ => (None, None),
    };
    let raw = MOUSE_NODE_PTR.load(Ordering::Acquire);
    if raw.is_null() {
        return;
    }
    let mut mt = ELANTECH_MT.lock();
    let Some(mt) = mt.as_mut() else {
        return;
    };
    // SAFETY: `raw` is the `Arc::as_ptr` of the node stored once in `init()`
    // before IRQ 12 is armed; the Arc is held alive in `MOUSE_EVDEV_NODE`,
    // so the pointee outlives this borrow. Non-null checked just above.
    let node_ref: &DeviceNode = unsafe { &*raw };
    // Rocker edges (Linux `elantech_report_absolute_v1`): the MT
    // emitter owns left/right/middle only, so forward/back ride
    // here, before the MT frame — the frame's `SYN_REPORT` then
    // covers them, and a frame that otherwise emits nothing gets
    // a SYN for the rocker edge alone.
    let mut rocker_changed = false;
    if frame.forward != ELANTECH_PREV_FWD.load(Ordering::Acquire) {
        ELANTECH_PREV_FWD.store(frame.forward, Ordering::Release);
        node_ref.dispatch(EvdevEvent {
            time: narf_time::monotonic_ns(),
            type_: EventType::Key,
            code: key::BTN_FORWARD,
            value: i32::from(frame.forward),
        });
        rocker_changed = true;
    }
    if frame.back != ELANTECH_PREV_BACK.load(Ordering::Acquire) {
        ELANTECH_PREV_BACK.store(frame.back, Ordering::Release);
        node_ref.dispatch(EvdevEvent {
            time: narf_time::monotonic_ns(),
            type_: EventType::Key,
            code: key::BTN_BACK,
            value: i32::from(frame.back),
        });
        rocker_changed = true;
    }
    let mut updates = [MtContactUpdate {
        slot: 0,
        active: false,
        tracking_id: 0,
        x: 0,
        y: 0,
        pressure: None,
        touch_major: None,
        touch_minor: None,
        distance: None,
        tool_type: None,
    }; 5];
    for (slot, s) in frame.slots.iter().enumerate() {
        updates[slot] = MtContactUpdate {
            slot,
            active: s.active,
            tracking_id: ids[slot],
            x: s.x as i32,
            y: s.y as i32,
            pressure: if (info.hw_version == 4 || info.reports_pressure) && s.active {
                Some(s.pressure as i32)
            } else {
                None
            },
            // `ABS_MT_TOUCH_MAJOR` is a v4-only axis: the slot
            // width is traces × the queried width (Linux
            // `process_packet_head_v4`). v2/v3 are semi-MT and
            // report no per-slot touch major.
            touch_major: if info.hw_version == 4 && s.active {
                Some(s.width as i32)
            } else {
                None
            },
            touch_minor: None,
            distance: None,
            tool_type: None,
        };
    }
    // Frame axes ride this frame: pushed first (gated on the
    // node declaring them, like the emitter gates the tool
    // keys), so the MT dispatch's `SYN_REPORT` terminates the
    // frame. Linux syncs every packet, so a no-change MT frame
    // that still carries frame axes gets its own `SYN_REPORT`.
    let mut pushed_frame_axes = false;
    if let Some(p) = frame_pressure {
        if node_ref.caps.has(EventType::Abs, abs::ABS_PRESSURE) {
            dispatch_abs_to_node(node_ref, abs::ABS_PRESSURE, p);
            pushed_frame_axes = true;
        }
    }
    if let Some(w) = frame_width {
        if node_ref.caps.has(EventType::Abs, abs::ABS_TOOL_WIDTH) {
            dispatch_abs_to_node(node_ref, abs::ABS_TOOL_WIDTH, w);
            pushed_frame_axes = true;
        }
    }
    let emitted = mt.dispatch_frame_with_tail(
        node_ref,
        &updates,
        frame.left,
        frame.right,
        frame.middle && info.has_middle_button,
        Some(MtFrameTail {
            // Frame tail: the tool keys follow the hardware
            // finger count (Linux `elantech_report_absolute_v2/v3`
            // report the packet's count, not the live slots —
            // semi-MT v1/v2/v3 report 3–4 fingers on one or two
            // slots). The frame pressure/width ride above as
            // direct node events, not the tail's change-gated
            // pressure — Linux syncs them every packet.
            tool_finger_count: Some(frame.fingers),
            ..Default::default()
        }),
    );
    if (rocker_changed || pushed_frame_axes) && emitted == 0 {
        dispatch_syn_report_to_node(node_ref);
    }
}

/// Route one decoded Elantech trackpoint packet to the second
/// evdev node (Linux `elantech_report_trackpoint`: `REL_X`/
/// `REL_Y` plus the stick buttons, on "ETPS/2 Elantech
/// TrackPoint"). Packets whose signature word is unknown, or
/// whose coordinates the firmware misreported, are dropped
/// (Linux dumps them at debug level only). With no trackpoint
/// node registered the packet is consumed without reporting.
fn dispatch_elantech_trackpoint(packet: &[u8; 6]) {
    let Some(tp) = psmouse::decode_elantech_trackpoint(packet) else {
        return;
    };
    let raw = ELANTECH_TP_NODE_PTR.load(Ordering::Acquire);
    if raw.is_null() {
        return;
    }
    // SAFETY: same contract as the pad node in
    // `dispatch_elantech_frame` — `raw` is the `Arc::as_ptr` of
    // the node stored once in `init()` (or the test hook) before
    // IRQ 12 is armed; the Arc is held alive in
    // `ELANTECH_TP_NODE`, so the pointee outlives this borrow.
    // Non-null checked just above.
    let node_ref: &DeviceNode = unsafe { &*raw };
    let prev = ELANTECH_TP_BTNS.load(Ordering::Acquire);
    let now = (tp.left as u8) | ((tp.right as u8) << 1) | ((tp.middle as u8) << 2);
    ELANTECH_TP_BTNS.store(now, Ordering::Release);
    let mut changes = [(0u16, false); 3];
    let mut n = 0;
    for (bit, code) in [
        (0u8, key::BTN_LEFT),
        (1u8, key::BTN_RIGHT),
        (2u8, key::BTN_MIDDLE),
    ] {
        let pressed = now & (1 << bit) != 0;
        if pressed != (prev & (1 << bit) != 0) {
            changes[n] = (code, pressed);
            n += 1;
        }
    }
    dispatch_pointer_to_node(node_ref, tp.dx, tp.dy, &changes[..n]);
}

fn feed_relative_byte(byte: u8) {
    // Packet length comes from the negotiated protocol (3 standard,
    // 4 IntelliMouse/Explorer). A failed knock leaves it at 3, so
    // a plain mouse can never be mis-parsed as a wheel mouse.
    let len = psmouse::packet_len() as u8;
    let phase = STATE.phase.load(Ordering::Acquire);
    if phase == 0
        && (byte & 0x08) == 0
        && psmouse::hardware() != psmouse::PsmouseHardware::TrackPoint
    {
        // Sync bit not set — drop until we re-sync. This is
        // NARF's bad-data detector for the relative path (Linux
        // has none for the base protocol — its BAD_DATA comes
        // from the per-protocol handlers — but a byte that
        // cannot start a packet is a lost-sync event all the
        // same): count it toward the reconnect threshold.
        note_bad_data();
        return;
    }
    STATE.pkt[phase as usize].store(byte, Ordering::Release);
    let next = phase + 1;
    if next < len {
        STATE.phase.store(next, Ordering::Release);
        return;
    }

    // Packet complete — decode.
    let b0 = STATE.pkt[0].load(Ordering::Acquire);
    let b1 = STATE.pkt[1].load(Ordering::Acquire) as i16;
    let b2 = STATE.pkt[2].load(Ordering::Acquire) as i16;
    let b3 = if len == 4 {
        STATE.pkt[3].load(Ordering::Acquire)
    } else {
        0
    };
    STATE.phase.store(0, Ordering::Release);

    // Linux preserves a zero movement byte even with a stale sign bit.
    // Otherwise a button-only report can move the pointer by 256 pixels.
    let dx = if b1 == 0 {
        0
    } else if b0 & 0x10 != 0 {
        b1 - 256
    } else {
        b1
    } as i32;
    let dy_raw = if b2 == 0 {
        0
    } else if b0 & 0x20 != 0 {
        b2 - 256
    } else {
        b2
    } as i32;
    // PS/2 reports +Y as up; our screen convention is +Y is down.
    let dy = -dy_raw;

    let mut buttons = PointerButtons::EMPTY;
    if b0 & 0x01 != 0 {
        buttons.insert(PointerButtons::LEFT);
    }
    if b0 & 0x02 != 0 {
        buttons.insert(PointerButtons::RIGHT);
    }
    if b0 & 0x04 != 0 {
        buttons.insert(PointerButtons::MIDDLE);
    }

    // Wheel / extra buttons from the 4th byte (see `psmouse.rs`
    // for the Linux-grounded decode).
    let (wheel, hwheel) = match psmouse::protocol() {
        psmouse::PsmouseProtocol::IntelliMouse => (psmouse::decode_imps_wheel(b3), 0),
        psmouse::PsmouseProtocol::Explorer | psmouse::PsmouseProtocol::ExplorerTilt => {
            let w = psmouse::decode_imex(b3);
            if w.side {
                buttons.insert(PointerButtons::SIDE);
            }
            if w.extra {
                buttons.insert(PointerButtons::EXTRA);
            }
            (w.wheel, w.hwheel)
        }
        psmouse::PsmouseProtocol::Standard => (0, 0),
        // Elantech never reaches this function (`feed_byte`
        // routes it to `feed_elantech_byte`).
        psmouse::PsmouseProtocol::ElantechV1 | psmouse::PsmouseProtocol::Elantech => (0, 0),
        // Synaptics never reaches this function (`feed_byte`
        // routes it to `feed_synaptics_byte`).
        psmouse::PsmouseProtocol::SynapticsAbsolute => (0, 0),
        // ALPS never reaches this function (`feed_byte` routes
        // it to `feed_byte_alps`).
        psmouse::PsmouseProtocol::Alps | psmouse::PsmouseProtocol::AlpsV4 => (0, 0),
    };

    STATE.rel_dx_acc.fetch_add(dx, Ordering::Relaxed);
    STATE.rel_dy_acc.fetch_add(dy, Ordering::Relaxed);
    if wheel != 0 {
        STATE.rel_wheel_acc.fetch_add(wheel, Ordering::Relaxed);
    }
    if hwheel != 0 {
        STATE.rel_hwheel_acc.fetch_add(hwheel, Ordering::Relaxed);
    }
    narf_input::I8042_MOUSE_PACKET_COUNT.fetch_add(1, Ordering::Relaxed);

    // Legacy global ring (for cursor pump / FB status panel).
    let _ = push_global(InputEvent::Pointer(PointerEvent { dx, dy, buttons }));
    // Wheel scrolls ride the Scroll channel (same shape as the
    // virtio-input `REL_WHEEL` path: `dy` = vertical, `dx` =
    // horizontal), so the cursor pump and the scroll consumer
    // each see exactly the events they own.
    if wheel != 0 || hwheel != 0 {
        let _ = push_global(InputEvent::Scroll(ScrollEvent {
            dx: hwheel,
            dy: wheel,
        }));
    }

    // Evdev routing — motion + wheel + button edges in one frame.
    dispatch_packet_to_evdev(dx, dy, wheel, hwheel, buttons);
    note_full_packet();
}

/// IRQ-12 handler. Reads one byte from 0x60 and feeds it through
/// the shared packet state machine (ALPS / Elantech / relative
/// dispatch — see `feed_byte`); on completion the decoded events
/// ride the global ring and the relative delta accumulates.
///
/// # Safety
/// IRQ context only.
pub unsafe fn on_irq12() {
    let port = crate::i8042::PORT_LOCK.lock();
    // `i8042_interrupt`: no byte (another reader took it) is no data, and
    // the status register's AUX bit, not the IRQ line, says whose byte
    // it is.
    let Some((status, byte)) = crate::i8042::read_byte_locked() else {
        return;
    };
    if status & crate::i8042::STATUS_AUX_DATA == 0 {
        crate::i8042::keyboard_byte(byte);
        return;
    }
    drop(port);
    narf_input::I8042_MOUSE_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    // Linux `psmouse_receive_byte` records a wakeup event for
    // every byte delivered to psmouse (issue #2840).
    note_input_wakeup_event();

    feed_byte(byte);
}

/// One AUX byte read outside the IRQ12 handler (by [`crate::i8042::poll`],
/// or by IRQ1 finding a mouse byte). Dropped when the mouse channel never
/// initialised, so a byte cannot reach a decoder whose protocol was never
/// negotiated.
pub(crate) fn feed_aux_byte(byte: u8) {
    if narf_input::I8042_MOUSE_INIT_OK.load(Ordering::Acquire) {
        feed_byte(byte);
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    STATE.phase.store(0, Ordering::Release);
    STATE.rel_dx_acc.store(0, Ordering::Release);
    STATE.rel_dy_acc.store(0, Ordering::Release);
    STATE.rel_wheel_acc.store(0, Ordering::Release);
    STATE.rel_hwheel_acc.store(0, Ordering::Release);
    STATE.prev_buttons.store(0, Ordering::Release);
    STATE.syn_prev_buttons.store(0, Ordering::Release);
    STATE.syn_scroll.store(0, Ordering::Release);
    STATE.prev_abs_px.store(i32::MIN, Ordering::Release);
    STATE.prev_abs_py.store(i32::MIN, Ordering::Release);
    STATE.touch_pressed.store(false, Ordering::Release);
    STATE.syn_pkt_type.store(0, Ordering::Release);
    STATE
        .last_byte_cycles
        .store(narf_time::now_cycles(), Ordering::Release);
    // Fixtures run uninitialised unless they opt into the
    // streaming recovery rules via
    // `__set_initialized_for_test`; recovery state never leaks
    // between tests.
    STATE.initialized.store(false, Ordering::Release);
    reset_recovery_state();
    *ELANTECH_STATE.lock() = psmouse::ElantechState::new();
    *ELANTECH_PREV.lock() = [psmouse::ElantechSlot::new(); 5];
    ELANTECH_PREV_FWD.store(false, Ordering::Release);
    ELANTECH_PREV_BACK.store(false, Ordering::Release);
    *ELANTECH_TRACKING.lock() = psmouse::Ps2SlotTracking::new();
    *ELANTECH_MT.lock() = None;
    *SYNAPTICS_FORCEP.lock() = psmouse::SynapticsForcePadState::new();
    *SYNAPTICS_AGM.lock() = psmouse::SynapticsAgmState::new();
    *SYNAPTICS_PREV.lock() = [psmouse::SynapticsMtSlot::new(); 2];
    *SYNAPTICS_SEMI_MT_TRACKING.lock() = psmouse::Ps2SlotTracking::new();
    *SYNAPTICS_MT.lock() = None;
    *SYNAPTICS_IMAGE_MT.lock() = psmouse::SynapticsImageMtState::new();
    ALPS.lock().reset();
    ALPS_ACTIVE.store(false, Ordering::Release);
    // A seeded wake arm must not leak its wake depth into the
    // next test (same rule as `i2c_hid_pm::__reset_for_test`).
    disarm_wake_after_resume();
    WAKEUP_EVENTS.store(0, Ordering::Release);
    psmouse::set_detected(
        psmouse::PsmouseHardware::Generic,
        psmouse::PsmouseProtocol::Standard,
    );
    // Seeded registrations are fixture-owned (see the kbd hook);
    // clear the cached pointer so a later packet test cannot
    // dispatch into a fixture node.
    MOUSE_NODE_PTR.store(core::ptr::null_mut(), Ordering::Release);
    *MOUSE_EVDEV_NODE.lock() = None;
    *MOUSE_EVDEV_ID.lock() = None;
    // Same for the ALPS secondary nodes: a fixture that seeded
    // a stick/bare-mouse node must not leak its dispatch target
    // (or a pending lazy registration) into the next test.
    ALPS_DEV2_PTR.store(core::ptr::null_mut(), Ordering::Release);
    *ALPS_DEV2_NODE.lock() = None;
    *ALPS_DEV2_ID.lock() = None;
    ALPS_DEV3_PTR.store(core::ptr::null_mut(), Ordering::Release);
    *ALPS_DEV3_NODE.lock() = None;
    *ALPS_DEV3_ID.lock() = None;
    ALPS_DEV3_PENDING.store(false, Ordering::Release);
    // Same for the pass-through guest: a later packet test must
    // not dispatch into a fixture trackpoint node, and the port
    // forgets any half-assembled guest packet.
    PT_NODE_PTR.store(core::ptr::null_mut(), Ordering::Release);
    *PT_EVDEV_NODE.lock() = None;
    *PT_EVDEV_ID.lock() = None;
    *PT_PORT.lock() = psmouse::Ps2Passthrough::new();
    PT_REL_DX.store(0, Ordering::Release);
    PT_REL_DY.store(0, Ordering::Release);
    PT_PREV_BUTTONS.store(0, Ordering::Release);
    ELANTECH_TP_NODE_PTR.store(core::ptr::null_mut(), Ordering::Release);
    *ELANTECH_TP_NODE.lock() = None;
    *ELANTECH_TP_ID.lock() = None;
    ELANTECH_TP_BTNS.store(0, Ordering::Release);
}

/// Test-only: force the negotiated protocol (lets packet fixtures
/// feed 4-byte packets without a device). Restored to `Standard`
/// by `__reset_for_test`.
pub fn set_protocol_for_test(proto: psmouse::PsmouseProtocol) {
    psmouse::set_protocol_for_test(proto);
}

/// Test-only: force an Elantech protocol + info pair (lets
/// absolute-packet fixtures feed without a device); also creates
/// the 5-slot MT emitter (mirroring what `init()` does for
/// Elantech pads, and what `set_synaptics_agm_for_test` does for
/// AGM pads). Restored by `__reset_for_test` (which clears the
/// info via `set_detected`).
pub fn set_elantech_for_test(proto: psmouse::PsmouseProtocol, info: &psmouse::ElantechInfo) {
    psmouse::set_elantech_info_for_test(info);
    psmouse::set_protocol_for_test(proto);
    *ELANTECH_MT.lock() = Some(MtEvdevState::new(5));
}

/// Test-only: force Synaptics absolute mode with the given packet
/// flavour, so packet fixtures can feed 6-byte packets without a
/// device. `__reset_for_test` restores `Standard`.
pub fn set_synaptics_absolute_for_test(newabs: bool) {
    psmouse::set_detected(
        psmouse::PsmouseHardware::Synaptics,
        psmouse::PsmouseProtocol::SynapticsAbsolute,
    );
    STATE.syn_pkt_type.store(
        psmouse::SynapticsPktType::initial(newabs) as u8,
        Ordering::Release,
    );
}

/// Test-only: force Synaptics absolute mode on an AGM pad with the
/// given queried hardware, so AGM packet fixtures can feed without
/// a device; also creates the 2-slot MT emitter (mirroring what
/// `init()` does for AGM pads). `__reset_for_test` restores
/// `Standard` and clears the info/emitter.
pub fn set_synaptics_agm_for_test(hw: &psmouse::SynapticsHw) {
    psmouse::set_synaptics_info_for_test(hw);
    psmouse::set_detected(
        psmouse::PsmouseHardware::Synaptics,
        psmouse::PsmouseProtocol::SynapticsAbsolute,
    );
    STATE.syn_pkt_type.store(
        psmouse::SynapticsPktType::initial(hw.newabs) as u8,
        Ordering::Release,
    );
    *SYNAPTICS_MT.lock() = Some(MtEvdevState::new(2));
}

/// Test-only: point the IRQ-path evdev dispatch at `node`
/// (mirrors what `init()` does after registering the device).
/// The node is kept alive in `MOUSE_EVDEV_NODE`; call
/// `__reset_for_test` afterwards to release it.
pub fn __set_evdev_node_for_test(node: &Arc<DeviceNode>) {
    MOUSE_NODE_PTR.store(Arc::as_ptr(node) as *mut DeviceNode, Ordering::Release);
    *MOUSE_EVDEV_NODE.lock() = Some(node.clone());
}

/// Test-only: point the ALPS trackstick dispatch at `node`
/// (mirrors what `init()` does for a DUALPOINT pad). The node is
/// kept alive in `ALPS_DEV2_NODE`; call `__reset_for_test`
/// afterwards to release it. The id is recorded too, so
/// `__drop_stale_mouse_registration_for_test` unregisters it.
pub fn __set_alps_dev2_node_for_test(id: DeviceId, node: &Arc<DeviceNode>) {
    ALPS_DEV2_PTR.store(Arc::as_ptr(node) as *mut DeviceNode, Ordering::Release);
    *ALPS_DEV2_NODE.lock() = Some(node.clone());
    *ALPS_DEV2_ID.lock() = Some(id);
}

/// Test-only: a stand-in for the recovery worker of a machine with a PS/2
/// mouse, which does its ALPS part once.
pub async fn __alps_worker_pass_for_test() {
    let worker = WORKER.take();
    work_queued().await;
    register_alps_dev3();
    if let Some(worker) = worker {
        WORKER.set(&worker);
        worker.wake();
    }
}

/// Test-only: point the ALPS bare-mouse dispatch at `node`
/// (mirrors what the lazy registration does on the first bare
/// packet). Same lifetime/ownership rules as
/// `__set_alps_dev2_node_for_test`.
pub fn __set_alps_dev3_node_for_test(id: DeviceId, node: &Arc<DeviceNode>) {
    ALPS_DEV3_PTR.store(Arc::as_ptr(node) as *mut DeviceNode, Ordering::Release);
    *ALPS_DEV3_NODE.lock() = Some(node.clone());
    *ALPS_DEV3_ID.lock() = Some(id);
}

/// Test-only: point the IRQ-path trackpoint dispatch at `node`
/// (mirrors what `init()` does for a pad with a trackpoint).
/// Call `__reset_for_test` afterwards to release it.
pub fn __set_trackpoint_node_for_test(node: &Arc<DeviceNode>) {
    ELANTECH_TP_NODE_PTR.store(Arc::as_ptr(node) as *mut DeviceNode, Ordering::Release);
    *ELANTECH_TP_NODE.lock() = Some(node.clone());
}

/// Test-only synthetic packet feed: same logic as the IRQ handler
/// but bypasses port reads. Each call pushes one byte through the
/// state machine, exactly like a real IRQ would.
pub fn feed_byte_for_test(byte: u8) {
    feed_byte(byte);
}

// ── ALPS packet path ────────────────────────────────────────────────────────

/// Global-ring events computed for one decoded ALPS packet.
/// Built while the ALPS lock is held, pushed after it is
/// dropped (the ring takes its own lock). At most one decode
/// produces two touchpad reports (the v1/v2 tap-and-drag
/// synthetic lift + the real packet), each at most 4 touch
/// events + 3 absolute events + 1 pointer event + 1 scroll
/// event, plus one relative event for an interleaved bare
/// packet; 16 slots cannot overflow.
struct AlpsEmit {
    ring: [Option<InputEvent>; 16],
    len: usize,
}

impl AlpsEmit {
    const fn new() -> Self {
        AlpsEmit {
            ring: [None; 16],
            len: 0,
        }
    }

    fn push(&mut self, ev: InputEvent) {
        if self.len < self.ring.len() {
            self.ring[self.len] = Some(ev);
            self.len += 1;
        }
    }

    fn push_to_ring(self) {
        for ev in self.ring.iter().flatten() {
            let _ = push_global(*ev);
        }
    }
}

/// The ALPS byte feed. Mirrors Linux `alps_process_byte`:
/// the bare-PS/2 check, the interleaved check, the first-byte
/// check, the per-byte validation, then the completed-packet
/// decode — with the `psmouse_handle_byte` accounting on top:
/// a bad packet (`PSMOUSE_BAD_DATA`) counts toward
/// `resetafter` (`pktsize * 2`), a completed valid packet
/// (`PSMOUSE_FULL_PACKET`) clears the count. Runs under the
/// ALPS lock; the computed ring events are pushed after the
/// lock is dropped.
fn feed_byte_alps(byte: u8) {
    let mut alps = ALPS.lock();

    // A stashed interleaved packet whose 20 ms flush delay
    // has passed is delivered as a plain ALPS packet before
    // the new byte is processed (Linux `alps_flush_packet`).
    // NARF has no timer callback on the IRQ path, so the
    // deadline is checked lazily here and in `poll()` — a
    // stash with no further bytes is flushed at the next
    // task-context poll, not by a timer.
    if alps.extending && alps.interleaved_flush_due() {
        let out = flush_stashed_interleaved(&mut alps);
        drop(alps);
        out.push_to_ring();
        alps = ALPS.lock();
    }

    // Extension bytes for a stashed interleaved packet.
    if alps.extending {
        if alps.ext_phase == 0 {
            if byte & 0x80 != 0 {
                // A new packet (or garbage) instead of the ALPS
                // tail: process the stashed packet as a plain
                // v2 packet when its tail bytes are clean and
                // this byte starts a valid packet; otherwise
                // drop both and resync (Linux BAD_DATA).
                let stashed = alps.pending_interleaved.take().unwrap_or([0; 6]);
                alps.extending = false;
                alps.stash_ns = 0;
                let tail_clean = (stashed[3] | stashed[4] | stashed[5]) & 0x80 == 0;
                if tail_clean && alps.decoder.is_valid_first_byte(byte) {
                    let decoded = alps.decoder.decode(&stashed);
                    let mut out = AlpsEmit::new();
                    emit_decoded(&mut alps, decoded, &mut out);
                    drop(alps);
                    queue_alps_dev3();
                    out.push_to_ring();
                    STATE.pkt[0].store(byte, Ordering::Release);
                    STATE.phase.store(1, Ordering::Release);
                } else {
                    alps.note_bad_data();
                    STATE.phase.store(0, Ordering::Release);
                }
                return;
            }
            alps.ext[0] = byte;
            alps.ext_phase = 1;
            // Validate the first tail byte as reassembled
            // packet byte 3 (its high bit is already known
            // clear from the branch above; the check also
            // covers the per-position rules for other
            // versions if interleave ever extends past v2).
            if !alps.interleaved_tail_valid(4) {
                alps.pending_interleaved = None;
                alps.extending = false;
                alps.ext_phase = 0;
                alps.stash_ns = 0;
                alps.note_bad_data();
                STATE.phase.store(0, Ordering::Release);
                return;
            }
            return;
        }
        let ext_phase = alps.ext_phase as usize;
        alps.ext[ext_phase] = byte;
        alps.ext_phase += 1;
        // Validate the extension byte as the reassembled
        // packet byte it is (Linux keeps the per-byte
        // validation running on the tail: bytes 4–5 of the
        // reassembled packet). A bad tail byte drops the
        // stashed packet too (Linux BAD_DATA).
        if !alps.interleaved_tail_valid(alps.ext_phase as usize + 3) {
            alps.pending_interleaved = None;
            alps.extending = false;
            alps.ext_phase = 0;
            alps.stash_ns = 0;
            alps.note_bad_data();
            STATE.phase.store(0, Ordering::Release);
            return;
        }
        if alps.ext_phase < 3 {
            return;
        }
        let stashed = alps.pending_interleaved.take().unwrap_or([0; 6]);
        let ext = alps.ext;
        alps.extending = false;
        alps.ext_phase = 0;
        alps.stash_ns = 0;
        STATE.phase.store(0, Ordering::Release);
        let mut frame = [0u8; 9];
        frame[..6].copy_from_slice(&stashed);
        frame[6..].copy_from_slice(&ext);
        let decoded = alps.decoder.decode_interleaved_v2(&frame);
        alps.note_full_packet();
        let mut out = AlpsEmit::new();
        emit_decoded(&mut alps, decoded, &mut out);
        drop(alps);
        queue_alps_dev3();
        out.push_to_ring();
        return;
    }

    let phase = STATE.phase.load(Ordering::Acquire);
    if phase == 0 {
        // Sync: a bare 3-byte PS/2 packet from the
        // pass-through port first (Linux `alps_process_byte`
        // bare-packet check: any protocol but v8, only while
        // fully in sync — `!psmouse->out_of_sync_cnt` — and
        // with no `ALPS_PASS` requirement), else an ALPS first
        // byte.
        if alps.decoder.version() != alps::AlpsVersion::V8
            && alps.out_of_sync_cnt == 0
            && (byte & 0xc8) == 0x08
        {
            alps.bare_candidate = true;
        } else if alps.decoder.is_valid_first_byte(byte) {
            alps.bare_candidate = false;
        } else {
            // Sync byte not recognised — drop it (Linux
            // BAD_DATA: it counts toward the resync
            // threshold).
            alps.note_bad_data();
            return;
        }
    }
    STATE.pkt[phase as usize].store(byte, Ordering::Release);
    let next = phase + 1;

    // A bare pass-through packet completes at 3 bytes.
    if alps.bare_candidate && next == 3 {
        let pkt = [
            STATE.pkt[0].load(Ordering::Acquire),
            STATE.pkt[1].load(Ordering::Acquire),
            STATE.pkt[2].load(Ordering::Acquire),
        ];
        STATE.phase.store(0, Ordering::Release);
        alps.bare_candidate = false;
        let ev = AlpsDecoder::decode_bare_ps2(&pkt);
        alps.note_full_packet();
        let mut out = AlpsEmit::new();
        emit_decoded(&mut alps, AlpsDecode::one(ev), &mut out);
        drop(alps);
        queue_alps_dev3();
        out.push_to_ring();
        return;
    }

    // The interleave trigger is checked before validation
    // (Linux `alps_process_byte` order): byte 3 with low
    // nibble 0x0f on a v2 interleaved pad means a PS/2 packet
    // is stuffed in the middle of the ALPS packet.
    if next == 4
        && alps.decoder.version() == alps::AlpsVersion::V2
        && alps.decoder.protocol.flags & alps::FLAG_PS2_INTERLEAVED != 0
        && (byte & 0x0f) == 0x0f
    {
        alps.interleaved_collecting = true;
    }

    // Per-byte validation (skipped while collecting an
    // interleaved packet — the stuffed dx/dy bytes may have
    // bit 7 set — and for bare pass-through packets).
    if !alps.interleaved_collecting && !alps.bare_candidate {
        let mut buf = [0u8; 8];
        for (i, b) in buf.iter_mut().enumerate().take(next as usize) {
            *b = STATE.pkt[i].load(Ordering::Acquire);
        }
        if !alps
            .decoder
            .is_valid_packet_byte(&buf[..next as usize], next as usize)
        {
            // A v3-Rushmore packet whose final byte is smashed
            // (commonly 0xff from a box with a closed lid) is
            // consumed but not processed — Linux
            // `alps_process_byte` returns PSMOUSE_FULL_PACKET,
            // not BAD_DATA, so it never counts toward resync.
            if alps
                .decoder
                .is_rushmore_smashed_last_byte(&buf[..next as usize])
            {
                alps.note_full_packet();
            } else {
                alps.note_bad_data();
            }
            STATE.phase.store(0, Ordering::Release);
            alps.interleaved_collecting = false;
            alps.bare_candidate = false;
            return;
        }
    }

    let len = alps.decoder.packet_len();
    if (next as usize) < len {
        STATE.phase.store(next, Ordering::Release);
        return;
    }

    // Packet complete.
    let mut pkt = [0u8; 8];
    for (i, slot) in pkt.iter_mut().enumerate().take(len) {
        *slot = STATE.pkt[i].load(Ordering::Acquire);
    }
    STATE.phase.store(0, Ordering::Release);
    let interleaved = alps.interleaved_collecting;
    alps.interleaved_collecting = false;
    alps.bare_candidate = false;
    if interleaved {
        // Stash the 6-byte packet and wait for the 3
        // extension bytes (Linux arms a 20 ms flush timer
        // here; NARF records the stash time and flushes
        // lazily — see the top of this function).
        let mut stashed = [0u8; 6];
        stashed.copy_from_slice(&pkt[..6]);
        alps.pending_interleaved = Some(stashed);
        alps.extending = true;
        alps.ext_phase = 0;
        alps.stash_ns = narf_time::monotonic_ns();
        return;
    }
    let decoded = alps.decoder.decode(&pkt[..len]);
    alps.note_full_packet();
    let mut out = AlpsEmit::new();
    emit_decoded(&mut alps, decoded, &mut out);
    drop(alps);
    queue_alps_dev3();
    out.push_to_ring();
}

/// Resolve a raw-pointer device cache (`MOUSE_NODE_PTR` pattern)
/// to a borrow, or `None` when the device was never registered.
/// The `Arc` is held alive in the matching `*_NODE` static, so
/// the pointee outlives the borrow — same contract as the
/// existing raw-pointer sites.
fn node_from_ptr<'a>(raw: *mut DeviceNode) -> Option<&'a DeviceNode> {
    if raw.is_null() {
        None
    } else {
        // SAFETY: non-null checked just above; the Arc is held
        // alive in the matching static (see `MOUSE_NODE_PTR`).
        Some(unsafe { &*raw })
    }
}

/// `schedule_work(&priv->dev3_register_work)`, if the packets just decoded
/// asked for it (see [`ALPS_DEV3_PENDING`]). Called when the ALPS lock is
/// dropped.
fn queue_alps_dev3() {
    if ALPS_DEV3_PENDING.load(Ordering::Acquire) {
        WORKER.wake();
    }
}

/// Register the ALPS bare-mouse device (dev3) when a bare packet
/// asked for it: Linux `alps_register_bare_ps2_mouse`. In task
/// context, since publishing a device makes its sysfs directory
/// and its nodes. Registration is infallible here (unlike Linux,
/// where it can fail with `-ENOMEM` and later packets keep
/// dropping); the pending flag is consumed either way.
fn register_alps_dev3() {
    let ended = REGISTRATIONS_ENDED.load(Ordering::Acquire);
    if !ALPS_DEV3_PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    if !ALPS_DEV3_PTR.load(Ordering::Acquire).is_null() {
        return;
    }
    // No negotiated ALPS pad (a fixture arming the decoder
    // directly, or a re-probe that deactivated ALPS): there is
    // no pass-through port to publish.
    if psmouse::alps_info().is_none() {
        return;
    }
    let has_trackstick = !ALPS_DEV2_PTR.load(Ordering::Acquire).is_null();
    let caps = alps_bare_mouse_caps(has_trackstick);
    let (dev3_id, node3) = ROUTER.register_device(caps);
    {
        let mut node = ALPS_DEV3_NODE.lock();
        if REGISTRATIONS_ENDED.load(Ordering::Acquire) == ended {
            *ALPS_DEV3_ID.lock() = Some(dev3_id);
            let raw = Arc::as_ptr(&node3) as *mut DeviceNode;
            *node = Some(node3);
            ALPS_DEV3_PTR.store(raw, Ordering::Release);
            return;
        }
    }
    // The pad went away meanwhile.
    ROUTER.unregister_device(dev3_id);
}

/// ALPS evdev device indices for the per-device button state:
/// 0 is the pad (dev1), 1 the trackstick (dev2), 2 the bare
/// mouse (dev3).
fn alps_button_node<'a>(dev: usize) -> Option<&'a DeviceNode> {
    let raw = match dev {
        0 => MOUSE_NODE_PTR.load(Ordering::Acquire),
        1 => ALPS_DEV2_PTR.load(Ordering::Acquire),
        _ => ALPS_DEV3_PTR.load(Ordering::Acquire),
    };
    node_from_ptr(raw)
}

impl AlpsState {
    /// Button level mask last reported on one evdev node.
    fn dev_buttons(&self, dev: usize) -> u8 {
        match dev {
            0 => self.dev1_buttons,
            1 => self.dev2_buttons,
            _ => self.dev3_buttons,
        }
    }

    /// Record one button's level on one evdev node.
    fn set_dev_button(&mut self, dev: usize, bit: u8, pressed: bool) {
        let slot = match dev {
            0 => &mut self.dev1_buttons,
            1 => &mut self.dev2_buttons,
            _ => &mut self.dev3_buttons,
        };
        if pressed {
            *slot |= bit;
        } else {
            *slot &= !bit;
        }
    }
}

/// Merged button mask across the three ALPS evdev nodes, for
/// the legacy single-stream ring PointerEvent.
fn merged_alps_buttons(alps: &AlpsState) -> PointerButtons {
    PointerButtons::from_bits_truncate(alps.dev1_buttons | alps.dev2_buttons | alps.dev3_buttons)
}

/// Report ALPS button edges for one decoded event — Linux
/// `alps_report_buttons` (`drivers/input/mouse/alps.c`,
/// v7.4-rc5) plus the direct `input_report_key` calls of the
/// v3/v5/v6 handlers, over NARF's three evdev nodes.
///
/// `levels` carries the new levels for the buttons this event
/// reports (`PointerButtons` bits). `primary` is the event's
/// device (0 pad / 1 stick / 2 bare); `other` is the second
/// device the holder rule consults, or `None` for a direct
/// report on `primary`.
///
/// Left/right/middle follow the holder rule: each is reported
/// on the device that last reported that button pressed, so a
/// press on one stream with its release on the other still
/// produces the release — on the holding device — and neither
/// device gets stuck. When no device holds the button, the
/// edge goes to `primary`. When `other` is `None` the report
/// is direct on `primary` (Linux v3/v5 `ts_*` on dev2, v6
/// touchpad buttons on dev2, v3+ pad buttons on dev1, bare
/// packets on dev3). Forward/back are always direct on dev1
/// (Linux reports them directly on the pad device, never via
/// `alps_report_buttons`).
///
/// Edges are dispatched on change only, against the
/// per-device levels in `AlpsState`; a node that is not
/// registered yet still advances the state, so a later
/// registration starts from the right levels. The MT frame is
/// NOT used for ALPS buttons — `emit_touchpad` passes
/// `(false, false)` for its integrated left/right — so this
/// reporter is the single edge source for the device.
fn report_alps_buttons(alps: &mut AlpsState, primary: usize, other: Option<usize>, levels: u8) {
    // Left/right/middle: holder rule (direct on `primary`
    // when `other` is None).
    for (bit, code) in [
        (PointerButtons::LEFT.bits(), key::BTN_LEFT),
        (PointerButtons::RIGHT.bits(), key::BTN_RIGHT),
        (PointerButtons::MIDDLE.bits(), key::BTN_MIDDLE),
    ] {
        let pressed = levels & bit != 0;
        let target = match other {
            Some(o) if alps.dev_buttons(o) & bit != 0 => o,
            _ => primary,
        };
        let cur = alps.dev_buttons(target) & bit != 0;
        if pressed != cur {
            if let Some(node) = alps_button_node(target) {
                dispatch_key_to_node(node, code, pressed);
            }
            alps.set_dev_button(target, bit, pressed);
        }
    }
    // Forward/back: always direct on dev1.
    for (bit, code) in [
        (PointerButtons::FORWARD.bits(), key::BTN_FORWARD),
        (PointerButtons::BACK.bits(), key::BTN_BACK),
    ] {
        let pressed = levels & bit != 0;
        let cur = alps.dev1_buttons & bit != 0;
        if pressed != cur {
            if let Some(node) = alps_button_node(0) {
                dispatch_key_to_node(node, code, pressed);
            }
            alps.set_dev_button(0, bit, pressed);
        }
    }
}

/// Report the v1/v2 extra direction buttons (`BTN_0..BTN_3`,
/// Linux direct on dev1) — `AlpsFields::extra_buttons` bits
/// 0..3. Dev1-direct, on change only; the ring has no
/// representation for them.
fn report_alps_extra_buttons(alps: &mut AlpsState, extra: u8) {
    let prev_extra = alps.prev_extra_buttons;
    if extra != prev_extra {
        if let Some(node) = alps_button_node(0) {
            for (bit, code) in [
                (0x01u8, key::BTN_0),
                (0x02u8, key::BTN_1),
                (0x04u8, key::BTN_2),
                (0x08u8, key::BTN_3),
            ] {
                if (extra & bit) != (prev_extra & bit) {
                    dispatch_key_to_node(node, code, (extra & bit) != 0);
                }
            }
        }
        alps.prev_extra_buttons = extra;
    }
}

/// Emit one decoded ALPS packet: evdev dispatch runs here
/// (under the ALPS lock — the MT emitter state lives in it),
/// global-ring events accumulate in `out` for the caller to
/// push after dropping the lock.
///
/// Relative reports go to the Linux device: stick packets to
/// dev2, bare pass-through packets to dev2 on V2 DUALPOINT pads
/// and to dev3 otherwise (Linux `alps_report_bare_ps2_packet`).
/// The legacy ring keeps its single-stream PointerEvent for both
/// (its shape is unchanged); only the evdev side follows the
/// Linux device split — including the first-bare-packet drop
/// while dev3 is unregistered.
fn emit_decoded(alps: &mut AlpsState, decoded: alps::AlpsDecode, out: &mut AlpsEmit) {
    for ev in decoded.events.iter().flatten() {
        match *ev {
            AlpsEvent::Touchpad(f) => emit_touchpad(alps, &f, out),
            AlpsEvent::Trackstick {
                dx,
                dy,
                pressure,
                left,
                right,
                middle,
                ..
            } => {
                // Linux reports stick packets on dev2. Pressure
                // rides `ABS_PRESSURE` only when the pad negotiated
                // `DUALPOINT_WITH_PRESSURE` (Linux declares that
                // axis on dev2 only then). Buttons follow the
                // holder rule on v1/v2 (`alps_report_buttons`,
                // primary dev2, other dev1) and go directly to
                // dev2 on v3+ (the v3/v6 trackstick handlers
                // report them directly once the quirk latches).
                let with_pressure =
                    alps.decoder.protocol.flags & alps::FLAG_DUALPOINT_WITH_PRESSURE != 0;
                let node = node_from_ptr(ALPS_DEV2_PTR.load(Ordering::Acquire));
                let v1_v2 = matches!(
                    alps.decoder.version(),
                    alps::AlpsVersion::V1 | alps::AlpsVersion::V2
                );
                emit_alps_relative(
                    alps,
                    node,
                    dx,
                    dy,
                    with_pressure.then_some(pressure),
                    alps_button_levels(left, right, middle),
                    1,
                    v1_v2.then_some(0),
                    out,
                );
            }
            AlpsEvent::BarePs2 {
                dx,
                dy,
                left,
                right,
                middle,
            } => {
                // Linux `alps_report_bare_ps2_packet`: on V2
                // DUALPOINT pads the stick reports bare packets;
                // otherwise the pass-through mouse does. While
                // dev3 is unregistered the packet produces no
                // evdev event and dev3 is registered for the next
                // one (see `register_alps_dev3`).
                let v2_dualpoint = alps.decoder.version() == alps::AlpsVersion::V2
                    && alps.decoder.protocol.flags & alps::FLAG_DUALPOINT != 0;
                if v2_dualpoint {
                    let node = node_from_ptr(ALPS_DEV2_PTR.load(Ordering::Acquire));
                    emit_alps_relative(
                        alps,
                        node,
                        dx,
                        dy,
                        None,
                        alps_button_levels(left, right, middle),
                        1,
                        Some(0),
                        out,
                    );
                } else if let Some(node) = node_from_ptr(ALPS_DEV3_PTR.load(Ordering::Acquire)) {
                    emit_alps_relative(
                        alps,
                        Some(node),
                        dx,
                        dy,
                        None,
                        alps_button_levels(left, right, middle),
                        2,
                        None,
                        out,
                    );
                } else {
                    ALPS_DEV3_PENDING.store(true, Ordering::Release);
                    // Ring-only: no evdev event and no button
                    // state advance, so the next packet's pressed
                    // buttons still read as fresh edges on the
                    // new node. The ring still carries the
                    // packet's buttons (the legacy single-stream
                    // view cannot represent the per-device split).
                    emit_alps_relative_ring_only(alps, dx, dy, left, right, middle, out);
                }
            }
        }
    }
}

/// Emit a touchpad report: TouchEvents per slot (with
/// Down/Move/Up state from the previous frame), single-touch
/// AbsoluteEvents, a PointerEvent on button change, a
/// ScrollEvent for the v1/v2 wheel, and the evdev MT frame
/// (slot protocol B + BTN_TOUCH + tool keys). Buttons ride
/// the shared reporter (`report_alps_buttons`, Linux
/// `alps_report_buttons`): pad buttons, the trackstick
/// buttons decoded into the packet (`ts_*`, v3/v5), the
/// v1/v2 direction buttons (`BTN_0..BTN_3`) and
/// forward/back, plus the v1/v2 wheel as `REL_WHEEL` on
/// evdev. The MT frame's integrated left/right are not used
/// — its edge state would be a second tracker for the same
/// buttons. A synthetic tap-and-drag lift frame
/// (`AlpsFields::synthetic_lift`) reports position/pressure
/// only, no button edges.
///
/// Slot identity comes from the decoder's slot table
/// (`AlpsFields::tracking_ids` / `released_ids`, Linux
/// `input_mt_report_slot_state` / `input_mt_drop_unused`): a
/// live slot reports its tracking id, a slot whose contact
/// vanished reports the Up with the id of the contact that
/// ended. The tracking id is never the slot index — a finger
/// landing on a reused slot gets a fresh id.
fn emit_touchpad(alps: &mut AlpsState, f: &AlpsFields, out: &mut AlpsEmit) {
    let mut updates: [MtContactUpdate; 8] = [MtContactUpdate {
        slot: 0,
        active: false,
        tracking_id: 0,
        x: 0,
        y: 0,
        pressure: None,
        touch_major: None,
        touch_minor: None,
        distance: None,
        tool_type: None,
    }; 8];
    let mut n_updates = 0usize;
    for slot in 0..4 {
        let was_live = alps.prev_slots & (1 << slot) != 0;
        // Liveness comes from the decoder's slot table, not
        // the finger count: a v7 MULTI packet reports 3–6
        // fingers but only two slot positions, and the
        // best-match assignment can leave slot 0 free while a
        // higher slot stays live.
        let is_live = f.tracking_ids[slot].is_some();
        if is_live {
            let (x, y) = (f.mt[slot].x, f.mt[slot].y);
            let id = f.tracking_ids[slot].unwrap_or(slot as i32);
            let state = if was_live {
                TouchState::Move
            } else {
                TouchState::Down
            };
            out.push(InputEvent::Touch(TouchEvent {
                slot: slot as u8,
                tracking_id: Some(id),
                id: id as u16,
                x,
                y,
                pressure: f.pressure,
                state,
                distance: 0,
                touch_major: 0,
                touch_minor: 0,
                orientation: 0,
            }));
            alps.prev_pos[slot] = (x, y);
            updates[n_updates] = MtContactUpdate {
                slot,
                active: true,
                tracking_id: id,
                x,
                y,
                pressure: Some(f.pressure),
                touch_major: None,
                touch_minor: None,
                distance: None,
                tool_type: None,
            };
            n_updates += 1;
        } else if was_live {
            // Release synthesis: the Up carries the id of the
            // contact that ended and the last reported
            // position — Linux reports no position on a lift.
            let (x, y) = alps.prev_pos[slot];
            let id = f.released_ids[slot];
            out.push(InputEvent::Touch(TouchEvent {
                slot: slot as u8,
                tracking_id: id,
                id: id.unwrap_or(slot as i32) as u16,
                x,
                y,
                pressure: 0,
                state: TouchState::Up,
                distance: 0,
                touch_major: 0,
                touch_minor: 0,
                orientation: 0,
            }));
            updates[n_updates] = MtContactUpdate {
                slot,
                active: false,
                tracking_id: 0,
                x: 0,
                y: 0,
                pressure: None,
                touch_major: None,
                touch_minor: None,
                distance: None,
                tool_type: None,
            };
            n_updates += 1;
        }
    }
    // Previous-frame slot mask for the next report.
    let mut mask = 0u8;
    for slot in 0..4 {
        if f.tracking_ids[slot].is_some() {
            mask |= 1 << slot;
        }
    }
    alps.prev_slots = mask;

    // Single-touch compatibility axes follow the oldest live
    // contact (`f.st`, set by the decoder's slot table — Linux
    // `input_mt_report_pointer_emulation`).
    if f.tracking_ids.iter().any(|id| id.is_some()) {
        out.push(InputEvent::Absolute(AbsoluteEvent {
            axis: abs::ABS_X,
            value: f.st.x,
        }));
        out.push(InputEvent::Absolute(AbsoluteEvent {
            axis: abs::ABS_Y,
            value: f.st.y,
        }));
        out.push(InputEvent::Absolute(AbsoluteEvent {
            axis: abs::ABS_PRESSURE,
            value: f.pressure,
        }));
    }

    // Evdev node, if registered (the MT frame and the button
    // edges both need it; the ring events below are produced
    // regardless).
    let raw = MOUSE_NODE_PTR.load(Ordering::Acquire);
    let node: Option<&DeviceNode> = if raw.is_null() {
        None
    } else {
        // SAFETY: `raw` is the `Arc::as_ptr` of the node stored once in `init()`
        // before IRQ 12 is armed; the Arc is held alive in `MOUSE_EVDEV_NODE`,
        // so the pointee outlives this borrow. Non-null checked in the `if` above.
        let node_ref: &DeviceNode = unsafe { &*raw };
        Some(node_ref)
    };
    if let Some(node_ref) = node {
        if let Some(mt) = alps.mt.as_mut() {
            // Slots + BTN_TOUCH + tool keys only; buttons ride
            // the shared reporter below, not the frame's
            // integrated left/right (middle included — #3018
            // re-added the frame's `button_middle` after this
            // PR's base, so it takes `false` here too).
            mt.dispatch_frame(node_ref, &updates[..n_updates], false, false, false);
        }
    }

    if !f.synthetic_lift {
        // Pad-source buttons from this packet.
        let mut pad = 0u8;
        if f.left {
            pad |= PointerButtons::LEFT.bits();
        }
        if f.right {
            pad |= PointerButtons::RIGHT.bits();
        }
        if f.middle {
            pad |= PointerButtons::MIDDLE.bits();
        }
        if f.forward {
            pad |= PointerButtons::FORWARD.bits();
        }
        if f.back {
            pad |= PointerButtons::BACK.bits();
        }
        // Stick-source buttons: v6 touchpad buttons live on
        // the stick device (only left/right — the middle bit
        // is masked in the decode); otherwise the `ts_*` bits
        // ride the pad packet while the trackstick-buttons
        // quirk is unlatched (Linux
        // `alps_process_touchpad_packet_v3_v5`).
        let stick = if f.buttons_on_stick {
            Some(pad & (PointerButtons::LEFT.bits() | PointerButtons::RIGHT.bits()))
        } else if alps.decoder.stick_buttons_ride_pad() {
            let mut ts = 0u8;
            if f.ts_left {
                ts |= PointerButtons::LEFT.bits();
            }
            if f.ts_right {
                ts |= PointerButtons::RIGHT.bits();
            }
            if f.ts_middle {
                ts |= PointerButtons::MIDDLE.bits();
            }
            Some(ts)
        } else {
            None
        };
        // Route the buttons (Linux v7.4-rc5): pad
        // left/right/middle go through the holder rule on v1/v2
        // (`alps_report_buttons`, primary dev1, other dev2) and
        // directly to dev1 on v3+ (`alps_report_semi_mt_data`
        // reports them directly there); forward/back go directly
        // to dev1 in both cases (the reporter handles them so);
        // the stick source goes directly to dev2; the v1/v2
        // direction buttons (`BTN_0..BTN_3`) go directly to
        // dev1.
        let v1_v2 = matches!(
            alps.decoder.version(),
            alps::AlpsVersion::V1 | alps::AlpsVersion::V2
        );
        if v1_v2 {
            report_alps_buttons(alps, 0, Some(1), pad);
        } else {
            report_alps_buttons(alps, 0, None, pad);
        }
        if let Some(s) = stick {
            report_alps_buttons(alps, 1, None, s);
        }
        report_alps_extra_buttons(alps, f.extra_buttons);
        let prev_merged = alps.prev_buttons;
        let merged = merged_alps_buttons(alps);
        // Pointer buttons on change only (the evdev path also
        // emits edges; the ring consumer wants the same).
        if merged.bits() != prev_merged {
            alps.prev_buttons = merged.bits();
            out.push(InputEvent::Pointer(PointerEvent {
                dx: 0,
                dy: 0,
                buttons: merged,
            }));
        }

        if f.wheel != 0 {
            out.push(InputEvent::Scroll(ScrollEvent { dx: 0, dy: f.wheel }));
            if let Some(node_ref) = node {
                dispatch_pointer_wheel_to_node(node_ref, 0, 0, f.wheel, 0, &[]);
            }
        }
    }
}

/// `PointerButtons` level mask for one event's left/right/middle.
fn alps_button_levels(left: bool, right: bool, middle: bool) -> u8 {
    let mut levels = 0u8;
    if left {
        levels |= PointerButtons::LEFT.bits();
    }
    if right {
        levels |= PointerButtons::RIGHT.bits();
    }
    if middle {
        levels |= PointerButtons::MIDDLE.bits();
    }
    levels
}

/// Emit relative motion (trackstick / bare-PS/2 packet): the
/// relative accumulator, the packet count, a ring PointerEvent
/// with the merged button mask, and the evdev pointer frame
/// (motion + optional `ABS_PRESSURE`) on the owning node.
/// `primary` is the event's device (1 stick / 2 bare);
/// `other` is the second device the holder rule consults, or
/// `None` for a direct report on `primary` (see
/// [`report_alps_buttons`]). `pressure` is `Some` only for
/// trackstick packets on a DUALPOINT_WITH_PRESSURE pad (Linux
/// `ABS_PRESSURE` on dev2). When the owning node is not
/// registered yet (`node` is `None` — a fixture arming the
/// decoder without `init()`), the motion has nowhere to go,
/// but the button state still advances so a later registration
/// starts from the right levels.
#[allow(clippy::too_many_arguments)]
fn emit_alps_relative(
    alps: &mut AlpsState,
    node: Option<&DeviceNode>,
    dx: i32,
    dy: i32,
    pressure: Option<i32>,
    levels: u8,
    primary: usize,
    other: Option<usize>,
    out: &mut AlpsEmit,
) {
    STATE.rel_dx_acc.fetch_add(dx, Ordering::Relaxed);
    STATE.rel_dy_acc.fetch_add(dy, Ordering::Relaxed);
    narf_input::I8042_MOUSE_PACKET_COUNT.fetch_add(1, Ordering::Relaxed);
    if let Some(node_ref) = node {
        dispatch_alps_stick_frame(node_ref, dx, dy, pressure);
    }
    report_alps_buttons(alps, primary, other, levels);
    let merged = merged_alps_buttons(alps);
    alps.prev_buttons = merged.bits();
    out.push(InputEvent::Pointer(PointerEvent {
        dx,
        dy,
        buttons: merged,
    }));
}

/// Ring-only relative report for a bare packet dropped while
/// dev3 is unregistered (Linux `alps_report_bare_ps2_packet`
/// returns before reporting): the accumulators and the legacy
/// ring PointerEvent still advance — the ring carries the
/// packet's buttons OR'd into the merged mask — but no evdev
/// event is produced and no button state advances, so the next
/// packet's pressed buttons still read as fresh edges on the
/// new node.
fn emit_alps_relative_ring_only(
    alps: &mut AlpsState,
    dx: i32,
    dy: i32,
    left: bool,
    right: bool,
    middle: bool,
    out: &mut AlpsEmit,
) {
    STATE.rel_dx_acc.fetch_add(dx, Ordering::Relaxed);
    STATE.rel_dy_acc.fetch_add(dy, Ordering::Relaxed);
    narf_input::I8042_MOUSE_PACKET_COUNT.fetch_add(1, Ordering::Relaxed);
    let merged = merged_alps_buttons(alps).bits() | alps_button_levels(left, right, middle);
    alps.prev_buttons = merged;
    out.push(InputEvent::Pointer(PointerEvent {
        dx,
        dy,
        buttons: PointerButtons::from_bits_truncate(merged),
    }));
}

/// Dispatch one trackstick / bare-mouse frame — relative motion
/// and optional `ABS_PRESSURE` — as a single evdev frame (one
/// `SYN_REPORT`), the Linux `alps_process_*` shape. The pressure
/// rides only when dev2 declares `ABS_PRESSURE`
/// (`DUALPOINT_WITH_PRESSURE`); a pressure-only frame still gets
/// its `SYN_REPORT` (the pointer helper would skip it as empty).
/// Buttons ride the shared reporter, not this frame.
fn dispatch_alps_stick_frame(node: &DeviceNode, dx: i32, dy: i32, pressure: Option<i32>) {
    if dx == 0 && dy == 0 && pressure.is_none() {
        return;
    }
    if let Some(p) = pressure {
        dispatch_abs_to_node(node, abs::ABS_PRESSURE, p);
    }
    if dx == 0 && dy == 0 {
        dispatch_syn_report_to_node(node);
    } else {
        dispatch_pointer_to_node(node, dx, dy, &[]);
    }
}
